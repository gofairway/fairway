package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ResolveToken returns the CLI token if non-empty, otherwise reads GITHUB_TOKEN from the environment.
func ResolveToken(cliToken string) string {
	if cliToken != "" {
		return cliToken
	}
	return os.Getenv("GITHUB_TOKEN")
}

// GitHubClient handles API interactions with GitHub.
type GitHubClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewGitHubClient creates a new GitHub API client.
func NewGitHubClient(baseURL, token string) *GitHubClient {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	return &GitHubClient{
		BaseURL: baseURL,
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// FetchPRFiles fetches all files in a PR, handling pagination and the 3000-file GitHub API limit.
func (c *GitHubClient) FetchPRFiles(ctx context.Context, owner, repo string, prNumber int) ([]PRFile, error) {
	var allFiles []PRFile
	page := 1
	const perPage = 100
	const maxLimit = 3000

	for {
		reqURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files?per_page=%d&page=%d", c.BaseURL, owner, repo, prNumber, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create files request: %w", err)
		}

		c.setHeaders(req)
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("execute files request: %w", err)
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return nil, fmt.Errorf("fetch files failed (status %d): %s", resp.StatusCode, string(body))
		}

		var pageFiles []PRFile
		err = json.NewDecoder(resp.Body).Decode(&pageFiles)
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("decode files JSON on page %d: %w", page, err)
		}

		if len(pageFiles) == 0 {
			break
		}

		allFiles = append(allFiles, pageFiles...)

		// Enforce or detect the 3000-file limit
		if len(allFiles) >= maxLimit {
			break
		}

		if len(pageFiles) < perPage {
			break
		}

		page++
	}

	return allFiles, nil
}

type issueComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

// PostOrUpdateComment searches for an existing PR Guard comment and updates it, or creates a new one.
func (c *GitHubClient) PostOrUpdateComment(ctx context.Context, owner, repo string, prNumber int, commentBody string) error {
	const marker = "<!-- fairway-pr-guard -->"

	// List existing comments
	reqURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments?per_page=100", c.BaseURL, owner, repo, prNumber)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("create list comments request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute list comments request: %w", err)
	}

	var existingID int64
	if resp.StatusCode == http.StatusOK {
		var comments []issueComment
		if err := json.NewDecoder(resp.Body).Decode(&comments); err == nil {
			for _, comment := range comments {
				if strings.Contains(comment.Body, marker) {
					existingID = comment.ID
					break
				}
			}
		}
	}
	_ = resp.Body.Close()

	payload := map[string]string{"body": commentBody}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal comment payload: %w", err)
	}

	if existingID > 0 {
		// Update existing comment
		updateURL := fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d", c.BaseURL, owner, repo, existingID)
		patchReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, updateURL, bytes.NewReader(payloadBytes))
		if err != nil {
			return fmt.Errorf("create update comment request: %w", err)
		}
		c.setHeaders(patchReq)
		updateResp, err := c.HTTPClient.Do(patchReq)
		if err != nil {
			return fmt.Errorf("execute update comment request: %w", err)
		}
		defer updateResp.Body.Close()
		if updateResp.StatusCode < 200 || updateResp.StatusCode >= 300 {
			body, _ := io.ReadAll(updateResp.Body)
			return fmt.Errorf("update comment failed (status %d): %s", updateResp.StatusCode, string(body))
		}
	} else {
		// Create new comment
		createURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", c.BaseURL, owner, repo, prNumber)
		postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(payloadBytes))
		if err != nil {
			return fmt.Errorf("create comment request: %w", err)
		}
		c.setHeaders(postReq)
		postResp, err := c.HTTPClient.Do(postReq)
		if err != nil {
			return fmt.Errorf("execute comment request: %w", err)
		}
		defer postResp.Body.Close()
		if postResp.StatusCode < 200 || postResp.StatusCode >= 300 {
			body, _ := io.ReadAll(postResp.Body)
			return fmt.Errorf("create comment failed (status %d): %s", postResp.StatusCode, string(body))
		}
	}

	return nil
}

// ApplyLabel adds the specified label to the PR issue.
func (c *GitHubClient) ApplyLabel(ctx context.Context, owner, repo string, prNumber int, label string) error {
	reqURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/labels", c.BaseURL, owner, repo, prNumber)
	payload := map[string][]string{"labels": {label}}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal label payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("create label request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute label request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("apply label failed (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// RemoveLabel removes the specified label from the PR issue.
func (c *GitHubClient) RemoveLabel(ctx context.Context, owner, repo string, prNumber int, label string) error {
	reqURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/labels/%s", c.BaseURL, owner, repo, prNumber, strings.ReplaceAll(label, " ", "%20"))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, reqURL, nil)
	if err != nil {
		return fmt.Errorf("create remove label request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute remove label request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("remove label failed (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// ClosePR closes the pull request.
func (c *GitHubClient) ClosePR(ctx context.Context, owner, repo string, prNumber int) error {
	reqURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", c.BaseURL, owner, repo, prNumber)
	payload := map[string]string{"state": "closed"}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal close PR payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, reqURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("create close PR request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute close PR request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("close PR failed (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// PostCommitStatus posts a commit status on a commit SHA with context "PR Guard".
func (c *GitHubClient) PostCommitStatus(ctx context.Context, owner, repo, sha, state, description, targetURL string) error {
	if sha == "" {
		return fmt.Errorf("cannot post commit status without commit sha")
	}
	// GitHub status description max length is 140 characters
	runes := []rune(description)
	if len(runes) > 140 {
		description = string(runes[:137]) + "..."
	}

	reqURL := fmt.Sprintf("%s/repos/%s/%s/statuses/%s", c.BaseURL, owner, repo, sha)
	payload := map[string]string{
		"state":       state,
		"description": description,
		"context":     "PR Guard",
	}
	if targetURL != "" {
		payload["target_url"] = targetURL
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal commit status payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("create commit status request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute commit status request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("post commit status failed (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

type githubPRAPIResponse struct {
	Number       int    `json:"number"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	ChangedFiles int    `json:"changed_files"`
	Additions    int    `json:"additions"`
	Deletions    int    `json:"deletions"`
	User         struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA string `json:"sha"`
	} `json:"head"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

// ListOpenPRs lists open pull requests up to the specified limit.
func (c *GitHubClient) ListOpenPRs(ctx context.Context, owner, repo string, limit int) ([]PRMetadata, error) {
	if limit <= 0 {
		limit = 100
	}
	var results []PRMetadata
	page := 1
	perPage := 100
	if limit < perPage {
		perPage = limit
	}

	for {
		reqURL := fmt.Sprintf("%s/repos/%s/%s/pulls?state=open&per_page=%d&page=%d", c.BaseURL, owner, repo, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create list open PRs request: %w", err)
		}
		c.setHeaders(req)

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("execute list open PRs request: %w", err)
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return nil, fmt.Errorf("list open PRs failed (status %d): %s", resp.StatusCode, string(body))
		}

		var prs []githubPRAPIResponse
		err = json.NewDecoder(resp.Body).Decode(&prs)
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("decode open PRs JSON on page %d: %w", page, err)
		}

		if len(prs) == 0 {
			break
		}

		for _, p := range prs {
			meta := PRMetadata{
				Number:       p.Number,
				Title:        p.Title,
				Body:         p.Body,
				Author:       p.User.Login,
				HeadSHA:      p.Head.SHA,
				ChangedFiles: p.ChangedFiles,
				Additions:    p.Additions,
				Deletions:    p.Deletions,
			}
			for _, l := range p.Labels {
				meta.Labels = append(meta.Labels, l.Name)
			}
			results = append(results, meta)
			if len(results) >= limit {
				return results, nil
			}
		}

		if len(prs) < perPage {
			break
		}
		page++
	}

	return results, nil
}

// FetchPR fetches metadata for a specific PR by number.
func (c *GitHubClient) FetchPR(ctx context.Context, owner, repo string, prNumber int) (*PRMetadata, error) {
	reqURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", c.BaseURL, owner, repo, prNumber)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create fetch PR request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute fetch PR request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("fetch PR failed (status %d): %s", resp.StatusCode, string(body))
	}

	var p githubPRAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, fmt.Errorf("decode PR JSON: %w", err)
	}

	meta := &PRMetadata{
		Number:       p.Number,
		Title:        p.Title,
		Body:         p.Body,
		Author:       p.User.Login,
		HeadSHA:      p.Head.SHA,
		ChangedFiles: p.ChangedFiles,
		Additions:    p.Additions,
		Deletions:    p.Deletions,
	}
	for _, l := range p.Labels {
		meta.Labels = append(meta.Labels, l.Name)
	}
	return meta, nil
}

func (c *GitHubClient) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}
