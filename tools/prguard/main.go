package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type githubEventPayload struct {
	Action string `json:"action"`
	Sender struct {
		Login string `json:"login"`
	} `json:"sender"`
	Label struct {
		Name string `json:"name"`
	} `json:"label"`
	PullRequest struct {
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
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

func main() {
	var (
		policyPath      string
		filesPath       string
		eventPath       string
		repoName        string
		prNumberRaw     string
		headSHA         string
		githubToken     string
		authorOverride  string
		titleOverride   string
		bodyOverride    string
		outputPath      string
		commentOutPath  string
		applyActions    bool
		exitCode        bool
		sweep           bool
		contributingURL string
	)

	flag.StringVar(&policyPath, "policy", ".github/prguard.yml", "Path to prguard policy YAML/JSON file")
	flag.StringVar(&filesPath, "files", "", "Path to PR files JSON fixture or pre-fetched files")
	flag.StringVar(&eventPath, "event", "", "Path to GitHub event JSON file")
	flag.StringVar(&repoName, "repo", os.Getenv("GITHUB_REPOSITORY"), "GitHub repository (owner/repo)")
	flag.StringVar(&prNumberRaw, "pr-number", os.Getenv("PR_NUMBER"), "Pull request number (numeric)")
	flag.StringVar(&headSHA, "head-sha", os.Getenv("PR_HEAD_SHA"), "PR HEAD commit SHA for commit status reporting")
	flag.StringVar(&githubToken, "token", "", "GitHub access token (optional override; default reads GITHUB_TOKEN env var)")
	flag.StringVar(&authorOverride, "author", "", "Override PR author login")
	flag.StringVar(&titleOverride, "title", "", "Override PR title")
	flag.StringVar(&bodyOverride, "body", "", "Override PR body")
	flag.StringVar(&outputPath, "output", "", "Optional path to write structured result JSON")
	flag.StringVar(&commentOutPath, "comment-out", "", "Optional path to write formatted comment markdown")
	flag.BoolVar(&applyActions, "apply", false, "Apply GitHub API actions (comment, label, status, close)")
	flag.BoolVar(&exitCode, "exit-code", true, "Exit with non-zero code on BLOCK or REVIEW")
	flag.BoolVar(&sweep, "sweep", false, "Sweep open PRs (cap 100), updating statuses and labels without closing")
	flag.StringVar(&contributingURL, "contributing-url", "https://github.com/gofairway/fairway/blob/main/CONTRIBUTING.md#protected-paths-and-automated-checks", "URL to contributing section")
	flag.Parse()

	var prNumber int
	if prNumberRaw != "" {
		n, err := strconv.Atoi(strings.TrimSpace(prNumberRaw))
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "Error: invalid PR number %q: must be a positive integer\n", prNumberRaw)
			os.Exit(2)
		}
		prNumber = n
	}

	githubToken = ResolveToken(githubToken)

	// 1. Load Policy
	policy, err := LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading policy from %s: %v\n", policyPath, err)
		os.Exit(2)
	}

	// 2. Handle Sweep Mode if requested or when triggered on open PRs
	if sweep {
		if githubToken == "" || repoName == "" {
			fmt.Fprintln(os.Stderr, "Error: sweep mode requires GITHUB_TOKEN and GITHUB_REPOSITORY")
			os.Exit(2)
		}
		parts := strings.Split(repoName, "/")
		if len(parts) != 2 {
			fmt.Fprintf(os.Stderr, "Invalid repository name %q, expected 'owner/repo'\n", repoName)
			os.Exit(2)
		}
		owner, repo := parts[0], parts[1]
		client := NewGitHubClient("", githubToken)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()

		openPRs, err := client.ListOpenPRs(ctx, owner, repo, 100)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error listing open PRs for sweep: %v\n", err)
			os.Exit(2)
		}

		fmt.Printf("PR Guard Sweep: evaluating %d open pull requests\n", len(openPRs))
		for _, openPR := range openPRs {
			prFiles, err := client.FetchPRFiles(ctx, owner, repo, openPR.Number)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to fetch files for PR #%d: %v\n", openPR.Number, err)
				if openPR.HeadSHA != "" {
					_ = client.PostCommitStatus(ctx, owner, repo, openPR.HeadSHA, "error", "PR Guard: failed to read PR files", "")
				}
				continue
			}

			res := Evaluate(policy, openPR, prFiles)

			// Determine commit status state & description
			var sState, sDesc string
			switch res.Action {
			case ActionBlock:
				sState = "failure"
				sDesc = "PR Guard: blocked due to restricted file modifications"
				if len(res.Reasons) > 0 {
					sDesc = "PR Guard Blocked: " + res.Reasons[0]
				}
			case ActionReview:
				if res.Approved {
					sState = "success"
					sDesc = "PR Guard: security review approved by maintainer"
				} else {
					sState = "failure"
					sDesc = "PR Guard: security review required before merging"
					if len(res.Reasons) > 0 {
						sDesc = "PR Guard Review: " + res.Reasons[0]
					}
				}
			case ActionInfo:
				sState = "success"
				sDesc = "PR Guard: all automated checks passed"
			}

			// Post commit status
			if openPR.HeadSHA != "" {
				if err := client.PostCommitStatus(ctx, owner, repo, openPR.HeadSHA, sState, sDesc, ""); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to post commit status on PR #%d: %v\n", openPR.Number, err)
				}
			}

			// Post or update comment
			cText := FormatComment(res, openPR, contributingURL)
			_ = client.PostOrUpdateComment(ctx, owner, repo, openPR.Number, cText)

			// Update labels (Sweeps ONLY post statuses and labels; sweeps must NEVER close a PR)
			if res.Action == ActionReview {
				if res.Approved {
					_ = client.RemoveLabel(ctx, owner, repo, openPR.Number, "needs-security-review")
				} else {
					_ = client.ApplyLabel(ctx, owner, repo, openPR.Number, "needs-security-review")
				}
			} else if res.Action == ActionBlock {
				// Mark as needs-security-review without closing PR
				_ = client.ApplyLabel(ctx, owner, repo, openPR.Number, "needs-security-review")
			}
		}

		fmt.Println("PR Guard Sweep finished successfully.")
		return
	}

	// 3. Parse PR Metadata
	var pr PRMetadata
	if eventPath != "" {
		eventData, err := os.ReadFile(filepath.Clean(eventPath)) // #nosec G304 - GitHub event file path from environment
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading event file %s: %v\n", eventPath, err)
			os.Exit(2)
		}
		var payload githubEventPayload
		if err := json.Unmarshal(eventData, &payload); err == nil && payload.PullRequest.Number > 0 {
			pr.Number = payload.PullRequest.Number
			pr.Title = payload.PullRequest.Title
			pr.Body = payload.PullRequest.Body
			pr.Author = payload.PullRequest.User.Login
			pr.Sender = payload.Sender.Login
			pr.EventAction = payload.Action
			pr.EventLabel = payload.Label.Name
			pr.ChangedFiles = payload.PullRequest.ChangedFiles
			pr.Additions = payload.PullRequest.Additions
			pr.Deletions = payload.PullRequest.Deletions
			pr.HeadSHA = payload.PullRequest.Head.SHA
			for _, lbl := range payload.PullRequest.Labels {
				pr.Labels = append(pr.Labels, lbl.Name)
			}
			if repoName == "" && payload.Repository.FullName != "" {
				repoName = payload.Repository.FullName
			}
		} else {
			// Try parsing as raw PRMetadata
			_ = json.Unmarshal(eventData, &pr)
		}
	}

	if prNumber > 0 {
		pr.Number = prNumber
	}
	if headSHA != "" {
		pr.HeadSHA = headSHA
	}
	if authorOverride != "" {
		pr.Author = authorOverride
	}
	if titleOverride != "" {
		pr.Title = titleOverride
	}
	if bodyOverride != "" {
		pr.Body = bodyOverride
	}

	// For workflow_dispatch or manual runs where event payload has no pull_request or head SHA is missing:
	// fetch PR metadata and head SHA from GitHub API.
	if pr.Number > 0 && pr.HeadSHA == "" && githubToken != "" && repoName != "" {
		parts := strings.Split(repoName, "/")
		if len(parts) == 2 {
			owner, repo := parts[0], parts[1]
			client := NewGitHubClient("", githubToken)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			fetchedPR, err := client.FetchPR(ctx, owner, repo, pr.Number)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error fetching PR #%d metadata from GitHub API: %v\n", pr.Number, err)
				os.Exit(2)
			}
			if pr.Title == "" {
				pr.Title = fetchedPR.Title
			}
			if pr.Body == "" {
				pr.Body = fetchedPR.Body
			}
			if pr.Author == "" {
				pr.Author = fetchedPR.Author
			}
			if pr.Sender == "" {
				pr.Sender = fetchedPR.Author
			}
			pr.HeadSHA = fetchedPR.HeadSHA
			if len(pr.Labels) == 0 {
				pr.Labels = fetchedPR.Labels
			}
			if pr.ChangedFiles == 0 {
				pr.ChangedFiles = fetchedPR.ChangedFiles
			}
			if pr.Additions == 0 {
				pr.Additions = fetchedPR.Additions
			}
			if pr.Deletions == 0 {
				pr.Deletions = fetchedPR.Deletions
			}
		}
	}

	// The workflow MUST remove "security-reviewed" on every synchronize event
	if pr.EventAction == "synchronize" {
		var filtered []string
		for _, l := range pr.Labels {
			if l != "security-reviewed" {
				filtered = append(filtered, l)
			}
		}
		pr.Labels = filtered
		if applyActions && githubToken != "" && repoName != "" && pr.Number > 0 {
			parts := strings.Split(repoName, "/")
			if len(parts) == 2 {
				client := NewGitHubClient("", githubToken)
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				_ = client.RemoveLabel(ctx, parts[0], parts[1], pr.Number, "security-reviewed")
				cancel()
			}
		}
	}

	// ONLY maintainers' label events may clear a REVIEW (strip if added by non-maintainer)
	if pr.EventAction == "labeled" && pr.EventLabel == "security-reviewed" && !isMaintainer(policy, pr.Sender) {
		var filtered []string
		for _, l := range pr.Labels {
			if l != "security-reviewed" {
				filtered = append(filtered, l)
			}
		}
		pr.Labels = filtered
		if applyActions && githubToken != "" && repoName != "" && pr.Number > 0 {
			parts := strings.Split(repoName, "/")
			if len(parts) == 2 {
				client := NewGitHubClient("", githubToken)
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				_ = client.RemoveLabel(ctx, parts[0], parts[1], pr.Number, "security-reviewed")
				cancel()
			}
		}
	}

	// When security-reviewed is removed (unlabeled event), ensure it is stripped so the guard re-evaluates
	if pr.EventAction == "unlabeled" && pr.EventLabel == "security-reviewed" {
		var filtered []string
		for _, l := range pr.Labels {
			if l != "security-reviewed" {
				filtered = append(filtered, l)
			}
		}
		pr.Labels = filtered
	}

	// 4. Obtain PR Files
	var files []PRFile
	if filesPath != "" {
		filesData, err := os.ReadFile(filepath.Clean(filesPath)) // #nosec G304 - local fixture path specified via CLI
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading files JSON %s: %v\n", filesPath, err)
			os.Exit(2)
		}
		if err := json.Unmarshal(filesData, &files); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing files JSON: %v\n", err)
			os.Exit(2)
		}
	} else if githubToken != "" && repoName != "" && pr.Number > 0 {
		parts := strings.Split(repoName, "/")
		if len(parts) != 2 {
			fmt.Fprintf(os.Stderr, "Invalid repository name %q, expected 'owner/repo'\n", repoName)
			os.Exit(2)
		}
		client := NewGitHubClient("", githubToken)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		fetchedFiles, err := client.FetchPRFiles(ctx, parts[0], parts[1], pr.Number)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error fetching PR files from GitHub API: %v\n", err)
			if applyActions && pr.HeadSHA != "" {
				_ = client.PostCommitStatus(ctx, parts[0], parts[1], pr.HeadSHA, "error", "PR Guard: failed to fetch PR files from GitHub API", "")
			}
			os.Exit(2)
		}
		files = fetchedFiles
	} else {
		fmt.Fprintln(os.Stderr, "Error: must specify either -files <path> or -token with -repo and -pr-number")
		os.Exit(2)
	}

	// 5. Run Guard Evaluation
	result := Evaluate(policy, pr, files)

	// Format output JSON
	outBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling result JSON: %v\n", err)
		os.Exit(2)
	}

	// Print JSON to stdout
	fmt.Println(string(outBytes))

	// Optionally save output to file
	if outputPath != "" {
		if err := os.WriteFile(filepath.Clean(outputPath), outBytes, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output to %s: %v\n", outputPath, err)
		}
	}

	// Format comment markdown
	commentText := FormatComment(result, pr, contributingURL)
	if commentOutPath != "" {
		if err := os.WriteFile(filepath.Clean(commentOutPath), []byte(commentText), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing comment markdown to %s: %v\n", commentOutPath, err)
		}
	}

	// 6. Apply GitHub Actions if requested
	if applyActions && githubToken != "" && repoName != "" && pr.Number > 0 {
		parts := strings.Split(repoName, "/")
		if len(parts) == 2 {
			owner, repo := parts[0], parts[1]
			client := NewGitHubClient("", githubToken)
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
			defer cancel()

			// Determine commit status outcome
			var statusState string
			var statusDesc string

			switch result.Action {
			case ActionBlock:
				statusState = "failure"
				statusDesc = "PR Guard: blocked due to restricted file modifications"
				if len(result.Reasons) > 0 {
					statusDesc = "PR Guard Blocked: " + result.Reasons[0]
				}

				// Post comment and close PR
				if err := client.PostOrUpdateComment(ctx, owner, repo, pr.Number, commentText); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to post comment: %v\n", err)
				}
				if err := client.ClosePR(ctx, owner, repo, pr.Number); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to close PR: %v\n", err)
				}

			case ActionReview:
				if result.Approved {
					statusState = "success"
					statusDesc = "PR Guard: security review approved by maintainer"

					// Review approved: update comment and clear needs-security-review label
					if err := client.PostOrUpdateComment(ctx, owner, repo, pr.Number, commentText); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to post/update comment: %v\n", err)
					}
					_ = client.RemoveLabel(ctx, owner, repo, pr.Number, "needs-security-review")
				} else {
					statusState = "failure"
					statusDesc = "PR Guard: security review required before merging"
					if len(result.Reasons) > 0 {
						statusDesc = "PR Guard Review: " + result.Reasons[0]
					}

					// Review pending: post one updating comment and apply needs-security-review label
					if err := client.PostOrUpdateComment(ctx, owner, repo, pr.Number, commentText); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to post/update comment: %v\n", err)
					}
					if err := client.ApplyLabel(ctx, owner, repo, pr.Number, "needs-security-review"); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to apply label: %v\n", err)
					}
				}

			case ActionInfo:
				statusState = "success"
				statusDesc = "PR Guard: all automated checks passed"
			}

			// Post commit status on PR head SHA
			if pr.HeadSHA != "" {
				if err := client.PostCommitStatus(ctx, owner, repo, pr.HeadSHA, statusState, statusDesc, ""); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to post commit status on %s: %v\n", pr.HeadSHA, err)
				}
			}
		}
	}

	// 7. Exit code
	if exitCode && (result.Action == ActionBlock || (result.Action == ActionReview && !result.Approved)) {
		os.Exit(1)
	}
}
