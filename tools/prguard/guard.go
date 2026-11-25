package main

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// Action represents the outcome of the guard analysis.
type Action string

const (
	ActionBlock  Action = "BLOCK"
	ActionReview Action = "REVIEW"
	ActionInfo   Action = "INFO"
)

// Finding represents a single rule match.
type Finding struct {
	Severity string `json:"severity"` // "BLOCK" or "REVIEW"
	Rule     string `json:"rule"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// Result is the structured evaluation result output by PR Guard.
type Result struct {
	Action       Action    `json:"action"`
	Reasons      []string  `json:"reasons,omitempty"`
	Findings     []Finding `json:"findings,omitempty"`
	Summary      string    `json:"summary"`
	Exempt       bool      `json:"exempt"`
	ExemptReason string    `json:"exempt_reason,omitempty"`
	Approved     bool      `json:"approved,omitempty"`
}

// PRFile matches GitHub's pull request file representation.
type PRFile struct {
	SHA         string `json:"sha"`
	Filename    string `json:"filename"`
	Status      string `json:"status"` // "added", "modified", "removed", "renamed"
	Additions   int    `json:"additions"`
	Deletions   int    `json:"deletions"`
	Changes     int    `json:"changes"`
	BlobURL     string `json:"blob_url,omitempty"`
	RawURL      string `json:"raw_url,omitempty"`
	ContentsURL string `json:"contents_url,omitempty"`
	Patch       string `json:"patch,omitempty"`
	Mode        string `json:"mode,omitempty"`
}

// PRMetadata contains essential PR-level metadata.
type PRMetadata struct {
	Number       int      `json:"number"`
	Title        string   `json:"title"`
	Body         string   `json:"body"`
	Author       string   `json:"author"`
	Sender       string   `json:"sender"`
	EventAction  string   `json:"event_action"`
	EventLabel   string   `json:"event_label"`
	Labels       []string `json:"labels"`
	ChangedFiles int      `json:"changed_files"`
	Additions    int      `json:"additions"`
	Deletions    int      `json:"deletions"`
	HeadSHA      string   `json:"head_sha,omitempty"`
}

var (
	issueRefRegex     = regexp.MustCompile(`(?i)\b(?:fixes|fixed|fix|closes|closed|close|resolves|resolved|resolve)\s+(?:#\d+|https://github\.com/[^/\s]+/[^/\s]+/issues/\d+)`)
	urlRegex          = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)(?::[0-9]+)?(?:/[^\s'"<>\\]*)?`)
	replaceRegex      = regexp.MustCompile(`(?m)^\+.*replace\s+.*=>|(?m)^\+\s*replace\b`)
	networkRegex      = regexp.MustCompile(`(?m)^\+.*(?:\bnet\.Dial(?:TCP|UDP|IP|Unix|Timeout)?\b|\btls\.Dial(?:WithDialer)?\b|\bhttp\.(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext|DefaultClient)\b)`)
	envReadRegex      = regexp.MustCompile(`(?m)^\+.*(?:os\.Getenv|os\.LookupEnv)\(\s*"([^"]+)"\s*\)`)
	secretNamePattern = regexp.MustCompile(`(?i)(?:TOKEN|SECRET|PASSWORD|CREDENTIAL|PRIVATE_KEY)`)
)

// Evaluate applies policy rules to the PR files and metadata.
func Evaluate(policy *Policy, pr PRMetadata, files []PRFile) Result {
	var findings []Finding

	// Check author exemptions
	if isMaintainer(policy, pr.Author) {
		return Result{
			Action:       ActionInfo,
			Summary:      fmt.Sprintf("PR author '%s' is a repository maintainer; guard checks exempt.", pr.Author),
			Exempt:       true,
			ExemptReason: fmt.Sprintf("Author '%s' is in maintainers exempt list", pr.Author),
		}
	}

	if isDependabot(policy, pr.Author) {
		if allDependencyFiles(files) {
			return Result{
				Action:       ActionInfo,
				Summary:      fmt.Sprintf("Dependabot dependency update PR from '%s'; guard checks exempt.", pr.Author),
				Exempt:       true,
				ExemptReason: "Dependabot updating dependency files only",
			}
		}
	}

	// 1. BLOCK Rules (auto-close, non-maintainers only)
	// Rules: protected-path, added-binary, hidden_unicode (bidi control characters)
	for _, file := range files {
		// Protected paths
		if matchesProtectedPath(policy.ProtectedPaths, file.Filename) {
			findings = append(findings, Finding{
				Severity: string(ActionBlock),
				Rule:     "protected-path",
				File:     file.Filename,
				Message:  fmt.Sprintf("Protected path '%s' cannot be modified by non-maintainers.", file.Filename),
			})
		}

		// Added binary or executable files
		if file.Status == "added" {
			if isBinaryOrExecutable(policy, file) {
				findings = append(findings, Finding{
					Severity: string(ActionBlock),
					Rule:     "added-binary",
					File:     file.Filename,
					Message:  fmt.Sprintf("Adding binary or executable file '%s' is prohibited.", file.Filename),
				})
			}
		}

		// Hidden Unicode (bidirectional controls: U+202A..U+202E, U+2066..U+2069)
		if file.Patch != "" {
			addedLines := extractAddedLines(file.Patch)
			if hasBidiUnicode(addedLines) {
				findings = append(findings, Finding{
					Severity: string(ActionBlock),
					Rule:     "hidden_unicode",
					File:     file.Filename,
					Message:  fmt.Sprintf("Bidirectional Unicode control character detected in added lines of '%s'; prohibited for supply-chain integrity.", file.Filename),
				})
			}
		}
	}

	// 2. REVIEW Rules
	// Missing issue reference in PR title or body (demoted to INFO)
	combinedText := pr.Title + "\n" + pr.Body
	if !issueRefRegex.MatchString(combinedText) {
		findings = append(findings, Finding{
			Severity: string(ActionInfo),
			Rule:     "missing-issue-reference",
			Message:  "PR title or body does not reference an issue using 'Fixes #N' or 'Closes #N'.",
		})
	}

	// PR size limits
	totalChangedLines := pr.Additions + pr.Deletions
	if totalChangedLines == 0 {
		for _, f := range files {
			totalChangedLines += (f.Additions + f.Deletions)
		}
	}

	fileCount := len(files)
	if pr.ChangedFiles > fileCount {
		fileCount = pr.ChangedFiles
	}

	if policy.MaxFiles > 0 && fileCount > policy.MaxFiles {
		findings = append(findings, Finding{
			Severity: string(ActionReview),
			Rule:     "max-files-exceeded",
			Message:  fmt.Sprintf("PR touches %d files, exceeding policy limit of %d.", fileCount, policy.MaxFiles),
		})
	}

	if policy.MaxChangedLines > 0 && totalChangedLines > policy.MaxChangedLines {
		findings = append(findings, Finding{
			Severity: string(ActionReview),
			Rule:     "max-lines-exceeded",
			Message:  fmt.Sprintf("PR changes %d lines, exceeding policy limit of %d.", totalChangedLines, policy.MaxChangedLines),
		})
	}

	// Handle 3000-file API limit
	if len(files) >= 3000 || pr.ChangedFiles > 3000 {
		findings = append(findings, Finding{
			Severity: string(ActionReview),
			Rule:     "file-limit-3000",
			Message:  fmt.Sprintf("PR changes %d files, reaching or exceeding the 3000-file GitHub API diff limit. Manual diff inspection required.", fileCount),
		})
	}

	// Per-file checks (patches, assets, editor paths, risky files, dependencies)
	for _, file := range files {
		// Treat missing patch (binary or large) as REVIEW (unless already blocked as added binary)
		if file.Status != "removed" && file.Patch == "" {
			if file.Status != "added" || !isBinaryOrExecutable(policy, file) {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "missing-patch",
					File:     file.Filename,
					Message:  fmt.Sprintf("File '%s' has missing patch diff (binary or large file exceeding GitHub API limits); requires manual review.", file.Filename),
				})
			}
		}

		// Disguised media assets: added image, font or media files require review
		if file.Status == "added" && isMediaAsset(policy.MediaExtensions, file.Filename) {
			findings = append(findings, Finding{
				Severity: string(ActionReview),
				Rule:     "disguised_assets",
				File:     file.Filename,
				Message:  fmt.Sprintf("Added media/font asset '%s'; binary content cannot be inspected via text diff.", file.Filename),
			})
		}

		// Risky files: added .env*, *.pem, *.key, id_rsa*, .npmrc, Makefile, package.json, or executable scripts
		if file.Status == "added" && isRiskyFile(policy, file) {
			findings = append(findings, Finding{
				Severity: string(ActionReview),
				Rule:     "risky_files",
				File:     file.Filename,
				Message:  fmt.Sprintf("Added risky file '%s' requires manual security review.", file.Filename),
			})
		}

		// Editor and hook autorun paths (.vscode/**, .devcontainer/**, .husky/**, .githooks/**, .envrc)
		if (file.Status == "added" || file.Status == "modified") && matchesProtectedPath(policy.EditorAutorunPaths, file.Filename) {
			findings = append(findings, Finding{
				Severity: string(ActionReview),
				Rule:     "editor_autorun",
				File:     file.Filename,
				Message:  fmt.Sprintf("Editor or git hook configuration '%s' added or modified; requires manual security review.", file.Filename),
			})
		}

		// Flag go.mod and go.sum changes
		if file.Filename == "go.mod" {
			if file.Patch != "" && replaceRegex.MatchString(file.Patch) {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "go-mod-replace",
					File:     file.Filename,
					Message:  "go.mod contains 'replace' directive; requires supply-chain security review.",
				})
			} else {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "go-mod-modified",
					File:     file.Filename,
					Message:  "go.mod was modified; requires dependency security review.",
				})
			}
		} else if file.Filename == "go.sum" {
			findings = append(findings, Finding{
				Severity: string(ActionReview),
				Rule:     "go-sum-modified",
				File:     file.Filename,
				Message:  "go.sum was modified; requires dependency checksum verification.",
			})
		}

		// Patch diff analysis
		if file.Patch != "" {
			addedLines := extractAddedLines(file.Patch)
			isDoc := isDocumentationFile(file.Filename)
			isCode := isCodeFile(file.Filename)

			// Zero-width unicode characters in code files (U+200B, U+2060, U+FEFF, and U+200C/U+200D in non-doc)
			if hasZeroWidthUnicode(addedLines, isDoc) {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "hidden_unicode",
					File:     file.Filename,
					Message:  fmt.Sprintf("Invisible zero-width Unicode characters detected in added lines of '%s'.", file.Filename),
				})
			}

			// Very long lines in code files (> 1000 chars)
			if isCode && hasVeryLongLine(file.Patch) {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "very_long_line",
					File:     file.Filename,
					Message:  fmt.Sprintf("Added line in '%s' exceeds 1000 characters; potential minified code or concealed payload.", file.Filename),
				})
			}

			// Unexpected network calls outside allowed packages
			if !isNetworkAllowed(policy, file.Filename) && networkRegex.MatchString(addedLines) {
				findings = append(findings, Finding{
					Severity: string(ActionReview),
					Rule:     "unexpected_network",
					File:     file.Filename,
					Message:  fmt.Sprintf("Network connection primitive added in '%s' outside authorized network packages.", file.Filename),
				})
			}

			// Secret environment variable reads not in allowed list
			envMatches := envReadRegex.FindAllStringSubmatch(addedLines, -1)
			for _, m := range envMatches {
				if len(m) == 2 {
					varName := m[1]
					if secretNamePattern.MatchString(varName) && !isAllowedEnvVar(policy.AllowedSecretEnvVars, varName) {
						findings = append(findings, Finding{
							Severity: string(ActionReview),
							Rule:     "secret_env_read",
							File:     file.Filename,
							Message:  fmt.Sprintf("Access to sensitive environment variable '%s' not listed in allowed environment configuration.", varName),
						})
					}
				}
			}

			// Data-driven suspicious patterns
			for _, cp := range policy.compiledPatterns {
				if cp.pattern.Name == "secret_env_read" {
					continue // Handled via dedicated allowlist evaluation above
				}
				// Respect file_scope if specified
				if cp.pattern.FileScope == "code" && !isCode {
					continue
				}
				if cp.re.MatchString(addedLines) {
					findings = append(findings, Finding{
						Severity: cp.pattern.Severity,
						Rule:     cp.pattern.Name,
						File:     file.Filename,
						Message:  fmt.Sprintf("Suspicious pattern '%s' detected in patch: %s", cp.pattern.Name, cp.pattern.Notes),
					})
				}
			}

			// URLs inspection (applied only to non-documentation files)
			if !isDoc {
				foundURLs := urlRegex.FindAllString(addedLines, -1)
				for _, rawURL := range foundURLs {
					if isExfilHost(policy.ExfilHosts, rawURL) {
						findings = append(findings, Finding{
							Severity: string(ActionReview),
							Rule:     "exfil_hosts",
							File:     file.Filename,
							Message:  fmt.Sprintf("URL '%s' targets known exfiltration/tunneling service or raw IP host.", rawURL),
						})
					} else if !isAllowedURL(policy.AllowedHosts, rawURL) {
						findings = append(findings, Finding{
							Severity: string(ActionReview),
							Rule:     "unallowed-host-url",
							File:     file.Filename,
							Message:  fmt.Sprintf("URL '%s' points to host outside allowed hosts list.", rawURL),
						})
					}
				}
			}
		}
	}

	// 3. Determine Result Action
	var blockReasons []string
	var reviewReasons []string

	for _, f := range findings {
		if f.Severity == string(ActionBlock) {
			blockReasons = append(blockReasons, f.Message)
		} else if f.Severity == string(ActionReview) {
			reviewReasons = append(reviewReasons, f.Message)
		}
	}

	if len(blockReasons) > 0 {
		return Result{
			Action:   ActionBlock,
			Reasons:  blockReasons,
			Findings: findings,
			Summary:  fmt.Sprintf("PR triggers %d blocking security violation(s).", len(blockReasons)),
		}
	}

	if len(reviewReasons) > 0 {
		hasSecurityReviewed := false
		for _, l := range pr.Labels {
			if l == "security-reviewed" {
				hasSecurityReviewed = true
				break
			}
		}

		approved := false
		if hasSecurityReviewed {
			// A synchronize event or removal of security-reviewed label invalidates previous reviews
			if pr.EventAction == "synchronize" || (pr.EventAction == "unlabeled" && pr.EventLabel == "security-reviewed") {
				approved = false
			} else if pr.EventAction == "labeled" && pr.EventLabel == "security-reviewed" {
				// ONLY maintainers' label events may clear a REVIEW
				approved = isMaintainer(policy, pr.Sender)
			} else if pr.EventAction == "opened" {
				approved = isMaintainer(policy, pr.Sender)
			} else {
				// Maintain existing approval on other non-synchronize events (e.g. edited)
				approved = true
			}
		}

		summary := fmt.Sprintf("PR triggers %d item(s) requiring manual security review (pending 'security-reviewed' label).", len(reviewReasons))
		if approved {
			summary = fmt.Sprintf("PR triggers %d item(s) requiring review; approved by maintainer via 'security-reviewed' label.", len(reviewReasons))
		}

		return Result{
			Action:   ActionReview,
			Reasons:  reviewReasons,
			Findings: findings,
			Summary:  summary,
			Approved: approved,
		}
	}

	// INFO: Check if tests and docs only
	if areTestsAndDocsOnly(files) {
		return Result{
			Action:   ActionInfo,
			Findings: findings,
			Summary:  "Documentation and test changes only; PR Guard passed.",
		}
	}

	return Result{
		Action:   ActionInfo,
		Findings: findings,
		Summary:  "All PR Guard checks passed.",
	}
}

func isMaintainer(policy *Policy, author string) bool {
	if author == "" {
		return false
	}
	for _, m := range policy.ExemptAuthors.Maintainers {
		if strings.EqualFold(strings.TrimPrefix(m, "@"), strings.TrimPrefix(author, "@")) {
			return true
		}
	}
	return false
}

func isDependabot(policy *Policy, author string) bool {
	if author == "" {
		return false
	}
	for _, d := range policy.ExemptAuthors.Dependabot {
		if strings.EqualFold(d, author) {
			return true
		}
	}
	return false
}

func allDependencyFiles(files []PRFile) bool {
	if len(files) == 0 {
		return false
	}
	for _, f := range files {
		switch f.Filename {
		case "go.mod", "go.sum", ".github/dependabot.yml":
			// valid dependency files
		default:
			return false
		}
	}
	return true
}

func matchesProtectedPath(protected []string, filename string) bool {
	cleanName := filepath.Clean(filename)
	for _, pattern := range protected {
		pattern = filepath.Clean(pattern)
		// Pattern ending with /** or /*
		if strings.HasSuffix(pattern, "/**") {
			prefix := strings.TrimSuffix(pattern, "/**")
			if strings.HasPrefix(cleanName, prefix+"/") || cleanName == prefix {
				return true
			}
		} else if strings.HasSuffix(pattern, "/*") {
			prefix := strings.TrimSuffix(pattern, "/*")
			if filepath.Dir(cleanName) == prefix {
				return true
			}
		} else if cleanName == pattern || filepath.Base(cleanName) == pattern {
			return true
		}
	}
	return false
}

func isBinaryOrExecutable(policy *Policy, file PRFile) bool {
	ext := strings.ToLower(filepath.Ext(file.Filename))
	if ext != "" {
		for _, bExt := range policy.BinaryExtensions {
			if strings.EqualFold(ext, bExt) {
				return true
			}
		}
	}
	// Missing patch diff on added file with changes
	if file.Patch == "" && file.Status == "added" && file.Additions > 0 {
		return true
	}
	return false
}

func isMediaAsset(mediaExtensions []string, filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == "" {
		return false
	}
	for _, mExt := range mediaExtensions {
		if strings.EqualFold(ext, mExt) {
			return true
		}
	}
	return false
}

func isRiskyFile(policy *Policy, file PRFile) bool {
	base := filepath.Base(file.Filename)
	for _, pat := range policy.RiskyFilePatterns {
		if matched, _ := filepath.Match(pat, base); matched {
			return true
		}
		if matched, _ := filepath.Match(pat, file.Filename); matched {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(file.Filename))
	isScript := ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".py" || ext == ".rb" || ext == ".pl"
	if isScript {
		if file.Mode == "100755" || file.Mode == "0755" ||
			strings.Contains(file.Patch, "new file mode 100755") ||
			strings.Contains(file.Patch, "mode: executable") {
			return true
		}
	}
	return false
}

func isNetworkAllowed(policy *Policy, filename string) bool {
	clean := filepath.Clean(filename)
	for _, pkg := range policy.NetworkAllowedPackages {
		pkg = filepath.Clean(pkg)
		if strings.HasPrefix(clean, pkg+"/") || clean == pkg {
			return true
		}
	}
	return false
}

func isAllowedEnvVar(allowedVars []string, name string) bool {
	for _, v := range allowedVars {
		if strings.EqualFold(v, name) {
			return true
		}
	}
	return false
}

func isExfilHost(exfilHosts []string, rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return false
	}
	for _, eh := range exfilHosts {
		eh = strings.ToLower(strings.TrimSpace(eh))
		if eh != "" && (hostname == eh || strings.HasSuffix(hostname, "."+eh) || strings.Contains(hostname, eh)) {
			return true
		}
	}
	ip := net.ParseIP(hostname)
	if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
		return true
	}
	return false
}

func hasBidiUnicode(text string) bool {
	for _, r := range text {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

func hasZeroWidthUnicode(text string, isDoc bool) bool {
	for _, r := range text {
		if r == 0x200B || r == 0x2060 || r == 0xFEFF {
			return true
		}
		if !isDoc && (r == 0x200C || r == 0x200D) {
			return true
		}
	}
	return false
}

func hasVeryLongLine(patch string) bool {
	lines := strings.Split(patch, "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			content := line[1:]
			if len([]rune(content)) > 1000 {
				return true
			}
		}
	}
	return false
}

func extractAddedLines(patch string) string {
	var sb strings.Builder
	lines := strings.Split(patch, "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			sb.WriteString(line)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func isAllowedURL(allowedHosts []string, rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return true
	}

	// Loopback / local hosts
	if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" {
		return true
	}

	for _, allowed := range allowedHosts {
		allowed = strings.ToLower(strings.TrimSpace(allowed))
		if hostname == allowed || strings.HasSuffix(hostname, "."+allowed) {
			return true
		}
	}
	return false
}

func isDocumentationFile(filename string) bool {
	clean := filepath.Clean(filename)
	return strings.HasSuffix(clean, ".md") ||
		strings.HasPrefix(clean, "docs/") ||
		clean == "LICENSE" ||
		clean == "CODE_OF_CONDUCT.md"
}

func isCodeFile(filename string) bool {
	clean := filepath.Clean(filename)
	if isDocumentationFile(clean) {
		return false
	}
	if strings.HasPrefix(clean, "testdata/") {
		return false
	}
	return true
}

func areTestsAndDocsOnly(files []PRFile) bool {
	if len(files) == 0 {
		return false
	}
	for _, f := range files {
		clean := filepath.Clean(f.Filename)
		if isDocumentationFile(clean) ||
			strings.HasSuffix(clean, "_test.go") ||
			strings.HasPrefix(clean, "test/") ||
			strings.HasPrefix(clean, "testdata/") {
			continue
		}
		return false
	}
	return true
}

// SanitizeCommentText neutralizes user-controlled text inserted into GitHub PR comments.
// It neutralizes live @mentions, #references, HTML/markdown injections, and live links,
// truncating to maxLen characters if positive.
func SanitizeCommentText(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")

	runes := []rune(s)
	if maxLen > 0 && len(runes) > maxLen {
		s = string(runes[:maxLen]) + "..."
	}

	// Neutralize live @mentions and #references using zero-width space
	s = strings.ReplaceAll(s, "@", "@\u200b")
	s = strings.ReplaceAll(s, "#", "#\u200b")

	// Neutralize live links
	s = strings.ReplaceAll(s, "http://", "hxxp://")
	s = strings.ReplaceAll(s, "https://", "hxxps://")

	// Escape HTML
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")

	// Escape markdown
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "[", "\\[")
	s = strings.ReplaceAll(s, "]", "\\]")

	return strings.TrimSpace(s)
}

// FormatComment formats a kind, professional GitHub PR comment explaining findings.
func FormatComment(res Result, pr PRMetadata, contributingURL string) string {
	const marker = "<!-- fairway-pr-guard -->"
	var sb strings.Builder

	sb.WriteString(marker)
	sb.WriteString("\n\n")

	rawAuthor := pr.Author
	if rawAuthor == "" {
		rawAuthor = "contributor"
	}
	safeAuthor := SanitizeCommentText(rawAuthor, 50)

	switch res.Action {
	case ActionBlock:
		sb.WriteString("### 🛡️ PR Guard Notice: Pull Request Automatically Closed\n\n")
		sb.WriteString(fmt.Sprintf("Hi @%s, thank you for your interest in contributing to Fairway!\n\n", safeAuthor))
		sb.WriteString("Our automated PR Guard security check detected modifications to restricted files or disallowed assets:\n\n")
		for _, reason := range res.Reasons {
			sb.WriteString(fmt.Sprintf("- ⚠️ **Blocked:** %s\n", SanitizeCommentText(reason, 240)))
		}
		sb.WriteString("\nTo protect repository infrastructure and supply-chain security, changes to CI workflows, Docker configuration, security policies, binary assets, and hidden bidirectional Unicode sequences may only be submitted by repository maintainers. Consequently, this pull request has been automatically closed.\n\n")
		if contributingURL != "" {
			sb.WriteString(fmt.Sprintf("If this change was intended, please review our contribution guidelines:  \n👉 [%s](%s)\n\n", "Protected paths and automated checks", contributingURL))
		}
		sb.WriteString("You are welcome to open an issue to discuss this change with maintainers before resubmitting. Thank you for your understanding!\n")

	case ActionReview:
		if res.Approved {
			sb.WriteString("### 🛡️ PR Guard Notice: Security Review Approved\n\n")
			sb.WriteString(fmt.Sprintf("Hi @%s, the security review has been approved by a repository maintainer via the `security-reviewed` label.\n\n", safeAuthor))
			sb.WriteString("All required automated checks are now passing. Thank you for your contribution!\n")
		} else {
			sb.WriteString("### 🛡️ PR Guard Notice: Security Review Required\n\n")
			sb.WriteString(fmt.Sprintf("Hi @%s, thank you for contributing to Fairway!\n\n", safeAuthor))
			sb.WriteString("Our automated security guard reviewed this pull request and flagged the following item(s) that require maintainer review before merging:\n\n")
			for _, f := range res.Findings {
				if f.Severity == string(ActionReview) {
					safeRule := SanitizeCommentText(f.Rule, 50)
					safeMsg := SanitizeCommentText(f.Message, 240)
					if f.File != "" {
						safeFile := SanitizeCommentText(f.File, 120)
						sb.WriteString(fmt.Sprintf("- 🔍 **[%s]** `%s`: %s\n", safeRule, safeFile, safeMsg))
					} else {
						sb.WriteString(fmt.Sprintf("- 🔍 **[%s]**: %s\n", safeRule, safeMsg))
					}
				}
			}
			sb.WriteString("\n**Next steps:**\n")
			sb.WriteString("1. A repository maintainer will review the flagged items and can approve by applying the `security-reviewed` label.\n")
			sb.WriteString("2. If any items can be addressed (such as adjusting URLs or dependencies), you can push updates directly to this branch and the check will automatically re-run (any pushed update will require fresh maintainer re-approval).\n")
			if contributingURL != "" {
				sb.WriteString(fmt.Sprintf("3. For more details on our security checks, see the [Protected paths and automated checks](%s) guide.\n\n", contributingURL))
			}
			sb.WriteString("Thank you for helping keep Fairway safe and reliable!\n")
		}

	case ActionInfo:
		sb.WriteString("### 🛡️ PR Guard: Checks Passed\n\n")
		sb.WriteString(fmt.Sprintf("All automated PR Guard security checks passed successfully for @%s.\n", safeAuthor))
	}

	return sb.String()
}
