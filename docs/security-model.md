# Fairway Security Model: PR Guard and Safe Review Architecture

## 1. Threat Model & Trust Boundaries

Fairway monitors Stellar payment corridors, aggregating and calculating critical financial health indicators. Maintaining repository security, build pipeline integrity, and supply-chain trust is essential.

### 1.1 Untrusted Assets and Actors

In the context of community contributions:
* **Contributor Identities:** Anyone with a GitHub account can fork the repository and open a pull request. Contributor accounts may be newly created, unverified, compromised, or pseudonymous.
* **Pull Request Code and Commits:** Code submitted in pull requests originates from external forks and must be treated as untrusted, potentially malicious, or vulnerable until inspected and approved.
* **PR Metadata (Title, Description, Branch Names, File Names):** Text entered into pull request forms and file trees is user-controlled. It can contain shell injection payloads, formatting exploits, live `@mentions`, `#references`, or HTML/Markdown injections.
* **Submitted Dependencies:** Any changes to module declarations (`go.mod`, `go.sum`), vendored assets, or third-party package references are untrusted until verified against official checksum databases.

### 1.2 Trusted Assets

* **Base Repository (`main` branch):** The code, workflows, and policies committed to the base branch of `gofairway/fairway` by authenticated maintainers.
* **Repository Maintainers:** Individuals explicitly listed in `CODEOWNERS` and the PR Guard maintainer exemption policy.
* **Repository Secrets & Elevated Tokens:** Secrets stored in repository settings (e.g., deployment tokens, API credentials) and the elevated `GITHUB_TOKEN` provided to base branch workflows.

---

## 2. PR Guard v2 Defensive Architecture

PR Guard is an automated first line of defense running on GitHub Actions. It is triggered by the `pull_request_target` event (`opened`, `synchronize`, `reopened`, `edited`, `labeled`, `unlabeled`, `ready_for_review`), manual triggers (`workflow_dispatch`), and periodic sweeps (`schedule`).

```
+-----------------------------------------------------------------------------------------+
|                               GitHub Actions Runner                                     |
|                                                                                         |
|  [ Trigger: pull_request_target / workflow_dispatch / schedule (sweep) ]                |
|               |                                                                         |
|               v                                                                         |
|  1. Checkout BASE Branch (main) ONLY ---> Trusted Workflow, Tests, & Policy             |
|     (persist-credentials: false)                                                        |
|               |                                                                         |
|               v                                                                         |
|  2. Self-Test Gate: go test -v ./tools/prguard                                          |
|     * If tests fail: POST commit status 'error' to PR HEAD SHA and abort immediately    |
|               |                                                                         |
|               v                                                                         |
|  3. Compile tools/prguard (Go stdlib only)                                              |
|               |                                                                         |
|               v                                                                         |
|  4. Fetch PR Metadata & File List via GitHub API                                        |
|     (Filename, status, additions, deletions, patch diff)                                |
|     * NEVER checks out PR Head commit                                                   |
|     * NEVER executes PR code                                                            |
|               |                                                                         |
|               v                                                                         |
|  5. Evaluate .github/prguard.yml Policy (Detectors & Rules)                            |
|     +-------------------------+-------------------------+                               |
|     |                         |                         |                               |
|     v                         v                         v                               |
|  [ BLOCK ]                [ REVIEW ]                 [ INFO ]                           |
|  - Protected path         - Suspicious patterns      - Docs & tests only                |
|  - Binary added           - Hidden zero-width        - Missing issue ref                |
|  - Hidden bidi Unicode    - Very long lines (>1000)  - Clean code PR                    |
|  - Auto-close PR          - Network calls            - Commit status: 'success'         |
|  - Commit status: failure - Secret env reads         - Exit code: 0                     |
|                           - Risky / autorun files                                       |
|                           - Reverse shells / exfil                                      |
|                           - Media assets                                                |
|                           - Redirection directives                                      |
|                           - Commit status: failure (pending 'security-reviewed')        |
|                           - Commit status: success (when approved by maintainer)        |
|               |                                                                         |
|               v                                                                         |
|  6. Sanitize All Output (Neutralize @mentions, #references, HTML/Markdown, URLs)        |
|  7. Post Commit Status (PR Guard context) & Updating Sticky Comment                     |
+-----------------------------------------------------------------------------------------+
```

### 2.1 Key Design Principles

1. **Zero Execution of Untrusted Code:**
   The workflow strictly checks out the target base branch (`main`). It never runs `git checkout` on the contributor's branch, never builds untrusted PR Go packages, and never executes contributor scripts.
2. **Metadata-Only Analysis:**
   The guard inspects the diff returned by the GitHub REST API (`/repos/{owner}/{repo}/pulls/{number}/files`). Code is treated strictly as static text data.
3. **Script Injection & Comment Escaping Immunity:**
   No pull request fields (such as `github.event.pull_request.title`, `body`, or `head.ref`) are ever interpolated into shell commands. All metadata is passed via environment variables. When formatting PR comments, all user-controlled text (usernames, branch names, file paths, rule messages) is sanitized to neutralize `@mentions`, `#references`, HTML/Markdown injections, and live links.
4. **Reliable Commit Status Reporting:**
   PR Guard posts a commit status with context `PR Guard` on the PR HEAD SHA:
   - `success`: When the PR is clean, exempt (maintainer/dependabot), or REVIEW-approved via the `security-reviewed` label applied by a maintainer.
   - `failure`: When the PR triggers an active BLOCK rule or unapproved REVIEW rule.
   - `error`: When the self-test gate fails, the API times out, or diff files cannot be read.
5. **Fail-Closed Self-Test Gate:**
   Prior to evaluating PR diffs, the runner executes `go test -v ./tools/prguard` from the base checkout. If self-tests fail, the workflow immediately reports an `error` status to GitHub's commit status API and terminates without evaluating untrusted input.
6. **Scheduled Sweep Capability:**
   Every 6 hours, a scheduled sweep checks up to 100 open pull requests. Sweeps re-evaluate diffs against the latest policy, update labels and commit statuses, but **never close PRs**.
7. **Review Gate & Automatic Invalidation:**
   When review items are flagged, the status check fails until a maintainer reviews the code and applies the `security-reviewed` label. Any new commit pushed by the contributor (`synchronize` event) automatically strips the `security-reviewed` label and re-evaluates the diff. Only maintainer label events may clear a review.

---

## 3. Data-Driven Rules & Detection Engine

PR Guard v2 evaluates comprehensive policy rules and detectors defined in `.github/prguard.yml`:

| Rule Name | Severity | Target Scope | Matcher / Signature | What it Detects | What it Can Miss | False-Positive Risk |
|---|---|---|---|---|---|---|
| **`protected-path`** | **BLOCK** | Path | `.github/**`, `Dockerfile`, `.dockerignore`, `.gitleaksignore`, `LICENSE`, `SECURITY.md`, `CODEOWNERS` | Unauthorized tampering with CI workflows, container build steps, or repo policies. | Non-protected repository paths (e.g. application code). | Low: paths are exact and well-defined. |
| **`added-binary`** | **BLOCK** | File | Matching `binary_extensions` (`.exe`, `.so`, `.bin`, `.dylib`, `.dll`, `.wasm`, `.zip`, etc.) or missing patch on added file | Unvetted pre-compiled executables or binary blobs. | Binaries encoded inside text files (caught by `long_encoded_blob`). | Low: contributors should not commit compiled binaries. |
| **`hidden_unicode`** | **BLOCK** / **REVIEW** | Diff | Bidi: `U+202A..U+202E`, `U+2066..U+2069` (BLOCK in all files); Zero-width: `U+200B`, `U+2060`, `U+FEFF` (REVIEW in code); `U+200C`/`U+200D` (REVIEW in code, allowed in docs) | Trojan Source attacks, bidirectional text reversal, and invisible zero-width identifiers. | Steganographic encoding outside the checked Unicode control code points. | Low in code; documentation allows standard emoji sequences. |
| **`very_long_line`** | **REVIEW** | Code Diff | Added line > 1000 characters in code files (exempt in `.md` and `testdata/`) | Minified or obfuscated payload strings concealed on a single line. | Split payloads spanning multiple shorter lines. | Low in Go source; minified generated files should be reviewed. |
| **`whitespace_hidden`** | **REVIEW** | Code Diff | `(?m)^\+.*[ \t]{40,}\S` | Code concealed far off-screen after 40+ consecutive spaces or tabs. | Indentation with fewer than 40 whitespace characters. | Very low: standard Go formatting (`gofmt`) never generates 40+ spaces. |
| **`build_tricks`** | **REVIEW** | Code Diff | `(?m)^\+.*(?:\bimport\s+"C"|#cgo\b|//go:linkname\b|//go:embed\b)` | CGo native compilation, internal compiler linkname redirection, or arbitrary file embedding. | Dynamically generated build tags or obfuscated linker directives. | Low: Fairway core is pure Go without CGo or embed directives. |
| **`unexpected_network`** | **REVIEW** | Code Diff | `net.Dial*`, `tls.Dial`, `http.Get/Post/NewRequest*/DefaultClient` outside package allowlist | Unauthorized outbound network connections added to persistence or API layers. | Obfuscated networking via external reflection or shell subprocesses. | Low: networking is restricted to `internal/webhook`, `internal/measure`, `internal/reference`, and `tools/prguard`. |
| **`secret_env_read`** | **REVIEW** | Code Diff | `os.Getenv`/`os.LookupEnv` matching `TOKEN|SECRET|PASSWORD|CREDENTIAL|PRIVATE_KEY` not in `.env.example` | Code reading undocumented environment secrets or cloud credentials. | Environment reads using indirect string construction or custom wrappers. | Low: legitimate configuration variables are documented in `.env.example`. |
| **`risky_files`** | **REVIEW** | File | Added `.env*`, `*.pem`, `*.key`, `id_rsa*`, `.npmrc`, `Makefile`, `package.json`, or executable scripts (`100755`) | Private key leakage, rogue build scripts, npm credentials, or unvetted configuration files. | Rename operations or non-standard file extensions. | Low: sensitive credential extensions have no place in application pull requests. |
| **`editor_autorun`** | **REVIEW** | File | Added or changed `.vscode/**`, `.devcontainer/**`, `.husky/**`, `.githooks/**`, `.envrc` | Malicious IDE tasks, devcontainer build hooks, or git hook backdoors executed on maintainer machines. | Editor configurations placed in non-standard root folders. | Low: maintainer IDE settings should not be dictated by untrusted PRs. |
| **`reverse_shell`** | **REVIEW** | Diff | `(?m)^\+.*(?:/dev/tcp/|\bnc\s+-e\b|bash\s+-i\s+>&|\bmkfifo\b|\bsocat\b)` | Interactive reverse shells and socket redirection commands in scripts or tests. | Custom socket connections implemented via native Go code (caught by `unexpected_network`). | Very low: Fairway codebase has no legitimate need for reverse shell commands. |
| **`exfil_hosts`** | **REVIEW** | Code Diff | `webhook.site`, `requestbin`, `pastebin`, `ngrok`, `transfer.sh`, or raw external IPv4 hosts | Data exfiltration endpoints, tunneling services, and temporary paste upload destinations. | Custom domain names registered by an attacker (caught by `unallowed-host-url`). | Very low: Fairway only connects to documented Stellar Horizon and FX endpoints. |
| **`disguised_assets`** | **REVIEW** | File | Added image, font, audio, or video files (`.png`, `.jpg`, `.svg`, `.woff2`, `.ttf`, etc.) | Potential polyglot files, steganographic payloads, or executable scripts disguised with media extensions. | Corrupted text diffs. | Low: Fairway is a backend API and monitoring engine; new media assets require verification. |
| **`dependency_redirect`**| **REVIEW** | Diff | `GOFLAGS`, `GOPROXY`, `GONOSUMDB`, `GOINSECURE`, `GOPRIVATE` assignments or `go.mod replace` directives | Supply-chain redirection bypassing checksum databases or proxying dependencies through untrusted servers. | Indirect environment manipulation in external shell scripts. | Very low: module proxies and private module flags should never be modified in PR diffs. |

---

## 4. What PR Guard Does NOT Protect Against

Automated heuristics provide defense-in-depth, but **cannot prove a pull request safe**. Maintainers must remain vigilant and recognize what PR Guard cannot detect:

1. **Contributor Workstation Compromise:**
   PR Guard cannot inspect or assess the security posture of a contributor's local machine, IDE extensions, or build environment. A compromised developer machine may generate commits that appear syntactically benign while containing subtly flawed logic.
2. **Reviewer-Approved Malicious Changes:**
   If an untrusted PR introduces a malicious back-door that is well-formed, avoids suspicious keywords, and is subsequently approved by a maintainer via `security-reviewed`, PR Guard will not prevent it from merging.
3. **Heuristics Are Not Antivirus or Formal Verification:**
   PR Guard performs static text and metadata pattern matching. It is not an abstract interpreter, formal verifier, or dynamic execution sandbox. It cannot verify runtime behavioral semantics.
4. **Subtle Algorithmic and Cryptographic Flaws:**
   Subtle off-by-one errors in trade sizing, timing leaks in cryptographic comparisons, or intentional denial-of-service loops cannot be reliably detected by regex heuristics.
5. **Transitive Supply-Chain Vulnerabilities:**
   While modifications to `go.mod` are flagged for review, vulnerabilities lurking within transitively imported third-party packages must be tracked by complementary scanning tools (`govulncheck`, `dependency-review`, and `CodeQL`).

---

## 5. Safe Review Guidelines for Maintainers

Maintainers reviewing PRs—especially those flagged with `needs-security-review`—must adhere to strict verification protocols:

### 5.1 Never Test Untrusted Code on Local Workstations
* **Do not run `git checkout <pr-branch>` and `go run` or `go test` on your bare host machine.**
* Untrusted Go tests or build tags can execute arbitrary code during `go test` or package initialization (`init()` functions).

### 5.2 Safe Inspection and Sandboxing
* **Inspect Diff in GitHub UI:** Review the diff directly in the GitHub web interface or using read-only patch review tools.
* **Use Ephemeral Sandboxed Containers:** If local execution or debugging is required:
  ```bash
  # Run untrusted test suite in an isolated container without network access or host mounts
  docker run --rm -v $(pwd):/workspace:ro --network none golang:1.26-alpine sh -c "cd /workspace && go test -v ./..."
  ```
* **Verify Dependency Changes:**
  Check `go.mod` diffs against official upstream repositories. Ensure no unexpected packages or replaced module versions are introduced.
* **Audit External Endpoints:**
  Confirm that all new URLs connect to documented, legitimate Stellar endpoints or official APIs.

---

## 6. Security and Quality Review Checklist

| Scope Item | Status | Verification & Rationale |
|---|---|---|
| **Hiding API keys and secrets** | **PASS** | `GITHUB_TOKEN` is ingested exclusively via environment variables; Gitleaks scans git history; secrets are never printed in comments or logs. |
| **Protecting admin routes** | **N/A** | PR Guard does not host HTTP endpoints; it executes as an ephemeral CLI tool within CI. |
| **Checking CORS** | **N/A** | PR Guard serves no web traffic; CORS handling is managed by Fairway's HTTP API server (`internal/api`). |
| **Checking user access** | **PASS** | Validates PR author against maintainer allowlist; ensures only maintainer events can apply `security-reviewed` or modify protected paths. |
| **Checking env variables** | **PASS** | All PR-controlled metadata is passed via environment variables without shell command interpolation; sensitive env reads are flagged. |
| **Sanitizing forms** | **N/A** | PR Guard has no interactive web forms; untrusted PR strings are ingested as static structured JSON data. |
| **XSS protection** | **PASS** | `SanitizeCommentText` neutralizes `@mentions`, `#references`, HTML tags (`<`, `>`), Markdown formatting, and live URLs in all comment outputs. |
| **Rate limiting** | **N/A** | PR Guard does not host an HTTP server or rate limit incoming client requests; it executes as an ephemeral CLI tool within CI. Outbound GitHub API calls use pagination (`per_page=100`) and enforce a 3000-file ceiling and 100-PR sweep cap. |
| **Proper authentication** | **PASS** | GitHub API requests require `Bearer` token authentication (`GITHUB_TOKEN`) with least-privilege permissions. |
| **Securing API endpoints and database access** | **N/A** | PR Guard does not expose public endpoints or query databases. |
| **Debug mode off** | **N/A** | PR Guard is an ephemeral command-line utility with no web server, framework debug mode, or exposed pprof endpoints. |
| **Git history scanned for leaked secrets** | **PASS** | `gitleaks detect --log-opts="origin/main..HEAD"` scanned all commits on the branch with 0 leaks found. |
| **Unused packages removed** | **PASS** | `tools/prguard` is implemented strictly with the Go standard library, with zero external dependencies. |
| **Exposed files** | **PASS** | Blocks modifications to repository workflows, container specifications, licensing, and security policies from non-maintainers. |
| **Security headers** | **N/A** | PR Guard is an ephemeral CI process, not an HTTP web server. |
| **Password hashing** | **N/A** | PR Guard handles no credentials or user password databases. |
| **Dependency updates** | **PASS** | PR Guard flags `go.mod` modifications and `replace` directives; `govulncheck` tracks dependency CVEs. |
| **Security audit** | **PASS** | Automated tests, `go vet`, `golangci-lint`, and `actionlint` pass cleanly; static checks enforce safety boundaries. |
| **UI/UX psychology** | **PASS** | Automated PR comments are phrased respectfully, constructively, and kindly for good-faith contributors, explaining required next steps. |
