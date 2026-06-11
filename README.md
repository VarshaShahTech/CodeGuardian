# 🛡️ CodeGuardian

**Automated AI security review for every Pull Request — powered by 12 specialized Claude agents running in parallel.**

CodeGuardian reads the code changes in a GitHub Pull Request and runs 12 independent AI security experts simultaneously. Each expert looks at the code through a different lens — injection attacks, cloud misconfigurations, data privacy, secrets, compliance, and more. Within minutes, a full security report lands as a PR comment, and the CI check fails automatically if critical or high-severity issues are found.

---

## Table of Contents

1. [Why 12 Agents Instead of One](#why-12-agents-instead-of-one)
2. [What You Get on Every PR](#what-you-get-on-every-pr)
3. [Quick Start](#quick-start)
4. [Publishing to GitHub](#publishing-to-github)
5. [Running Locally](#running-locally)
6. [Understanding the Output](#understanding-the-output)
7. [The 12 Security Agents](#the-12-security-agents)
8. [Architecture](#architecture)
9. [Tools and Technologies](#tools-and-technologies)
10. [Project Structure](#project-structure)
11. [Configuration Reference](#configuration-reference)
12. [Extending CodeGuardian](#extending-codeguardian)

---

## Why 12 Agents Instead of One?

A single AI reviewer trying to cover everything tends to miss things. When you ask it to think about SQL injection, GDPR compliance, Kubernetes security, OAuth flaws, and logging gaps all at once, the quality of each analysis degrades.

CodeGuardian uses 12 agents because each one carries deep, focused expertise in its own domain. The **Encryption & Key Management** agent knows every deprecated cipher and misused IV pattern. The **Data Privacy** agent knows exactly which GDPR articles apply to a new logging statement. The **Supply Chain** agent knows how a pinned GitHub Action SHA differs from a mutable tag.

All 12 run at the same time (in parallel), so the total review time is roughly the same as running one — but the coverage is dramatically better.

---

## What You Get on Every PR

- A detailed comment on the PR with every finding, sorted by severity
- Each finding includes: the vulnerable code snippet, why it's dangerous, a concrete attack scenario, and a ready-to-paste fix
- Every finding is mapped to **OWASP** and **CWE** identifiers
- A GitHub commit status check: the PR is blocked if any Critical or High severity issue is found
- The name of the agent that caught each issue, so you know which expert flagged it

---

## Quick Start

### Step 1 — Add Your Anthropic API Key

Go to your GitHub repository → **Settings** → **Secrets and variables** → **Actions** → **New repository secret**.

Add one secret:

| Secret Name | What to put here |
|---|---|
| `ANTHROPIC_API_KEY` | Your Anthropic API key from [console.anthropic.com](https://console.anthropic.com) |

The `GITHUB_TOKEN` used to post comments and set commit statuses is provided automatically by GitHub Actions — you do not need to create it.

### Step 2 — Add the Workflow File

Copy the file at `.github/workflows/code-guardian.yml` into your own repository at the same path. If your repository already has a `.github/workflows/` folder, just drop the file in.

### Step 3 — Open a Pull Request

That's it. Every time a PR is opened or updated, CodeGuardian runs automatically. The review appears as a comment within a few minutes.

---

## Publishing to GitHub

Follow these steps to publish CodeGuardian to GitHub for the first time, or to deploy it into an existing repository.

### Option A — Publishing CodeGuardian as Its Own Repository

This is for hosting CodeGuardian itself so others can use it or contribute to it.

**Step 1: Create the repository on GitHub**

Go to [github.com/new](https://github.com/new) and create a new repository named `CodeGuardian`. Leave it empty (do not initialize with a README).

**Step 2: Initialize git locally and push**

Open a terminal in the `CodeGuardian` folder:

```bash
cd CodeGuardian

# Initialize git (skip if already a repo)
git init
git branch -M main

# Stage everything except the virtual environment
git add .
git commit -m "Initial commit: CodeGuardian 12-agent security review system"

# Connect to your new GitHub repository and push
git remote add origin https://github.com/YOUR_USERNAME/CodeGuardian.git
git push -u origin main
```

Replace `YOUR_USERNAME` with your GitHub username or organization name.

**Step 3: Verify the .gitignore**

Make sure `.venv/` is in `.gitignore` so the virtual environment is not committed:

```bash
cat .gitignore
```

It should contain at minimum:

```
.venv/
__pycache__/
*.pyc
.env
*.egg-info/
dist/
.pytest_cache/
```

If it does not, add those lines and commit:

```bash
echo ".venv/" >> .gitignore
echo "__pycache__/" >> .gitignore
echo "*.pyc" >> .gitignore
git add .gitignore
git commit -m "Add .gitignore"
git push
```

---

### Option B — Installing CodeGuardian into an Existing Repository

This is the more common use case: you have an existing project and want CodeGuardian to review its PRs.

**Step 1: Copy the workflow file**

Copy `.github/workflows/code-guardian.yml` from CodeGuardian into your target repository at the same relative path.

```bash
# From inside your target repository
mkdir -p .github/workflows
cp /path/to/CodeGuardian/.github/workflows/code-guardian.yml .github/workflows/
```

**Step 2: Add the ANTHROPIC_API_KEY secret**

In your target repository on GitHub:

1. Click **Settings** in the top navigation bar
2. In the left sidebar, click **Secrets and variables** → **Actions**
3. Click **New repository secret**
4. Name: `ANTHROPIC_API_KEY`
5. Value: your key from [console.anthropic.com](https://console.anthropic.com)
6. Click **Add secret**

**Step 3: Commit and push the workflow file**

```bash
git add .github/workflows/code-guardian.yml
git commit -m "Add CodeGuardian security review workflow"
git push
```

The next time any PR is opened or updated, CodeGuardian will run.

---

### Enabling Branch Protection (Recommended)

To make CodeGuardian actually block PRs from merging when it finds Critical or High issues, enable a branch protection rule:

1. Go to your repository → **Settings** → **Branches**
2. Click **Add branch protection rule**
3. In **Branch name pattern**, enter `main` (or your default branch)
4. Check **Require status checks to pass before merging**
5. In the search box that appears, type `CodeGuardian` and select **CodeGuardian / 12-Agent AI Security Analysis**
6. Optionally check **Require branches to be up to date before merging**
7. Click **Save changes**

With this enabled, a PR cannot be merged if CodeGuardian fails — even if reviewers have approved it.

---

### Verifying the Setup

After pushing the workflow, go to your repository's **Actions** tab. You will see a new workflow called **CodeGuardian Security Review**. Open any PR and you will see the check appear within seconds of the PR being opened. Once it finishes, a comment appears on the PR with the full report.

---

## Running Locally

Use this to test CodeGuardian on a specific PR before enabling it in CI, or to develop and tune the agents.

**Prerequisites:** Python 3.11 or higher

```bash
# Clone the repo and set up a virtual environment
git clone https://github.com/your-org/CodeGuardian
cd CodeGuardian
python -m venv .venv

# Activate — Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Activate — macOS / Linux
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

Set the required environment variables:

```bash
# Windows PowerShell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
$env:GITHUB_TOKEN      = "ghp_..."        # Personal access token with repo scope
$env:REPO_NAME         = "owner/repo"     # e.g. "acme-corp/backend-api"
$env:PR_NUMBER         = "42"

# macOS / Linux
export ANTHROPIC_API_KEY="sk-ant-..."
export GITHUB_TOKEN="ghp_..."
export REPO_NAME="owner/repo"
export PR_NUMBER="42"
```

Run the review:

```bash
python src/main.py
```

You will see real-time progress as each agent completes:

```
============================================================
CodeGuardian — 12-Agent Security Review for PR #42
Repository: acme-corp/backend-api
============================================================

Fetching PR files...
Found 6 changed file(s)

Running 12 security agents on 5 file(s)...
  [Secure Code Reviewer] 2 finding(s) (18.4s)
  [Secrets & Credential Hygiene] 1 finding(s) (14.1s)
  [Access Control Audit] clean (15.7s)
  [Compliance Mapping] 1 finding(s) (19.2s)
  [Data Privacy Impact] clean (16.8s)
  [Dependency & Supply Chain Risk] clean (8.3s)
  [Infrastructure & Cloud Misconfiguration] clean (6.1s)
  [Logging & Audit Trail Compliance] 1 finding(s) (17.9s)
  [Encryption & Key Management] clean (13.4s)
  [API Security Contract] clean (14.6s)
  [Accessibility & Secure UX] clean (9.2s)
  [Third-Party Integration Risk] clean (12.3s)

All agents complete in 22.1s — 5 finding(s) total
============================================================
Analysis complete: 5 finding(s) across 5 file(s)
============================================================
```

---

## Understanding the Output

### PR Comment

Every PR where CodeGuardian finds something gets a comment like this:

```
🛡️ CodeGuardian Security Report

Overall Risk: 🔴 CRITICAL | 🔴 1 Critical · 🟠 2 High · 🟡 1 Medium

Analyzed 8 file(s), found 4 issue(s).

---

### 🔴 CRITICAL: SQL Injection via Unsanitized User Input
File: `src/api/users.py`:87 · _Secure Code Reviewer_
OWASP: A03:2021 - Injection | CWE: CWE-89

Description: The user_id parameter is concatenated directly into the SQL
query string with no parameterization. Any user can manipulate this value.

Vulnerable Code:
  query = f"SELECT * FROM users WHERE id = {user_id}"

Attack Vector: An attacker passes `1 OR 1=1 --` as their user ID.
The resulting query returns every row in the users table.

Recommended Fix:
  cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```

### Severity Levels

| Level | Badge | Meaning | CI Effect |
|---|---|---|---|
| CRITICAL | 🔴 | Immediate exploitable risk — RCE, auth bypass, mass data leak | **Fails CI** |
| HIGH | 🟠 | Serious vulnerability — SQL injection, stored XSS, SSRF | **Fails CI** |
| MEDIUM | 🟡 | Real vulnerability with limited scope or harder exploitation | CI passes |
| LOW | 🔵 | Defense-in-depth improvement, best practice deviation | CI passes |
| INFO | ⚪ | Observation with no direct risk | CI passes |

---

## The 12 Security Agents

Each agent is an independent AI reviewer that specializes in one security domain.

---

### 1. Secure Code Reviewer

**The generalist.** Covers the broadest range of code-level vulnerabilities.

**What it looks for:**
- **Injection attacks** — SQL, NoSQL, command injection, template injection, LDAP injection
- **Cross-Site Scripting (XSS)** — reflected, stored, and DOM-based
- **Insecure deserialization** — Python `pickle`, `eval()`, Java `ObjectInputStream`, `yaml.load()`
- **Server-Side Request Forgery (SSRF)** — user-controlled URLs passed to HTTP clients
- **Path traversal** — user input used in file paths without canonicalization
- **Race conditions** — check-then-act patterns on shared resources
- **Mass assignment** — binding request body directly to ORM models
- **XML External Entities (XXE)** — XML parsers with external entities enabled
- **Open redirects** — redirect destinations controlled by user input
- **Hardcoded secrets** — API keys, passwords, tokens inline in code

**Files it examines:** All code files

**Standards:** OWASP Top 10 2021 · CWE Top 25 · OWASP ASVS 4.0

---

### 2. Compliance Mapping Agent

**The regulatory expert.** Maps specific lines of code to violations of compliance frameworks with exact control identifiers.

**What it covers:**
- **SOC 2 Type II** — CC6 (access control), CC7 (monitoring), CC8 (change management)
- **ISO 27001:2022** — Annex A: cryptography, secure coding, access management, audit logging
- **PCI DSS 4.0** — Requirements for cardholder data, secure coding, access control, audit logs
- **HIPAA Security Rule** — Administrative, physical, and technical safeguards for PHI
- **GDPR** — Articles 25 (privacy by design), 32 (security), 83 (fines)

**Files it examines:** All code files

**Standards:** SOC 2 TSC · ISO 27001:2022 · PCI DSS 4.0 · HIPAA 164.312 · GDPR

---

### 3. Data Privacy Impact Agent

**The GDPR and privacy specialist.** Finds code that collects, processes, stores, or exposes personal data unlawfully.

**What it looks for:**
- Personal data written to log files (names, emails, IP addresses, session tokens)
- PII in URL query parameters (stored in access logs and browser history)
- Credit card numbers, health records, or national IDs stored without encryption
- Missing consent checks before processing sensitive personal data
- Personal data sent to third-party analytics or error tracking SDKs
- Sensitive data stored without any expiry or deletion mechanism
- Sensitive categories (health, biometrics) processed without documented lawful basis

**Files it examines:** All code files

**Standards:** GDPR Arts. 5, 6, 9, 13, 17, 20, 25, 28, 32, 83 · CCPA · COPPA

---

### 4. Access Control Audit Agent

**The authorization expert.** OWASP's #1 vulnerability category — cases where users touch resources they should not.

**What it looks for:**
- **IDOR** — endpoints accepting resource IDs without ownership verification
- **Missing authorization checks** — user is authenticated but not checked for permission
- **Privilege escalation** — regular users accessing admin functions
- **JWT vulnerabilities** — `algorithm: none`, missing expiry checks
- **CORS misconfiguration** — reflecting request Origin without a whitelist
- **Forced browsing** — sensitive functionality without access checks, only "hidden" by URL

**Files it examines:** All code files

**Standards:** OWASP A01:2021 · CWE-862 · CWE-863 · CWE-285 · CWE-639 · ASVS V4

---

### 5. Secrets & Credential Hygiene Agent

**The credential hunter.** Finds hardcoded secrets, insecure credential handling, and weak token generation.

**What it looks for:**
- Hardcoded API keys, database passwords, OAuth secrets, private keys
- Cloud provider credentials — AWS access keys (`AKIA...`), GCP JSON, Azure SAS tokens
- Secrets passed in URLs or query parameters
- Tokens or passwords written to application logs
- `Math.random()` or Python `random` for security tokens (not cryptographically secure)
- Base64-encoded "hidden" secrets — that is encoding, not encryption
- Secrets in `.env` files, `config.json`, or YAML configs committed to source control

**Files it examines:** All files

**Standards:** OWASP A02:2021 · CWE-798 · CWE-259 · CWE-321 · CWE-312

---

### 6. Dependency & Supply Chain Risk Agent

**The supply chain watchdog.** Reviews package manifests, lockfiles, and CI/CD pipelines for third-party risks.

**What it looks for:**
- **Unpinned dependency versions** — `^1.0.0` or `>=2.0` can silently pull in a compromised future version
- **Unpinned GitHub Actions** — `uses: actions/checkout@v4` (mutable tag) vs `@sha256:abc` (immutable)
- **`pull_request_target` misuse** — allows arbitrary code execution from untrusted contributors
- **Secrets echoed in CI logs** — `echo $API_KEY` patterns in workflow YAML
- **Post-install scripts** — `postinstall` in `package.json` that runs code at install time
- **`curl | bash` patterns** — downloading and executing unverified remote scripts
- **Cache poisoning** — writable cache keys that a forked PR could poison

**Files it examines:** `package.json`, `requirements.txt`, `go.mod`, `Pipfile`, `Gemfile`, `Cargo.toml`, `pom.xml`, all lockfiles, `.github/workflows/*.yml`, `Dockerfile`, `Makefile`

**Standards:** SLSA Framework v1.0 · OWASP A06:2021 · CWE-1104 · NIST SSDF SP 800-218 · OpenSSF Scorecard

---

### 7. Infrastructure & Cloud Misconfiguration Agent

**The cloud security expert.** Finds misconfigurations in Terraform, Kubernetes, Docker, and CI/CD that expose resources or grant excessive permissions.

**What it looks for:**

*Terraform / AWS:*
- S3 buckets with public access enabled
- IAM roles with wildcard `*` actions or resources
- Security groups with `0.0.0.0/0` inbound on database ports (3306, 5432, 6379, 27017)
- RDS instances set to `publicly_accessible = true`
- EC2 using IMDSv1 (SSRF-accessible metadata endpoint)
- CloudTrail disabled

*Kubernetes:*
- Containers running as root (`runAsNonRoot: false`)
- Privileged containers (`privileged: true`)
- Host path mounts of `/var/run/docker.sock`, `/etc`, `/proc`
- Missing NetworkPolicies — all pod-to-pod traffic allowed by default
- Wildcard RBAC verbs

*Docker:*
- No `USER` instruction — container runs as root
- `COPY . .` pulling `.env` files into the image
- Secrets passed as `ENV` or `ARG` — visible in `docker history`

**Files it examines:** `*.tf`, `*.yaml`, `*.yml`, `Dockerfile*`, `docker-compose.yml`, `values.yaml`, `nginx.conf`

**Standards:** CIS Benchmarks · NIST SP 800-190 · CSA CCM v4 · OWASP Cloud-Native Top 10

---

### 8. Logging & Audit Trail Compliance Agent

**The audit expert.** Finds sensitive data in logs, injectable log entries, and missing security event records.

**What it looks for:**
- Passwords, auth tokens, credit card numbers, SSNs written to any log level
- User-controlled input written directly to logs (CRLF injection — attackers forge fake log lines)
- Missing logging for authentication failures, access denied events, privilege changes
- Log entries missing essential fields: timestamp, user ID, IP, action, outcome
- Full stack traces returned in API responses (reveals internals)
- Debug-level logging left enabled in production

**Files it examines:** All code files

**Standards:** OWASP A09:2021 · CWE-532 · CWE-117 · PCI DSS Req 10 · SOC 2 CC7.2 · GDPR Art. 32

---

### 9. Encryption & Key Management Agent

**The cryptography specialist.** Finds weak algorithms, misused primitives, and insecure key handling.

**What it looks for:**
- **Broken algorithms** — MD5 or SHA-1 for security, DES/3DES, RC4, ECB block cipher mode
- **Password hashing mistakes** — using plain SHA-256 instead of bcrypt, Argon2, or PBKDF2
- **AES-CBC without authentication** — vulnerable to padding oracle attacks; prefer AES-GCM
- **Hardcoded IVs or nonces** — IVs must be random and unique per encryption operation
- **Disabled TLS certificate validation** — `verify=False`, `InsecureSkipVerify: true`
- **TLS 1.0 or 1.1 enabled** — deprecated with known weaknesses
- **Hardcoded encryption keys** — keys embedded as string literals
- **Insecure random generation** — `Math.random()` or `random.random()` for cryptographic nonces

**Files it examines:** All code files

**Standards:** NIST SP 800-57 · NIST SP 800-131A · OWASP A02:2021 · CWE-326 · CWE-327 · CWE-330 · CWE-295

---

### 10. API Security Contract Agent

**The API security specialist.** Reviews endpoints using the OWASP API Security Top 10 2023.

**What it looks for:**
- **Missing authentication on endpoints** — routes handling data with no auth middleware
- **Broken Object Level Authorization (BOLA)** — no ownership check on resource IDs
- **Mass assignment** — binding all request body fields to a model, allowing `isAdmin: true`
- **No pagination limits** — `GET /api/items` returning all database records
- **Missing rate limiting** — login or OTP endpoints with no throttling
- **GraphQL introspection in production** — exposes the full schema to attackers
- **Webhook signature validation missing** — accepting payloads without HMAC verification
- **API keys in query parameters** — `?api_key=abc123` is stored in server logs

**Files it examines:** All code files

**Standards:** OWASP API Security Top 10 2023 · CWE-20 · CWE-285 · CWE-915 · RFC 6750

---

### 11. Accessibility & Secure UX Agent

**The frontend security and accessibility expert.** Finds client-side security vulnerabilities and WCAG 2.1 violations.

**Security issues it looks for:**
- **DOM-based XSS** — `innerHTML`, `dangerouslySetInnerHTML`, `eval()` with user-controlled data
- **Sensitive data in localStorage** — tokens or PII readable by any JavaScript on the page
- **Missing or weak CSP** — `script-src 'unsafe-inline'` or no Content Security Policy
- **Clickjacking** — pages missing `X-Frame-Options` or `frame-ancestors` CSP
- **postMessage without origin validation** — `addEventListener('message', ...)` without checking `event.origin`
- **Cookies without security flags** — missing `HttpOnly`, `Secure`, or `SameSite`
- **Missing Subresource Integrity** — CDN scripts loaded without `integrity` attribute

**Accessibility issues (WCAG 2.1 Level AA):**
- Form inputs without labels · Buttons with no accessible name
- Color as the only error indicator · Keyboard traps in modals
- Missing `alt` text on meaningful images

**Files it examines:** `.html`, `.htm`, `.tsx`, `.jsx`, `.vue`, `.svelte`, `.js`, `.ts`, `.css`

**Standards:** WCAG 2.1 AA · OWASP ASVS V3/V13 · CWE-79 · CWE-352 · CWE-601

---

### 12. Third-Party Integration Risk Agent

**The vendor and OAuth expert.** Reviews OAuth flows, webhook handlers, and third-party SDK usage.

**What it looks for:**

*OAuth 2.0 / OpenID Connect:*
- **Missing `state` parameter** — without it, attackers can bind their session to a victim's account
- **ID token claims not verified** — trusting token payload without validating `iss`, `aud`, `exp`
- **Access tokens in `localStorage`** — accessible to injected XSS
- **Overly broad scopes** — requesting write/admin when only read is needed
- **Missing PKCE** — public clients (SPAs, mobile apps) not using Proof Key for Code Exchange

*Webhooks:*
- **No HMAC signature verification** — accepting Stripe, GitHub, or other payloads without checking the signature header
- **Timing-unsafe comparison** — using `==` instead of `hmac.compare_digest()` (timing attack)
- **No idempotency check** — same event processed multiple times on replay

*Third-party SDKs:*
- SSL verification disabled in SDK configuration
- Personal data sent to analytics SDKs before consent is obtained
- `postMessage` handlers without origin validation

**Files it examines:** All code files

**Standards:** RFC 6749 · RFC 7636 (PKCE) · RFC 9700 (OAuth Security BCP) · OpenID Connect Core · OWASP A08:2021 · CWE-345 · CWE-352

---

## Architecture

This section explains the technical design of CodeGuardian in detail.

### High-Level Flow

```
Pull Request opened or updated on GitHub
              │
              ▼
   GitHub Actions triggers code-guardian.yml
              │
              ▼
         src/main.py
         ├── Reads env vars (ANTHROPIC_API_KEY, GITHUB_TOKEN, REPO, PR_NUMBER)
         ├── GitHubClient.get_pr_files(pr_number)
         │     └── Calls GitHub REST API: GET /repos/{repo}/pulls/{pr}/files
         │         Returns list of {filename, patch, additions, deletions, ...}
         │
         └── MultiAgentAnalyzer.analyze(files)
               │
               ▼
         asyncio.run(_analyze_async)
               │
               ├── Filters out binary/non-code files
               │   (.md, .png, .svg, .ico, .woff stripped away)
               │
               ├── Creates asyncio.Semaphore(MAX_CONCURRENT=6)
               │   (prevents hitting Anthropic API rate limits)
               │
               ├── asyncio.gather(*[run_agent(agent) for agent in 12_agents])
               │   All 12 tasks are submitted at once.
               │   The semaphore ensures at most 6 API calls are active
               │   at any moment.
               │
               │   ┌──────────────────────────────────────┐
               │   │  Each agent runs independently:       │
               │   │                                       │
               │   │  1. is_relevant_file() filter         │
               │   │     (file-type pre-filtering per agent│
               │   │      before any API call is made)     │
               │   │                                       │
               │   │  2. _build_content()                  │
               │   │     Formats diffs into prompt text:   │
               │   │     "=== FILE: path/to/file (Python)  │
               │   │      @@ -45,6 +45,9 @@               │
               │   │      ..."                             │
               │   │     Truncates at 5,000 chars per file │
               │   │     Caps total at 30,000 chars        │
               │   │                                       │
               │   │  3. AsyncAnthropic.messages.stream()  │
               │   │     model: claude-opus-4-8             │
               │   │     thinking: {type: "adaptive"}      │
               │   │     tools: [FINDINGS_TOOL]            │
               │   │     tool_choice: {type: "tool",       │
               │   │       name: "report_security_findings"}│
               │   │     max_tokens: 8192                  │
               │   │                                       │
               │   │  4. stream.get_final_message()        │
               │   │     Accumulates the full response     │
               │   │     (handles streaming internally)    │
               │   │                                       │
               │   │  5. _extract_findings()               │
               │   │     Reads tool_use block from content │
               │   │     Deserializes into Finding objects │
               │   └──────────────────────────────────────┘
               │
               ├── Merges all Finding lists from all agents
               └── Returns SecurityReport
                          │
                          ▼
              SecurityReport.to_markdown()
              Sorts by severity, formats PR comment
                          │
               ┌──────────┴──────────┐
               ▼                     ▼
  GitHubClient.post_comment()   GitHubClient.set_commit_status()
  Deletes previous report       "failure" if CRITICAL or HIGH
  Posts new comment             "success" otherwise
```

---

### The Base Agent Pattern

Every agent inherits from `BaseSecurityAgent` (in `src/agents/base_agent.py`), which provides the shared execution logic. Concrete agents only define three things:

```python
class MyAgent(BaseSecurityAgent):

    @property
    def name(self) -> str:
        # Displayed in the PR comment next to each finding
        return "My Agent"

    @property
    def system_prompt(self) -> str:
        # The entire expertise and instructions for this agent.
        # This is where all the domain knowledge lives.
        return "You are an expert in X. Look for Y. Reference Z."

    def is_relevant_file(self, filename: str) -> bool:
        # Optional file-type filter. Return False to skip files
        # that are irrelevant to this agent's domain.
        # Default (from base class) returns True for all files.
        return filename.endswith(".tf")
```

The base class handles the API call, streaming, response parsing, and `Finding` object construction. An agent author never touches any of that machinery.

---

### Why Forced Tool Use Instead of Free-Text JSON?

A naive approach asks the model to "respond with a JSON array". This is fragile — the model might wrap it in a markdown code fence, add commentary before or after, produce trailing commas, or truncate mid-object when the output is long.

CodeGuardian uses Claude's **tool use** feature instead. A `report_security_findings` tool is defined with a strict JSON Schema. The model is then given `tool_choice: {"type": "tool", "name": "report_security_findings"}`, which forces it to always call that tool — never free text.

```python
tools=[FINDINGS_TOOL],
tool_choice={"type": "tool", "name": "report_security_findings"},
```

The response always arrives as a validated `tool_use` content block. The SDK parses it into a Python dict that already matches the schema. No regex, no JSON extraction, no error recovery needed.

The schema enforces: `title`, `severity` (enum-validated), `file_path`, `vulnerable_code`, `description`, `attack_vector`, `fix`, `owasp_category`, `cwe_id`. Optional: `line_number`.

---

### Why Adaptive Thinking?

Each agent call uses `thinking: {"type": "adaptive"}`:

```python
thinking={"type": "adaptive"},
```

Adaptive thinking lets the model allocate its own internal reasoning budget based on the complexity it encounters. For a simple diff with one obvious hardcoded password, little thinking is needed. For a complex multi-file authentication flow with subtle IDOR, the model uses more thinking automatically.

This avoids two failure modes: over-thinking simple cases (wasted cost) and under-thinking complex ones (missed findings).

---

### Concurrency and Rate Limiting

All 12 agents are submitted as coroutines to `asyncio.gather()` simultaneously. However, an `asyncio.Semaphore` limits how many are actively making Anthropic API calls at once:

```python
semaphore = asyncio.Semaphore(MAX_CONCURRENT)   # MAX_CONCURRENT = 6

async def _run_agent(agent, files, semaphore):
    async with semaphore:          # blocks here if 6 others are already running
        return await agent.analyze(files)

tasks = [_run_agent(agent, files, semaphore) for agent in self._agents]
results = await asyncio.gather(*tasks)
```

This means up to 6 agents can be in-flight simultaneously. As each one finishes, the next waiting agent acquires the semaphore and starts. In practice, the wall-clock time is close to the single slowest agent because most run concurrently.

---

### Diff Formatting and Token Budget

Each agent's `_build_content()` method formats the PR diff for the model:

1. Each file gets a header: `=== FILE: path/to/file.py (Python) ===`
2. The git patch (unified diff) follows beneath it
3. Individual files are capped at **5,000 characters** — beyond that, the diff is truncated with a note
4. The combined prompt is capped at **30,000 characters** — files beyond that limit are omitted with a note

These limits ensure the prompt stays within a comfortable fraction of Claude's context window while keeping API costs predictable for large PRs.

---

### The Finding Data Model

```python
@dataclass
class Finding:
    title: str          # e.g. "SQL Injection via Unsanitized user_id"
    severity: Severity  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    file_path: str      # e.g. "src/api/users.py"
    line_number: int    # e.g. 87 (optional)
    vulnerable_code: str
    description: str
    attack_vector: str
    fix: str
    owasp_category: str # e.g. "A03:2021 - Injection"
    cwe_id: str         # e.g. "CWE-89"
    agent_name: str     # e.g. "Secure Code Reviewer" — set automatically by base class
```

The `SecurityReport` holds a list of `Finding` objects and provides `to_markdown()` which produces the formatted PR comment string.

---

## Tools and Technologies

### Claude claude-opus-4-8 (Anthropic)

**What it is:** Anthropic's most capable production model as of June 2026.

**Why it was chosen:** Security analysis requires genuine reasoning about code semantics, not just pattern matching. Claude claude-opus-4-8 with adaptive thinking can trace a variable from user input through multiple function calls to a sink, understand whether a validation step actually prevents exploitation, and recognize subtle IDOR patterns that differ from obvious ones by just one missing ownership check.

**How it is used:** Each of the 12 agents makes a single `messages.create` call (via streaming) with:
- A detailed domain-specific system prompt (the agent's expertise)
- The PR diff as the user message
- The `report_security_findings` tool schema
- `tool_choice` forcing the model to always call that tool

**API surface used:**
```
POST /v1/messages
  model: "claude-opus-4-8"
  thinking: {"type": "adaptive"}
  tools: [...]
  tool_choice: {"type": "tool", "name": "report_security_findings"}
  stream: true
```

---

### Anthropic Python SDK (`anthropic>=0.40.0`)

**What it is:** The official Python client library for the Anthropic API.

**Why it was chosen:** Over raw HTTP (`requests`) for three reasons:
1. **Streaming abstraction** — `client.messages.stream()` accumulates the stream and exposes `get_final_message()`, handling connection errors and retries transparently
2. **Automatic retries** — the SDK retries 429 (rate limit) and 5xx errors with exponential backoff out of the box
3. **Async client** — `anthropic.AsyncAnthropic` integrates naturally with `asyncio`, allowing all 12 agents to share a single connection pool

**Key classes used:**

| Class / Method | Purpose |
|---|---|
| `anthropic.AsyncAnthropic` | Async HTTP client, shared across all 12 agents |
| `client.messages.stream(...)` | Opens a streaming response context manager |
| `stream.get_final_message()` | Awaits the complete response with usage stats |
| `response.content` | List of content blocks: `text`, `thinking`, `tool_use` |

---

### Python `asyncio`

**What it is:** Python's built-in library for writing concurrent code using the `async/await` syntax.

**Why it was chosen:** The 12 agents are I/O-bound (they wait on Anthropic API responses). `asyncio` allows all 12 to be in-flight simultaneously on a single thread with no thread-safety concerns. There is no CPU-bound work during the wait period, so threads or processes would add overhead without benefit.

**How it is used:**

```python
# All 12 agents submitted at once
tasks = [_run_agent(agent, files, semaphore) for agent in self._agents]
results = await asyncio.gather(*tasks)

# Semaphore keeps at most 6 active at once
async with semaphore:
    findings = await agent.analyze(files)
```

`asyncio.run()` in `MultiAgentAnalyzer.analyze()` bridges the synchronous `main.py` entry point with the async execution engine.

---

### `requests>=2.31.0`

**What it is:** Python's most widely-used HTTP library.

**Why it is used:** All GitHub API calls (fetching PR files, posting comments, setting commit statuses) are simple, synchronous, sequential HTTP calls that do not benefit from async. `requests` is used for `GitHubClient` because of its simplicity and robustness for this use case.

**Key calls:**

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/repos/{repo}/pulls/{pr}/files` | Fetch list of changed files and diffs |
| `GET` | `/repos/{repo}/pulls/{pr}` | Get the HEAD commit SHA |
| `GET` | `/repos/{repo}/issues/{pr}/comments` | Find and delete previous CodeGuardian comment |
| `POST` | `/repos/{repo}/issues/{pr}/comments` | Post the new security report comment |
| `POST` | `/repos/{repo}/statuses/{sha}` | Set the commit status (pass/fail) |

---

### GitHub Actions

**What it is:** GitHub's built-in CI/CD platform, triggered by repository events.

**How it is configured:**

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened]
```

This trigger runs CodeGuardian on every new PR, every push to an existing PR, and every time a closed PR is reopened.

**Permissions used:**

```yaml
permissions:
  contents: read        # Read the repository to check out code
  pull-requests: write  # Post comments on the PR
  statuses: write       # Set commit status checks
```

These are the minimum permissions required. The workflow does not have write access to the repository contents.

**Pinned action SHAs:** The workflow uses SHA-pinned action references (`@11bd71901bbe5b1630ceea73d27597364c9af683` instead of `@v4`) to prevent supply chain attacks — this is itself one of the checks the Dependency & Supply Chain Risk agent looks for in other repositories.

---

### Python `dataclasses`

**What it is:** Python standard library module for creating lightweight data-holding classes.

**How it is used:** `Finding` and `SecurityReport` are plain `@dataclass` objects — no ORM, no heavy validation framework. This keeps the models fast and dependency-free.

---

### Python `abc` (Abstract Base Classes)

**What it is:** Python standard library module for defining abstract interfaces.

**How it is used:** `BaseSecurityAgent` is an `ABC` with `@abstractproperty` decorators on `name` and `system_prompt`. Python raises a `TypeError` at instantiation time if a concrete agent subclass forgets to implement either property — catching the mistake at startup rather than at runtime when the agent is called.

---

## Project Structure

```
CodeGuardian/
│
├── .github/
│   └── workflows/
│       └── code-guardian.yml      ← GitHub Actions workflow definition
│
├── src/
│   │
│   ├── agents/                    ← All 12 agent implementations
│   │   ├── __init__.py            ← Re-exports all 12 agent classes
│   │   ├── base_agent.py          ← Abstract base class, FINDINGS_TOOL schema,
│   │   │                             shared API call logic, diff formatter
│   │   ├── secure_code_agent.py   ← Agent 1: OWASP Top 10 / general vulns
│   │   ├── compliance_agent.py    ← Agent 2: SOC 2 / ISO 27001 / PCI / HIPAA / GDPR
│   │   ├── data_privacy_agent.py  ← Agent 3: GDPR / CCPA / PII data flows
│   │   ├── access_control_agent.py   ← Agent 4: IDOR / broken authz / CORS
│   │   ├── secrets_hygiene_agent.py  ← Agent 5: Hardcoded secrets / weak tokens
│   │   ├── dependency_agent.py    ← Agent 6: Supply chain / CI pipeline risks
│   │   ├── infrastructure_agent.py   ← Agent 7: Terraform / K8s / Docker misconfigs
│   │   ├── logging_audit_agent.py ← Agent 8: PII in logs / missing audit events
│   │   ├── encryption_agent.py    ← Agent 9: Weak ciphers / bad key management
│   │   ├── api_security_agent.py  ← Agent 10: OWASP API Top 10 / webhooks
│   │   ├── accessibility_agent.py ← Agent 11: DOM-XSS / CSP / WCAG 2.1 AA
│   │   └── third_party_agent.py   ← Agent 12: OAuth / webhooks / vendor SDKs
│   │
│   ├── multi_agent_analyzer.py    ← Orchestrator: creates all 12 agents, runs
│   │                                 asyncio.gather, merges findings
│   ├── main.py                    ← Entry point: reads env vars, fetches PR,
│   │                                 runs analyzer, posts results, exits
│   ├── github_client.py           ← GitHub REST API: comments, commit statuses
│   ├── models.py                  ← Finding dataclass, SecurityReport, to_markdown()
│   ├── analyzer.py                ← Legacy Azure OpenAI analyzer (retained for reference)
│   └── prompts.py                 ← Legacy Azure OpenAI prompts (retained for reference)
│
├── tests/
│   └── test_analyzer.py           ← Unit tests
│
├── requirements.txt               ← anthropic>=0.40.0, requests>=2.31.0
├── .gitignore
└── README.md
```

---

## Configuration Reference

All configuration is through environment variables. There are no config files.

| Variable | Required | Default | Description |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | Yes | — | Anthropic API key from [console.anthropic.com](https://console.anthropic.com) |
| `GITHUB_TOKEN` | Yes | — | GitHub token for posting comments and setting statuses. Auto-provided in Actions as `secrets.GITHUB_TOKEN`. For local use, create a PAT with `repo` scope. |
| `REPO_NAME` | Yes | — | Repository in `owner/repo` format, e.g., `acme-corp/backend-api` |
| `PR_NUMBER` | Yes | — | The pull request number to review |

### Tunable Constants

These live in the source code and can be changed without any external configuration:

| Constant | File | Default | What it controls |
|---|---|---|---|
| `MODEL` | `src/agents/base_agent.py` | `"claude-opus-4-8"` | Which Claude model all agents use |
| `MAX_DIFF_CHARS_PER_FILE` | `src/agents/base_agent.py` | `5000` | Characters of diff sent per file before truncation |
| `MAX_TOTAL_CHARS` | `src/agents/base_agent.py` | `30000` | Total prompt character cap across all files |
| `MAX_CONCURRENT` | `src/multi_agent_analyzer.py` | `6` | Max simultaneous Anthropic API calls |

### CI Failure Behavior

By default, CodeGuardian fails the workflow if any CRITICAL or HIGH finding is found. To change this, edit `src/main.py`:

```python
# Current: fail on CRITICAL or HIGH
if critical > 0 or high > 0:
    sys.exit(1)

# To only fail on CRITICAL:
if critical > 0:
    sys.exit(1)

# Report-only mode (never fail CI):
# Comment out or delete the sys.exit(1) block entirely
```

---

## Extending CodeGuardian

### Adding a New Agent

**Step 1:** Create `src/agents/my_agent.py`:

```python
import anthropic
from agents.base_agent import BaseSecurityAgent

class MyCustomAgent(BaseSecurityAgent):

    def __init__(self, client: anthropic.AsyncAnthropic):
        super().__init__(client)

    @property
    def name(self) -> str:
        # Shown in PR comments next to each finding this agent reports
        return "My Custom Agent"

    @property
    def system_prompt(self) -> str:
        # Write a detailed system prompt describing:
        # 1. The agent's role and expertise
        # 2. Exactly what vulnerability classes to look for
        # 3. What constitutes each severity level
        # 4. Which standards to reference in findings
        return """You are an expert in [domain].

YOUR MANDATE:
[What you are looking for and why it matters]

VULNERABILITY CLASSES:
- [Class 1]: [Description]
- [Class 2]: [Description]

SEVERITY GUIDE:
- CRITICAL: [criteria]
- HIGH: [criteria]
- MEDIUM: [criteria]

REFERENCES: [Standards, CWE IDs, OWASP categories]"""

    def is_relevant_file(self, filename: str) -> bool:
        # Optional: return False for file types irrelevant to your agent.
        # If you omit this method, the agent examines all files.
        return filename.endswith((".tf", ".yaml", ".yml"))
```

**Step 2:** Register it in `src/agents/__init__.py`:

```python
from agents.my_agent import MyCustomAgent

__all__ = [
    ...existing agents...,
    "MyCustomAgent",
]
```

**Step 3:** Add it to the agents list in `src/multi_agent_analyzer.py`:

```python
self._agents: list[BaseSecurityAgent] = [
    SecureCodeReviewAgent(self.client),
    ...
    MyCustomAgent(self.client),   # Add here
]
```

That's all. The new agent runs automatically in parallel with the others. Its findings appear in the report with its `name` as the attribution.

---

### Adding a New Field to Findings

If you want agents to report an additional piece of information (e.g., a remediation effort estimate or a CVE ID), add it to the tool schema and the `Finding` dataclass.

**Step 1:** Add the field to `FINDINGS_TOOL` in `src/agents/base_agent.py`:

```python
"remediation_effort": {
    "type": "string",
    "enum": ["minutes", "hours", "days"],
    "description": "Estimated time to fix this issue"
},
```

**Step 2:** Add it to `required` if it should always be present, or leave it out of `required` to make it optional.

**Step 3:** Add the field to the `Finding` dataclass in `src/models.py`:

```python
@dataclass
class Finding:
    ...existing fields...
    remediation_effort: str = ""
```

**Step 4:** Update `_extract_findings()` in `src/agents/base_agent.py` to read the new field:

```python
remediation_effort=item.get("remediation_effort", ""),
```

**Step 5:** Update `to_markdown()` in `src/models.py` to include the field in the PR comment.

---

### Changing the Output Format

If you want CodeGuardian to output findings as JSON (for ingestion into a SIEM or ticketing system) rather than a Markdown PR comment, add an output format option to `SecurityReport`:

```python
def to_json(self) -> str:
    import json
    return json.dumps({
        "risk": self.overall_risk(),
        "total": self.total_findings,
        "analyzed_files": self.analyzed_files,
        "findings": [
            {
                "title": f.title,
                "severity": f.severity.value,
                "file": f.file_path,
                "line": f.line_number,
                "agent": f.agent_name,
                "owasp": f.owasp_category,
                "cwe": f.cwe_id,
                "description": f.description,
                "fix": f.fix,
            }
            for f in sorted(self.findings, key=lambda x: SEVERITY_ORDER[x.severity])
        ]
    }, indent=2)
```

---

### Targeting a Different Claude Model

All agents use the `MODEL` constant from `src/agents/base_agent.py`. Change it in one place:

```python
# src/agents/base_agent.py
MODEL = "claude-haiku-4-5"   # Faster and cheaper; less thorough
MODEL = "claude-sonnet-4-6"  # Balanced cost and capability
MODEL = "claude-opus-4-8"    # Default: best security analysis quality
```

You can also override the model per-agent by overriding the `analyze` method and passing a different model string.

---

### Adjusting Token Limits for Very Large PRs

For repositories where PRs routinely change hundreds of files or contain large auto-generated diffs:

```python
# src/agents/base_agent.py
MAX_DIFF_CHARS_PER_FILE = 10_000   # Allow more of each file (default: 5,000)
MAX_TOTAL_CHARS = 60_000           # Increase total prompt cap (default: 30,000)
```

Increasing these values increases API cost proportionally. Alternatively, add more aggressive `is_relevant_file()` filtering to each agent so irrelevant files (e.g., generated migration files, vendor directories) are excluded before the prompt is built.

---

## License

MIT
