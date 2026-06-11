# 🛡️ CodeGuardian

> AI-powered security review agent for GitHub Pull Requests — built for the Microsoft Hackathon.

CodeGuardian automatically analyzes every PR for security vulnerabilities using **Azure OpenAI** and **GitHub Copilot**. It posts a detailed report as a PR comment with severity ratings, OWASP mappings, attack vectors, and ready-to-use fixes.

---

## Features

- **Multi-step reasoning** — triage → deep analysis → severity scoring → fix suggestions
- **OWASP Top 10 + CWE mapping** for every finding
- **Severity levels**: CRITICAL / HIGH / MEDIUM / LOW / INFO
- **Commit status checks** — blocks PRs with Critical/High issues
- **Inline PR comments** — findings linked directly to the vulnerable line
- **Zero config** — works via GitHub Actions, no setup beyond secrets

---

## How It Works

```
PR Opened / Updated
      │
      ▼
┌─────────────────────┐
│  Step 1: Triage     │  → Azure OpenAI categorizes files by risk level
└─────────────────────┘
      │
      ▼
┌─────────────────────┐
│  Step 2: Deep       │  → Azure OpenAI performs deep security analysis
│  Analysis           │    per file with multi-step chain-of-thought
└─────────────────────┘
      │
      ▼
┌─────────────────────┐
│  Step 3: Report     │  → Findings ranked by severity, OWASP-mapped,
│  Generation         │    with fix suggestions
└─────────────────────┘
      │
      ▼
┌─────────────────────┐
│  Step 4: Feedback   │  → PR comment posted + commit status set
│  to GitHub          │    (fails CI on Critical/High)
└─────────────────────┘
```

---

## Setup

### 1. Add Secrets to Your Repository

Go to **Settings → Secrets and variables → Actions** and add:

| Secret | Description |
|--------|-------------|
| `AZURE_OPENAI_ENDPOINT` | Your Azure OpenAI endpoint URL |
| `AZURE_OPENAI_KEY` | Azure OpenAI API key |
| `AZURE_OPENAI_DEPLOYMENT` | Deployment name (e.g. `gpt-4o`) |

### 2. Add the Workflow

Copy `.github/workflows/code-guardian.yml` to your repository. CodeGuardian will automatically run on every PR.

### 3. Done

Open a PR — CodeGuardian will post a security report within minutes.

---

## Sample Report

```
🛡️ CodeGuardian Security Report

Overall Risk: 🔴 CRITICAL | 🔴 1 Critical · 🟠 2 High · 🟡 1 Medium

---

### 🔴 CRITICAL: SQL Injection
File: src/database.py:45
OWASP: A03:2021 - Injection | CWE: CWE-89

Description: User input is concatenated directly into the SQL query...

Vulnerable Code:
  query = f"SELECT * FROM users WHERE id = {user_id}"

Attack Vector: An attacker can pass `1 OR 1=1 --` to bypass authentication
and dump the entire users table.

Recommended Fix:
  cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

---

## Tech Stack

- **Azure OpenAI (GPT-4o)** — multi-step security reasoning
- **GitHub Actions** — automated CI/CD trigger
- **GitHub REST API** — PR comments and commit statuses
- **Python 3.11**

---

## Architecture

```
GitHub PR Event
      │
      ▼
GitHub Actions Runner
      │
      ├── src/main.py          ← Orchestrator
      ├── src/analyzer.py      ← Multi-step AI reasoning (Azure OpenAI)
      ├── src/github_client.py ← GitHub API (comments, statuses)
      ├── src/prompts.py       ← Engineered security prompts
      └── src/models.py        ← Data models + report generation
```

---

## Local Development

```bash
pip install -r requirements.txt

export AZURE_OPENAI_ENDPOINT="https://your-resource.openai.azure.com"
export AZURE_OPENAI_KEY="your-key"
export AZURE_OPENAI_DEPLOYMENT="gpt-4o"
export GITHUB_TOKEN="your-pat"
export REPO_NAME="owner/repo"
export PR_NUMBER="42"

python src/main.py
```

Run tests:
```bash
cd tests && python -m pytest test_analyzer.py -v
```

---

## License

MIT — Built for the Microsoft Hackathon 2025.
