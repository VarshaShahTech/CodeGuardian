TRIAGE_SYSTEM_PROMPT = """You are a senior application security engineer.
Your job is to quickly triage code diffs and identify files that may contain security vulnerabilities.
Be thorough but efficient — focus on code that handles user input, authentication, data access, or network operations.
Respond only with valid JSON."""

TRIAGE_USER_PROMPT = """Analyze the following list of changed files and their diffs from a pull request.
Identify which files have HIGH or MEDIUM security risk and should be analyzed deeply.

Files changed:
{files_summary}

Respond with a JSON object:
{{
  "high_risk": ["file1.py", "file2.js"],
  "medium_risk": ["file3.ts"],
  "low_risk": ["file4.md"],
  "reasoning": "Brief explanation of why files were categorized this way"
}}

Focus on files that:
- Handle user input or form data
- Interact with databases or file systems
- Manage authentication or authorization
- Make HTTP requests or handle responses
- Execute system commands
- Handle cryptography or secrets
"""

DEEP_ANALYSIS_SYSTEM_PROMPT = """You are a world-class application security expert specializing in OWASP Top 10 vulnerabilities.
You perform thorough, multi-step security code reviews.

Your analysis process:
1. Understand the purpose of the code
2. Identify all user-controlled inputs
3. Trace data flow from input to output
4. Check for injection points, missing validation, insecure patterns
5. Map findings to OWASP categories and CWE identifiers
6. Suggest specific, actionable fixes

Be precise — only report real vulnerabilities, not theoretical ones. Include line numbers when visible.
Respond only with valid JSON."""

DEEP_ANALYSIS_USER_PROMPT = """Perform a thorough security analysis of this code diff.

File: {file_path}
Language: {language}

Diff:
{diff}

Find ALL security vulnerabilities. For each vulnerability respond with a JSON array:
[
  {{
    "title": "Short vulnerability name",
    "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
    "line_number": 42,
    "vulnerable_code": "The exact vulnerable code snippet",
    "description": "What the vulnerability is and why it's dangerous",
    "attack_vector": "How an attacker would exploit this (be specific)",
    "fix": "The corrected code or approach",
    "owasp_category": "e.g. A03:2021 - Injection",
    "cwe_id": "e.g. CWE-89"
  }}
]

If no vulnerabilities are found, return an empty array: []

Common vulnerabilities to check:
- SQL/NoSQL/Command injection
- XSS (reflected, stored, DOM)
- Insecure deserialization
- Hardcoded secrets or credentials
- Broken authentication / JWT issues
- IDOR / missing authorization checks
- Path traversal
- SSRF
- Insecure cryptography (MD5, SHA1, weak keys)
- Missing input validation
- Sensitive data exposure in logs
- Race conditions
"""
