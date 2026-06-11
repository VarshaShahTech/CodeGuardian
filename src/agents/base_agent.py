from abc import ABC, abstractmethod

import anthropic

from models import Finding, Severity

MODEL = "claude-opus-4-8"
MAX_DIFF_CHARS_PER_FILE = 5000
MAX_TOTAL_CHARS = 30000

LANGUAGE_MAP = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript/React", ".jsx": "JavaScript/React",
    ".java": "Java", ".go": "Go", ".rb": "Ruby", ".php": "PHP",
    ".cs": "C#", ".cpp": "C++", ".c": "C", ".rs": "Rust",
    ".sh": "Shell", ".bash": "Bash", ".yaml": "YAML", ".yml": "YAML",
    ".json": "JSON", ".env": "Environment", ".tf": "Terraform",
    ".hcl": "HCL/Terraform", ".dockerfile": "Dockerfile",
    ".toml": "TOML", ".xml": "XML", ".sql": "SQL",
    ".graphql": "GraphQL", ".proto": "Protocol Buffers",
    ".html": "HTML", ".css": "CSS", ".vue": "Vue", ".svelte": "Svelte",
}

FINDINGS_TOOL = {
    "name": "report_security_findings",
    "description": (
        "Report all security findings discovered in the code review. "
        "Call with an empty findings list if no issues are found."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "description": "Security findings. Empty array [] if none found.",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "description": "Short, specific vulnerability name (under 80 chars)"
                        },
                        "severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                            "description": "Severity based on exploitability and impact"
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Relative path of the vulnerable file"
                        },
                        "line_number": {
                            "type": "integer",
                            "description": "Line number of the vulnerability (omit if unknown)"
                        },
                        "vulnerable_code": {
                            "type": "string",
                            "description": "The exact vulnerable code snippet"
                        },
                        "description": {
                            "type": "string",
                            "description": "What the vulnerability is and why it is dangerous"
                        },
                        "attack_vector": {
                            "type": "string",
                            "description": "Concrete exploitation scenario an attacker would follow"
                        },
                        "fix": {
                            "type": "string",
                            "description": "Corrected code or specific remediation steps"
                        },
                        "owasp_category": {
                            "type": "string",
                            "description": "e.g. 'A01:2021 - Broken Access Control'"
                        },
                        "cwe_id": {
                            "type": "string",
                            "description": "e.g. 'CWE-89'"
                        },
                    },
                    "required": [
                        "title", "severity", "file_path", "vulnerable_code",
                        "description", "attack_vector", "fix",
                        "owasp_category", "cwe_id",
                    ],
                },
            }
        },
        "required": ["findings"],
    },
}


class BaseSecurityAgent(ABC):
    def __init__(self, client: anthropic.AsyncAnthropic):
        self.client = client

    @property
    @abstractmethod
    def name(self) -> str: ...

    @property
    @abstractmethod
    def system_prompt(self) -> str: ...

    def is_relevant_file(self, filename: str) -> bool:
        return True

    async def analyze(self, files: list[dict]) -> list[Finding]:
        relevant = [f for f in files if self.is_relevant_file(f["filename"]) and f.get("patch")]
        if not relevant:
            return []

        content = self._build_content(relevant)
        try:
            async with self.client.messages.stream(
                model=MODEL,
                max_tokens=8192,
                thinking={"type": "adaptive"},
                system=self.system_prompt,
                tools=[FINDINGS_TOOL],
                tool_choice={"type": "tool", "name": "report_security_findings"},
                messages=[{"role": "user", "content": content}],
            ) as stream:
                response = await stream.get_final_message()
            return self._extract_findings(response)
        except Exception as e:
            print(f"  [{self.name}] Error: {e}")
            return []

    def _build_content(self, files: list[dict]) -> str:
        parts = [f"Review {len(files)} changed file(s) for security issues within your area of expertise.\n"]
        total = len(parts[0])

        for f in files:
            filename = f["filename"]
            patch = f.get("patch", "")
            ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
            lang = LANGUAGE_MAP.get(ext, "Unknown")

            chunk = patch[:MAX_DIFF_CHARS_PER_FILE]
            if len(patch) > MAX_DIFF_CHARS_PER_FILE:
                chunk += f"\n... [{len(patch) - MAX_DIFF_CHARS_PER_FILE} chars truncated] ..."

            entry = f"\n=== FILE: {filename} ({lang}) ===\n{chunk}"
            if total + len(entry) > MAX_TOTAL_CHARS:
                parts.append(f"\n[{filename} omitted — combined diff exceeds limit]")
                break
            parts.append(entry)
            total += len(entry)

        return "".join(parts)

    def _extract_findings(self, response) -> list[Finding]:
        findings = []
        for block in response.content:
            if block.type == "tool_use" and block.name == "report_security_findings":
                for item in block.input.get("findings", []):
                    try:
                        findings.append(Finding(
                            title=item["title"],
                            severity=Severity(item.get("severity", "MEDIUM")),
                            file_path=item.get("file_path", "unknown"),
                            line_number=item.get("line_number"),
                            vulnerable_code=item.get("vulnerable_code", ""),
                            description=item.get("description", ""),
                            attack_vector=item.get("attack_vector", ""),
                            fix=item.get("fix", ""),
                            owasp_category=item.get("owasp_category", ""),
                            cwe_id=item.get("cwe_id", ""),
                            agent_name=self.name,
                        ))
                    except (KeyError, ValueError) as e:
                        print(f"  [{self.name}] Skipping malformed finding: {e}")
                break
        return findings
