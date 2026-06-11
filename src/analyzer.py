import json
import os
import re
from openai import AzureOpenAI

from models import Finding, SecurityReport, Severity
from prompts import (
    DEEP_ANALYSIS_SYSTEM_PROMPT,
    DEEP_ANALYSIS_USER_PROMPT,
    TRIAGE_SYSTEM_PROMPT,
    TRIAGE_USER_PROMPT,
)

LANGUAGE_MAP = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript/React", ".jsx": "JavaScript/React",
    ".java": "Java", ".go": "Go", ".rb": "Ruby", ".php": "PHP",
    ".cs": "C#", ".cpp": "C++", ".c": "C", ".rs": "Rust",
    ".sh": "Shell", ".yaml": "YAML", ".yml": "YAML",
    ".json": "JSON", ".env": "Environment", ".tf": "Terraform",
}

SKIP_EXTENSIONS = {".md", ".txt", ".png", ".jpg", ".svg", ".ico", ".lock", ".sum"}


class SecurityAnalyzer:
    def __init__(self):
        self.client = AzureOpenAI(
            azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
            api_key=os.environ["AZURE_OPENAI_KEY"],
            api_version="2024-08-01-preview",
        )
        self.deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", "gpt-4o")

    def analyze(self, files: list[dict]) -> SecurityReport:
        report = SecurityReport()

        # Filter out non-code files
        code_files = [f for f in files if not self._should_skip(f["filename"])]
        report.skipped_files = len(files) - len(code_files)

        if not code_files:
            return report

        print(f"Step 1: Triaging {len(code_files)} files...")
        risk_map = self._triage(code_files)

        high_risk = risk_map.get("high_risk", [])
        medium_risk = risk_map.get("medium_risk", [])
        print(f"  → {len(high_risk)} high-risk, {len(medium_risk)} medium-risk files identified")
        print(f"  → Reasoning: {risk_map.get('reasoning', 'N/A')}")

        files_to_analyze = high_risk + medium_risk
        report.analyzed_files = len(files_to_analyze)

        # Step 2: Deep analysis on risky files
        for file_path in files_to_analyze:
            file_data = next((f for f in code_files if f["filename"] == file_path), None)
            if not file_data:
                continue

            print(f"Step 2: Deep analysis → {file_path}")
            findings = self._deep_analyze(file_data)
            report.findings.extend(findings)
            print(f"  → {len(findings)} finding(s)")

        return report

    def _triage(self, files: list[dict]) -> dict:
        files_summary = "\n".join(
            f"- {f['filename']} (+{f.get('additions', 0)}/-{f.get('deletions', 0)} lines)"
            for f in files
        )

        response = self.client.chat.completions.create(
            model=self.deployment,
            messages=[
                {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
                {"role": "user", "content": TRIAGE_USER_PROMPT.format(files_summary=files_summary)},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )

        return json.loads(response.choices[0].message.content)

    def _deep_analyze(self, file_data: dict) -> list[Finding]:
        file_path = file_data["filename"]
        patch = file_data.get("patch", "")

        if not patch:
            return []

        ext = "." + file_path.rsplit(".", 1)[-1] if "." in file_path else ""
        language = LANGUAGE_MAP.get(ext, "Unknown")

        response = self.client.chat.completions.create(
            model=self.deployment,
            messages=[
                {"role": "system", "content": DEEP_ANALYSIS_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": DEEP_ANALYSIS_USER_PROMPT.format(
                        file_path=file_path,
                        language=language,
                        diff=patch[:8000],  # truncate very large diffs
                    ),
                },
            ],
            temperature=0.1,
        )

        raw = response.choices[0].message.content.strip()

        # Extract JSON array even if wrapped in markdown code blocks
        match = re.search(r"\[.*\]", raw, re.DOTALL)
        if not match:
            return []

        try:
            items = json.loads(match.group())
        except json.JSONDecodeError:
            print(f"  Warning: Could not parse response for {file_path}")
            return []

        findings = []
        for item in items:
            try:
                findings.append(
                    Finding(
                        title=item["title"],
                        severity=Severity(item.get("severity", "MEDIUM")),
                        file_path=file_path,
                        line_number=item.get("line_number"),
                        vulnerable_code=item.get("vulnerable_code", ""),
                        description=item.get("description", ""),
                        attack_vector=item.get("attack_vector", ""),
                        fix=item.get("fix", ""),
                        owasp_category=item.get("owasp_category", "Unknown"),
                        cwe_id=item.get("cwe_id", "Unknown"),
                    )
                )
            except (KeyError, ValueError) as e:
                print(f"  Warning: Skipping malformed finding: {e}")

        return findings

    def _should_skip(self, filename: str) -> bool:
        ext = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
        return ext.lower() in SKIP_EXTENSIONS
