from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass
class Finding:
    title: str
    severity: Severity
    file_path: str
    line_number: Optional[int]
    vulnerable_code: str
    description: str
    attack_vector: str
    fix: str
    owasp_category: str
    cwe_id: str
    agent_name: str = ""


@dataclass
class SecurityReport:
    findings: list[Finding] = field(default_factory=list)
    analyzed_files: int = 0
    skipped_files: int = 0

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def count_by_severity(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def overall_risk(self) -> str:
        if self.count_by_severity(Severity.CRITICAL) > 0:
            return "🔴 CRITICAL"
        if self.count_by_severity(Severity.HIGH) > 0:
            return "🟠 HIGH"
        if self.count_by_severity(Severity.MEDIUM) > 0:
            return "🟡 MEDIUM"
        if self.count_by_severity(Severity.LOW) > 0:
            return "🔵 LOW"
        return "🟢 CLEAN"

    def to_markdown(self) -> str:
        if not self.has_findings:
            return self._clean_report()
        return self._findings_report()

    def _clean_report(self) -> str:
        return (
            "## 🛡️ CodeGuardian Security Report\n\n"
            "**Overall Risk: 🟢 CLEAN**\n\n"
            f"Analyzed **{self.analyzed_files}** file(s) — no security issues detected.\n\n"
            "> _Powered by CodeGuardian — 12-Agent Security Review using Claude claude-opus-4-8_"
        )

    def _findings_report(self) -> str:
        sorted_findings = sorted(self.findings, key=lambda f: SEVERITY_ORDER[f.severity])

        critical = self.count_by_severity(Severity.CRITICAL)
        high = self.count_by_severity(Severity.HIGH)
        medium = self.count_by_severity(Severity.MEDIUM)
        low = self.count_by_severity(Severity.LOW)

        summary_parts = []
        if critical:
            summary_parts.append(f"🔴 {critical} Critical")
        if high:
            summary_parts.append(f"🟠 {high} High")
        if medium:
            summary_parts.append(f"🟡 {medium} Medium")
        if low:
            summary_parts.append(f"🔵 {low} Low")

        lines = [
            "## 🛡️ CodeGuardian Security Report\n",
            f"**Overall Risk: {self.overall_risk()}** | {' · '.join(summary_parts)}\n",
            f"Analyzed **{self.analyzed_files}** file(s), found **{self.total_findings}** issue(s).\n",
            "---\n",
        ]

        for finding in sorted_findings:
            emoji = SEVERITY_EMOJI[finding.severity]
            lines.append(f"### {emoji} {finding.severity.value}: {finding.title}")
            agent_tag = f" · _{finding.agent_name}_" if finding.agent_name else ""
            lines.append(f"**File:** `{finding.file_path}`" + (f":{finding.line_number}" if finding.line_number else "") + agent_tag)
            lines.append(f"**OWASP:** {finding.owasp_category} | **CWE:** {finding.cwe_id}\n")
            lines.append(f"**Description:** {finding.description}\n")
            lines.append("**Vulnerable Code:**")
            lines.append(f"```\n{finding.vulnerable_code}\n```\n")
            lines.append(f"**Attack Vector:** {finding.attack_vector}\n")
            lines.append("**Recommended Fix:**")
            lines.append(f"```\n{finding.fix}\n```\n")
            lines.append("---\n")

        lines.append("> _Powered by CodeGuardian — 12-Agent Security Review using Claude claude-opus-4-8_")
        return "\n".join(lines)
