"""
Tests for CodeGuardian — run locally without Azure credentials.
Uses mocked OpenAI responses.
"""
import json
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, "../src")

from models import Finding, SecurityReport, Severity


class TestSecurityReport(unittest.TestCase):
    def test_clean_report_markdown(self):
        report = SecurityReport(analyzed_files=5)
        md = report.to_markdown()
        self.assertIn("CLEAN", md)
        self.assertIn("5", md)

    def test_report_with_critical_finding(self):
        finding = Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            file_path="src/db.py",
            line_number=42,
            vulnerable_code='query = f"SELECT * FROM users WHERE id = {user_id}"',
            description="User input concatenated directly into SQL query",
            attack_vector="Pass `1 OR 1=1` to dump all users",
            fix='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
            owasp_category="A03:2021 - Injection",
            cwe_id="CWE-89",
        )
        report = SecurityReport(findings=[finding], analyzed_files=1)
        self.assertEqual(report.overall_risk(), "🔴 CRITICAL")
        self.assertEqual(report.count_by_severity(Severity.CRITICAL), 1)

        md = report.to_markdown()
        self.assertIn("SQL Injection", md)
        self.assertIn("CWE-89", md)
        self.assertIn("A03:2021", md)

    def test_severity_ordering(self):
        findings = [
            Finding("Low issue", Severity.LOW, "a.py", 1, "", "", "", "", "", ""),
            Finding("Critical issue", Severity.CRITICAL, "b.py", 2, "", "", "", "", "", ""),
            Finding("High issue", Severity.HIGH, "c.py", 3, "", "", "", "", "", ""),
        ]
        report = SecurityReport(findings=findings, analyzed_files=3)
        md = report.to_markdown()
        # Critical should appear before High in the report
        self.assertLess(md.index("Critical issue"), md.index("High issue"))
        self.assertLess(md.index("High issue"), md.index("Low issue"))


class TestAnalyzerTriage(unittest.TestCase):
    @patch("analyzer.AzureOpenAI")
    def test_triage_skips_non_code_files(self, mock_openai):
        import os
        os.environ.setdefault("AZURE_OPENAI_ENDPOINT", "https://mock.openai.azure.com")
        os.environ.setdefault("AZURE_OPENAI_KEY", "mock-key")

        from analyzer import SecurityAnalyzer
        az = SecurityAnalyzer.__new__(SecurityAnalyzer)
        az.client = MagicMock()
        az.deployment = "gpt-4o"

        files = [
            {"filename": "README.md", "additions": 5, "deletions": 0, "patch": "# hello"},
            {"filename": "image.png", "additions": 0, "deletions": 0},
            {"filename": "src/app.py", "additions": 10, "deletions": 2, "patch": "user_id = request.args.get('id')"},
        ]

        # Simulate triage returning only app.py as high risk
        mock_response = MagicMock()
        mock_response.choices[0].message.content = json.dumps({
            "high_risk": ["src/app.py"],
            "medium_risk": [],
            "low_risk": [],
            "reasoning": "app.py handles user input",
        })
        az.client.chat.completions.create.return_value = mock_response

        # Simulate deep analysis returning no findings
        mock_deep = MagicMock()
        mock_deep.choices[0].message.content = "[]"

        az.client.chat.completions.create.side_effect = [mock_response, mock_deep]

        report = az.analyze(files)
        self.assertEqual(report.skipped_files, 2)  # .md and .png skipped
        self.assertEqual(report.analyzed_files, 1)


if __name__ == "__main__":
    unittest.main()
