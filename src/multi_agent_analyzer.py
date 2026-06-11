import asyncio
import time
from typing import Optional

import anthropic

from agents import (
    AccessControlAuditAgent,
    AccessibilitySecureUXAgent,
    APISecurityContractAgent,
    ComplianceMappingAgent,
    DataPrivacyImpactAgent,
    DependencySupplyChainAgent,
    EncryptionKeyMgmtAgent,
    InfrastructureCloudAgent,
    LoggingAuditTrailAgent,
    SecureCodeReviewAgent,
    SecretsHygieneAgent,
    ThirdPartyIntegrationAgent,
)
from agents.base_agent import BaseSecurityAgent
from models import Finding, SecurityReport

# Limit concurrent Anthropic API calls to avoid rate limits
MAX_CONCURRENT = 6

SKIP_EXTENSIONS = {".md", ".txt", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".gif", ".woff", ".woff2"}


class MultiAgentAnalyzer:
    def __init__(self, api_key: Optional[str] = None):
        self.client = anthropic.AsyncAnthropic(api_key=api_key) if api_key else anthropic.AsyncAnthropic()
        self._agents: list[BaseSecurityAgent] = [
            SecureCodeReviewAgent(self.client),
            ComplianceMappingAgent(self.client),
            DataPrivacyImpactAgent(self.client),
            AccessControlAuditAgent(self.client),
            SecretsHygieneAgent(self.client),
            DependencySupplyChainAgent(self.client),
            InfrastructureCloudAgent(self.client),
            LoggingAuditTrailAgent(self.client),
            EncryptionKeyMgmtAgent(self.client),
            APISecurityContractAgent(self.client),
            AccessibilitySecureUXAgent(self.client),
            ThirdPartyIntegrationAgent(self.client),
        ]

    def analyze(self, files: list[dict]) -> SecurityReport:
        return asyncio.run(self._analyze_async(files))

    async def _analyze_async(self, files: list[dict]) -> SecurityReport:
        code_files = [f for f in files if not self._should_skip(f["filename"])]
        report = SecurityReport(skipped_files=len(files) - len(code_files))

        if not code_files:
            return report

        report.analyzed_files = len(code_files)

        semaphore = asyncio.Semaphore(MAX_CONCURRENT)
        start = time.monotonic()

        print(f"\nRunning {len(self._agents)} security agents on {len(code_files)} file(s)...")

        tasks = [
            self._run_agent(agent, code_files, semaphore)
            for agent in self._agents
        ]
        results = await asyncio.gather(*tasks, return_exceptions=False)

        for agent_findings in results:
            report.findings.extend(agent_findings)

        elapsed = time.monotonic() - start
        print(f"\nAll agents complete in {elapsed:.1f}s — {report.total_findings} finding(s) total")

        return report

    async def _run_agent(
        self,
        agent: BaseSecurityAgent,
        files: list[dict],
        semaphore: asyncio.Semaphore,
    ) -> list[Finding]:
        async with semaphore:
            t0 = time.monotonic()
            findings = await agent.analyze(files)
            elapsed = time.monotonic() - t0
            status = f"{len(findings)} finding(s)" if findings else "clean"
            print(f"  [{agent.name}] {status} ({elapsed:.1f}s)")
            return findings

    @staticmethod
    def _should_skip(filename: str) -> bool:
        ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
        return ext in SKIP_EXTENSIONS
