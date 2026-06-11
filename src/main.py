import os
import sys

from github_client import GitHubClient
from models import Severity
from multi_agent_analyzer import MultiAgentAnalyzer


def main():
    token = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("REPO_NAME")
    pr_number = os.environ.get("PR_NUMBER")
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY")

    if not all([token, repo, pr_number]):
        print("Error: GITHUB_TOKEN, REPO_NAME, and PR_NUMBER must be set.")
        sys.exit(1)

    if not anthropic_key:
        print("Error: ANTHROPIC_API_KEY must be set.")
        sys.exit(1)

    pr_number = int(pr_number)
    print(f"\n{'='*60}")
    print(f"CodeGuardian — 12-Agent Security Review for PR #{pr_number}")
    print(f"Repository: {repo}")
    print(f"{'='*60}")

    github = GitHubClient(token, repo)
    analyzer = MultiAgentAnalyzer(api_key=anthropic_key)

    print("\nFetching PR files...")
    files = github.get_pr_files(pr_number)
    print(f"Found {len(files)} changed file(s)")

    if not files:
        print("No files to analyze. Exiting.")
        return

    report = analyzer.analyze(files)

    print(f"\n{'='*60}")
    print(f"Analysis complete: {report.total_findings} finding(s) across {report.analyzed_files} file(s)")
    print(f"{'='*60}\n")

    comment_body = report.to_markdown()
    github.post_comment(pr_number, comment_body)

    sha = github.get_pr_head_sha(pr_number)
    critical = report.count_by_severity(Severity.CRITICAL)
    high = report.count_by_severity(Severity.HIGH)

    if critical > 0:
        github.set_commit_status(sha, "failure", f"CodeGuardian: {critical} critical issue(s) found")
    elif high > 0:
        github.set_commit_status(sha, "failure", f"CodeGuardian: {high} high severity issue(s) found")
    elif report.has_findings:
        github.set_commit_status(sha, "success", f"CodeGuardian: {report.total_findings} low/medium issue(s)")
    else:
        github.set_commit_status(sha, "success", "CodeGuardian: No security issues found")

    if critical > 0 or high > 0:
        print(f"Failing workflow: {critical} critical + {high} high severity issue(s) found.")
        sys.exit(1)


if __name__ == "__main__":
    main()
