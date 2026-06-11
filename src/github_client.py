import os
import requests


class GitHubClient:
    BASE_URL = "https://api.github.com"

    def __init__(self, token: str, repo: str):
        self.repo = repo
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })

    def get_pr_files(self, pr_number: int) -> list[dict]:
        url = f"{self.BASE_URL}/repos/{self.repo}/pulls/{pr_number}/files"
        files = []
        page = 1

        while True:
            response = self.session.get(url, params={"per_page": 100, "page": page})
            response.raise_for_status()
            batch = response.json()
            if not batch:
                break
            files.extend(batch)
            page += 1

        return files

    def post_comment(self, pr_number: int, body: str) -> None:
        # Delete previous CodeGuardian comment if exists to avoid spam
        self._delete_previous_report(pr_number)

        url = f"{self.BASE_URL}/repos/{self.repo}/issues/{pr_number}/comments"
        response = self.session.post(url, json={"body": body})
        response.raise_for_status()
        print(f"Comment posted: {response.json()['html_url']}")

    def post_inline_comment(self, pr_number: int, commit_sha: str, path: str, line: int, body: str) -> None:
        url = f"{self.BASE_URL}/repos/{self.repo}/pulls/{pr_number}/comments"
        payload = {
            "body": body,
            "commit_id": commit_sha,
            "path": path,
            "line": line,
            "side": "RIGHT",
        }
        response = self.session.post(url, json=payload)
        if response.status_code not in (200, 201):
            print(f"  Warning: Could not post inline comment on {path}:{line} — {response.text}")

    def get_pr_head_sha(self, pr_number: int) -> str:
        url = f"{self.BASE_URL}/repos/{self.repo}/pulls/{pr_number}"
        response = self.session.get(url)
        response.raise_for_status()
        return response.json()["head"]["sha"]

    def set_commit_status(self, sha: str, state: str, description: str) -> None:
        url = f"{self.BASE_URL}/repos/{self.repo}/statuses/{sha}"
        payload = {
            "state": state,
            "description": description[:140],
            "context": "CodeGuardian / security-review",
        }
        self.session.post(url, json=payload)

    def _delete_previous_report(self, pr_number: int) -> None:
        url = f"{self.BASE_URL}/repos/{self.repo}/issues/{pr_number}/comments"
        response = self.session.get(url, params={"per_page": 100})
        if response.status_code != 200:
            return
        for comment in response.json():
            if "🛡️ CodeGuardian Security Report" in comment.get("body", ""):
                del_url = f"{self.BASE_URL}/repos/{self.repo}/issues/comments/{comment['id']}"
                self.session.delete(del_url)
                print("Deleted previous CodeGuardian report")
                break
