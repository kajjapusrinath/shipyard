"""Create or update GitHub labels defined in a `.shipyard/labels.yml` file.

Usage:
    GITHUB_TOKEN=<your-pat> python scripts/sync_labels.py --repo owner/name --labels ../target-repo/.shipyard/labels.yml
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import httpx
import yaml


def sync_labels(repo: str, labels_path: Path, token: str) -> None:
    entries = yaml.safe_load(labels_path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError("labels.yml must be a YAML list.")

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    base = f"https://api.github.com/repos/{repo}/labels"
    with httpx.Client(timeout=20.0) as client:
        for entry in entries:
            payload = {
                "name": entry["name"],
                "color": entry.get("color", "ededed").lstrip("#"),
                "description": entry.get("description", ""),
            }
            resp = client.post(base, json=payload, headers=headers)
            if resp.status_code == 201:
                print(f"CREATED  {payload['name']}")
            elif resp.status_code == 422:
                patch = client.patch(f"{base}/{payload['name']}", json=payload, headers=headers)
                patch.raise_for_status()
                print(f"UPDATED  {payload['name']}")
            else:
                resp.raise_for_status()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--labels", type=Path, required=True, help="Path to labels.yml")
    args = parser.parse_args()

    token = os.getenv("GITHUB_TOKEN", "")
    if not token:
        raise SystemExit("Set GITHUB_TOKEN environment variable first.")
    sync_labels(args.repo, args.labels, token)


if __name__ == "__main__":
    main()
