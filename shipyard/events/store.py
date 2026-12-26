"""Record raw webhook payloads to disk for deterministic replay and evals."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from shipyard.policy.output_filter import mask_data


def _safe_filename(delivery_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", delivery_id)


class EventStore:
    """Stores raw webhook payloads in `events/recorded/<delivery_id>.json`."""

    def __init__(self, events_dir: str | Path = "events/recorded") -> None:
        self.events_dir = Path(events_dir)
        self.events_dir.mkdir(parents=True, exist_ok=True)

    def save(
        self,
        delivery_id: str,
        event_name: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> Path:
        path = self.events_dir / f"{_safe_filename(delivery_id)}.json"
        envelope = {
            "delivery_id": delivery_id,
            "event_name": event_name,
            "headers": {
                k: v
                for k, v in (headers or {}).items()
                if k.lower() in {"x-github-event", "x-github-delivery"}
            },
            "payload": mask_data(payload),
        }
        path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return path

    def load(self, path: str | Path) -> tuple[str, str, dict[str, Any]]:
        """Load either a recorded envelope or a raw sample payload JSON file."""
        file_path = Path(path)
        data = json.loads(file_path.read_text(encoding="utf-8"))
        if "payload" in data and "event_name" in data:
            return (
                str(data.get("delivery_id") or file_path.stem),
                str(data["event_name"]),
                dict(data["payload"]),
            )
        # Support raw sample_events/*.json files directly
        event_name = "workflow_run" if "workflow_run" in data else "pull_request"
        delivery_id = f"replay-{file_path.stem}"
        return (delivery_id, event_name, data)

    def list_recorded(self) -> list[Path]:
        return sorted(self.events_dir.glob("*.json"))
