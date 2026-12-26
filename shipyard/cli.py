"""Shipyard CLI: replay recorded events or run directly against a PR.

Examples:
    shipyard replay events/recorded/<delivery_id>.json --dry-run
    shipyard replay-dir events/recorded/ --dry-run
    shipyard run --pr 12 --dry-run
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from shipyard.config import Settings
from shipyard.events.store import EventStore
from shipyard.pipeline import ShipyardPipeline
from shipyard.policy.output_filter import mask_data

app = typer.Typer(name="shipyard", help="Multi-agent DevOps automation CLI")
console = Console()


def _print_result(label: str, result: dict) -> None:
    safe = mask_data(result)
    console.print(Panel(json.dumps(safe, indent=2), title=label, expand=False))


@app.command()
def replay(
    event_file: Path = typer.Argument(..., exists=True, readable=True, help="Recorded JSON event file"),
    dry_run: bool = typer.Option(True, "--dry-run/--live", help="Log intended writes instead of calling GitHub"),
    allow_repeat: bool = typer.Option(True, "--allow-repeat/--dedupe", help="Bypass delivery_id dedupe when replaying"),
) -> None:
    """Replay a single recorded webhook event through `handle_event()`."""
    settings = Settings()
    store = EventStore(settings.shipyard_events_dir)
    delivery_id, event_name, payload = store.load(event_file)
    pipeline = ShipyardPipeline(settings, dry_run=dry_run)
    result = pipeline.handle_event(event_name, delivery_id, payload, skip_dedupe=allow_repeat)
    _print_result(f"replay {event_file.name} (dry_run={dry_run})", result)


@app.command("replay-dir")
def replay_dir(
    events_dir: Path = typer.Argument(..., exists=True, file_okay=False, help="Directory of recorded JSON events"),
    dry_run: bool = typer.Option(True, "--dry-run/--live", help="Log intended writes instead of calling GitHub"),
    allow_repeat: bool = typer.Option(True, "--allow-repeat/--dedupe", help="Bypass delivery_id dedupe when replaying"),
) -> None:
    """Replay every JSON event in a directory in sorted order."""
    settings = Settings()
    store = EventStore(events_dir)
    files = store.list_recorded()
    if not files:
        console.print(f"[yellow]No JSON events found in {events_dir}[/yellow]")
        raise typer.Exit(code=0)

    pipeline = ShipyardPipeline(settings, dry_run=dry_run)
    for fp in files:
        delivery_id, event_name, payload = store.load(fp)
        result = pipeline.handle_event(event_name, delivery_id, payload, skip_dedupe=allow_repeat)
        _print_result(f"{fp.name} (dry_run={dry_run})", result)


@app.command()
def run(
    pr: int = typer.Option(..., "--pr", help="Pull request number to process"),
    repo: str = typer.Option("", "--repo", help="Target repo `owner/name` (defaults to SHIPYARD_DEFAULT_REPO)"),
    dry_run: bool = typer.Option(True, "--dry-run/--live", help="Log intended writes instead of calling GitHub"),
) -> None:
    """Fetch a PR from GitHub and run Shipyard's full supervisor pipeline on it."""
    settings = Settings()
    target_repo = repo or settings.shipyard_default_repo
    if not target_repo:
        console.print("[red]Error: specify --repo owner/name or set SHIPYARD_DEFAULT_REPO.[/red]")
        raise typer.Exit(code=1)

    pipeline = ShipyardPipeline(settings, dry_run=dry_run)
    pr_data = pipeline.read_client.get_pr(target_repo, pr)
    delivery_id = f"cli-pr-{pr}-{uuid.uuid4().hex[:8]}"
    synthetic_payload = {
        "action": "opened",
        "number": pr,
        "pull_request": pr_data,
        "repository": {
            "full_name": target_repo,
            "default_branch": settings.shipyard_default_branch,
        },
        "sender": {"login": "cli-runner", "type": "User"},
        "installation": {"id": settings.github_installation_id},
    }
    result = pipeline.handle_event("pull_request", delivery_id, synthetic_payload, skip_dedupe=True)
    _print_result(f"run {target_repo}#{pr} (dry_run={dry_run})", result)


if __name__ == "__main__":
    app()
