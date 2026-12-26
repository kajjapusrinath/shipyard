"""Safe Action Executor — the ONLY component permitted to write to GitHub."""

from shipyard.actions.executor import ActionExecutor

__all__ = ["ActionExecutor"]
