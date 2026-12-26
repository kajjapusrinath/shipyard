"""GitHub App authentication, webhook verification, and read/write API clients."""

from shipyard.github.auth import GitHubAuth
from shipyard.github.read_client import GitHubReadClient
from shipyard.github.webhook import verify_signature

# Note: GitHubWriteClient is intentionally NOT re-exported here so only
# `shipyard.actions.executor` imports it directly.
__all__ = ["GitHubAuth", "GitHubReadClient", "verify_signature"]
