"""FastAPI application: HMAC-verified webhooks + dashboard REST API."""

from shipyard.api.app import app, create_app

__all__ = ["app", "create_app"]
