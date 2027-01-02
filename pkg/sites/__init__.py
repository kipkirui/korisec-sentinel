"""Protected-site registry for the Cloud / self-host watcher."""

from .store import SiteStore, get_site_store

__all__ = ["SiteStore", "get_site_store"]
