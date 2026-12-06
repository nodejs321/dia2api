"""Filesystem-backed web UI asset."""
from pathlib import Path

MANAGER_HTML_PATH = Path(__file__).with_name("static") / "index.html"
