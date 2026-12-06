"""Two local state files.

    <state_dir>/config.json    settings + device keys
    <state_dir>/accounts.json  accounts, tokens, per-account session keys

Every write is a read-modify-write under one lock so the two owners cannot
overwrite each other. Only these two files are read and written.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Callable

CONFIG_NAME = "config.json"
ACCOUNTS_NAME = "accounts.json"
_lock = threading.RLock()


def config_path(state_dir) -> Path:
    return Path(state_dir) / CONFIG_NAME


def accounts_path(state_dir) -> Path:
    return Path(state_dir) / ACCOUNTS_NAME


def _read(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def load_config(state_dir) -> dict[str, Any]:
    with _lock:
        return _read(config_path(state_dir)) or {}


def load_accounts(state_dir) -> dict[str, Any]:
    with _lock:
        return _read(accounts_path(state_dir)) or {}


def update_config(state_dir, mutate: Callable[[dict[str, Any]], Any]) -> Any:
    with _lock:
        config = _read(config_path(state_dir)) or {}
        result = mutate(config)
        _write(config_path(state_dir), config)
        return result


def update_accounts(state_dir, mutate: Callable[[dict[str, Any]], Any]) -> Any:
    with _lock:
        accounts = _read(accounts_path(state_dir)) or {}
        result = mutate(accounts)
        _write(accounts_path(state_dir), accounts)
        return result
