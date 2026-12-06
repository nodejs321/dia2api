"""Proxy selection: follow system, fixed URL, or direct.

Values are stored in config.json (see state.py). The system proxy comes from
the per-user Windows Internet Settings registry key.
"""
from __future__ import annotations

from typing import Any


def _with_scheme(value: str) -> str:
    value = value.strip()
    if value and "://" not in value:
        return "http://" + value
    return value


def system_proxy() -> str:
    """Return the system proxy URL, or "" when there is none."""
    try:
        import winreg  # type: ignore

        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        )
        try:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
        finally:
            winreg.CloseKey(key)
        if enabled and server:
            # ProxyServer can be "http=host:port;https=host:port"
            for part in str(server).split(";"):
                if "=" in part:
                    scheme, host = part.split("=", 1)
                    if scheme.strip().lower() == "https":
                        return _with_scheme(host)
                elif part.strip():
                    return _with_scheme(part)
    except Exception:
        pass
    return ""


def resolve_proxy(settings: Any) -> str:
    """Effective proxy URL from settings.proxy_mode / proxy_url."""
    mode = str(getattr(settings, "proxy_mode", "system") or "system").lower()
    if mode == "none":
        return ""
    if mode == "fixed":
        return _with_scheme(str(getattr(settings, "proxy_url", "") or ""))
    return system_proxy()
