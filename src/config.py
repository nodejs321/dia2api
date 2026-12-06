"""Runtime settings."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# Dia /claude/messages 服务端只认这些工具名，未知名字会整单 400
# "Request contains an unrecognized tool"。
DIA_ALLOWED_TOOLS = (
    "AskUserQuestion", "Bash", "Edit", "Glob", "Grep", "PowerShell",
    "Read", "Skill", "ToolSearch", "Write",
    "DeferredToolPlaceholder",
    "mcp__dia-tools__fetch_web_content",
    "mcp__dia-tools__lookup_person",
    "mcp__dia-tools__open_tabs",
    "mcp__dia-tools__read_chat",
    "mcp__dia-tools__read_tabs",
    "mcp__dia-tools__search_chats",
    "mcp__dia-tools__search_dia_product_knowledge",
    "mcp__dia-tools__search_history",
    "mcp__dia-tools__search_web",
    "mcp__dia-tools__upload_artifact",
)


@dataclass
class Settings:
    host: str = "127.0.0.1"
    port: int = 28190
    model: str = "claude-opus-5-5"
    state_dir: Path = field(default_factory=lambda: Path(".state"))
    request_timeout: float = 180.0
    api_base: str = "https://ai-service.diabrowser.engineering/claude/messages"
    auth_base: str = "https://account.diabrowser.engineering"
    client_version: str = "Dia Windows 1.9.0 (292)"
    environment: str = "Release"
    device_identity: bool = True
    # 代理模式: system=跟随系统, fixed=固定地址, none=直连
    proxy_mode: str = "system"
    proxy_url: str = ""
    # 失败处理：自动换号 + 限流退避（可在网页运行时调整）
    backoff_base: float = 1.0
    backoff_max: float = 8.0
    max_retries: int = 2
    # 粘性会话绑定有效期（秒），超时自动解绑，让会话重新挑可用账号
    sticky_ttl: float = 3600.0
    # 转发前把 tools 收敛到 Dia 白名单，避免上游 400 unrecognized tool
    filter_tools: bool = True
    allowed_tools: tuple[str, ...] = DIA_ALLOWED_TOOLS
    # 白名单外的工具改走提示词桥接（<client_tools> / <client_tool_call>）
    tool_bridge: bool = True

    def public(self) -> dict[str, Any]:
        """网页可见的设置项。"""
        from .proxycfg import resolve_proxy, system_proxy
        return {
            "model": self.model,
            "backoff_base": self.backoff_base,
            "backoff_max": self.backoff_max,
            "max_retries": self.max_retries,
            "sticky_ttl": self.sticky_ttl,
            "tool_bridge": self.tool_bridge,
            "proxy_mode": str(self.proxy_mode or "system").lower(),
            "proxy_url": self.proxy_url,
            "system_proxy": system_proxy(),
            "effective_proxy": resolve_proxy(self),
        }

    def proxy_resolver(self):
        from .proxycfg import resolve_proxy
        return lambda: resolve_proxy(self)

    # -- persistence -------------------------------------------------------
    def save(self) -> None:
        """Persist web-editable settings into config.json."""
        from . import state
        keys = ("proxy_mode", "proxy_url", "backoff_base",
                "backoff_max", "max_retries", "sticky_ttl", "tool_bridge")
        state.update_config(
            self.state_dir,
            lambda config: config.__setitem__(
                "settings", {key: getattr(self, key) for key in keys}),
        )

    def load(self) -> None:
        """Load persisted settings at startup (file wins over defaults)."""
        from . import state
        saved = state.load_config(self.state_dir).get("settings")
        if not isinstance(saved, dict):
            return
        for key in ("proxy_mode", "proxy_url"):
            if key in saved:
                setattr(self, key, str(saved[key]))
        for key in ("tool_bridge",):
            if key in saved:
                setattr(self, key, bool(saved[key]))
        for key in ("backoff_base", "backoff_max"):
            if key in saved:
                try:
                    setattr(self, key, float(saved[key]))
                except (TypeError, ValueError):
                    pass
        if "max_retries" in saved:
            try:
                self.max_retries = int(saved["max_retries"])
            except (TypeError, ValueError):
                pass
        if "sticky_ttl" in saved:
            try:
                self.sticky_ttl = float(saved["sticky_ttl"])
            except (TypeError, ValueError):
                pass
