"""Dia2API — 基于 Dia 私有协议的 Anthropic 兼容 API。"""
from __future__ import annotations

import re
from pathlib import Path

_pyproject = Path(__file__).with_name("pyproject.toml")
_match = re.search(
    r'^\s*version\s*=\s*"([^"]+)"',
    _pyproject.read_text(encoding="utf-8"), re.MULTILINE,
)
__version__ = _match.group(1)
