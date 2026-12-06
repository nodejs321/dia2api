"""从 src 目录直接启动：python main.py [--port N] [--host IP]

包入口见 ``__main__.py`` → ``server.py``；这里只是能直接跑的壳。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.server import main

if __name__ == "__main__":
    raise SystemExit(main())
