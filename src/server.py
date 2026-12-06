"""Start the local Dia service."""
from __future__ import annotations

import argparse

import uvicorn

from . import __version__
from .app import create_app
from .config import Settings


def main() -> int:
    p = argparse.ArgumentParser(description="Dia2API 本地服务")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    p.add_argument("--port", type=int, default=28190, help="监听端口（默认 28190）")
    args = p.parse_args()

    settings = Settings(host=args.host, port=args.port)
    settings.state_dir.mkdir(parents=True, exist_ok=True)
    settings.load()
    app = create_app(settings)
    url = f"http://{settings.host}:{settings.port}/"
    print(f"Dia2API account page: {url}  proxy={settings.proxy_resolver()() or 'direct'}")
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")
    return 0
