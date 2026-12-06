"""Watchtower encrypt/decrypt tests (no network, no real credentials).

The vectors are synthetic.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.watchtower import (  # noqa: E402
    WatchtowerError,
    build_aad,
    open_body,
    parse_context_header,
    seal_body,
    EncryptionContext,
)

FAIL: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    if not cond:
        FAIL.append(name)


def test_aad_structure() -> None:
    ctx = bytes(range(16))
    aad = build_aad(ctx, "POST", "/aiproxy")
    check("aad length /aiproxy", len(aad) == 94, str(len(aad)))
    check("aad label", aad[:20] == b"ai-watchtower/e2e/v1")
    check("aad two zero bytes", aad[20:22] == b"\x00\x00")
    check("aad context", aad[22:38] == ctx)
    aad2 = build_aad(ctx, "POST", "/claude/messages")
    check("aad length /claude/messages", len(aad2) == 102, str(len(aad2)))


def test_context_header() -> None:
    ctx = bytes.fromhex("6a898d6f8d087738b9d58b50c924af99")
    ec = EncryptionContext(session_key=b"\x11" * 32, context=ctx)
    hdr = ec.context_header
    check("context header prefix", hdr.startswith("v1:"))
    check("context header roundtrip", parse_context_header(hdr) == ctx, hdr)


def test_roundtrip() -> None:
    key = bytes(range(32))
    ctx = bytes(range(16, 32))
    plain = b'{"hello":"world"}'
    wire = seal_body(plain, EncryptionContext(session_key=key, context=ctx), path="/aiproxy")
    check("wire has nonce prefix", len(wire) == len(plain) + 12 + 16, str(len(wire)))
    out = open_body(wire, key, ctx, path="/aiproxy")
    check("decrypt roundtrip", out == plain, out[:40])
    bad = bytearray(wire)
    bad[-1] ^= 1
    try:
        open_body(bytes(bad), key, ctx, path="/aiproxy")
        check("reject tampered tag", False)
    except WatchtowerError:
        check("reject tampered tag", True)


if __name__ == "__main__":
    test_aad_structure()
    test_context_header()
    test_roundtrip()
    print("FAILURES", len(FAIL))
    if FAIL:
        raise SystemExit(1)
