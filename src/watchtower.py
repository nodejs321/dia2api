"""Watchtower 请求体加解密（ChaCha20-Poly1305）。

wire = nonce(12) || ChaCha20Poly1305(plaintext, sessionKey, nonce, AAD)
sessionKey = SHA256(P-256 ECDH shared secret)，见 client.DiaClient.establish_key。
AAD、context 头格式见 build_aad / parse_context_header。
不保存任何真实凭据；key/context 均为运行时输入。
"""
from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass
from typing import Any, Iterable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import state

LABEL = b"ai-watchtower/e2e/v1"
NONCE_LEN = 12
CONTEXT_LEN = 16


class WatchtowerError(RuntimeError):
    pass


@dataclass
class EncryptionContext:
    """Everything needed to seal one request body."""
    session_key: bytes                 # 32 bytes
    context: bytes | None = None       # 16 bytes; generated if omitted

    def __post_init__(self) -> None:
        if len(self.session_key) != 32:
            raise WatchtowerError("session key must be 32 bytes")
        if self.context is None:
            self.context = os.urandom(CONTEXT_LEN)
        elif len(self.context) != CONTEXT_LEN:
            raise WatchtowerError("encryption context must be 16 bytes")

    @property
    def context_header(self) -> str:
        # Dia uses base64url WITHOUT padding after the "v1:" prefix.
        return "v1:" + base64.urlsafe_b64encode(self.context).decode("ascii").rstrip("=")


def parse_context_header(header: str) -> bytes:
    if not header.startswith("v1:"):
        raise WatchtowerError("unsupported encryption context version")
    raw = header[3:]
    return base64.urlsafe_b64decode(raw + "=" * ((4 - len(raw) % 4) % 4))


def build_aad(context: bytes, method: str = "POST", path: str = "/aiproxy") -> bytes:
    """Build the exact AAD observed in ``frida_read_r9.json``."""
    if len(context) != CONTEXT_LEN:
        raise WatchtowerError("encryption context must be 16 bytes")
    method_b = method.encode("utf-8")
    path_b = path.encode("utf-8")
    return (
        LABEL
        + b"\x00\x00"
        + context
        + struct.pack(">Q", len(method_b)) + method_b
        + struct.pack(">Q", len(path_b)) + path_b
        + b"\x00" * 16
        + struct.pack(">Q", 4) + b"body"
    )


def seal_body(plaintext: bytes, ctx: EncryptionContext, *, path: str = "/aiproxy") -> bytes:
    """Return the on-the-wire body: nonce || sealed ciphertext+tag."""
    aad = build_aad(ctx.context, "POST", path)
    nonce = os.urandom(NONCE_LEN)
    sealed = ChaCha20Poly1305(ctx.session_key).encrypt(nonce, plaintext, aad)
    return nonce + sealed


def open_body(wire_body: bytes, session_key: bytes, context: bytes, *, path: str = "/aiproxy") -> bytes:
    """Decrypt an on-the-wire body. Used for verification and response handling."""
    if len(wire_body) < NONCE_LEN + 16:
        raise WatchtowerError("ciphertext too short")
    nonce, sealed = wire_body[:NONCE_LEN], wire_body[NONCE_LEN:]
    aad = build_aad(context, "POST", path)
    try:
        return ChaCha20Poly1305(session_key).decrypt(nonce, sealed, aad)
    except InvalidTag as exc:
        raise WatchtowerError(
            "Watchtower decrypt failed (wrong key/context/nonce/AAD)"
        ) from exc


@dataclass
class WatchtowerSession:
    """A key-establishment result, ready to seal request bodies."""

    session_key: bytes
    encrypted_shared_secret: str
    scope: str = ""
    generation_timestamp: Any = None

    def context(self, seed: bytes | None = None) -> EncryptionContext:
        return EncryptionContext(session_key=self.session_key, context=seed or os.urandom(CONTEXT_LEN))

    @classmethod
    def from_response(cls, data: dict) -> "WatchtowerSession":
        return cls(
            session_key=base64.b64decode(data["sessionKey"]),
            encrypted_shared_secret=str(data.get("encryptedSharedSecret") or ""),
            scope=str(data.get("scope") or ""),
            generation_timestamp=data.get("generationTimestamp"),
        )


def build_response_aad(
    context: bytes,
    *,
    path: str = "/aiproxy",
    seq: int = 1,
    status: str = "200",
    event: str = "sse:status",
) -> bytes:
    """Build the exact AAD used for an encrypted SSE response event."""
    if len(context) != CONTEXT_LEN:
        raise WatchtowerError("encryption context must be 16 bytes")
    path_b = path.encode("utf-8")
    status_b = status.encode("utf-8")
    event_b = event.encode("utf-8")
    return (
        LABEL
        + b"\x00\x01"
        + context
        + struct.pack(">Q", 4) + b"POST"
        + struct.pack(">Q", len(path_b)) + path_b
        + struct.pack(">Q", int(seq))
        + struct.pack(">Q", len(status_b)) + status_b
        + struct.pack(">Q", len(event_b)) + event_b
    )


def open_response_event(
    data_b64: str | bytes,
    session_key: bytes,
    context: bytes,
    *,
    path: str = "/aiproxy",
    seq: int = 1,
    status: str = "200",
    event: str = "sse:status",
) -> bytes:
    """Decrypt one base64 SSE ``data:`` value into its plaintext JSON bytes.

    The wire value is base64url/base64 of ``nonce(12) || ciphertext+tag``;
    the nonce is the first 12 bytes after decoding (same SealedBox layout as
    the request body).
    """
    if isinstance(data_b64, str):
        raw = base64.b64decode(data_b64 + "=" * ((4 - len(data_b64) % 4) % 4))
    else:
        raw = bytes(data_b64)
    if len(raw) < NONCE_LEN + 16:
        raise WatchtowerError("SSE ciphertext too short")
    aad = build_response_aad(context, path=path, seq=seq, status=status, event=event)
    nonce, sealed = raw[:NONCE_LEN], raw[NONCE_LEN:]
    try:
        return ChaCha20Poly1305(session_key).decrypt(nonce, sealed, aad)
    except InvalidTag as exc:
        raise WatchtowerError(
            "Watchtower response decrypt failed (wrong key/context/AAD/seq/event)"
        ) from exc


def decrypt_sse_lines(
    lines: Iterable[Any],
    session_key: bytes,
    context: bytes,
    *,
    path: str = "/aiproxy",
    status: str = "200",
) -> Iterator[tuple[str, bytes]]:
    """Decrypt an encrypted Dia SSE stream into (event_name, plaintext_json) pairs.

    Dia emits ``event:<name>`` / ``data:<base64>`` pairs. The response AAD for
    each event uses an incrementing 0-based sequence, ``sse:<name>`` as the
    event name, and the same context/path/status throughout. Yields the plain
    JSON bytes for each event (already decrypted), so callers can parse them
    as normal Anthropic/OpenAI SSE payloads.
    """
    seq = 0
    event_name = ""
    for raw in lines:
        if isinstance(raw, bytes):
            line = raw.decode("utf-8", "replace")
        else:
            line = str(raw)
        line = line.strip()
        if line.startswith("event:"):
            event_name = line[6:].strip()
            continue
        if not line.startswith("data:"):
            continue
        data_text = line[5:].strip()
        if not data_text or data_text == "[DONE]":
            continue
        try:
            plain = open_response_event(
                data_text, session_key, context,
                path=path, seq=seq, status=status, event="sse:" + event_name,
            )
        except WatchtowerError:
            seq += 1
            continue
        seq += 1
        yield event_name, plain


# --- Session credential persistence ------------------------------------------
# The ECDH key is obtained with an account's token, so cache it per account in
# accounts.json. Device-level keys live in config.json.

def load_session(state_dir, account_id: str = "") -> WatchtowerSession | None:
    """Load a cached Watchtower session for ``account_id``."""
    data = state.load_accounts(state_dir).get("watchtower")
    if not isinstance(data, dict) or not data:
        return None
    entry = data.get(account_id)
    if not isinstance(entry, dict) or not entry:
        return None
    try:
        return WatchtowerSession.from_response(entry)
    except Exception:
        return None


def save_session(state_dir, session: WatchtowerSession, account_id: str = "") -> None:
    """Cache a Watchtower session. Never stores raw tokens/ciphertext."""
    data = {
        "sessionKey": base64.b64encode(session.session_key).decode("ascii"),
        "encryptedSharedSecret": session.encrypted_shared_secret,
        "scope": session.scope,
    }
    if session.generation_timestamp is not None:
        data["generationTimestamp"] = session.generation_timestamp

    def mutate(accounts: dict[str, Any]):
        cache = accounts.get("watchtower")
        if not isinstance(cache, dict):
            cache = {}
        cache[account_id] = data
        accounts["watchtower"] = cache

    state.update_accounts(state_dir, mutate)
