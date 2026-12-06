"""Direct Dia AI API client (no browser automation).

Chat: POST /claude/messages (Watchtower ChaCha20-Poly1305).
Aux:  POST /aiproxy (supertabs).
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import uuid
from urllib.parse import urlparse
from typing import Any, Iterable, Iterator

from .auth import (
    CLOUDFLARE_BLOCK_MESSAGE,
    DiaAuth,
    DiaAuthError,
    _Transport,
    is_cloudflare_block,
)
from . import toolbridge
from .config import DIA_ALLOWED_TOOLS
from .watchtower import (
    EncryptionContext,
    WatchtowerSession,
    decrypt_sse_lines,
    load_session,
    open_response_event,
    parse_context_header,
    save_session,
    seal_body,
)

log = logging.getLogger("src.client")

ANTHROPIC_VERSION = "2023-06-01"
# 官方客户端带的 beta 开关；缺了 thinking 计数、工具搜索等能力会退化
ANTHROPIC_BETA = (
    "claude-code-20250219",
    "interleaved-thinking-2025-05-14",
    "web-search-2025-03-05",
    "thinking-token-count-2026-05-13",
    "tool-search-tool-2025-10-19",
    "effort-2025-11-24",
)

# 客户端按 Anthropic 的 type 联合做校验，未知 type 会让整轮失败。
STREAM_EVENT_TYPES = frozenset({
    "message_start", "content_block_start", "content_block_delta",
    "content_block_stop", "message_delta", "message_stop", "ping", "error",
})


def _safety_detail(ev: dict) -> str:
    """``safety_check_result`` → 要报给客户端的错误文本；通过时返回空串。"""
    result = str(ev.get("result") or "").strip().lower()
    if result in ("", "allowed", "ok", "pass", "passed"):
        return ""
    detail = str(ev.get("error") or "").strip()
    if not detail:
        advisories = ev.get("advisories")
        if isinstance(advisories, list) and advisories:
            detail = "; ".join(
                str(a.get("message") if isinstance(a, dict) else a)
                for a in advisories
            )
    return detail or f"安全校验未通过 (result={result})"


def log_failover(account_id: str, exc: "DiaError") -> None:
    log.warning("account %s failed (%s); trying next account", account_id[:24], exc)


class DiaError(RuntimeError):
    def __init__(self, message: str, status: int = 0, body: Any = None,
                 retry_after: float | None = None, blocked: bool = False):
        super().__init__(message)
        self.status = status
        self.body = body
        self.retry_after = retry_after
        self.blocked = blocked


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text") or ""))
        return "\n".join(p for p in parts if p)
    return ""


def _stable_session_id(account_id: str, messages: Any) -> str:
    """按「账号 + 首条 user 消息」派生稳定的会话 id。

    官方客户端同一对话内 ``x-bcny-session-id`` 不变、``x-bcny-message-id``
    每轮新生成。我们无状态，只能从请求内容派生：同一段对话的首条消息不变，
    派生值就稳定，多轮请求共享同一个 id（利于上游缓存亲和与归因）。
    """
    seed = account_id or ""
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict) and msg.get("role") == "user":
                seed += "\x00" + _text_of(msg.get("content"))
                break
    # 只有既没账号也没首条消息时才退化成随机 id
    if not seed.strip("\x00"):
        return str(uuid.uuid4())
    digest = hashlib.sha256(seed.encode("utf-8")).digest()[:16]
    return str(uuid.UUID(bytes=digest))


def _session_from_request(body: dict, headers: Any) -> str:
    """优先用客户端自带的会话 id，没有就返回空串交给派生逻辑。"""
    if isinstance(headers, dict):
        lowered = {str(k).lower(): v for k, v in headers.items()}
        for key in ("x-session-id", "x-bcny-session-id", "x-claude-code-session-id"):
            value = lowered.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    meta = body.get("metadata")
    if isinstance(meta, dict):
        user_id = meta.get("user_id")
        if isinstance(user_id, str):
            try:
                user_id = json.loads(user_id)
            except ValueError:
                user_id = None
        if isinstance(user_id, dict):
            value = user_id.get("session_id")
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def build_chat_payload(body: dict, *, session_id: str | None = None,
                       allowed_tools: Iterable[str] | None = DIA_ALLOWED_TOOLS,
                       bridge: bool = True,
                       device_id: str = "", account_uuid: str = "") -> dict:
    """Anthropic Messages 请求转成 Dia /claude/messages 的原生负载。

    白名单内的工具走原生 ``tools``；其余工具由 :mod:`toolbridge` 塞进系统提示，
    回复再从文本里解析回 ``tool_use``。``bridge=False`` 时白名单外的工具被丢弃。

    ``device_id`` / ``account_uuid`` 取自当前登录态，填进 ``metadata.user_id``，
    与官方客户端的归因字段对齐。
    """
    payload: dict[str, Any] = {}
    for key in ("system", "messages", "model", "max_tokens",
                "temperature", "tool_choice", "stop_sequences"):
        if key in body:
            payload[key] = body[key]
    choice = body.get("tool_choice")
    if isinstance(choice, dict) and choice.get("type") == "none":
        payload.pop("tool_choice", None)
        tools = None
    else:
        tools = body.get("tools")
    native: list[Any] = []
    bridged: list[Any] = []
    if isinstance(tools, list) and tools:
        if allowed_tools is None:
            native = tools
        else:
            native, bridged = toolbridge.split_tools(tools, allowed_tools)
            if bridged:
                mcp = [t for t in bridged if toolbridge.is_mcp_tool(t.get("name"))]
                log.info("tools 分流: 原生 %d，提示词桥接 %d（其中 MCP %d）：%s",
                         len(native), len(bridged), len(mcp),
                         ", ".join(str(t.get("name")) for t in bridged[:6])
                         + ("..." if len(bridged) > 6 else ""))
    if native:
        payload["tools"] = native
    if bridged and bridge:
        payload["system"] = toolbridge.inject_system(
            payload.get("system"), toolbridge.build_bridge_prompt(bridged, choice)
        )
        bridged_names = [str(t.get("name")) for t in bridged if t.get("name")]
        if isinstance(payload.get("messages"), list):
            payload["messages"] = toolbridge.rewrite_history(
                payload["messages"], bridged_names, allowed_tools
            )
        if isinstance(choice, dict) and choice.get("name") in bridged_names:
            # Dia 不认识这个工具名，tool_choice 原样转发会 400
            payload.pop("tool_choice", None)
    if isinstance(payload.get("messages"), list):
        repaired, actions = toolbridge.repair_tool_pairs(payload["messages"])
        if actions:
            log.warning("修复 tool_use/tool_result 配对: %s", "；".join(actions))
            payload["messages"] = repaired
    payload.setdefault("model", "claude-opus-5-5")
    payload["anthropic_version"] = "vertex-2023-10-16"
    payload["feature"] = "clia"
    payload["sub_feature"] = "chat"
    payload["thinking"] = {"type": "adaptive", "display": "summarized"}
    payload["output_config"] = {"effort": "medium"}
    payload["qos"] = "user_blocking"
    payload["stream"] = bool(body.get("stream", True))
    payload["metadata"] = {
        "user_id": json.dumps({
            "device_id": device_id or "",
            "account_uuid": account_uuid or "",
            "session_id": session_id or str(uuid.uuid4()),
        })
    }
    return payload


# /aiproxy 后台任务：给回复上方的 working-context 网格生成标签。
SUPERTABS_URL = "https://ai-service.diabrowser.engineering/aiproxy"
SUPERTABS_SCHEMA = {
    "type": "json_object",
    "json_schema": {
        "type": "object",
        "description": "Header and per-cell labels for the response context grid",
        "properties": {
            "header": {
                "type": "string",
                "description": "A 5-10 word noun phrase naming the subject of the whole grid",
            },
            "labels": {
                "type": "array",
                "description": "One entry for each cell id provided",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "The cell id this label is for, copied verbatim"},
                        "label": {
                            "type": "string",
                            "description": (
                                "A 4-8 word noun phrase naming, as concretely as the material allows, "
                                "what this cell contains — specific people, titles, channels, sites, or "
                                "topics over generic categories; no action verbs"
                            ),
                        },
                    },
                    "required": ["id", "label"],
                    "additionalProperties": False,
                },
            },
        },
        "additionalProperties": False,
        "required": ["header", "labels"],
    },
}


def _supertabs_system_prompt() -> str:
    from pathlib import Path
    p = Path(__file__).with_name("supertabs_system.txt")
    return p.read_text(encoding="utf-8")


def build_supertabs_payload(
    user_question: str,
    assistant_message: str,
    cells: list[dict] | None = None,
    *,
    current_header: str = "",
    model: str = "gemini-3-flash",
) -> dict:
    """Build Dia's /aiproxy supertabs (response_context_labels) request."""
    if cells:
        cell_lines = [
            "  - id: {id}\n    details: {details}\n    result details: {result}\n    current label: {label}".format(
                id=c.get("id", ""),
                details=str(c.get("details") or ""),
                result=str(c.get("result_details") or ""),
                label=str(c.get("current_label") or ""),
            )
            for c in cells
        ]
        cells_text = "Cells:\n" + "\n".join(cell_lines)
    else:
        cells_text = "Cells: none yet — return an empty labels array."

    user_text = (
        f"User question:\n{user_question}\n\n\n\n\n"
        f"Assistant message:\n{assistant_message}\n\n\n"
        f"Current header: {current_header or '(none)'}\n\n"
        f"{cells_text}"
    )
    payload = {
        "response_format": SUPERTABS_SCHEMA,
        "feature": "supertabs",
        "temperature": 0,
        "sub_feature": "response_context_labels",
        "version": 3,
        "messages": [
            {"role": "system", "content": _supertabs_system_prompt()},
            {"role": "user", "content": user_text},
        ],
        "requestID": str(uuid.uuid4()).upper(),
        "model": model,
        "qos": "user_nonblocking",
    }
    return payload


def openai_to_message(data: dict, model: str, request: dict) -> dict:
    choice = ((data.get("choices") or [{}])[0]) if isinstance(data, dict) else {}
    message = choice.get("message") or {}
    text = message.get("content")
    if isinstance(text, list):
        text = _text_of(text)
    text = str(text or "")
    content: list[dict[str, Any]] = []
    if text:
        content.append({"type": "text", "text": text})
    for call in message.get("tool_calls") or []:
        function = call.get("function") or {}
        args = function.get("arguments") or "{}"
        try:
            parsed = json.loads(args) if isinstance(args, str) else args
        except ValueError:
            parsed = {"raw": args}
        content.append(
            {
                "type": "tool_use",
                "id": str(call.get("id") or "toolu_" + secrets.token_hex(12)),
                "name": str(function.get("name") or ""),
                "input": parsed if isinstance(parsed, dict) else {"value": parsed},
            }
        )
    if not content:
        content.append({"type": "text", "text": ""})
    usage = data.get("usage") if isinstance(data, dict) else {}
    input_tokens = int((usage or {}).get("prompt_tokens") or 0)
    output_tokens = int((usage or {}).get("completion_tokens") or 0)
    if not input_tokens:
        input_tokens = max(1, len(json.dumps(request, ensure_ascii=False)) // 4)
    if not output_tokens:
        output_tokens = max(1, len(text) // 4)
    finish = str(choice.get("finish_reason") or "")
    stop_reason = (
        "tool_use" if any(c["type"] == "tool_use" for c in content)
        else "max_tokens" if finish == "length"
        else "end_turn"
    )
    return {
        "id": "msg_" + secrets.token_hex(12),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
    }


class DiaClient:
    """Anthropic-compatible engine backed by Dia's AI proxy."""

    def __init__(self, settings, auth: DiaAuth | None = None):
        self.settings = settings
        resolver = settings.proxy_resolver()
        self.auth = auth or DiaAuth(
            state_dir=settings.state_dir,
            base_url=settings.auth_base,
            client_version=settings.client_version,
            environment=settings.environment,
            timeout=settings.request_timeout,
            device_identity=settings.device_identity,
            sticky_ttl=getattr(settings, "sticky_ttl", 0.0),
        )
        self.auth._transport.set_resolver(resolver)
        self.transport = _Transport(settings.request_timeout, resolver=resolver)
        self._wt_context: EncryptionContext | None = None
        # 账号在请求时才确定，会话密钥也到那时按选中账号加载
        self._wt: WatchtowerSession | None = None
        self.auth.load()
        if self.auth.credentials.expired and self.auth.credentials.refresh_token:
            try:
                self.auth.refresh()
            except Exception:
                pass  # 请求时会再试；代理不可用不应阻止服务启动

    def _credentials(self):
        creds = self.auth.current_credentials()
        if creds.expired:
            if not creds.refresh_token:
                raise DiaError("Dia token expired; reconnect this account", 401)
            try:
                creds = self.auth.refresh(creds.refresh_token)
            except DiaAuthError as exc:
                raise DiaError(f"token refresh failed: {exc}", exc.status or 401) from exc
        if not creds.access_token:
            raise DiaError("not signed in; open the local web page to connect Dia", 401)
        return creds

    def _headers(self, stream: bool, creds,
                 session_id: str | None = None,
                 path: str | None = None) -> dict[str, str]:
        """按端点分流请求头。

        ``/claude/messages`` 带 ``anthropic-*``、会话 id、消息 id；
        ``/aiproxy`` 是后台辅助任务，只带 ``cache-control`` 和 ``x-request-id``，
        多发 anthropic 头属于协议外字段。
        """
        chat = (path or "/claude/messages") == "/claude/messages"
        headers = {
            "Accept": "text/event-stream" if stream else "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {creds.access_token}",
            "X-Client-Version": self.settings.client_version,
            "X-Request-Environment": self.settings.environment,
        }
        if chat:
            headers["Anthropic-Version"] = ANTHROPIC_VERSION
            headers["Anthropic-Beta"] = ",".join(ANTHROPIC_BETA)
            headers["X-User-Message-ID"] = str(uuid.uuid4())
            if session_id:
                headers["X-Bcny-Session-Id"] = session_id
        else:
            headers["Cache-Control"] = "no-cache"
            headers["X-Request-Id"] = str(uuid.uuid4()).upper()
        if self.settings.device_identity:
            try:
                headers["X-Dia-Device-Id"] = self.auth.signed_device_header()
            except Exception:
                pass
        return headers

    def establish_key(self) -> WatchtowerSession:
        """密钥交换：P-256 ECDH，sessionKey = SHA256(shared secret)。

        依据 IDA sub_180AAA390（SharedSecret.withUnsafeBytes → SHA256 →
        SymmetricKey.init）与真实 /key-exchange 抓包。
        """
        import hashlib
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError as exc:
            raise DiaError("cryptography is required for Watchtower", 500) from exc
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        payload = {"clientPublicKey": base64.b64encode(public).decode("ascii")}
        creds = self._credentials()
        headers = self._headers(False, creds)
        from urllib.parse import urljoin
        key_url = urljoin(self.settings.api_base, "/key-exchange")
        status, raw, _ = self.transport.request(
            "POST", key_url, headers,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )
        if status >= 400:
            text = raw[:300].decode("utf-8", "replace")
            if is_cloudflare_block(status, text):
                raise DiaError(CLOUDFLARE_BLOCK_MESSAGE, status, blocked=True)
            raise DiaError(f"key exchange failed: HTTP {status}: {text}", status)
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except ValueError as exc:
            raise DiaError("key exchange returned non-JSON", status) from exc
        if isinstance(data, dict) and "result" in data and isinstance(data["result"], dict):
            data = data["result"]
        try:
            server_pub_raw = base64.b64decode(data["serverEphemeralPublicKey"])
            kms = str(data["encryptedSharedSecret"])
        except (KeyError, ValueError) as exc:
            raise DiaError("invalid key exchange response", status) from exc
        # server key is 64 bytes X||Y; prepend SEC1 uncompressed point marker
        if len(server_pub_raw) == 64:
            server_pub_raw = b"\x04" + server_pub_raw
        try:
            server_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), server_pub_raw
            )
            shared = private.exchange(ec.ECDH(), server_pub)
        except Exception as exc:
            raise DiaError(f"ECDH key agreement failed: {exc}", status) from exc
        session_key = hashlib.sha256(shared).digest()
        self._wt = WatchtowerSession(
            session_key=session_key,
            encrypted_shared_secret=kms,
            scope=str(data.get("scope") or ""),
            generation_timestamp=data.get("generationTimestamp"),
        )
        save_session(
            self.settings.state_dir, self._wt, self.auth.current_account_id())
        log.info("Watchtower key established via /key-exchange (P-256 ECDH)")
        return self._wt

    def _encrypt_body(self, plaintext: bytes, stream: bool, creds,
                      path: str | None = None,
                      session_id: str | None = None) -> tuple[bytes, dict[str, str]]:
        """Seal a request body and return wire bytes + override headers."""
        if self._wt is None:
            self.establish_key()
        assert self._wt is not None
        self._wt_context = self._wt.context()
        path = path or urlparse(self.settings.api_base).path or "/claude/messages"
        wire = seal_body(plaintext, self._wt_context, path=path)
        headers = self._headers(stream, creds, session_id=session_id, path=path)
        headers["Content-Type"] = "application/octet-stream"
        headers["x-bcny-encryption-context"] = self._wt_context.context_header
        headers["x-server-data-encrypted"] = self._wt.encrypted_shared_secret
        return wire, headers

    def _opt(self, name: str, default):
        return getattr(getattr(self, "settings", None), name, default)

    def _tool_allowlist(self) -> Iterable[str] | None:
        if not self._opt("filter_tools", True):
            return None
        return self._opt("allowed_tools", DIA_ALLOWED_TOOLS)

    def _bridge_enabled(self) -> bool:
        """白名单外的工具是否改走提示词桥接（关掉就退回直接丢弃）。"""
        return bool(self._opt("tool_bridge", True))



    def _backoff_delay(self, exc: "DiaError", attempt: int) -> float:
        base = max(0.0, float(self._opt("backoff_base", 1.0)))
        cap = max(0.0, float(self._opt("backoff_max", 8.0)))
        delay = exc.retry_after if exc.retry_after else base * (2 ** attempt)
        return min(delay, cap) if cap > 0 else delay

    def _endpoint_path(self, url: str | None, path: str | None) -> str:
        if path:
            return path
        if url:
            return urlparse(url).path or "/claude/messages"
        api_base = getattr(getattr(self, "settings", None), "api_base", "")
        return urlparse(api_base).path if api_base else "/claude/messages"

    def use_account(self, account_id: str) -> None:
        """切到指定账号并载入它自己的会话密钥。"""
        self.auth.switch_account(account_id)
        self._wt = load_session(self.settings.state_dir, account_id)

    def reset_session_key(self) -> None:
        """账号变更后丢弃缓存的会话密钥，下次请求按选中账号重载。"""
        self._wt = None

    def _account_order(self, session_id: str = "") -> list[str]:
        """本次请求可用的账号，按优先级排好。

        会话粘性：同一 session 固定用绑定过的账号，只有它 429 被禁用时才换。
        其余情况按保存顺序挑第一个可用账号。
        """
        ids = self.auth.account_ids()
        usable = [i for i in ids if not self.auth.account_disabled(i)]
        if not session_id:
            return usable
        bound = self.auth.session_account(session_id)
        if not bound:
            return usable
        if bound in usable:
            # 绑定的账号还能用：只走它
            return [bound]
        # 绑定的账号已不可用（429/被删），解绑后重新分配
        self.auth.unbind_session(session_id)
        return usable

    def _retry_or_failover(self, exc: "DiaError", retry: int,
                           max_retries: int, index: int, ordered: list[str],
                           account_id: str, session_id: str = "") -> str:
        """限流先退避重试，再决定换号还是抛出。

        只有 429 算限流。470 是上游直接拒绝，重试和换号都无意义，原样抛出。
        """
        if exc.status == 429:
            # 429 是账号级限流：禁用账号直到手动恢复，本次直接换号
            try:
                self.auth.mark_rate_limited(account_id)
                log.warning(
                    "限流 HTTP %s，账号 %s 已禁用（需在网页手动恢复）",
                    exc.status, account_id[:24],
                )
            except Exception:  # noqa: BLE001
                pass
            if session_id:
                # 粘性会话把 ordered 缩成了绑定账号一个；解绑后把其余可用
                # 账号补进来，否则候选耗尽无法换号，直接抛错。
                self.auth.unbind_session(session_id)
                for candidate in self._account_order(""):
                    if candidate not in ordered:
                        ordered.append(candidate)
            if index + 1 < len(ordered):
                log_failover(account_id, exc)
                return "next"
            return "raise"
        if index + 1 < len(ordered) and self._should_failover(exc):
            log_failover(account_id, exc)
            return "next"
        return "raise"

    def _chat_stream(self, payload: dict, *, url: str | None = None,
                     path: str | None = None,
                     session_id: str | None = None,
                     account_id: str | None = None) -> tuple[int, list[dict]]:
        """整包收集：非流式与辅助任务用；限流退避、失败换号。

        account_id 指定时只测这个账号：绕开粘性会话，也不写回绑定。
        """
        endpoint = self._endpoint_path(url, path)
        explicit_account = bool(account_id)
        ordered = [account_id] if account_id else self._account_order(session_id or "")
        max_retries = int(self._opt("max_retries", 2))
        last: DiaError | None = None
        for index, account_id in enumerate(ordered):
            if not account_id:
                continue
            retry = 0
            while True:
                try:
                    self.use_account(account_id)
                    status, events = self._chat_stream_once(
                        payload, url=url, path=path, session_id=session_id)
                    # 成功后把这个会话钉在这个账号上；指定账号的探测不写绑定
                    if session_id and not explicit_account:
                        self.auth.bind_session(session_id, account_id)
                    log.info(
                        "POST %s account=%s status=%s events=%d",
                        endpoint, account_id[:32], status, len(events),
                    )
                    return status, events
                except DiaError as exc:
                    last = exc
                    action = self._retry_or_failover(
                        exc, retry, max_retries, index, ordered, account_id,
                        session_id="" if explicit_account else (session_id or ""))
                    if action == "retry":
                        retry += 1
                        continue
                    if action == "next":
                        break
                    raise
        raise last or DiaError("没有可用账号", 401)

    def _chat_stream_live(self, payload: dict, *, url: str | None = None,
                          path: str | None = None,
                          session_id: str | None = None) -> Iterator[dict]:
        """逐事件转发：上游吐一条就往下传一条。

        只有在吐出第一个事件之前才允许退避/换号——已经开始流的响应不能重来。
        """
        endpoint = self._endpoint_path(url, path)
        ordered = self._account_order(session_id or "")
        max_retries = int(self._opt("max_retries", 2))
        last: DiaError | None = None
        for index, account_id in enumerate(ordered):
            if not account_id:
                continue
            retry = 0
            while True:
                try:
                    self.use_account(account_id)
                    status, stream = self._open_stream(
                        payload, url=url, path=path, session_id=session_id)
                    first = next(stream, None)
                except DiaError as exc:
                    last = exc
                    action = self._retry_or_failover(
                        exc, retry, max_retries, index, ordered, account_id,
                        session_id=session_id or "")
                    if action == "retry":
                        retry += 1
                        continue
                    if action == "next":
                        break
                    raise
                # 流已经开始，这个会话钉在这个账号上
                if session_id:
                    self.auth.bind_session(session_id, account_id)
                log.info(
                    "POST %s account=%s status=%s (stream)", endpoint,
                    account_id[:32], status,
                )
                if first is not None:
                    yield first
                yield from stream
                return
        raise last or DiaError("没有可用账号", 401)

    @staticmethod
    def _should_failover(exc: "DiaError") -> bool:
        if getattr(exc, "blocked", False):
            return False
        if exc.status == 470:
            # 上游直接拒绝：换号只会再被拒一次
            return False
        if exc.status in (401, 403, 429):
            return True
        if exc.status is not None and 500 <= exc.status < 600:
            return True
        message = str(exc).lower()
        return any(word in message for word in ("unauthorized", "forbidden", "token", "expired"))

    def _decrypt_error_body(self, text: str, resp_headers: dict, path: str,
                            status: int) -> str | None:
        headers = resp_headers or {}
        if str(headers.get("x-response-encrypted", "")).lower() != "true":
            return None
        ctx_header = headers.get("x-bcny-encryption-context") or ""
        if not ctx_header or self._wt is None:
            return None
        try:
            context = parse_context_header(ctx_header)
        except Exception:
            return None
        data = (text or "").strip()
        if data.startswith("data:"):
            data = data[5:].strip()
        for seq in (1, 0):
            try:
                plain = open_response_event(
                    data, self._wt.session_key, context,
                    path=path, seq=seq, status=str(status), event="body",
                )
                return plain.decode("utf-8", "replace")
            except Exception:
                continue
        return None

    @staticmethod
    def _read_lines(lines: Any) -> bytes:
        if isinstance(lines, (bytes, bytearray)):
            return bytes(lines)
        chunks: list[bytes] = []
        try:
            for line in lines:
                chunks.append(line if isinstance(line, bytes)
                              else str(line).encode("utf-8"))
        except Exception:  # noqa: BLE001
            pass
        return b"".join(chunks)

    def _http_error(self, status: int, lines: Any, resp_headers: dict, *,
                    url: str | None = None, path: str | None = None) -> "DiaError":
        text_str = self._read_lines(lines).decode("utf-8", "replace")
        err_path = self._endpoint_path(url, path)
        plain_error = self._decrypt_error_body(text_str, resp_headers, err_path, status)
        if plain_error:
            text_str = plain_error
            log.warning("Dia AI HTTP %s (decrypted): %s", status, text_str[:300])
        retry_after = None
        raw_ra = (resp_headers or {}).get("retry-after")
        if raw_ra:
            try:
                retry_after = float(str(raw_ra).strip())
            except ValueError:
                retry_after = None
        blocked = is_cloudflare_block(status, text_str)
        return DiaError(
            CLOUDFLARE_BLOCK_MESSAGE if blocked else f"Dia AI HTTP {status}: {text_str[:500]}",
            status,
            retry_after=retry_after,
            blocked=blocked,
        )

    def _open_stream(self, payload: dict, *, url: str | None = None,
                     path: str | None = None,
                     session_id: str | None = None) -> tuple[int, Iterator[dict]]:
        """打开上游流：HTTP 错误在此抛出，成功后返回 (status, 懒事件迭代器)。"""
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        creds = self._credentials()
        wire, headers = self._encrypt_body(
            raw, True, creds, path=path or "/claude/messages", session_id=session_id,
        )
        status, lines, resp_headers = self.transport.stream(
            "POST", url or self.settings.api_base, headers, wire
        )
        if status >= 400:
            raise self._http_error(status, lines, resp_headers, url=url, path=path)

        def parsed() -> Iterator[dict]:
            if str(resp_headers.get("x-response-encrypted", "")).lower() == "true":
                ctx_header = resp_headers.get("x-bcny-encryption-context") or ""
                if not ctx_header:
                    raise DiaError(
                        "encrypted response missing x-bcny-encryption-context", status)
                if self._wt is None:
                    raise DiaError(
                        "encrypted response but no Watchtower session", status)
                context = parse_context_header(ctx_header)
                for _event, plain in decrypt_sse_lines(
                    lines, self._wt.session_key, context,
                    path=self._endpoint_path(url, path), status=str(status),
                ):
                    try:
                        yield json.loads(plain)
                    except ValueError:
                        continue
                return
            for line in lines:
                if isinstance(line, bytes):
                    line = line.decode("utf-8", "replace")
                line = str(line).strip()
                if not line.startswith("data:"):
                    continue
                try:
                    yield json.loads(line[5:].strip())
                except ValueError:
                    continue

        return status, parsed()

    def _chat_stream_once(self, payload: dict, *, url: str | None = None,
                          path: str | None = None,
                          session_id: str | None = None) -> tuple[int, list[dict]]:
        status, stream = self._open_stream(
            payload, url=url, path=path, session_id=session_id)
        return status, list(stream)

    def _identity(self) -> tuple[str, str]:
        """``metadata.user_id`` 用的 (device_id, account_uuid)。

        - ``device_id``：64 位小写 hex，首次生成后持久化（同官方客户端）。
        - ``account_uuid``：取自 OAuth 账号对象；邮箱登录没有该对象，按原版
          逻辑留空串。
        """
        auth = getattr(self, "auth", None)
        if auth is None:
            return "", ""
        try:
            device_id = auth.device_id()
        except Exception:  # noqa: BLE001
            device_id = ""
        try:
            account_uuid = auth.credentials.account_uuid()
        except Exception:  # noqa: BLE001
            account_uuid = ""
        return device_id, account_uuid

    def _resolve_session(self, body: dict, headers: Any = None) -> str:
        """客户端自带会话 id 优先，否则按首条 user 消息派生。

        不掺账号名：会话 id 要在选账号之前就确定，才能用它去查粘性绑定。
        """
        given = _session_from_request(body, headers)
        if given:
            return given
        return _stable_session_id("", body.get("messages"))

    def complete(self, body: dict, headers: Any = None,
                 account_id: str | None = None) -> dict:
        """Non-streaming: collect the SSE events and build one Anthropic message.

        account_id 指定时绕过粘性会话，只用这个账号，且不写回会话绑定。
        """
        session_id = self._resolve_session(body, headers)
        device_id, account_uuid = self._identity()
        payload = build_chat_payload(
            body, session_id=session_id, allowed_tools=self._tool_allowlist(),
            bridge=self._bridge_enabled(),
            device_id=device_id, account_uuid=account_uuid,
        )
        payload["stream"] = True  # Dia always returns SSE; collect it.
        _status, events = self._chat_stream(
            payload, session_id=session_id, account_id=account_id)
        actual_model = str(payload.get("model") or "")
        blocks: dict[int, dict] = {}
        json_buf: dict[int, list[str]] = {}
        stop_reason = "end_turn"
        for ev in toolbridge.bridge_stream(events):
            typ = ev.get("type")
            index = int(ev.get("index") or 0)
            if typ == "message_start":
                message = ev.get("message") or {}
                actual_model = str(message.get("model") or actual_model)
            elif typ == "content_block_start":
                block = dict(ev.get("content_block") or {})
                if block.get("type") == "tool_use":
                    block["input"] = {}
                    json_buf[index] = []
                blocks[index] = block
            elif typ == "content_block_delta":
                block = blocks.get(index)
                if block is None:
                    continue
                delta = ev.get("delta") or {}
                if delta.get("type") == "text_delta":
                    block["text"] = str(block.get("text") or "") + str(delta.get("text") or "")
                elif delta.get("type") == "thinking_delta":
                    block["thinking"] = str(block.get("thinking") or "") + str(
                        delta.get("thinking") or ""
                    )
                elif delta.get("type") == "signature_delta":
                    block["signature"] = str(block.get("signature") or "") + str(
                        delta.get("signature") or ""
                    )
                elif delta.get("type") == "input_json_delta":
                    json_buf.setdefault(index, []).append(
                        str(delta.get("partial_json") or "")
                    )
            elif typ == "content_block_stop":
                raw = "".join(json_buf.pop(index, []))
                block = blocks.get(index)
                if block is not None and block.get("type") == "tool_use" and raw:
                    try:
                        block["input"] = json.loads(raw)
                    except ValueError:
                        block["input"] = {"raw": raw}
            elif typ == "message_delta":
                stop_reason = str((ev.get("delta") or {}).get("stop_reason") or stop_reason)
            elif typ == "safety_check_result":
                detail = _safety_detail(ev)
                if detail:
                    raise DiaError(detail, 400)

        content = [blocks[i] for i in sorted(blocks)]
        content = [
            b for b in content
            if b.get("type") != "text" or str(b.get("text") or "").strip()
        ]
        if any(b.get("type") == "tool_use" for b in content):
            stop_reason = "tool_use"
        if not content:
            content = [{"type": "text", "text": ""}]
        text = "".join(
            str(b.get("text") or "") for b in content if b.get("type") == "text"
        )
        log.info("回复 model=%s chars=%d blocks=%d", actual_model or "?", len(text),
                 len(content))
        input_tokens = max(1, len(json.dumps(body, ensure_ascii=False)) // 4)
        output_tokens = max(1, len(text) // 4)
        return {
            "id": "msg_" + secrets.token_hex(12),
            "type": "message",
            "role": "assistant",
            "model": actual_model or str(body.get("model") or payload["model"]),
            "content": content,
            "stop_reason": stop_reason,
            "stop_sequence": None,
            "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
        }

    def stream(self, body: dict, headers: Any = None) -> Iterator[dict]:
        session_id = self._resolve_session(body, headers)
        device_id, account_uuid = self._identity()
        payload = build_chat_payload(
            body, session_id=session_id, allowed_tools=self._tool_allowlist(),
            bridge=self._bridge_enabled(),
            device_id=device_id, account_uuid=account_uuid,
        )
        payload["stream"] = True
        events = self._chat_stream_live(payload, session_id=session_id)
        source = (
            toolbridge.bridge_stream(events) if self._bridge_enabled() else events
        )
        for ev in source:
            kind = str(ev.get("type") or "message")
            if kind == "safety_check_result":
                # Dia 自己的事件，Anthropic 协议里没有；allowed 就丢掉，
                # 否则转成标准 error 事件（客户端按 type 做联合校验）。
                detail = _safety_detail(ev)
                if detail:
                    yield _event("error", {
                        "type": "error",
                        "error": {"type": "invalid_request_error", "message": detail},
                    })
                continue
            if kind == "error":
                # 上游 error 事件结构不一定标准，统一成 Anthropic 的 error 形状
                err = ev.get("error") if isinstance(ev.get("error"), dict) else {}
                detail = str(err.get("message") or err.get("type")
                             or "upstream stream error")
                log.warning("上游流返回 error 事件: %s", " ".join(detail.split())[:300])
                yield _event("error", {
                    "type": "error",
                    "error": {"type": "api_error", "message": detail},
                })
                continue
            if kind not in STREAM_EVENT_TYPES:
                log.debug("丢弃非 Anthropic 流事件: %s", kind)
                continue
            yield _event(kind, ev)

    def context_labels(
        self,
        user_question: str,
        assistant_message: str,
        cells: list[dict] | None = None,
        *,
        current_header: str = "",
    ) -> dict:
        """Dia /aiproxy supertabs: label the working-context grid.

        Returns ``{"header": str, "labels": [{"id","label"}]}``.
        """
        payload = build_supertabs_payload(
            user_question, assistant_message, cells, current_header=current_header
        )
        log.info("POST /aiproxy supertabs question=%r", user_question[:40])
        _status, events = self._chat_stream(payload, url=SUPERTABS_URL, path="/aiproxy")
        # supertabs returns the JSON object as streamed ``delta`` chunks
        parts = [ev["delta"] for ev in events if isinstance(ev.get("delta"), str)]
        if parts:
            try:
                data = json.loads("".join(parts))
                if isinstance(data, dict) and "header" in data and "labels" in data:
                    return data
            except ValueError:
                pass
        for ev in events:
            data = ev.get("data")
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except ValueError:
                    continue
                if isinstance(data, dict) and "header" in data and "labels" in data:
                    return data
            if "header" in ev and "labels" in ev:
                return ev
        raise DiaError("supertabs response missing header/labels", 502)


def _event(kind: str, data: dict) -> dict:
    return {"event": kind, "data": data}


def _stream_events(lines: Iterable[Any], model: str) -> Iterator[dict]:
    """OpenAI or Anthropic SSE -> Anthropic SSE event dicts."""
    message_id = "msg_" + secrets.token_hex(12)
    started = False
    anthropic_mode = False
    next_index = 0
    text_index: int | None = None
    tool_index: dict[int, int] = {}
    stop_reason = "end_turn"

    def ensure_start() -> Iterator[dict]:
        nonlocal started
        if not started:
            started = True
            yield _event(
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": message_id,
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [],
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": 0, "output_tokens": 0},
                    },
                },
            )

    for raw in lines:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        line = str(raw).strip()
        if not line or line.startswith(":"):
            continue
        if not line.startswith("data:"):
            continue
        data_text = line[5:].strip()
        if data_text == "[DONE]":
            break
        try:
            obj = json.loads(data_text)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") in (
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop",
            "ping",
            "error",
        ):
            anthropic_mode = True
            yield _event(str(obj.get("type")), obj)
            continue
        if anthropic_mode:
            continue

        yield from ensure_start()
        choice = ((obj.get("choices") or [{}])[0]) if obj.get("choices") else {}
        delta = choice.get("delta") or {}
        text = delta.get("content")
        if isinstance(text, list):
            text = _text_of(text)
        if text:
            if text_index is None:
                text_index = next_index
                next_index += 1
                yield _event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": text_index,
                        "content_block": {"type": "text", "text": ""},
                    },
                )
            yield _event(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": text_index,
                    "delta": {"type": "text_delta", "text": str(text)},
                },
            )
        for call in delta.get("tool_calls") or []:
            key = int(call.get("index") or 0)
            function = call.get("function") or {}
            if key not in tool_index:
                tool_index[key] = next_index
                next_index += 1
                yield _event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": tool_index[key],
                        "content_block": {
                            "type": "tool_use",
                            "id": str(
                                call.get("id")
                                or "toolu_" + secrets.token_hex(12)
                            ),
                            "name": str(function.get("name") or ""),
                            "input": {},
                        },
                    },
                )
            args = function.get("arguments")
            if args:
                yield _event(
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": tool_index[key],
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": str(args),
                        },
                    },
                )
        finish = str(choice.get("finish_reason") or "")
        if finish == "tool_calls":
            stop_reason = "tool_use"
        elif finish == "length":
            stop_reason = "max_tokens"
        elif finish:
            stop_reason = "end_turn"

    if anthropic_mode:
        return
    yield from ensure_start()
    if text_index is not None:
        yield _event(
            "content_block_stop",
            {"type": "content_block_stop", "index": text_index},
        )
    for index in tool_index.values():
        yield _event(
            "content_block_stop",
            {"type": "content_block_stop", "index": index},
        )
        stop_reason = "tool_use"
    yield _event(
        "message_delta",
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": {"output_tokens": 0},
        },
    )
    yield _event("message_stop", {"type": "message_stop"})
