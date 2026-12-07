"""Dia account protocol: register, sign in, refresh, token storage.

Endpoints were recovered from Dia 1.9.0 `Dia.dll`
(`Auth/AccountServiceClientImpl.swift`, `AuthFlow/SignUpController.swift`).

The account service lives on `https://account.diabrowser.engineering` and speaks JSON.
Dia's native client also sends a signed device header; it is optional here and
is generated locally with Ed25519 when `device_identity=True`.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import threading
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import state

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey



def ed25519_public_key(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _as_float(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def jwt_claims(token: str) -> dict[str, Any]:
    """读 access token 的 payload（不验签，只取账号标识）。"""
    parts = str(token or "").split(".")
    if len(parts) < 2 or not parts[1]:
        return {}
    blob = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(blob).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# Errors and tokens
# ---------------------------------------------------------------------------


class DiaAuthError(RuntimeError):
    def __init__(self, message: str, status: int = 0, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


def is_cloudflare_block(status: int, text: str) -> bool:
    """检测 Cloudflare 拦截页（多为区域限制）。"""
    if status != 403:
        return False
    low = (text or "").lower()
    return any(
        marker in low
        for marker in (
            "attention required",
            "cloudflare",
            "just a moment",
            "cf-error",
            "ray id",
        )
    )


CLOUDFLARE_BLOCK_MESSAGE = (
    "请求被 Cloudflare 拦截，可能在不支持的区域（HTTP 403）。请更换代理/节点后重试。"
)


@dataclass
class Credentials:
    access_token: str = ""
    session_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    user_id: str = ""
    token_type: str = "Bearer"
    # 账号名是唯一标识；email 单独记录，便于区分来源。
    name: str = ""
    email: str = ""
    oauth_account: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def expired(self) -> bool:
        return bool(self.expires_at) and self.expires_at <= time.time() + 30

    def account_uuid(self) -> str:
        """OAuth 账号的 UUID，取不到就是空串。

        官方客户端从 ``oauthAccount.accountUuid`` 取；邮箱登录拿不到这个对象，
        按原版逻辑此时填 ``""``，不做额外推断。
        """
        return str(self.oauth_account.get("accountUuid") or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "session_token": self.session_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "user_id": self.user_id,
            "token_type": self.token_type,
            "name": self.name,
            "email": self.email,
            "oauth_account": self.oauth_account,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Credentials":
        oauth = data.get("oauth_account")
        return cls(
            access_token=str(data.get("access_token") or ""),
            session_token=str(data.get("session_token") or ""),
            refresh_token=str(data.get("refresh_token") or ""),
            expires_at=float(data.get("expires_at") or 0),
            user_id=str(data.get("user_id") or ""),
            token_type=str(data.get("token_type") or "Bearer"),
            name=str(data.get("name") or ""),
            email=str(data.get("email") or ""),
            oauth_account=dict(oauth) if isinstance(oauth, dict) else {},
        )


# ---------------------------------------------------------------------------
# HTTP transport
# ---------------------------------------------------------------------------


from curl_cffi import requests as crequests  # type: ignore


class _Transport:
    """HTTP transport backed by curl_cffi (Cloudflare-friendly).

    The proxy is resolved per request via ``resolver`` so system / fixed changes
    take effect without recreating the transport.
    """

    def __init__(self, timeout: float = 30.0, resolver=None):
        self.timeout = timeout
        self._resolver = resolver
        self._session = crequests.Session(impersonate="chrome")

    def _proxies(self) -> dict[str, str] | None:
        url = self._resolver() if self._resolver else ""
        return {"http": url, "https": url} if url else None

    def _verify(self):
        """A system proxy may be a local MITM; trust its CA in that case."""
        url = self._resolver() if self._resolver else ""
        # curl_cffi ships its own CA bundle and ignores the Windows store, so a
        # proxy that re-signs TLS would fail. Bypass only while a proxy is set.
        return False if url else True

    def set_resolver(self, resolver) -> None:
        self._resolver = resolver

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        resp = self._session.request(
            method, url, headers=headers, data=body, timeout=self.timeout,
            proxies=self._proxies(), verify=self._verify(),
        )
        return resp.status_code, resp.content, dict(resp.headers)

    def stream(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        resp = self._session.request(
            method, url, headers=headers, data=body, timeout=self.timeout,
            stream=True, proxies=self._proxies(), verify=self._verify(),
        )
        return resp.status_code, resp.iter_lines(), dict(resp.headers)


# ---------------------------------------------------------------------------
# Account client
# ---------------------------------------------------------------------------


class DiaAuth:
    def __init__(
        self,
        state_dir: str | Path | None = None,
        base_url: str = "https://account.diabrowser.engineering",
        client_version: str = "Dia Windows 1.9.0 (292)",
        environment: str = "Release",
        timeout: float = 30.0,
        device_identity: bool = False,
        sticky_ttl: float = 0.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.client_version = client_version
        self.environment = environment
        self.timeout = timeout
        self.device_identity = device_identity
        self.sticky_ttl = sticky_ttl
        self.state_dir = Path(state_dir or ".state")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._transport = _Transport(timeout)
        self._lock = threading.RLock()
        self._state = self._read_state()
        stored = self._state.get("accounts")
        self._accounts = {
            str(key): value
            for key, value in stored.items()
            if isinstance(stored, dict) and isinstance(value, dict)
        } if isinstance(stored, dict) else {}
        # 没有「当前账号」：每次请求按顺序挑一个可用账号，429 的跳过。
        self.credentials = Credentials()

    # -- state ------------------------------------------------------------
    @staticmethod
    def _normalize_name(name: str) -> str:
        return str(name or "").strip()

    def _unique_name(self, name: str, exclude: str = "") -> str:
        """重名时追加序号：name、name-2、name-3……"""
        base = self._normalize_name(name) or "account"
        if base not in self._accounts or base == exclude:
            return base
        n = 2
        while f"{base}-{n}" in self._accounts and f"{base}-{n}" != exclude:
            n += 1
        return f"{base}-{n}"

    def _read_state(self) -> dict[str, Any]:
        return state.load_accounts(self.state_dir)

    def _write_state(self) -> None:
        with self._lock:
            state.update_accounts(
                self.state_dir,
                lambda accounts: accounts.__setitem__("accounts", self._accounts),
            )

    # -- sticky session binding -------------------------------------------
    def session_account(self, session_id: str) -> str:
        """会话绑定的账号名；解析失败、超时或账号不可用就清理并返回空串。"""
        if not session_id:
            return ""
        with self._lock:
            bindings = state.load_accounts(self.state_dir).get("sessions")
            if not isinstance(bindings, dict):
                return ""
            entry = bindings.get(session_id)
            # 只认 {"account": ..., "at": ...}；其它格式一律当坏数据清掉。
            name = str(entry.get("account") or "") if isinstance(entry, dict) else ""
            stamp = _as_float(entry.get("at")) if isinstance(entry, dict) else None
            if not name or stamp is None:
                self.unbind_session(session_id)
                return ""
            if name not in self._accounts:
                return ""
            ttl = float(getattr(self, "sticky_ttl", 0) or 0)
            if ttl > 0 and time.time() - stamp > ttl:
                self.unbind_session(session_id)
                return ""
            return name

    def bind_session(self, session_id: str, account_id: str) -> None:
        if not session_id or not account_id:
            return
        value = {"account": account_id, "at": time.time()}
        with self._lock:
            def mutate(accounts: dict[str, Any]):
                bindings = accounts.get("sessions")
                if not isinstance(bindings, dict):
                    bindings = {}
                    accounts["sessions"] = bindings
                bindings[session_id] = value
            state.update_accounts(self.state_dir, mutate)

    def unbind_session(self, session_id: str) -> None:
        if not session_id:
            return
        with self._lock:
            def mutate(accounts: dict[str, Any]):
                bindings = accounts.get("sessions")
                if isinstance(bindings, dict):
                    bindings.pop(session_id, None)
            state.update_accounts(self.state_dir, mutate)

    def load(self) -> Credentials:
        with self._lock:
            self._state = self._read_state()
            accounts = self._state.get("accounts")
            self._accounts = {
                str(key): value
                for key, value in accounts.items()
                if isinstance(accounts, dict) and isinstance(value, dict)
            }
            self._prune_sessions()
            return self.credentials

    def _prune_sessions(self) -> None:
        """启动时清掉格式不对或超时的会话绑定。"""
        ttl = float(getattr(self, "sticky_ttl", 0) or 0)
        now = time.time()
        with self._lock:
            def mutate(accounts: dict[str, Any]):
                bindings = accounts.get("sessions")
                if not isinstance(bindings, dict):
                    return
                kept = {}
                for key, entry in bindings.items():
                    if not isinstance(entry, dict):
                        continue
                    name = str(entry.get("account") or "")
                    stamp = _as_float(entry.get("at"))
                    if not name or name not in self._accounts or stamp is None:
                        continue
                    if ttl > 0 and now - stamp > ttl:
                        continue
                    kept[key] = entry
                if kept:
                    accounts["sessions"] = kept
                else:
                    accounts.pop("sessions", None)
            state.update_accounts(self.state_dir, mutate)

    def current_credentials(self) -> Credentials:
        with self._lock:
            return Credentials.from_dict(self.credentials.to_dict())

    def account_ids(self) -> list[str]:
        """账号名列表，按文件里的顺序；不含禁用状态过滤。"""
        with self._lock:
            return list(self._accounts)

    def current_account_id(self) -> str:
        """最近一次实际使用的账号名；没有则为空串。"""
        with self._lock:
            return self.credentials.name

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": key,
                    "name": str(value.get("name") or key),
                    "email": str(value.get("email") or ""),
                    "user_id": str(value.get("user_id") or ""),
                    "expires_at": float(value.get("expires_at") or 0),
                    "has_token": bool(value.get("access_token")),
                    "disabled": bool(value.get("disabled")),
                }
                for key, value in self._accounts.items()
            ]

    def _mutate_rate_state(self, account_id: str, mutate) -> None:
        """读写账号的限流/禁用状态并持久化。"""
        with self._lock:
            if account_id not in self._accounts:
                raise DiaAuthError("saved account not found", 404)
            mutate(self._accounts[account_id])
            self._write_state()

    def mark_rate_limited(self, account_id: str) -> None:
        """429 后禁用账号，直到手动恢复。"""
        self._mutate_rate_state(
            account_id, lambda entry: entry.__setitem__("disabled", True))

    def restore_account(self, account_id: str) -> None:
        """立即恢复账号：清掉禁用标记。"""
        def mutate(entry: dict[str, Any]):
            entry.pop("disabled", None)
        self._mutate_rate_state(account_id, mutate)

    def account_disabled(self, account_id: str) -> bool:
        with self._lock:
            entry = self._accounts.get(account_id) or {}
            return bool(entry.get("disabled"))

    def switch_account(self, account_id: str) -> Credentials:
        """切到指定账号并把它记为「最近使用」。"""
        with self._lock:
            if account_id not in self._accounts:
                raise DiaAuthError("saved account not found", 404)
            self.credentials = Credentials.from_dict(self._accounts[account_id])
            return self.current_credentials()

    def rename_account(self, account_id: str, name: str) -> None:
        """改账号名：重名自动加后缀，watchtower 键跟着换。"""
        with self._lock:
            if account_id not in self._accounts:
                raise DiaAuthError("saved account not found", 404)
            new_name = self._unique_name(name, exclude=account_id)
            if new_name == account_id:
                return
            entry = dict(self._accounts.pop(account_id))
            entry["name"] = new_name
            self._accounts[new_name] = entry
            if self.credentials.name == account_id:
                self.credentials.name = new_name
            self._write_state()
            # 每个账号的 watchtower 会话也按名字存
            def move_watchtower(accounts: dict[str, Any]):
                sessions = accounts.get("watchtower")
                if isinstance(sessions, dict) and account_id in sessions:
                    sessions[new_name] = sessions.pop(account_id)
            state.update_accounts(self.state_dir, move_watchtower)

    def remove_account(self, account_id: str) -> None:
        with self._lock:
            if account_id not in self._accounts:
                raise DiaAuthError("saved account not found", 404)
            self._accounts.pop(account_id, None)
            if self.credentials.name == account_id:
                self.credentials = Credentials()
            self._write_state()

    def clear_active(self) -> None:
        with self._lock:
            self.credentials = Credentials()

    # -- device identity (keys live in config.json) ------------------------
    def _device_seed(self) -> bytes:
        def mutate(config: dict[str, Any]):
            seed = config.get("device_seed")
            if not seed:
                seed = _b64url(os.urandom(32))
                config["device_seed"] = seed
            return seed
        seed = state.update_config(self.state_dir, mutate)
        return base64.urlsafe_b64decode(seed + "=" * (-len(seed) % 4))

    def device_id(self) -> str:
        """遥测用的设备 id：64 位小写 hex，首次生成后持久化复用。

        与官方客户端一致（``randomBytes(32).toString("hex")``），用于
        ``metadata.user_id.device_id``。签名头另用 Ed25519，见
        :meth:`signed_device_header`。
        """
        def mutate(config: dict[str, Any]):
            current = str(config.get("device_id") or "")
            if not _HEX64.fullmatch(current):
                current = os.urandom(32).hex()
                config["device_id"] = current
            return current
        return state.update_config(self.state_dir, mutate)

    def device_uuid(self) -> str:
        """签名用的设备 UUID（大写带连字符），首次生成后持久化。

        与 metadata.user_id 里的 64 位 hex device_id 是两套标识：这一套
        对应官方的 ``DeviceIdentity``，参与 header 与 body 的签名。
        """
        def mutate(config: dict[str, Any]):
            current = str(config.get("device_uuid") or "")
            if not re.fullmatch(r"[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}", current):
                current = str(uuid.uuid4()).upper()
                config["device_uuid"] = current
            return current
        return state.update_config(self.state_dir, mutate)

    def device_signature(self, message: bytes) -> str:
        return _b64url(ed25519_sign(self._device_seed(), message))

    def _signed_payload(self, device_uuid: str) -> str:
        """base64url(hex(时间戳ms)|hex(签名)|hex(公钥))。

        签名内容是 ``device_uuid|时间戳ms``（十进制），用 Ed25519 私钥签。
        """
        ts = int(time.time() * 1000)
        signed = f"{device_uuid}|{ts}".encode("utf-8")
        sig = ed25519_sign(self._device_seed(), signed)
        pub = ed25519_public_key(self._device_seed())
        # 第一段是时间戳十进制字符串的 ASCII hex，不是时间戳整数的 hex
        ts_hex = str(ts).encode("ascii").hex()
        return _b64url(
            f"{ts_hex}|{sig.hex()}|{pub.hex()}".encode("ascii")
        )

    def signed_device_header(self) -> str:
        device_uuid = self.device_uuid()
        return f"{device_uuid}:{self._signed_payload(device_uuid)}"

    def device_fields(self, payload: dict[str, Any]) -> dict[str, str]:
        device_uuid = self.device_uuid()
        return {
            "deviceId": device_uuid,
            "deviceSignature": self._signed_payload(device_uuid),
        }
    # -- request helpers --------------------------------------------------
    def _warm_cf_cookie(self) -> None:
        """Dia loads the account page first so Cloudflare sets __cf_bm."""
        session = getattr(self._transport, "_session", None)
        if session is None:
            return
        try:
            session.get(
                self.base_url + "/",
                headers={"accept": "text/html"},
                timeout=self.timeout,
            )
        except Exception:
            pass

    def _headers(self, token: str = "", device: bool = False) -> dict[str, str]:
        # Match Dia 1.9.0 account requests from the captured HAR exactly:
        # no Accept / X-Request-Environment / X-User-Message-ID on these calls.
        headers = {
            "Content-Type": "application/json",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/158.0.0.0 Safari/537.36"
            ),
            "X-Client-Version": self.client_version,
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-Mode": "no-cors",
            "Sec-Fetch-Dest": "empty",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if device or self.device_identity:
            try:
                headers["X-Dia-Device-Id"] = self.signed_device_header()
            except Exception:
                pass
        return headers

    @staticmethod
    def _decode(status: int, payload: bytes, headers: dict[str, str]) -> dict[str, Any]:
        text = payload.decode("utf-8", "replace")
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if status >= 400:
            if is_cloudflare_block(status, text):
                raise DiaAuthError(CLOUDFLARE_BLOCK_MESSAGE, status, text[:400])
            message = text[:400]
            if isinstance(data, dict):
                message = str(
                    data.get("message")
                    or data.get("error")
                    or data.get("errorCode")
                    or data
                )[:400]
            raise DiaAuthError(f"HTTP {status}: {message}", status, data or text)
        if not isinstance(data, dict):
            raise DiaAuthError(
                "Dia auth returned a non-JSON response", status, text[:400]
            )
        return data

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        token: str = "",
        params: dict[str, str] | None = None,
        device: bool = False,
    ) -> dict[str, Any]:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        body = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._warm_cf_cookie()
        status, raw, headers = self._transport.request(
            method, url, self._headers(token, device), body
        )
        return self._decode(status, raw, headers)

    # -- operations -------------------------------------------------------
    def signin_method(self, email: str) -> dict[str, Any]:
        """POST /signin/method - returns result.methods[{protocol,sso}]."""
        data = self._request(
            "POST",
            "/signin/method",
            {"email": email},
            params={"embed_flow": "true", "rebrand": "true"},
        )
        result = data.get("result")
        if isinstance(result, dict):
            return result
        return data

    def begin_sso(
        self, email: str, result: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Return Dia's SSO redirect and its matching OAuth state."""
        result = result or self.signin_method(email)
        methods = result.get("methods") or []
        for method in methods:
            if not isinstance(method, dict):
                continue
            sso = method.get("sso")
            if isinstance(sso, dict) and sso.get("redirectUrl"):
                redirect_url = str(sso["redirectUrl"])
                state = ""
                try:
                    continue_url = urllib.parse.parse_qs(
                        urllib.parse.urlparse(redirect_url).query
                    ).get("continue", [""])[0]
                    state = urllib.parse.parse_qs(
                        urllib.parse.urlparse(continue_url).query
                    ).get("state", [""])[0]
                except (ValueError, IndexError):
                    pass
                return {
                    "protocol": str(method.get("protocol") or ""),
                    "redirect_url": redirect_url,
                    "state": state,
                    "methods": methods,
                }
        raise DiaAuthError("Dia returned no SSO redirect", 0, result)

    def signin_sso(self, email: str, oidc_code: str, state: str = "",
                   name: str = "") -> Credentials:
        """POST /signin/initialAuth with the OIDC code and state.

        账号名就是完整邮箱；``name`` 只用于手动添加账号时覆盖显示名。
        """
        if not state:
            raise DiaAuthError("SSO state is required; restart the Dia sign-in flow")
        payload = {"email": email, "code": oidc_code, "state": state}
        if self.device_identity:
            payload.update(self.device_fields(payload))
        data = self._request(
            "POST",
            "/signin/initialAuth",
            payload,
            params={"embed_flow": "true"},
            device=True,
        )
        # 同名账号重新登录视为更新，不新建；email 单独记录
        return self._store_credentials(data, name or email, reuse=True, email=email)

    def refresh(self, refresh_token: str = "", account_id: str = "") -> Credentials:
        with self._lock:
            if account_id and account_id != self.credentials.name:
                stored = self._accounts.get(account_id)
                if not isinstance(stored, dict):
                    raise DiaAuthError("saved account not found", 404)
                target = Credentials.from_dict(stored)
                token = refresh_token or target.refresh_token
                if not token:
                    raise DiaAuthError("no refresh token for this account")
                data = self._request(
                    "POST", "/signin/refreshToken", {"refreshToken": token}
                )
                previous = self.current_credentials()
                self._store_credentials(data, account_id, reuse=True)
                self.credentials = previous
                return Credentials.from_dict(self._accounts[account_id])
            if refresh_token and self.credentials.refresh_token != refresh_token:
                return self.current_credentials()
            token = refresh_token or self.credentials.refresh_token
            name = self.credentials.name
            if not token:
                raise DiaAuthError("no refresh token; connect a Dia account from the web page")
            data = self._request(
                "POST", "/signin/refreshToken", {"refreshToken": token}
            )
            return self._store_credentials(data, name, reuse=True)

    def logout(self) -> dict[str, Any]:
        with self._lock:
            if not self.credentials.access_token:
                return {"success": True}
            data = self._request(
                "POST", "/signin/logout", {}, token=self.credentials.access_token
            )
            self._accounts.pop(self.credentials.name, None)
            self.credentials = Credentials()
            self._write_state()
            return data

    def _store_credentials(self, data: dict[str, Any], name: str,
                           reuse: bool = False, email: str = "") -> Credentials:
        """保存凭据。

        ``reuse=True`` 表示更新已有账号（刷新 token、重新登录同名账号），
        原地覆盖，不新建；否则按名字入库，重名加后缀。
        """
        node: Any = data
        for key in ("credentials", "result", "data"):
            if isinstance(node, dict) and isinstance(node.get(key), dict):
                node = node[key]
        if not isinstance(node, dict):
            node = {}
        access = str(
            node.get("accessToken")
            or node.get("access_token")
            or node.get("token")
            or ""
        )
        refresh = str(node.get("refreshToken") or node.get("refresh_token") or "")
        expires_in = node.get("expiresIn") or node.get("expires_in") or 0
        try:
            expires_at = time.time() + float(expires_in)
        except (TypeError, ValueError):
            expires_at = 0.0
        if reuse and not email:
            email = str((self._accounts.get(name) or {}).get("email") or "")
        self.credentials = Credentials(
            access_token=access,
            session_token=str(node.get("token") or access),
            refresh_token=refresh,
            expires_at=expires_at,
            user_id=str(
                node.get("userID") or node.get("userId") or node.get("user_id") or ""
            ),
            token_type=str(node.get("tokenType") or node.get("token_type") or "Bearer"),
            name=name,
            email=email,
            raw=data,
        )
        with self._lock:
            base = self._normalize_name(name)
            if reuse and base in self._accounts:
                # 更新已有账号：名字保持不变
                key = base
            else:
                key = self._unique_name(base)
            self.credentials.name = key
            self._accounts[key] = self.credentials.to_dict()
            self._write_state()
        if not access:
            raise DiaAuthError(
                "login succeeded but no accessToken in response", 0, data
            )
        return self.credentials

