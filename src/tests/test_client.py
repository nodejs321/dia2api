"""Direct protocol tests (no network)."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src import client as dia  # noqa: E402
from src import state as state_mod  # noqa: E402
from src.state import ACCOUNTS_NAME  # noqa: E402
from src.auth import (  # noqa: E402
    CLOUDFLARE_BLOCK_MESSAGE,
    DiaAuth,
    ed25519_public_key,
    ed25519_sign,
    is_cloudflare_block,
)

FAIL: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    if not cond:
        FAIL.append(name)


def test_ed25519() -> None:
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    pk = ed25519_public_key(seed).hex()
    sig = ed25519_sign(seed, b"").hex()
    check(
        "ed25519 public key",
        pk == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        pk,
    )
    check(
        "ed25519 signature",
        sig
        == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
        "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        sig,
    )


def test_account_store() -> None:
    with tempfile.TemporaryDirectory() as root:
        state = Path(root)
        (state / ACCOUNTS_NAME).write_text(
            json.dumps({
                "accounts": {
                    "old": {
                        "name": "old",
                        "user_id": "old-user",
                        "access_token": "old-token",
                        "refresh_token": "old-refresh",
                    },
                },
            }),
            encoding="utf-8",
        )
        auth = DiaAuth(state_dir=state, device_identity=False)
        accounts = auth.list_accounts()
        check("account loaded", len(accounts) == 1 and accounts[0]["name"] == "old")

        auth._store_credentials(
            {"credentials": {
                "accessToken": "new-token",
                "refreshToken": "new-refresh",
                "userID": "new-user",
                "expiresIn": 3600,
            }},
            "new",
        )
        accounts = auth.list_accounts()
        check("new account retained", len(accounts) == 2)
        check("name is the account key", auth.current_credentials().name == "new")

        auth.switch_account("old")
        check("switch account", auth.current_credentials().access_token == "old-token")
        auth.clear_active()
        check("no current credentials", not auth.current_credentials().access_token)
        check("saved accounts remain", len(auth.list_accounts()) == 2)


def test_duplicate_name_gets_suffix() -> None:
    with tempfile.TemporaryDirectory() as root:
        auth = DiaAuth(state_dir=Path(root), device_identity=False)
        payload = {"credentials": {"accessToken": "t1", "expiresIn": 3600}}
        first = auth._store_credentials(payload, "dup")
        second = auth._store_credentials(payload, "dup")
        check("first keeps name", first.name == "dup", first.name)
        check("second gets suffix", second.name == "dup-2", second.name)
        check("both saved", len(auth.list_accounts()) == 2)


def test_reuse_updates_in_place() -> None:
    """刷新/重登同名账号要原地更新，不能多出一个账号。"""
    with tempfile.TemporaryDirectory() as root:
        auth = DiaAuth(state_dir=Path(root), device_identity=False)
        auth._store_credentials(
            {"credentials": {"accessToken": "old", "expiresIn": 3600}}, "acc")
        auth._store_credentials(
            {"credentials": {"accessToken": "new", "expiresIn": 3600}}, "acc",
            reuse=True)
        accounts = auth.list_accounts()
        check("still one account", len(accounts) == 1, str(len(accounts)))
        check("token replaced",
              auth._accounts["acc"]["access_token"] == "new")


def test_store_records_email_and_name() -> None:
    """登录/重登同时记录 email 与 name；刷新时 email 不丢。"""
    with tempfile.TemporaryDirectory() as root:
        auth = DiaAuth(state_dir=Path(root), device_identity=False)
        payload = {"credentials": {"accessToken": "t1", "expiresIn": 3600}}
        creds = auth._store_credentials(payload, "显示名", email="user@example.com")
        check("email recorded", creds.email == "user@example.com", creds.email)
        check("name recorded", creds.name == "显示名", creds.name)
        entry = auth.list_accounts()[0]
        check("email listed", entry.get("email") == "user@example.com", str(entry))
        check("name listed", entry.get("name") == "显示名", str(entry))

        auth._store_credentials(payload, "显示名", reuse=True)
        check("email kept on refresh",
              auth.list_accounts()[0].get("email") == "user@example.com",
              str(auth.list_accounts()[0]))

        restored = type(creds).from_dict(creds.to_dict())
        check("email survives to_dict", restored.email == "user@example.com")


def test_rename_account() -> None:
    with tempfile.TemporaryDirectory() as root:
        auth = DiaAuth(state_dir=Path(root), device_identity=False)
        payload = {"credentials": {"accessToken": "t1", "expiresIn": 3600}}
        auth._store_credentials(payload, "one")
        auth._store_credentials(payload, "two")
        auth.rename_account("one", "renamed")
        names = [a["name"] for a in auth.list_accounts()]
        check("renamed in place", "renamed" in names and "one" not in names, str(names))
        # 改成已存在的名字要加后缀，不能覆盖
        auth.rename_account("two", "renamed")
        names = [a["name"] for a in auth.list_accounts()]
        check("rename collision suffixed", sorted(names) == ["renamed", "renamed-2"], str(names))


def test_convert() -> None:
    body = {
        "model": "claude-sonnet-5-5",
        "system": "be brief",
        "max_tokens": 64,
        "tools": [
            {
                "name": "Bash",
                "description": "run",
                "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}},
            }
        ],
        "tool_choice": {"type": "tool", "name": "Bash"},
        "messages": [
            {"role": "user", "content": "list files"},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "calling"},
                    {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls"}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "a.txt"}
                ],
            },
        ],
    }
    reply = {
        "choices": [
            {
                "message": {
                    "content": "done",
                    "tool_calls": [
                        {"id": "toolu_2", "function": {"name": "Bash", "arguments": '{"command":"pwd"}'}}
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }
    msg = dia.openai_to_message(reply, "claude-sonnet-5-5", body)
    check("reply text", msg["content"][0]["text"] == "done")
    check("reply tool", msg["content"][1]["type"] == "tool_use" and msg["content"][1]["input"]["command"] == "pwd")
    check("reply stop", msg["stop_reason"] == "tool_use")


def test_stream() -> None:
    chunks = [
        'data: {"choices":[{"delta":{"content":"he"}}]}',
        'data: {"choices":[{"delta":{"content":"llo"}}]}',
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"toolu_3","function":{"name":"Read","arguments":"{\\"file_path\\":"}}]}}]}',
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"a.txt\\"}"}}]},"finish_reason":"tool_calls"}]}',
        "data: [DONE]",
    ]
    events = list(dia._stream_events(chunks, "claude-sonnet-5-5"))
    kinds = [e["event"] for e in events]
    check("stream starts", kinds[0] == "message_start" and kinds[-1] == "message_stop", str(kinds))
    check("stream text", any(e["event"] == "content_block_delta" and e["data"]["delta"].get("text") == "he" for e in events))
    check("stream tool", any(e["event"] == "content_block_start" and e["data"]["content_block"]["type"] == "tool_use" for e in events))
    check("stream stop", any(e["event"] == "message_delta" and e["data"]["delta"]["stop_reason"] == "tool_use" for e in events))


def test_failover() -> None:
    with tempfile.TemporaryDirectory() as root:
        state = Path(root)
        (state / ACCOUNTS_NAME).write_text(json.dumps({
            "accounts": {
                "a": {"name": "a", "access_token": "tok-a", "refresh_token": "r-a", "expires_at": 9999999999},
                "b": {"name": "b", "access_token": "tok-b", "refresh_token": "r-b", "expires_at": 9999999999},
            },
        }), encoding="utf-8")
        auth = DiaAuth(state_dir=state, device_identity=False)
        client = dia.DiaClient.__new__(dia.DiaClient)
        client.auth = auth
        client.settings = SimpleNamespace(state_dir=state, request_timeout=30.0)
        client._wt = None
        client.calls: list[str] = []

        def fake_once(payload, **kw):
            client.calls.append(auth.current_account_id())
            if len(client.calls) == 1:
                raise dia.DiaError("unauthorized", 401)
            return 200, []

        client._chat_stream_once = fake_once
        result = client._chat_stream({})
        check("failover tried both accounts", client.calls == ["a", "b"], str(client.calls))
        check("failover landed on b", auth.current_account_id() == "b")
        check("failover result", result == (200, []))


def _bare_client(state: Path, settings=None):
    auth = DiaAuth(state_dir=state, device_identity=False)
    client = dia.DiaClient.__new__(dia.DiaClient)
    client.auth = auth
    client.settings = SimpleNamespace(state_dir=state, request_timeout=30.0)
    client._wt = None
    client.calls: list[str] = []
    if settings is not None:
        settings.state_dir = state
        client.settings = settings
    return client


def _two_account_state(root: Path) -> Path:
    state = root
    (state / ACCOUNTS_NAME).write_text(json.dumps({
        "accounts": {
            "a": {"name": "a", "access_token": "tok-a", "refresh_token": "r-a", "expires_at": 9999999999},
            "b": {"name": "b", "access_token": "tok-b", "refresh_token": "r-b", "expires_at": 9999999999},
        },
    }), encoding="utf-8")
    return state


def test_error_body_decrypt() -> None:
    import base64
    import os

    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    from src.watchtower import WatchtowerSession, build_response_aad

    session = WatchtowerSession(session_key=os.urandom(32), encrypted_shared_secret="kms")
    context = session.context()
    plain = b'{"type":"error","error":{"message":"model is not available"}}'
    aad = build_response_aad(
        context.context, path="/claude/messages", seq=1, status="400", event="body"
    )
    nonce = os.urandom(12)
    sealed = nonce + ChaCha20Poly1305(session.session_key).encrypt(nonce, plain, aad)
    wire = base64.b64encode(sealed).decode("ascii")
    headers = {
        "x-response-encrypted": "true",
        "x-bcny-encryption-context": context.context_header,
    }
    client = dia.DiaClient.__new__(dia.DiaClient)
    client._wt = session
    out = client._decrypt_error_body(wire, headers, "/claude/messages", 400)
    check("decrypt error body", out == plain.decode("utf-8"), str(out))


def test_backoff() -> None:
    """429 是账号级限流：禁用当前账号（需手动恢复），直接换号；换号成功后返回。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(auto_switch=True, backoff_base=0.0, backoff_max=0.0, max_retries=1)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            if len(client.calls) == 1:
                raise dia.DiaError("rate limited", 429)
            return 200, []

        client._chat_stream_once = fake_once
        result = client._chat_stream({})
        check("429 disabled account then switched", client.calls == ["a", "b"], str(client.calls))
        check("429 then succeeded", result == (200, []))


def test_470_is_not_rate_limit() -> None:
    """470 是上游直接拒绝：不退避、不换号，立刻抛出。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(auto_switch=True, backoff_base=0.0,
                                   backoff_max=0.0, max_retries=2)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            raise dia.DiaError("upstream rejected", 470)

        client._chat_stream_once = fake_once
        raised = None
        try:
            client._chat_stream({})
        except dia.DiaError as exc:
            raised = exc
        check("470 raises immediately", raised is not None and raised.status == 470,
              str(raised))
        check("470 tries only one account", client.calls == ["a"],
              str(client.calls))
        check("470 never fails over",
              not dia.DiaClient._should_failover(
                  dia.DiaError("x", 470)))


def test_auto_select_account() -> None:
    """没有 active 概念：每次请求按保存顺序自动挑账号。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(backoff_base=0.0, backoff_max=0.0, max_retries=0)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            return 200, []

        client._chat_stream_once = fake_once
        client._chat_stream({})
        check("auto selects first account", client.calls == ["a"], str(client.calls))

        # 第一个账号被 429 禁用后，下一个请求自动用第二个
        client.auth.mark_rate_limited("a")
        client.calls.clear()
        client._chat_stream({})
        check("skips disabled account", client.calls == ["b"], str(client.calls))


def test_sticky_session() -> None:
    """同一会话固定用首次成功的账号，只有 429 才换。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(backoff_base=0.0, backoff_max=0.0, max_retries=0)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            return 200, []

        client._chat_stream_once = fake_once

        # 首轮：无绑定，用第一个账号，成功后绑定
        client._chat_stream({}, session_id="sess-1")
        check("first round uses a", client.calls == ["a"], str(client.calls))
        check("session bound to a", client.auth.session_account("sess-1") == "a")

        # 第二轮：即使 a 不再是列表第一个，也必须还走 a
        client.auth.switch_account("b")   # 模拟别的请求用了 b
        client.calls.clear()
        client._chat_stream({}, session_id="sess-1")
        check("sticky keeps a", client.calls == ["a"], str(client.calls))

        # a 被 429 禁用：解绑并换到 b
        client.auth.mark_rate_limited("a")
        client.calls.clear()
        client._chat_stream({}, session_id="sess-1")
        check("429 forces rebind to b", client.calls == ["b"], str(client.calls))
        check("session rebound to b", client.auth.session_account("sess-1") == "b")

        # 不同会话互不影响
        client.calls.clear()
        client._chat_stream({}, session_id="sess-2")
        check("other session picks usable", client.calls == ["b"], str(client.calls))


def test_sticky_session_429_switches_within_request() -> None:
    """绑定账号在本次请求里 429：解绑后立刻换到其它可用账号。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(backoff_base=0.0, backoff_max=0.0, max_retries=0)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            if len(client.calls) == 1:
                raise dia.DiaError("rate limited", 429)
            return 200, []

        client._chat_stream_once = fake_once

        # 先把会话钉在 a 上
        client.auth.bind_session("sess-x", "a")
        result = client._chat_stream({}, session_id="sess-x")
        check("429 in sticky session switched to b",
              client.calls == ["a", "b"], str(client.calls))
        check("429 in sticky session succeeded", result == (200, []))
        check("429 in sticky session rebound to b",
              client.auth.session_account("sess-x") == "b")
        check("429 in sticky session left a disabled",
              client.auth.account_disabled("a"))


def test_progress_test_uses_explicit_account() -> None:
    """指定账号探测：即使会话绑在别的账号上，也只走指定账号且不写绑定。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(backoff_base=0.0, backoff_max=0.0, max_retries=0)
        client = _bare_client(_two_account_state(Path(root)), settings)

        def fake_once(payload, **kw):
            client.calls.append(client.auth.current_account_id())
            return 200, []

        client._chat_stream_once = fake_once
        client.auth.bind_session("probe-session", "a")

        client._chat_stream({}, session_id="probe-session", account_id="b")
        check("explicit account overrides sticky binding",
              client.calls == ["b"], str(client.calls))
        check("explicit probe does not rewrite binding",
              client.auth.session_account("probe-session") == "a")


def test_sticky_session_ttl() -> None:
    """绑定超时或格式不对就清理；0 表示不限时。"""
    import time

    with tempfile.TemporaryDirectory() as root:
        state = _two_account_state(Path(root))
        auth = DiaAuth(state_dir=state, device_identity=False, sticky_ttl=60.0)

        auth.bind_session("s1", "a")
        check("fresh binding valid", auth.session_account("s1") == "a")

        def age(entry):
            saved = entry.get("sessions") or {}
            if "s1" in saved:
                saved["s1"]["at"] = time.time() - 61
        state_mod.update_accounts(state, age)
        check("expired binding cleared", auth.session_account("s1") == "")
        saved = state_mod.load_accounts(state).get("sessions") or {}
        check("expired binding removed from file", "s1" not in saved)

        # 格式不对：解析失败，清理
        state_mod.update_accounts(
            state, lambda entry: entry.__setitem__("sessions", {"s2": "a"}))
        check("bad binding cleared", auth.session_account("s2") == "")
        saved = state_mod.load_accounts(state).get("sessions") or {}
        check("bad binding removed from file", "s2" not in saved)

        # 坏时间戳：清理
        state_mod.update_accounts(
            state, lambda entry: entry.__setitem__(
                "sessions", {"s3": {"account": "a", "at": "bad"}}))
        check("bad timestamp cleared", auth.session_account("s3") == "")

        # ttl=0：绑定不受时限约束
        auth.sticky_ttl = 0.0
        auth.bind_session("s4", "b")
        check("ttl zero keeps fresh binding", auth.session_account("s4") == "b")
        state_mod.update_accounts(
            state, lambda entry: entry["sessions"].__setitem__(
                "s4", {"account": "b", "at": time.time() - 99999}))
        check("ttl zero ignores age", auth.session_account("s4") == "b")

        # load() 启动时整体清理坏格式与过期绑定
        state_mod.update_accounts(
            state, lambda entry: entry.__setitem__("sessions", {
                "good": {"account": "a", "at": time.time()},
                "old": {"account": "a", "at": time.time() - 99999},
                "bad": "a",
            }))
        auth.sticky_ttl = 60.0
        auth.load()
        saved = state_mod.load_accounts(state).get("sessions") or {}
        check("prune keeps fresh", "good" in saved)
        check("prune drops expired", "old" not in saved)
        check("prune drops malformed", "bad" not in saved)


def test_cloudflare_block() -> None:
    page = "<title>Attention Required! | Cloudflare</title>"
    check("cf block detected", is_cloudflare_block(403, page))
    check("cf ignored on 200", not is_cloudflare_block(200, page))
    check("cf ignored on json", not is_cloudflare_block(403, '{"error":"forbidden"}'))
    exc = dia.DiaError(CLOUDFLARE_BLOCK_MESSAGE, 403, blocked=True)
    check("cf block no failover", not dia.DiaClient._should_failover(exc))
    normal = dia.DiaError("forbidden", 403)
    check("plain 403 still fails over", dia.DiaClient._should_failover(normal))


def test_tool_filter() -> None:
    body = {
        "model": "claude-opus-5-5",
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"name": "Bash", "input_schema": {"type": "object"}},
            {"name": "Read", "input_schema": {"type": "object"}},
            {"name": "mcp__dia-tools__search_web", "input_schema": {"type": "object"}},
            {"name": "Agent", "input_schema": {"type": "object"}},
            {"name": "mcp__anysearch__search", "input_schema": {"type": "object"}},
        ],
    }
    payload = dia.build_chat_payload(body)
    names = [t["name"] for t in payload.get("tools", [])]
    check("tool filter keeps known", names == [
        "Bash", "Read", "mcp__dia-tools__search_web"], str(names))

    only_unknown = {
        "model": "claude-opus-5-5",
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"name": "Agent"}],
    }
    check("tool filter drops empty tools",
          "tools" not in dia.build_chat_payload(only_unknown))

    unfiltered = dia.build_chat_payload(body, allowed_tools=None)
    check("tool filter can be disabled",
          len(unfiltered.get("tools", [])) == 5, str(unfiltered.get("tools")))


def test_tool_bridge() -> None:
    body = {
        "model": "claude-opus-5-5",
        "system": "be brief",
        "messages": [
            {"role": "user", "content": "run it"},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "calling"},
                    {"type": "tool_use", "id": "toolu_a", "name": "Agent",
                     "input": {"prompt": "hi"}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_a",
                     "content": [{"type": "text", "text": "done"}]}
                ],
            },
        ],
        "tools": [
            {"name": "Bash", "description": "run", "input_schema": {"type": "object"}},
            {"name": "Agent", "description": "spawn a subagent",
             "input_schema": {"type": "object",
                              "properties": {"prompt": {"type": "string"}},
                              "required": ["prompt"]}},
        ],
        "tool_choice": {"type": "tool", "name": "Agent"},
    }
    payload = dia.build_chat_payload(body)
    native = [t["name"] for t in payload.get("tools", [])]
    check("bridge keeps native tools", native == ["Bash"], str(native))
    system = payload["system"]
    check("bridge adds tool list",
          "<client_tools>" in system and "Agent(prompt*:string)" in system, system[-400:])
    check("bridge adds call format",
          '<client_tool_call>{"name":"TOOL_NAME"' in system)
    check("bridge keeps original system", system.startswith("be brief"))
    check("bridge drops bridged tool_choice", "tool_choice" not in payload)
    check("bridge asks for the chosen tool", "the client requests `Agent`" in system)
    history = json.dumps(payload["messages"], ensure_ascii=False)
    check("bridge rewrites tool_use", "toolu_a" in history and '"type": "tool_use"' not in history,
          history)
    check("bridge rewrites tool_result", "<client_tool_result" in history, history)

    off = dia.build_chat_payload(body, bridge=False)
    check("bridge can be disabled",
          "client_tools" not in str(off.get("system")) and "tools" in off)

    clean, calls = dia.toolbridge.parse_tool_calls(
        "thinking\n```xml\n"
        '<client_tool_call>{"name":"Agent","arguments":{"prompt":"x"}}'
        "</client_tool_call>\n```\n"
    )
    check("parse strips fence", clean == "thinking", repr(clean))
    check("parse reads call",
          calls == [{"name": "Agent", "input": {"prompt": "x"}}], str(calls))

    raw = 'ok ```xml\n<client_tool_call>{"name":"Agent","arguments":{}}' \
          "</client_tool_call>\n``` done"
    leaked: list[str] = []
    kept: list[str] = []
    sizes: list[str] = []
    for step in (1, 2, 3, 7):
        flt = dia.toolbridge.ToolCallStreamFilter()
        out = "".join(flt.feed(raw[i:i + step]) for i in range(0, len(raw), step))
        tail, calls = flt.finish()
        text = out + tail
        if "<client_tool_call>" in text or "```" in text:
            leaked.append(f"step={step}:{text!r}")
        if "ok" not in text or "done" not in text:
            kept.append(f"step={step}:{text!r}")
        if len(calls) != 1 or calls[0]["name"] != "Agent":
            sizes.append(f"step={step}:{calls!r}")
    check("stream filter hides markup", not leaked, str(leaked))
    check("stream filter keeps text", not kept, str(kept))
    check("stream filter keeps call", not sizes, str(sizes))

    # 流在闭合围栏中途结束：不能把 ``` 漏进正文
    partial = ('ok ```xml\n<client_tool_call>{"name":"Agent","arguments":{}}'
               "</client_tool_call>\n```")
    for step in (1, 4, 9):
        flt = dia.toolbridge.ToolCallStreamFilter()
        out = "".join(flt.feed(partial[i:i + step])
                      for i in range(0, len(partial), step))
        tail, calls = flt.finish()
        text = out + tail
        check(f"stream filter drops dangling fence step={step}",
              "`" not in text and "ok" in text and len(calls) == 1, repr(text))

    events = [
        {"type": "message_start", "message": {"model": "claude-opus-5-5"}},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta", "text": "hi ```xml\n<client_tool_call>"}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta",
                   "text": '{"name":"Agent","arguments":{"prompt":"x"}}'}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta", "text": "</client_tool_call>\n```"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]
    bridged_events = list(dia.toolbridge.bridge_stream(events))
    starts = [e for e in bridged_events if e.get("type") == "content_block_start"]
    deltas = [e for e in bridged_events if e.get("type") == "content_block_delta"]
    stop = [e for e in bridged_events if e.get("type") == "message_delta"]
    check("stream bridge adds tool block",
          any(e["content_block"]["type"] == "tool_use" and
              e["content_block"]["name"] == "Agent" for e in starts), str(starts))
    check("stream bridge emits input json",
          any(d["delta"].get("type") == "input_json_delta" for d in deltas), str(deltas))
    check("stream bridge keeps text",
          "".join(d["delta"].get("text") or "" for d in deltas).strip() == "hi",
          str(deltas))
    check("stream bridge sets tool_use stop",
          stop and stop[-1]["delta"]["stop_reason"] == "tool_use", str(stop))

    class FakeClient(dia.DiaClient):
        def __init__(self) -> None:
            self.settings = SimpleNamespace()

        def _chat_stream(self, payload, url=None, path=None, session_id=None,
                         account_id=None):
            return 200, iter(events)

    message = FakeClient().complete({"model": "claude-opus-5-5",
                                     "messages": [{"role": "user", "content": "go"}]})
    kinds = [b["type"] for b in message["content"]]
    check("complete keeps text block", "text" in kinds, str(message["content"]))
    check("complete returns tool_use",
          any(b["type"] == "tool_use" and b["input"] == {"prompt": "x"}
              for b in message["content"]), str(message["content"]))
    check("complete stop_reason", message["stop_reason"] == "tool_use",
          message["stop_reason"])


def test_mcp_bridge() -> None:
    body = {
        "model": "claude-opus-5-5",
        "messages": [
            {"role": "user", "content": "read it"},
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "toolu_m1",
                     "name": "mcp__filesystem__read_file",
                     "input": {"path": "a.txt"}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_m1",
                     "is_error": True,
                     "content": [
                         {"type": "text", "text": "ENOENT"},
                         {"type": "image",
                          "source": {"type": "base64", "data": "A" * 5000}},
                     ]}
                ],
            },
        ],
        "tools": [
            {"name": "mcp__dia-tools__search_web", "description": "dia web search",
             "input_schema": {"type": "object",
                              "properties": {"query": {"type": "string"}},
                              "required": ["query"]}},
            {"name": "mcp__filesystem__read_file", "description": "read a file",
             "input_schema": {"type": "object",
                              "properties": {"path": {"type": "string"}},
                              "required": ["path"]}},
            {"name": "mcp__anysearch__batch_search", "description": "parallel search",
             "input_schema": {"type": "object", "properties": {}}},
        ],
    }
    payload = dia.build_chat_payload(body)
    native = [t["name"] for t in payload.get("tools", [])]
    check("mcp keeps dia native tool", native == ["mcp__dia-tools__search_web"], str(native))
    system = payload["system"]
    check("mcp tools listed",
          "mcp__filesystem__read_file(path*:string)" in system
          and "mcp__anysearch__batch_search" in system, system[:300])
    check("mcp note present", "MCP servers attached to the client" in system, system)
    hist = payload["messages"]
    call_text = hist[1]["content"][0]["text"]
    check("mcp history call rewritten",
          call_text.startswith("```xml\n<client_tool_call>")
          and '"name":"mcp__filesystem__read_file"' in call_text
          and all(b["type"] != "tool_use" for b in hist[1]["content"]), call_text)
    res_text = hist[2]["content"][0]["text"]
    check("mcp history result rewritten",
          res_text.startswith(
              '<client_tool_result tool_use_id="toolu_m1" is_error="true">')
          and "ENOENT" in res_text, res_text)
    check("mcp image result not dumped",
          "[image block omitted]" in res_text and "AAAA" not in res_text, res_text[:200])

    clean, calls = dia.toolbridge.parse_tool_calls(
        "```xml\n"
        '<client_tool_call>{"name":"mcp__filesystem__read_file",'
        '"arguments":{"path":"a.txt"}}</client_tool_call>\n```'
    )
    check("mcp call parsed", clean == "" and calls and
          calls[0]["name"] == "mcp__filesystem__read_file", str(calls))

    events = [
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta",
                   "text": '<client_tool_call>{"name":"mcp__filesystem__read_file",'
                           '"arguments":{"path":"a.txt"}}</client_tool_call>'}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
    ]
    starts = [e for e in dia.toolbridge.bridge_stream(events)
              if e.get("type") == "content_block_start"]
    check("mcp stream keeps full name",
          any(e["content_block"].get("name") == "mcp__filesystem__read_file"
              for e in starts), str(starts))
    check("mcp detection", dia.toolbridge.is_mcp_tool("mcp__a__b")
          and not dia.toolbridge.is_mcp_tool("Bash"))


def test_stream_event_filter() -> None:
    events = [
        {"type": "message_start", "message": {"model": "claude-opus-5-5"}},
        {"type": "safety_check_result", "result": "allowed", "error": "",
         "advisories": []},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta", "text": "hi"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "context_usage", "used": 12},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]

    class Fake(dia.DiaClient):
        def __init__(self) -> None:
            self.settings = SimpleNamespace()

        def _chat_stream_live(self, payload, url=None, path=None, session_id=None):
            yield from events

    got = [e["event"] for e in Fake().stream({"model": "x", "messages": []})]
    check("stream drops safety_check_result",
          "safety_check_result" not in got, str(got))
    check("stream drops unknown events", "context_usage" not in got, str(got))
    check("stream keeps anthropic events", got == [
        "message_start", "content_block_start", "content_block_delta",
        "content_block_stop", "message_delta", "message_stop"], str(got))

    blocked = [{"type": "safety_check_result", "result": "refused",
                "error": "claude-opus-5-5 refused this request (safety filter: ...)"}]

    class Blocked(Fake):
        def _chat_stream_live(self, payload, url=None, path=None, session_id=None):
            yield from blocked

    out = list(Blocked().stream({"model": "x", "messages": []}))
    check("blocked safety becomes error event",
          len(out) == 1 and out[0]["event"] == "error"
          and "refused this request" in out[0]["data"]["error"]["message"],
          str(out))


def test_tool_pair_repair() -> None:
    tb = dia.toolbridge
    # 1) 结尾悬空 tool_use：补一条 user 消息收纳结果
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {}},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    check("repair appends synthetic result",
          actions and out[-1]["role"] == "user"
          and out[-1]["content"][0]["tool_use_id"] == "t1"
          and out[-1]["content"][0]["is_error"] is True, str(actions))

    # 2) 下一条 user 消息缺该结果：补在头部，不动原内容
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t2", "name": "Bash", "input": {}},
        ]},
        {"role": "user", "content": [{"type": "text", "text": "hi"}]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    content = out[2]["content"]
    check("repair prepends into next user message",
          content[0]["tool_use_id"] == "t2"
          and content[1]["type"] == "text"
          and len(out) == 3, str(content))

    # 3) 找不到来源的 tool_result：丢掉
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [{"type": "text", "text": "ok"}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "ghost", "content": "x"},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    check("repair drops orphan result",
          any("orphan" in a for a in actions)
          and out[2]["content"][0]["type"] != "tool_result", str(out[2]))

    # 4) 配对完好：不动
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t3", "name": "Bash", "input": {}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t3", "content": "done"},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    check("repair leaves valid pairs alone", out is msgs and not actions,
          f"{actions} {out is msgs}")

    # 5) 级联：孤儿结果被丢后，上一条 tool_use 变悬空，同一轮要补上
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t5", "name": "Bash", "input": {}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "ghost", "content": "x"},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    check("repair handles cascade in one call",
          len(actions) == 2
          and out[2]["content"][0]["type"] == "tool_result"
          and out[2]["content"][0]["tool_use_id"] == "t5", f"{actions} {out[2]}")

    # 6) tool_result 必须整体排到消息最前（Bedrock 只看开头连续段）
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "a1", "name": "Bash", "input": {}},
            {"type": "tool_use", "id": "a2", "name": "Bash", "input": {}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "a1", "content": "x"},
            {"type": "text", "text": "note"},
            {"type": "tool_result", "tool_use_id": "a2", "content": "y"},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    types = [b["type"] for b in out[2]["content"]]
    check("repair orders results first",
          types == ["tool_result", "tool_result", "text"]
          and any("reorder" in a for a in actions), f"{types} {actions}")

    # 7) 结果前面有文本块时同样前移
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "b1", "name": "Read", "input": {}},
        ]},
        {"role": "user", "content": [
            {"type": "text", "text": "prefix"},
            {"type": "tool_result", "tool_use_id": "b1", "content": "z"},
        ]},
    ]
    out, _ = tb.repair_tool_pairs(msgs)
    check("repair moves leading text after results",
          [b["type"] for b in out[2]["content"]] == ["tool_result", "text"],
          str(out[2]["content"]))

    # 8) role=system 夹在中间时，配对判断要跳过它，别把真结果换成假结果
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "s1", "name": "Bash", "input": {}},
        ]},
        {"role": "system", "content": "reminder"},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "s1", "content": "done"},
        ]},
    ]
    out, actions = tb.repair_tool_pairs(msgs)
    check("repair skips system messages when pairing",
          not actions and out[3]["content"][0].get("tool_use_id") == "s1"
          and len(out) == 4, f"{actions} {out[3]}")

    # 9) 多文本块：第二块里的桥接调用也要解析出来，不能漏到正文
    events = [
        {"type": "message_start"},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta", "text": "first. "}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1,
         "content_block": {"type": "tool_use", "id": "t_b", "name": "Bash",
                           "input": {}}},
        {"type": "content_block_stop", "index": 1},
        {"type": "content_block_start", "index": 2,
         "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 2,
         "delta": {"type": "text_delta",
                   "text": 'second ```xml\n<client_tool_call>'
                           '{"name":"Agent","arguments":{"prompt":"q"}}'
                           "</client_tool_call>\n```"}},
        {"type": "content_block_stop", "index": 2},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]
    bridged = list(tb.bridge_stream(events))
    text = "".join(
        e["delta"].get("text") or "" for e in bridged
        if e.get("type") == "content_block_delta"
    )
    added = [
        e["content_block"] for e in bridged
        if e.get("type") == "content_block_start"
        and e["content_block"].get("type") == "tool_use"
        and e["content_block"].get("name") == "Agent"
    ]
    stop = [e for e in bridged if e.get("type") == "message_delta"]
    check("multi text blocks keep markups out of text",
          "<client_tool_call>" not in text and "`" not in text
          and "first." in text and "second" in text, repr(text))
    check("multi text blocks parse second call", len(added) == 1, str(added))
    check("multi text blocks set stop_reason",
          stop and stop[-1]["delta"]["stop_reason"] == "tool_use", str(stop))

    # 10) 桥接改写先跑：bridged tool_use 变文本后不再需要配对
    payload = dia.build_chat_payload({
        "model": "claude-opus-5-5",
        "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t4", "name": "Agent", "input": {}},
            ]},
        ],
        "tools": [{"name": "Agent", "description": "spawn",
                   "input_schema": {"type": "object"}}],
    })
    tail = payload["messages"][-1]
    check("bridged dangling call becomes text",
          tail["role"] == "assistant" and tail["content"][0]["type"] == "text"
          and "<client_tool_call>" in tail["content"][0]["text"], str(tail))


def test_stream_is_lazy() -> None:
    consumed: list[int] = []

    class Lazy(dia.DiaClient):
        def __init__(self) -> None:
            self.settings = SimpleNamespace()

        def _chat_stream_live(self, payload, url=None, path=None, session_id=None):
            for i in range(5):
                consumed.append(i)
                yield {"type": "content_block_delta", "index": 0,
                       "delta": {"type": "text_delta", "text": f"t{i}"}}

    gen = Lazy().stream({"model": "x", "messages": []})
    first = next(gen)
    check("stream forwards before upstream ends",
          consumed == [0] and first["data"]["delta"]["text"] == "t0",
          f"consumed={consumed} first={first}")


def test_bridge_markup_variants() -> None:
    """模型写调用块的几种变体：不能把 xml/``` 漏进正文。"""
    tb = dia.toolbridge
    call = '<client_tool_call>{"name":"X","arguments":{}}</client_tool_call>'
    cases = {
        "plain fence": f"```xml\n{call}\n```",
        "fence closed with lang": f"```xml\n{call}\n```xml",
        "bare lang before call": f"xml\n{call}",
        "bare lang + fenced close": f"xml\n{call}\n```xml",
        "no fence": call,
        "text around": f"Let me call it.\n```xml\n{call}\n```\nDone.",
    }
    leaked: list[str] = []
    missed: list[str] = []
    for label, body in cases.items():
        for step in (1, 2, 5, 1000):
            events = [{"type": "content_block_start", "index": 0,
                       "content_block": {"type": "text", "text": ""}}]
            for i in range(0, len(body), step):
                events.append({"type": "content_block_delta", "index": 0,
                               "delta": {"type": "text_delta",
                                         "text": body[i:i + step]}})
            events += [{"type": "content_block_stop", "index": 0},
                       {"type": "message_delta",
                        "delta": {"stop_reason": "end_turn"}}]
            text = ""
            calls = 0
            for ev in tb.bridge_stream(events):
                if ev.get("type") == "content_block_delta":
                    text += ev["delta"].get("text") or ""
                if (ev.get("type") == "content_block_start"
                        and ev["content_block"].get("type") == "tool_use"):
                    calls += 1
            if "xml" in text.lower() or "`" in text:
                leaked.append(f"{label}@{step}: {text!r}")
            if calls != 1:
                missed.append(f"{label}@{step}: calls={calls}")
        clean, parsed = tb.parse_tool_calls(body)
        if "xml" in clean.lower() or "`" in clean:
            leaked.append(f"{label}@整段: {clean!r}")
        if len(parsed) != 1:
            missed.append(f"{label}@整段: {parsed!r}")
    check("markup variants leave no xml/backticks", not leaked, str(leaked))
    check("markup variants still parse one call", not missed, str(missed))


def test_session_id() -> None:
    body = {"model": "claude-opus-5-5",
            "messages": [{"role": "user", "content": "hello"}]}

    first = dia._stable_session_id("a", body["messages"])
    again = dia._stable_session_id("a", body["messages"])
    other_acct = dia._stable_session_id("b", body["messages"])
    check("session id is stable", first == again, f"{first} != {again}")
    check("session id differs per account", first != other_acct)
    check("session id is uuid", len(first) == 36 and first.count("-") == 4, first)

    longer = {"messages": body["messages"] + [
        {"role": "assistant", "content": [{"type": "text", "text": "hi"}]},
        {"role": "user", "content": "second turn"},
    ]}
    check("session id survives extra turns",
          dia._stable_session_id("a", longer["messages"]) == first)

    given = dia._session_from_request({}, {"x-bcny-session-id": "ABC-123"})
    check("session id from header", given == "ABC-123", given)
    from_meta = dia._session_from_request(
        {"metadata": {"user_id": json.dumps({"session_id": "META-1"})}}, None)
    check("session id from metadata", from_meta == "META-1", from_meta)
    check("session id absent", dia._session_from_request({}, None) == "")

    payload = dia.build_chat_payload(body, session_id="SESSION-X")
    meta = json.loads(payload["metadata"]["user_id"])
    check("payload carries session id", meta["session_id"] == "SESSION-X", str(meta))
    check("payload has identity fields", "device_id" in meta and "account_uuid" in meta,
          str(meta))

    filled = dia.build_chat_payload(
        body, session_id="S", device_id="DEV-1", account_uuid="ACC-1")
    meta = json.loads(filled["metadata"]["user_id"])
    check("payload uses real identity",
          meta["device_id"] == "DEV-1" and meta["account_uuid"] == "ACC-1", str(meta))

    # 从 access token 的 sub 里取账号 UUID
    # account_uuid 取自 OAuth 账号对象，没有就是空串（同官方客户端）
    from src.auth import Credentials, DiaAuth
    check("account uuid empty without oauth account",
          Credentials(user_id="712020:abc").account_uuid() == "",
          Credentials(user_id="712020:abc").account_uuid())
    with_oauth = Credentials(oauth_account={"accountUuid": "OAuth-1"})
    check("account uuid from oauth account",
          with_oauth.account_uuid() == "OAuth-1", with_oauth.account_uuid())
    check("oauth account survives serialization",
          Credentials.from_dict(with_oauth.to_dict()).account_uuid() == "OAuth-1")

    # device_id 是 64 位小写 hex，且持久化复用
    import re as _re
    with tempfile.TemporaryDirectory() as root:
        state = Path(root)
        (state / ACCOUNTS_NAME).write_text("{}", encoding="utf-8")
        a1 = DiaAuth(state_dir=state, device_identity=True)
        d1 = a1.device_id()
        d2 = DiaAuth(state_dir=state, device_identity=True).device_id()
        check("device id is 64 hex", bool(_re.fullmatch(r"[0-9a-f]{64}", d1)), d1)
        check("device id persists", d1 == d2, f"{d1} != {d2}")
        header = a1.signed_device_header()
        check("device header has id and payload", ":" in header and header != d1,
              header[:40])

    class Headers(dia.DiaClient):
        def __init__(self) -> None:
            self.settings = SimpleNamespace(
                client_version="Dia Windows 1.9.0 (292)", environment="Release",
                device_identity=False)
            self._wt = None
            self.auth = SimpleNamespace(current_account_id=lambda: "a")

    creds = SimpleNamespace(access_token="tok")
    client = Headers()
    headers = client._headers(True, creds, session_id="SESSION-X")
    check("headers send session id", headers.get("X-Bcny-Session-Id") == "SESSION-X",
          str(headers))
    check("headers send anthropic version",
          headers.get("Anthropic-Version") == "2023-06-01", str(headers))
    betas = headers.get("Anthropic-Beta", "")
    check("headers send anthropic beta",
          "interleaved-thinking-2025-05-14" in betas
          and "tool-search-tool-2025-10-19" in betas, betas)
    other = Headers()._headers(True, creds, session_id="SESSION-X")
    check("headers keep message id per request",
          headers.get("X-BCNY-Message-Id") != other.get("X-BCNY-Message-Id"))

    # /aiproxy 是后台任务，不该带 anthropic-* 与会话头
    proxy = client._headers(True, creds, session_id="SESSION-X", path="/aiproxy")
    check("proxy headers drop anthropic version", "Anthropic-Version" not in proxy,
          str(proxy))
    check("proxy headers drop anthropic beta", "Anthropic-Beta" not in proxy, str(proxy))
    check("proxy headers drop session id", "X-Bcny-Session-Id" not in proxy, str(proxy))
    check("proxy headers use request id",
          proxy.get("X-Request-Id", "") == proxy.get("X-Request-Id", "").upper()
          and proxy.get("X-Request-Id"), str(proxy))
    check("proxy headers set cache control",
          proxy.get("Cache-Control") == "no-cache", str(proxy))

    chat = client._headers(True, creds, session_id="SESSION-X", path="/claude/messages")
    check("chat headers keep session id",
          chat.get("X-Bcny-Session-Id") == "SESSION-X", str(chat))
    check("chat headers drop proxy request id", "X-Request-Id" not in chat, str(chat))


def test_rate_limit_disable() -> None:
    """429 后账号永久禁用（只手动恢复），禁用期跳过轮转。"""
    with tempfile.TemporaryDirectory() as root:
        settings = SimpleNamespace(auto_switch=True, backoff_base=0.0,
                                   backoff_max=0.0, max_retries=2)
        client = _bare_client(_two_account_state(Path(root)), settings)
        auth = client.auth

        def too_many(payload, **kw):
            client.calls.append(auth.current_account_id())
            raise dia.DiaError("rate limited", 429)

        client._chat_stream_once = too_many
        try:
            client._chat_stream({})
        except dia.DiaError:
            pass
        check("429 uses each account once",
              client.calls == ["a", "b"], str(client.calls))
        check("429 disables account", auth.account_disabled("a"))
        check("disabled account skipped",
              "a" not in client._account_order(), str(client._account_order()))
        # stays disabled after reload (no automatic cooldown)
        check("disable persists across reload",
              DiaAuth(state_dir=Path(root), device_identity=False).account_disabled("a"))

        auth.restore_account("a")
        check("manual restore clears disable", not auth.account_disabled("a"))
        check("restored account back in rotation",
              "a" in client._account_order(), str(client._account_order()))


def test_store_keeps_existing_accounts() -> None:
    """新增账号不覆盖已有账号，也不改变它们的 token。"""
    with tempfile.TemporaryDirectory() as root:
        state = Path(root)
        (state / ACCOUNTS_NAME).write_text(json.dumps({
            "accounts": {
                "old": {"name": "old", "access_token": "tok-old", "expires_at": 9999999999},
            },
        }), encoding="utf-8")
        auth = DiaAuth(state_dir=state, device_identity=False)
        auth._store_credentials(
            {"credentials": {"accessToken": "tok-new", "expiresIn": 3600}}, "new")
        check("new account stored", len(auth.list_accounts()) == 2)
        auth.switch_account("old")
        check("old token untouched", auth.current_credentials().access_token == "tok-old")


def test_proxy_modes() -> None:
    from src.proxycfg import resolve_proxy
    s = SimpleNamespace(proxy_mode="none", proxy_url="")
    check("proxy none is direct", resolve_proxy(s) == "")
    s.proxy_mode = "fixed"
    s.proxy_url = "http://127.0.0.1:7890"
    check("proxy fixed", resolve_proxy(s) == "http://127.0.0.1:7890")
    s.proxy_mode = "system"
    s.proxy_url = "ignored"
    check("proxy system ignores fixed url", resolve_proxy(s) != "ignored")


def test_settings_persist() -> None:
    import tempfile as _tf
    from src.config import Settings
    with _tf.TemporaryDirectory() as root:
        s = Settings(state_dir=Path(root))
        s.proxy_mode = "fixed"
        s.proxy_url = "http://127.0.0.1:10809"
        s.max_retries = 5
        s.save()
        s2 = Settings(state_dir=Path(root))
        s2.load()
        check("settings proxy persisted", s2.proxy_mode == "fixed" and s2.proxy_url == "http://127.0.0.1:10809")
        check("settings retries persisted", s2.max_retries == 5)


def test_all_checks_passed() -> None:
    """让 pytest 也能看到 check() 的失败（否则整轮永远绿灯）。"""
    assert not FAIL, FAIL


if __name__ == "__main__":
    test_ed25519()
    test_account_store()
    test_convert()
    test_stream()
    test_failover()
    test_error_body_decrypt()
    test_backoff()
    test_rate_limit_disable()
    test_store_keeps_existing_accounts()
    test_duplicate_name_gets_suffix()
    test_reuse_updates_in_place()
    test_store_records_email_and_name()
    test_rename_account()
    test_proxy_modes()
    test_settings_persist()
    test_470_is_not_rate_limit()
    test_auto_select_account()
    test_sticky_session()
    test_sticky_session_429_switches_within_request()
    test_progress_test_uses_explicit_account()
    test_sticky_session_ttl()
    test_cloudflare_block()
    test_tool_filter()
    test_tool_bridge()
    test_mcp_bridge()
    test_stream_event_filter()
    test_tool_pair_repair()
    test_stream_is_lazy()
    test_bridge_markup_variants()
    test_session_id()
    print()
    if FAIL:
        print("FAILED:", FAIL)
        raise SystemExit(1)
    print("ALL DIRECT TESTS PASSED")
