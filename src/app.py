"""FastAPI app: Anthropic Messages API -> Dia."""
from __future__ import annotations

import json
import logging
import time

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from . import __version__
from .auth import DiaAuthError
from .config import Settings
from .client import DiaClient, DiaError
from .logs import install as install_logs, stream as stream_logs
from .web import MANAGER_HTML_PATH

log = logging.getLogger("src")

MODEL_IDS = [
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-opus-4-8",
    "claude-opus-4-6",
    "claude-sonnet-5-5",
    "claude-sonnet-5",
    "claude-haiku-5-5",
]


def _error(status: int, message: str, kind: str = "api_error") -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"type": "error", "error": {"type": kind, "message": message}},
    )


def _sse(event: str, data: dict) -> bytes:
    return (
        f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
    ).encode("utf-8")


def _stream_client(client: DiaClient, body: dict, model: str,
                   headers: dict | None = None):
    try:
        for event in client.stream(body, headers=headers):
            yield _sse(event["event"], event["data"])
    except Exception as exc:  # noqa: BLE001
        status = getattr(exc, "status", 500)
        kind = (
            "authentication_error" if status == 401
            else "rate_limit_error" if status == 429
            else "api_error"
        )
        yield _sse(
            "error",
            {"type": "error", "error": {"type": kind, "message": str(exc)}},
        )


def create_app(settings: Settings) -> FastAPI:
    client = DiaClient(settings)
    dia_auth = client.auth

    install_logs()
    app = FastAPI(title="Dia2API", version=__version__)
    app.state.settings = settings

    def _account_response() -> dict:
        return {"accounts": dia_auth.list_accounts()}

    @app.get("/", response_class=FileResponse)
    async def account_page():
        return FileResponse(MANAGER_HTML_PATH, media_type="text/html")

    @app.get("/auth/accounts")
    async def auth_accounts(request: Request):
        return _account_response()

    @app.post("/auth/method")
    async def auth_method(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        email = str((body or {}).get("email") or "").strip()
        if not email or "@" not in email:
            return _error(400, "valid email is required", "invalid_request_error")
        try:
            return await run_in_threadpool(dia_auth.begin_sso, email)
        except DiaAuthError as exc:
            return _error(exc.status or 502, str(exc), "api_error")

    @app.post("/auth/complete")
    async def auth_complete(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        body = body or {}
        email = str(body.get("email") or "").strip()
        code = str(body.get("code") or body.get("oidc_code") or "")
        state = str(body.get("state") or "")
        name = str(body.get("name") or "").strip()
        if not email or not code or not state:
            return _error(400, "email, code and state are required", "invalid_request_error")
        try:
            creds = await run_in_threadpool(dia_auth.signin_sso, email, code, state, name)
        except DiaAuthError as exc:
            return _error(exc.status or 502, str(exc), "authentication_error")
        # 每个账号用自己的 watchtower 会话密钥；请求时会按选中账号重新加载。
        if creds and creds.name:
            client.use_account(creds.name)
        return _account_response()

    @app.post("/auth/remove")
    async def auth_remove(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        account_id = str((body or {}).get("account_id") or "")
        if not account_id:
            return _error(400, "account_id is required", "invalid_request_error")
        try:
            await run_in_threadpool(dia_auth.remove_account, account_id)
        except DiaAuthError as exc:
            return _error(exc.status or 404, str(exc), "invalid_request_error")
        # 被删账号的会话密钥不再需要；下次请求按新选中的账号重新加载
        client.reset_session_key()
        return _account_response()

    @app.post("/auth/test")
    async def auth_test(request: Request):
        """用指定账号发一条 opus5.5 消息，验证能否收到回复。"""
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body or {}
        account_id = str(body.get("account_id") or "")
        if not account_id:
            return _error(400, "account_id is required", "invalid_request_error")
        probe = {
            "model": MODEL_IDS[0],
            "max_tokens": 64,
            "messages": [{"role": "user", "content": "只回复：OK"}],
        }
        try:
            def run():
                dia_auth.switch_account(account_id)
                client.use_account(account_id)
                result = client.complete(probe)
                reply = "".join(
                    str(block.get("text") or "")
                    for block in result.get("content", [])
                    if isinstance(block, dict) and block.get("type") == "text"
                )
                return {"ok": bool(reply.strip()), "reply": reply[:200],
                        "model": result.get("model") or ""}
            return await run_in_threadpool(run)
        except DiaError as exc:
            return {"ok": False, "error": str(exc)[:200]}
        except DiaAuthError as exc:
            return _error(exc.status or 404, str(exc), "invalid_request_error")

    @app.post("/auth/rename")
    async def auth_rename(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        body = body or {}
        account_id = str(body.get("account_id") or "")
        name = str(body.get("name") or "").strip()
        if not account_id or not name:
            return _error(400, "account_id and name are required", "invalid_request_error")
        try:
            await run_in_threadpool(dia_auth.rename_account, account_id, name)
        except DiaAuthError as exc:
            return _error(exc.status or 404, str(exc), "invalid_request_error")
        return _account_response()

    @app.post("/auth/restore")
    async def auth_restore(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        account_id = str((body or {}).get("account_id") or "")
        if not account_id:
            return _error(400, "account_id is required", "invalid_request_error")
        try:
            await run_in_threadpool(dia_auth.restore_account, account_id)
        except DiaAuthError as exc:
            return _error(exc.status or 404, str(exc), "invalid_request_error")
        return _account_response()

    @app.post("/auth/logout")
    async def auth_logout(request: Request):
        try:
            await run_in_threadpool(dia_auth.logout)
        except DiaAuthError as exc:
            return _error(exc.status or 502, str(exc), "authentication_error")
        client.reset_session_key()
        return _account_response()

    @app.post("/auth/refresh")
    async def auth_refresh(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        account_id = str((body or {}).get("account_id") or "")
        try:
            await run_in_threadpool(dia_auth.refresh, "", account_id)
        except DiaAuthError as exc:
            return _error(exc.status or 502, str(exc), "authentication_error")
        return _account_response()

    @app.get("/auth/status")
    async def auth_status(request: Request):
        """账号池概况：可用账号数决定能否对话。"""
        accounts = dia_auth.list_accounts()
        usable = [a for a in accounts if a["has_token"] and not a["disabled"]]
        return {
            "accounts": len(accounts),
            "usable": len(usable),
            "authenticated": bool(usable),
            "disabled": [a["name"] for a in accounts if a["disabled"]],
        }

    @app.get("/health")
    async def health() -> dict:
        info = {"status": "ok", "service": "Dia2API", "version": __version__}
        try:
            accounts = dia_auth.list_accounts()
            usable = [a for a in accounts if a["has_token"] and not a["disabled"]]
            info.update({
                "accounts": len(accounts),
                "usable": len(usable),
                "authenticated": bool(usable),
            })
        except Exception:
            pass
        return info

    @app.get("/settings")
    async def get_settings(request: Request):
        return settings.public()

    @app.post("/settings")
    async def update_settings(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        if not isinstance(body, dict):
            return _error(400, "invalid JSON body", "invalid_request_error")
        if "tool_bridge" in body:
            settings.tool_bridge = bool(body["tool_bridge"])
        if "proxy_mode" in body:
            mode = str(body["proxy_mode"]).strip().lower()
            if mode not in ("system", "fixed", "none"):
                return _error(400, "proxy_mode must be system/fixed/none", "invalid_request_error")
            settings.proxy_mode = mode
        if "proxy_url" in body:
            settings.proxy_url = str(body["proxy_url"] or "").strip()
        for key, lo, hi in (("backoff_base", 0.0, 60.0), ("backoff_max", 0.0, 120.0)):
            if key in body:
                try:
                    value = float(body[key])
                except (TypeError, ValueError):
                    return _error(400, f"{key} must be a number", "invalid_request_error")
                settings.__dict__[key] = min(max(value, lo), hi)
        if "max_retries" in body:
            try:
                value = int(body["max_retries"])
            except (TypeError, ValueError):
                return _error(400, "max_retries must be an integer", "invalid_request_error")
            settings.max_retries = min(max(value, 0), 10)
        if "sticky_ttl" in body:
            try:
                value = float(body["sticky_ttl"])
            except (TypeError, ValueError):
                return _error(400, "sticky_ttl must be a number", "invalid_request_error")
            settings.sticky_ttl = min(max(value, 0), 86400)
            dia_auth.sticky_ttl = settings.sticky_ttl
        settings.save()
        log.info(
            "settings updated tool_bridge=%s backoff_base=%s "
            "backoff_max=%s max_retries=%s sticky_ttl=%s proxy=%s",
            settings.tool_bridge, settings.backoff_base,
            settings.backoff_max, settings.max_retries, settings.sticky_ttl,
            settings.proxy_resolver()(),
        )
        return settings.public()

    @app.get("/logs")
    async def logs(request: Request):
        return StreamingResponse(
            stream_logs(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    def models_payload() -> dict:
        return {
            "object": "list",
            "has_more": False,
            "data": [
                {
                    "id": model_id,
                    "type": "model",
                    "object": "model",
                    "display_name": model_id,
                    "created": 0,
                    "created_at": "1970-01-01T00:00:00Z",
                    "owned_by": "anthropic",
                }
                for model_id in MODEL_IDS
            ],
        }

    def count_tokens_payload(body: dict) -> dict:
        return {
            "input_tokens": max(
                1, len(json.dumps(body, ensure_ascii=False)) // 4
            )
        }

    @app.get("/v1/models")
    async def models(request: Request):
        return models_payload()

    @app.get("/v1/models/check")
    async def models_check(request: Request, model: str = ""):

        def probe(model_id: str) -> dict:
            body = {
                "model": model_id,
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "hi"}],
            }
            started = time.perf_counter()
            try:
                result = client.complete(body)
                return {
                    "model": model_id,
                    "ok": True,
                    "server_model": result.get("model"),
                    "ms": int((time.perf_counter() - started) * 1000),
                }
            except DiaError as exc:
                return {
                    "model": model_id,
                    "ok": False,
                    "status": exc.status,
                    "error": str(exc)[:200],
                    "ms": int((time.perf_counter() - started) * 1000),
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "model": model_id,
                    "ok": False,
                    "error": str(exc)[:200],
                    "ms": int((time.perf_counter() - started) * 1000),
                }

        targets = [model.strip()] if model.strip() else MODEL_IDS
        log.info("GET /v1/models/check models=%d", len(targets))
        results = await run_in_threadpool(lambda: [probe(m) for m in targets])
        return {"results": results}

    @app.post("/v1/messages/count_tokens")
    async def count_tokens(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        if not isinstance(body, dict):
            return _error(400, "invalid JSON body", "invalid_request_error")
        return count_tokens_payload(body)

    @app.post("/v1/context-labels")
    async def context_labels(request: Request):
        """Dia /aiproxy supertabs: label the working-context grid above a reply.

        Body: {user_question, assistant_message, cells?, current_header?}
        Returns: {header, labels:[{id,label}]}
        """
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        if not isinstance(body, dict):
            return _error(400, "invalid JSON body", "invalid_request_error")
        question = str(body.get("user_question") or "")
        answer = str(body.get("assistant_message") or "")
        cells = body.get("cells")
        if not isinstance(cells, list):
            cells = None
        log.info("POST /v1/context-labels cells=%d", len(cells or []))
        try:
            result = await run_in_threadpool(
                client.context_labels, question, answer, cells,
                current_header=str(body.get("current_header") or ""),
            )
        except DiaError as exc:
            log.warning("context-labels error: %s", exc)
            return _error(exc.status or 502, str(exc), "api_error")
        return JSONResponse(result)

    @app.post("/v1/messages")
    async def messages(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _error(400, "invalid JSON body", "invalid_request_error")
        if not isinstance(body, dict):
            return _error(400, "invalid JSON body", "invalid_request_error")

        messages_body = body.get("messages")
        if not isinstance(messages_body, list) or not messages_body:
            return _error(400, "messages is required", "invalid_request_error")

        model = body.get("model")
        if not isinstance(model, str) or not model.strip():
            return _error(400, "model is required", "invalid_request_error")
        model = model.strip()
        body["model"] = model
        stream = bool(body.get("stream"))
        req_headers = {k.lower(): v for k, v in request.headers.items()}
        log.info("POST /v1/messages model=%s stream=%s", model, stream)
        if stream:
            return StreamingResponse(
                _stream_client(client, body, model, req_headers),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )
        try:
            result = await run_in_threadpool(
                lambda: client.complete(body, headers=req_headers))
        except DiaError as exc:
            kind = (
                "authentication_error" if exc.status == 401
                else "rate_limit_error" if exc.status == 429
                else "api_error"
            )
            log.warning("client error: %s", exc)
            return _error(exc.status or 502, str(exc), kind)
        return JSONResponse(result)
    return app
