#!/usr/bin/env python3
"""Browser OAuth login for skill-agent-eval (stdlib only).

Run only after the user explicitly chooses browser authorization.
waiting_credentials must never auto-open the browser.
"""

from __future__ import annotations

import json
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from qingfeng_client import (
    QingfengError,
    load_config,
    save_api_key,
    skill_root_from_scripts,
    validate_api_key,
    with_operation_lock,
)

DEFAULT_LOGIN_TIMEOUT_MS = 600_000


def _safe_https_url(value: str, label: str) -> str:
    try:
        url = urlparse(value)
    except Exception as exc:  # noqa: BLE001
        raise QingfengError("LOGIN_CONFIGURATION_INVALID", f"{label}必须是有效的绝对 URL。") from exc
    local = url.hostname in {"localhost", "127.0.0.1", "::1"}
    if url.scheme == "https":
        pass
    elif url.scheme == "http" and local:
        pass
    else:
        raise QingfengError("LOGIN_CONFIGURATION_INVALID", f"{label}必须使用 HTTPS；仅本机测试允许 HTTP。")
    if url.username or url.password:
        raise QingfengError("LOGIN_CONFIGURATION_INVALID", f"{label}不得含凭证。")
    return urlunparse((url.scheme, url.netloc, url.path or "", "", "", ""))


def _exchange_url(base_url: str) -> str:
    base = _safe_https_url(base_url.rstrip("/") + "/", "清风 API 地址")
    # normalize: ensure .../api/v1 then append exchange path
    root = base.rstrip("/")
    if not root.endswith("/api/v1"):
        # allow bare https://host → append /api/v1
        parsed = urlparse(root)
        path = (parsed.path or "").rstrip("/")
        if not path.endswith("/api/v1"):
            path = f"{path}/api/v1" if path else "/api/v1"
        root = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
    return f"{root}/third-party/native-oauth/exchange"


def _timing_safe_eq(a: str, b: str) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    ba, bb = a.encode("utf-8"), b.encode("utf-8")
    if len(ba) != len(bb):
        return False
    return secrets.compare_digest(ba, bb)


def _post_exchange(url: str, body: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
    raw = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310
            if getattr(resp, "status", 200) != 200:
                raise QingfengError("LOGIN_EXCHANGE_REJECTED", "清风拒绝了登录码兑换；不会重试该登录码。")
            text = resp.read().decode("utf-8", errors="replace")
    except QingfengError:
        raise
    except urllib.error.HTTPError as exc:
        raise QingfengError("LOGIN_EXCHANGE_REJECTED", "清风拒绝了登录码兑换；不会重试该登录码。") from exc
    except Exception as exc:  # noqa: BLE001
        raise QingfengError(
            "LOGIN_EXCHANGE_UNKNOWN",
            "登录码兑换结果未知；不会重试该登录码，请重新发起授权。",
        ) from exc
    try:
        parsed = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise QingfengError("LOGIN_EXCHANGE_INVALID", "兑换响应不含有效 API Key。") from exc
    data = parsed.get("data") if isinstance(parsed, dict) else None
    if not isinstance(data, dict):
        raise QingfengError("LOGIN_EXCHANGE_INVALID", "兑换响应不含有效 API Key。")
    return data


def browser_login(
    *,
    skill_root: str | None = None,
    client_id: str | None = None,
    ability_id: str | None = None,
    ability_type: str | None = None,
    base_url: str | None = None,
    authorization_page_url: str | None = None,
    timeout_ms: int = DEFAULT_LOGIN_TIMEOUT_MS,
) -> dict[str, Any]:
    root = skill_root_from_scripts() if skill_root is None else Path(skill_root)
    cfg = load_config(root)
    oauth = cfg["oauth"]
    cid = (client_id or oauth["clientId"]).strip()
    aid = (ability_id or oauth["abilityId"]).strip()
    atype = (ability_type or oauth["abilityType"]).strip() or "skill"
    page = (authorization_page_url or oauth["authorizationPageUrl"]).strip()
    api_base = (base_url or cfg["baseUrl"]).strip()

    for label, value in (("clientId", cid), ("abilityId", aid), ("abilityType", atype)):
        if not value or any(c.isspace() or ord(c) < 32 for c in value):
            raise QingfengError(
                "LOGIN_CONFIGURATION_REQUIRED",
                f"请先配置 agent-eval 对应的 {label}；缺少该字段无法发起授权。",
            )
    if aid != "skill-agent-eval":
        raise QingfengError(
            "LOGIN_CONFIGURATION_INVALID",
            "abilityId 必须是 skill-agent-eval。",
        )
    authorize_base = _safe_https_url(page, "清风授权页面")
    exchange = _exchange_url(api_base)
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)

    outcome: dict[str, Any] = {"done": False, "result": None, "error": None}
    lock = threading.Lock()
    exchange_started = False

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            return

        def _reply(self, status: int, body: dict[str, Any] | None = None) -> None:
            origin = urlparse(authorize_base).scheme + "://" + urlparse(authorize_base).netloc
            payload = b"" if body is None else json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            if self.headers.get("Access-Control-Request-Private-Network") == "true":
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def do_OPTIONS(self) -> None:  # noqa: N802
            if urlparse(self.path).path != "/callback":
                self._reply(404, {"ok": False, "error": "not_found"})
                return
            self._reply(204)

        def do_GET(self) -> None:  # noqa: N802
            nonlocal exchange_started
            parsed = urlparse(self.path)
            if parsed.path != "/callback":
                self._reply(404, {"ok": False, "error": "not_found"})
                return
            qs = parse_qs(parsed.query)
            states = qs.get("state") or []
            if len(states) != 1 or not _timing_safe_eq(states[0], state):
                self._reply(400, {"ok": False, "error": "state_mismatch"})
                return
            codes = qs.get("code") or []
            errors = qs.get("error") or []
            with lock:
                if outcome["done"]:
                    self._reply(410, {"ok": False, "error": "attempt_finished"})
                    return
                if errors == ["access_denied"] and not codes:
                    outcome["done"] = True
                    outcome["error"] = QingfengError(
                        "LOGIN_DENIED", "用户拒绝了登录授权，原 API Key 保持不变。"
                    )
                    self._reply(200, {"ok": True})
                    return
                allowed = {"code", "state", "error", "error_description"}
                if any(k not in allowed for k in qs) or errors or len(codes) != 1 or not codes[0] or any(
                    c.isspace() or ord(c) < 32 for c in codes[0]
                ):
                    outcome["done"] = True
                    outcome["error"] = QingfengError(
                        "LOGIN_INVALID_CALLBACK",
                        "回调必须包含一个有效登录码，不能直接传入 API Key。",
                    )
                    self._reply(400, {"ok": False, "error": "invalid_callback"})
                    return
                if exchange_started:
                    self._reply(409, {"ok": False, "error": "attempt_finished"})
                    return
                exchange_started = True
                code = codes[0]
            try:
                data = _post_exchange(
                    exchange,
                    {"client_id": cid, "code": code, "state": state},
                )
                if data.get("client_id") != cid:
                    raise QingfengError(
                        "LOGIN_EXCHANGE_INVALID",
                        "兑换响应不含属于当前客户端的有效 API Key。",
                    )
                token_type = str(data.get("token_type") or "").lower()
                if token_type != "bearer":
                    raise QingfengError(
                        "LOGIN_EXCHANGE_INVALID",
                        "兑换响应不含属于当前客户端的有效 API Key。",
                    )
                key = validate_api_key(str(data.get("api_key") or ""))
                saved = save_api_key(root, key)
                with lock:
                    outcome["done"] = True
                    outcome["result"] = saved
                self._reply(200, {"ok": True})
            except QingfengError as exc:
                with lock:
                    outcome["done"] = True
                    outcome["error"] = exc
                self._reply(502, {"ok": False, "error": exc.code})
            except Exception:  # noqa: BLE001
                err = QingfengError(
                    "LOGIN_CALLBACK_FAILED",
                    "登录配置失败；原始响应及凭证未输出，请重新发起授权。",
                )
                with lock:
                    outcome["done"] = True
                    outcome["error"] = err
                self._reply(502, {"ok": False, "error": err.code})

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    params = {
        "client_id": cid,
        "redirect_uri": f"http://127.0.0.1:{port}/callback",
        "state": state,
        "nonce": nonce,
        "ability_id": aid,
        "ability_type": atype,
    }
    auth_url = authorize_base + ("&" if "?" in authorize_base else "?") + urlencode(params)

    try:
        opened = webbrowser.open(auth_url)
        if opened is False:
            raise QingfengError("BROWSER_OPEN_FAILED", "无法打开系统浏览器，请检查浏览器设置后重试。")
        # wait until callback finishes or timeout
        deadline = time.time() + max(1, timeout_ms) / 1000.0
        while time.time() < deadline:
            with lock:
                if outcome["done"]:
                    break
            time.sleep(0.05)
        with lock:
            if not outcome["done"]:
                raise QingfengError("LOGIN_TIMEOUT", "登录已超时，原 API Key 保持不变；请重新授权。")
            if outcome["error"] is not None:
                raise outcome["error"]
            return outcome["result"] or {"status": "configured"}
    finally:
        server.shutdown()
        server.server_close()


def login_with_lock(*, skill_root: str | None = None, **kwargs: Any) -> dict[str, Any]:
    root = skill_root_from_scripts() if skill_root is None else Path(skill_root)

    def _run() -> dict[str, Any]:
        return browser_login(skill_root=str(root), **kwargs)

    return with_operation_lock(root, _run)
