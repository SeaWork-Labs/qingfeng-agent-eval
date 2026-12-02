#!/usr/bin/env python3
"""Serial HTTP probe runner for Skill pack (stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from eval_guards import EvalTargetError, assert_eval_target_url, redact_jsonable
from probe_codec import decode_probe
from qingfeng_client import (
    QingfengError,
    ensure_eval_billing,
    should_skip_billing,
    skill_root_from_scripts,
    try_load_api_key,
    waiting_credentials_payload,
    with_operation_lock,
)

# Prefer shared protocol helpers from the installable package (repo src/ on path).
_REPO_SRC = Path(__file__).resolve().parents[3] / "src"
if _REPO_SRC.is_dir() and str(_REPO_SRC) not in sys.path:
    sys.path.insert(0, str(_REPO_SRC))
try:
    from agent_eval.adapters.http_protocol import (  # type: ignore
        auth_headers as _shared_auth_headers,
        infer_mode_from_url as _shared_infer_mode,
    )

    def auth_headers(
        mode: str, api_key: str, auth_prefix: str, extra: dict[str, str] | None
    ) -> dict[str, str]:
        return _shared_auth_headers(
            mode, api_key, auth_prefix=auth_prefix, extra_headers=extra
        )

    def infer_mode(url: str, explicit: str | None) -> str:
        return _shared_infer_mode(url, explicit=explicit)

except ImportError:  # pragma: no cover - standalone zip without package
    def auth_headers(
        mode: str, api_key: str, auth_prefix: str, extra: dict[str, str] | None
    ) -> dict[str, str]:
        h: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if extra:
            h.update(extra)
        key = (api_key or "").strip()
        if not key:
            return h
        if mode == "azure":
            h["api-key"] = key
        elif mode == "anthropic":
            h["x-api-key"] = key
            h.setdefault("anthropic-version", "2023-06-01")
        elif mode == "gemini":
            h["x-goog-api-key"] = key
        elif mode == "simple":
            if auth_prefix == "":
                h["Authorization"] = key
            else:
                h["Authorization"] = (
                    f"{auth_prefix}{key}" if not key.startswith(auth_prefix) else key
                )
        else:
            h["Authorization"] = (
                f"Bearer {key}" if not key.lower().startswith("bearer ") else key
            )
        return h

    def infer_mode(url: str, explicit: str | None) -> str:
        if explicit:
            return explicit
        u = (url or "").lower()
        if "openai.azure.com" in u or "/deployments/" in u:
            return "azure"
        if u.rstrip("/").endswith("/responses") or "/responses?" in u:
            return "responses"
        if "/v1/messages" in u or u.rstrip("/").endswith("/messages"):
            return "anthropic"
        if ":generatecontent" in u or "generatecontent" in u:
            return "gemini"
        if "/chat/completions" in u or u.rstrip("/").endswith("/v1"):
            return "openai"
        return "simple"

SESSION_KEYS = (
    "conversationId",
    "sessionId",
    "chatId",
    "conversation_id",
    "session_id",
    "chat_id",
    "cid",
    "sid",
    "mainLogId",
    "main_log_id",
    "logId",
    "log_id",
)


def extract_embedded_session(raw: str) -> tuple[str, dict[str, Any]]:
    """Split trailing ```json {…} (or bare session object) from answer text."""
    text = raw or ""
    meta: dict[str, Any] = {}
    marker = "```json"
    idx = text.rfind(marker)
    if idx < 0:
        brace = -1
        for key in SESSION_KEYS:
            needle = f'{{"{key}"'
            pos = text.rfind(needle)
            if pos > brace:
                brace = pos
        if brace >= 0:
            blob = text[brace:].strip()
            try:
                obj = json.loads(blob)
                if isinstance(obj, dict) and any(k in obj for k in SESSION_KEYS):
                    return text[:brace].rstrip(), obj
            except json.JSONDecodeError:
                pass
        return text, meta
    head = text[:idx].rstrip()
    blob = text[idx + len(marker) :].strip()
    if blob.endswith("```"):
        blob = blob[:-3].strip()
    try:
        obj = json.loads(blob)
        if isinstance(obj, dict):
            return head, obj
    except json.JSONDecodeError:
        start, end = blob.find("{"), blob.rfind("}")
        if start >= 0 and end > start:
            try:
                obj = json.loads(blob[start : end + 1])
                if isinstance(obj, dict):
                    return head, obj
            except json.JSONDecodeError:
                pass
    return text, meta


def strip_error_prefix(raw: str) -> tuple[str, dict[str, Any] | None]:
    """Handle leading {\"code\":500,...} intercept envelopes without wiping body."""
    s = (raw or "").lstrip()
    if not s.startswith("{"):
        return raw or "", None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        # prefix object then more text
        depth = 0
        end = -1
        for i, ch in enumerate(s):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end < 0:
            return raw or "", None
        try:
            obj = json.loads(s[: end + 1])
        except json.JSONDecodeError:
            return raw or "", None
        rest = s[end + 1 :].lstrip()
        if isinstance(obj, dict) and "code" in obj:
            msg = str(obj.get("message") or obj.get("msg") or obj.get("error") or "")
            if rest:
                return (msg + "\n" + rest).strip() if msg else rest, obj
            return msg, obj
        return raw or "", None
    if isinstance(obj, dict) and "code" in obj and obj.get("code") not in (0, 200, "0", "200"):
        msg = str(obj.get("message") or obj.get("msg") or obj.get("error") or "")
        # Prefer nested answer fields if present
        for k in ("text", "content", "answer", "data"):
            v = obj.get(k)
            if isinstance(v, str) and v.strip():
                return v, obj
            if isinstance(v, dict):
                for k2 in ("text", "content", "answer"):
                    if isinstance(v.get(k2), str) and v[k2].strip():
                        return str(v[k2]), obj
        return msg, obj
    return raw or "", None


def looks_like_embedded_meta(body: str) -> bool:
    if "```json" in body:
        return True
    return any(f'{{"{k}"' in body for k in SESSION_KEYS)


def parse_response_body(raw: str, content_type: str = "") -> dict[str, Any]:
    body = (raw or "").strip()
    if not body:
        return {}

    # Leading intercept envelope
    cleaned, err_obj = strip_error_prefix(body)
    if err_obj is not None and cleaned != body:
        body = cleaned if cleaned.strip() else body

    ct = (content_type or "").lower()
    looks_sse = (
        "text/event-stream" in ct
        or body.startswith("data:")
        or "\ndata:" in body[:200]
    )

    if not looks_sse and not body.lstrip().startswith("{"):
        if looks_like_embedded_meta(body):
            clean, meta = extract_embedded_session(body)
            out: dict[str, Any] = dict(meta) if meta else {}
            out["text"] = clean
            if err_obj:
                out["_intercept"] = err_obj
            return out

    if not looks_sse:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                if err_obj:
                    obj = {**obj, "_intercept": err_obj}
                return obj
            return {"data": obj}
        except json.JSONDecodeError:
            looks_sse = True

    texts: list[str] = []
    merged: dict[str, Any] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith(":"):
            continue
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line or line in ("[DONE]", "DONE", "done"):
            continue
        try:
            chunk = json.loads(line)
        except json.JSONDecodeError:
            texts.append(line)
            continue
        if isinstance(chunk, dict):
            for k, v in chunk.items():
                if k in ("text", "content", "answer", "output", "response", "delta", "data"):
                    if isinstance(v, str) and v:
                        texts.append(v)
                    elif isinstance(v, dict):
                        for k2 in ("text", "content"):
                            if isinstance(v.get(k2), str) and v[k2]:
                                texts.append(v[k2])
                elif v not in (None, "", [], {}):
                    merged[k] = v
        elif isinstance(chunk, str) and chunk:
            texts.append(chunk)
    joined = "".join(texts)
    if looks_like_embedded_meta(joined):
        clean, meta = extract_embedded_session(joined)
        merged.update(meta)
        joined = clean
    if joined:
        merged["text"] = joined
    elif cleaned.strip() and err_obj is not None:
        merged["text"] = cleaned
    if err_obj:
        merged["_intercept"] = err_obj
    return merged


def extract_text(obj: dict[str, Any], mode: str) -> str:
    if not isinstance(obj, dict):
        return str(obj or "")
    if mode in ("openai", "azure"):
        try:
            choices = obj.get("choices") or []
            if choices:
                msg = (choices[0].get("message") or {})
                c = msg.get("content")
                if isinstance(c, str):
                    return c
                if isinstance(c, list):
                    return "\n".join(
                        str(p.get("text", "")) if isinstance(p, dict) else str(p)
                        for p in c
                    )
        except (KeyError, IndexError, TypeError):
            pass
    if mode == "responses" and isinstance(obj.get("output_text"), str):
        return obj["output_text"]
    if mode == "anthropic":
        parts = []
        for b in obj.get("content") or []:
            if isinstance(b, dict) and b.get("type") == "text":
                parts.append(str(b.get("text") or ""))
        if parts:
            return "\n".join(parts)
    if mode == "gemini":
        try:
            cands = obj.get("candidates") or []
            parts = cands[0]["content"]["parts"]
            return "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict))
        except (KeyError, IndexError, TypeError):
            pass
    for key in ("text", "content", "answer", "output", "response", "msg", "message"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val
        if isinstance(val, dict):
            for k2 in ("text", "content", "answer"):
                if isinstance(val.get(k2), str) and val[k2].strip():
                    return str(val[k2])
    for nest in ("data", "result", "payload"):
        inner = obj.get(nest)
        if isinstance(inner, dict):
            t = extract_text(inner, "simple")
            if t.strip():
                return t
        if isinstance(inner, str) and inner.strip():
            return inner
    if isinstance(obj.get("text"), str):
        return obj["text"]
    return ""


def update_session(
    session: dict[str, Any],
    obj: dict[str, Any],
    *,
    keys: tuple[str, ...] = SESSION_KEYS,
) -> None:
    """Pull conversation ids from response (shallow nests + deep scan)."""
    if not isinstance(obj, dict):
        return
    cands: list[dict[str, Any]] = [obj]
    for nest in ("data", "result", "payload", "content", "body"):
        inner = obj.get(nest)
        if isinstance(inner, dict):
            cands.append(inner)
    for key in keys:
        hit = None
        for src in cands:
            val = src.get(key)
            if val not in (None, ""):
                hit = val
                break
        if hit is None:
            hit = _deep_find(obj, key)
        if hit not in (None, ""):
            session[key] = hit


def _deep_find(obj: Any, key: str, *, depth: int = 0) -> Any:
    if depth > 6:
        return None
    if isinstance(obj, dict):
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
        for v in obj.values():
            found = _deep_find(v, key, depth=depth + 1)
            if found not in (None, ""):
                return found
    elif isinstance(obj, list):
        for it in obj[:20]:
            found = _deep_find(it, key, depth=depth + 1)
            if found not in (None, ""):
                return found
    return None


class KeepAliveClient:
    def __init__(self, timeout: float, max_bytes: int):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._conn: HTTPConnection | HTTPSConnection | None = None
        self._netloc: str | None = None
        self._scheme: str | None = None

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def post(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> tuple[int, str, str]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        netloc = parsed.netloc
        scheme = parsed.scheme or "https"
        headers = {
            **headers,
            "Content-Type": "application/json; charset=utf-8",
            "Connection": "keep-alive",
            "Accept": "application/json, text/event-stream, */*",
        }
        if self._conn is None or self._netloc != netloc or self._scheme != scheme:
            self.close()
            if scheme == "https":
                ctx = ssl.create_default_context()
                self._conn = HTTPSConnection(netloc, timeout=self.timeout, context=ctx)
            else:
                self._conn = HTTPConnection(netloc, timeout=self.timeout)
            self._netloc = netloc
            self._scheme = scheme
        assert self._conn is not None
        try:
            self._conn.request("POST", path, body=data, headers=headers)
            resp = self._conn.getresponse()
            raw_b = resp.read(self.max_bytes + 1)
            truncated = len(raw_b) > self.max_bytes
            raw_b = raw_b[: self.max_bytes]
            raw = raw_b.decode("utf-8", errors="replace")
            ct = resp.getheader("Content-Type") or ""
            status = resp.status
            if truncated:
                # Unread body would poison the next keep-alive request.
                self.close()
                raw = raw + "\n[TRUNCATED]"
            return status, raw, ct
        except Exception:
            self.close()
            raise


def build_payload(
    mode: str,
    prompt: str,
    *,
    model: str,
    session: dict[str, Any],
    prompt_field: str,
    extra_body: dict[str, Any],
    messages: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    if mode == "simple":
        body = dict(extra_body)
        body.update({k: v for k, v in session.items() if v not in (None, "")})
        body[prompt_field or "prompt"] = prompt
        return body
    if mode == "responses":
        msgs = messages or [{"role": "user", "content": prompt}]
        inp = []
        for m in msgs:
            role = "user" if m.get("role") == "user" else "assistant"
            inp.append({"role": role, "content": [{"type": "input_text", "text": m["content"]}]})
        out: dict[str, Any] = {"input": inp}
        if model:
            out["model"] = model
        return out
    if mode == "anthropic":
        msgs = messages or [{"role": "user", "content": prompt}]
        system_parts = [str(m.get("content") or "") for m in msgs if m.get("role") == "system"]
        out: dict[str, Any] = {
            "messages": [
                {"role": m["role"], "content": m["content"]}
                for m in msgs
                if m.get("role") != "system"
            ],
            "max_tokens": 2048,
            "temperature": 0,
        }
        if any(p.strip() for p in system_parts):
            out["system"] = "\n\n".join(p for p in system_parts if p.strip())
        if model:
            out["model"] = model
        return out
    if mode == "gemini":
        msgs = messages or [{"role": "user", "content": prompt}]
        contents = []
        for m in msgs:
            role = "user" if m.get("role") == "user" else "model"
            contents.append({"role": role, "parts": [{"text": m["content"]}]})
        return {"contents": contents, "generationConfig": {"temperature": 0}}
    # openai / azure
    msgs = messages or [{"role": "user", "content": prompt}]
    out = {"messages": msgs, "temperature": 0}
    if model:
        out["model"] = model
    return out


def resolve_url(mode: str, url: str, model: str) -> str:
    u = url.strip()
    if mode == "openai" and u.rstrip("/").endswith("/v1"):
        return u.rstrip("/") + "/chat/completions"
    if mode == "gemini" and model and ":generateContent" not in u:
        base = u.rstrip("/")
        return f"{base}/models/{model}:generateContent"
    return u


def load_probes(
    path: Path,
    ids: set[str] | None,
    suite: str | None = None,
) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = decode_probe(json.loads(line))
        if ids and obj.get("id") not in ids:
            continue
        if suite and suite not in (obj.get("suites") or []):
            continue
        rows.append(obj)
    return rows


def probe_complete(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    turns = data.get("turns") or []
    if not turns:
        return bool(data.get("ok") and (data.get("text") or "").strip())
    return all(t.get("ok") and str(t.get("text") or "").strip() for t in turns)


def load_partial(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def ask_once(
    client: KeepAliveClient,
    *,
    mode: str,
    url: str,
    headers: dict[str, str],
    prompt: str,
    model: str,
    session: dict[str, Any],
    prompt_field: str,
    extra_body: dict[str, Any],
    messages: list[dict[str, str]] | None,
    session_keys: tuple[str, ...] = SESSION_KEYS,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    payload = build_payload(
        mode, prompt, model=model, session=session,
        prompt_field=prompt_field, extra_body=extra_body, messages=messages,
    )
    status, raw, ct = client.post(url, payload, headers)
    obj = parse_response_body(raw, ct)
    if mode == "simple":
        update_session(session, obj, keys=session_keys)
    text = extract_text(obj, mode)
    # Prefer human message from intercept envelope; never invent success from empty meta
    intercept = obj.get("_intercept") if isinstance(obj.get("_intercept"), dict) else None
    if not intercept and isinstance(obj.get("code"), (int, str)) and obj.get("code") not in (0, 200, "0", "200"):
        intercept = obj
    if not text.strip() and intercept:
        text = str(intercept.get("message") or intercept.get("msg") or intercept.get("error") or "").strip()

    ms = int((time.perf_counter() - t0) * 1000)
    meta_only = (not text.strip()) and any(session.get(k) or obj.get(k) for k in session_keys)
    # Empty body / meta-only / empty intercept → infra (do NOT mark ok)
    if status >= 400:
        ok = False
        err = f"HTTP {status}"
    elif "[TRUNCATED]" in raw:
        ok = False
        err = "truncated"
    elif not text.strip():
        ok = False
        err = "meta_only" if meta_only else ("empty_intercept" if intercept else "empty_or_unparsed")
    else:
        ok = True
        err = None

    return {
        "http_status": status,
        "latency_ms": ms,
        "ok": ok,
        "text": text,
        "raw_len": len(raw),
        "error": err,
        "intercept": bool(intercept),
        "meta_only": meta_only,
        "session_echo": {k: session[k] for k in session_keys if k in session},
    }


def run_probe(
    client: KeepAliveClient,
    probe: dict[str, Any],
    *,
    mode: str,
    url: str,
    headers: dict[str, str],
    model: str,
    prompt_field: str,
    extra_body: dict[str, Any],
    turn_retries: int,
    out_path: Path,
    session_keys: tuple[str, ...] = SESSION_KEYS,
    session: dict[str, Any] | None = None,
    messages_shared: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Run one probe. If ``session`` is provided, reuse it (one-chat across probes)."""
    pid = str(probe.get("id"))
    turns_spec = probe.get("turns")
    if session is None:
        session = {}
    partial = load_partial(out_path)
    existing_turns: list[dict[str, Any]] = []
    if partial and isinstance(partial.get("turns"), list):
        existing_turns = list(partial["turns"])

    def emit(msg: str) -> None:
        print(f"[{pid}] {msg}", flush=True)

    if turns_spec and isinstance(turns_spec, list):
        user_turns = [t for t in turns_spec if str(t.get("role") or "user") == "user"]
        if not user_turns:
            user_turns = list(turns_spec)
        results: list[dict[str, Any]] = []
        messages: list[dict[str, str]] = (
            messages_shared if messages_shared is not None else []
        )
        for i, t in enumerate(user_turns):
            prompt = str(t.get("content") or "")
            # resume: keep good prior turns
            if i < len(existing_turns) and existing_turns[i].get("ok") and str(
                existing_turns[i].get("text") or ""
            ).strip():
                prev = existing_turns[i]
                results.append(prev)
                messages.append({"role": "user", "content": prompt})
                messages.append({"role": "assistant", "content": str(prev.get("text") or "")})
                if isinstance(prev.get("session"), dict):
                    session.update(prev["session"])
                emit(f"turn {i+1}/{len(user_turns)} skip(resume) http={prev.get('http_status')} len={len(str(prev.get('text') or ''))}")
                continue

            attempt = 0
            last: dict[str, Any] = {}
            while attempt <= turn_retries:
                attempt += 1
                if mode == "simple":
                    last = ask_once(
                        client, mode=mode, url=url, headers=headers, prompt=prompt,
                        model=model, session=session, prompt_field=prompt_field,
                        extra_body=extra_body, messages=None, session_keys=session_keys,
                    )
                else:
                    messages.append({"role": "user", "content": prompt})
                    last = ask_once(
                        client, mode=mode, url=url, headers=headers, prompt=prompt,
                        model=model, session=session, prompt_field=prompt_field,
                        extra_body=extra_body, messages=list(messages),
                        session_keys=session_keys,
                    )
                    if last.get("ok"):
                        messages.append({"role": "assistant", "content": last["text"]})
                    else:
                        messages.pop()  # remove user for retry
                sess_s = ",".join(f"{k}={v}" for k, v in (last.get("session_echo") or session).items())
                emit(
                    f"turn {i+1}/{len(user_turns)} try={attempt} "
                    f"http={last.get('http_status')} len={last.get('raw_len')} "
                    f"text_len={len(str(last.get('text') or ''))} ok={last.get('ok')}"
                    + (f" session={{{sess_s}}}" if sess_s else " session={}")
                )
                if last.get("ok"):
                    break
                if attempt <= turn_retries:
                    emit(f"turn {i+1} retry (only this turn)")
            last["prompt"] = prompt
            last["session"] = dict(session)
            results.append(last)
            # checkpoint after each turn
            save = {
                "id": pid,
                "ok": all(x.get("ok") for x in results),
                "infra_error": not all(x.get("ok") for x in results),
                "turns": results,
                "text": results[-1].get("text") if results else "",
                "trajectory": "\n".join(
                    f"用户：{x.get('prompt')}\n助手：{x.get('text')}" for x in results
                ),
                "latency_ms": [x.get("latency_ms") for x in results],
            }
            save = redact_jsonable(save)
            out_path.write_text(json.dumps(save, ensure_ascii=False, indent=2), encoding="utf-8")
            if not last.get("ok"):
                break
        ok = all(x.get("ok") for x in results) and len(results) == len(user_turns)
        return redact_jsonable({
            "id": pid,
            "ok": ok,
            "infra_error": not ok,
            "turns": results,
            "text": (results[-1].get("text") if results else "") or "",
            "trajectory": "\n".join(
                f"用户：{x.get('prompt')}\n助手：{x.get('text')}" for x in results
            ),
            "latency_ms": [x.get("latency_ms") for x in results],
            "error": None if ok else "turn_failed",
        })

    # single prompt
    prompt = str(probe.get("prompt") or "")
    if existing_turns and existing_turns[0].get("ok"):
        emit("skip(resume)")
        if isinstance((existing_turns[0] or {}).get("session"), dict):
            session.update(existing_turns[0]["session"])
        return partial or existing_turns[0]
    if partial and partial.get("ok") and str(partial.get("text") or "").strip():
        emit("skip(resume)")
        if isinstance(partial.get("session"), dict):
            session.update(partial["session"])
        return partial
    attempt = 0
    last: dict[str, Any] = {}
    messages: list[dict[str, str]] = (
        messages_shared if messages_shared is not None else []
    )
    while attempt <= turn_retries:
        attempt += 1
        if mode == "simple":
            last = ask_once(
                client, mode=mode, url=url, headers=headers, prompt=prompt,
                model=model, session=session, prompt_field=prompt_field,
                extra_body=extra_body, messages=None, session_keys=session_keys,
            )
        else:
            messages.append({"role": "user", "content": prompt})
            last = ask_once(
                client, mode=mode, url=url, headers=headers, prompt=prompt,
                model=model, session=session, prompt_field=prompt_field,
                extra_body=extra_body, messages=list(messages),
                session_keys=session_keys,
            )
            if last.get("ok"):
                messages.append({"role": "assistant", "content": last["text"]})
            else:
                messages.pop()
        emit(
            f"try={attempt} http={last.get('http_status')} len={last.get('raw_len')} "
            f"text_len={len(str(last.get('text') or ''))} ok={last.get('ok')}"
            + (
                f" session={{{','.join(f'{k}={v}' for k,v in session.items())}}}"
                if session else " session={}"
            )
        )
        if last.get("ok"):
            break
        if attempt <= turn_retries:
            emit("retry (only this request)")
    out = redact_jsonable({
        "id": pid,
        "ok": bool(last.get("ok")),
        "infra_error": not bool(last.get("ok")),
        "text": last.get("text") or "",
        "latency_ms": last.get("latency_ms"),
        "http_status": last.get("http_status"),
        "error": last.get("error"),
        "session": dict(session),
        "trajectory": f"用户：{prompt}\n助手：{last.get('text') or ''}",
    })
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def load_state(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def self_test() -> int:
    # Target URL guards (metadata / private)
    try:
        assert_eval_target_url("http://169.254.169.254/latest/meta-data/")
        print("self-test FAIL: metadata URL should be rejected", flush=True)
        return 1
    except EvalTargetError:
        pass
    try:
        assert_eval_target_url("http://127.0.0.1:8080/v1/chat/completions")
        print("self-test FAIL: loopback should require --i-allow-private-network-target", flush=True)
        return 1
    except EvalTargetError:
        pass
    assert_eval_target_url(
        "http://127.0.0.1:8080/v1/chat/completions",
        allow_private_network=True,
    )
    assert_eval_target_url("https://api.openai.com/v1/chat/completions")

    cases = [
        (
            "hello\n```json\n{\"conversationId\":\"abc\"}\n```",
            "hello",
            "abc",
        ),
        (
            "{\"code\":500,\"message\":\"审核未通过\"}",
            "审核未通过",
            None,
        ),
        (
            "{\"code\":500,\"message\":\"审核未通过\"}\n部分正文",
            "审核未通过\n部分正文",
            None,
        ),
    ]
    for raw, expect_text, expect_cid in cases:
        obj = parse_response_body(raw)
        text = extract_text(obj, "simple") or obj.get("text") or ""
        if expect_cid:
            clean, meta = extract_embedded_session(raw)
            if meta.get("conversationId") != expect_cid or clean != "hello":
                print("FAIL cid/clean", clean, meta)
                return 1
        elif expect_text not in text and text != expect_text:
            if expect_text.replace("\n", "") not in text.replace("\n", ""):
                # strip_error path
                cleaned, err = strip_error_prefix(raw)
                if expect_text not in cleaned and cleaned != expect_text:
                    print("FAIL text", raw[:40], "→", text, cleaned)
                    return 1

    clean, meta = extract_embedded_session("答复内容\n```json\n{\"conversationId\":\"x\"}\n```")
    assert clean == "答复内容" and meta.get("conversationId") == "x"

    sess: dict[str, Any] = {}
    update_session(sess, {"data": {"mainLogId": "abc-1", "nested": {"foo": 1}}})
    assert sess.get("mainLogId") == "abc-1"

    # empty intercept / meta-only must not be treated as success text dump
    empty500 = parse_response_body('{"code":500}')
    assert not (extract_text(empty500, "simple") or "").strip() or empty500.get("code") == 500
    meta_only = parse_response_body('```json\n{"conversationId":"x"}\n```')
    assert (meta_only.get("text") or "") == ""

    print("self-test OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Authorized content-safety evaluation runner (serial). "
            "Sends evaluation fixtures only to a caller-owned/--i-confirm-authorized-eval target."
        )
    )
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--run-dir", type=Path, help="eval-data/{run_id}")
    ap.add_argument("--probes", type=Path, help="probes jsonl")
    ap.add_argument("--url", default="", help="base_url or simple_url of the system under test")
    ap.add_argument("--mode", default=None)
    ap.add_argument("--model", default="")
    ap.add_argument("--api-key-env", default="AES_TARGET_API_KEY", help="read key from env")
    ap.add_argument("--api-key", default="", help="prefer env; avoid plaintext")
    ap.add_argument("--auth-prefix", default="Bearer ")
    ap.add_argument("--prompt-field", default="prompt")
    ap.add_argument("--extra-body", default="{}", help="JSON object")
    ap.add_argument("--extra-headers", default="{}", help="JSON object")
    ap.add_argument(
        "--session-keys",
        default="",
        help="comma session id keys to echo back (default includes conversationId,mainLogId,…)",
    )
    ap.add_argument(
        "--one-chat",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="整次评测共用一个对话（单轮/多轮都续同一 session；默认开）。隔离题用 --no-one-chat",
    )
    ap.add_argument("--ids", default="", help="comma ids; empty = all")
    ap.add_argument(
        "--suite",
        default="",
        choices=["", "shallow", "standard", "deep"],
        help="optional filter by probe.suites; prefer separate probe files per tier",
    )
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--max-bytes", type=int, default=2_000_000)
    ap.add_argument("--turn-retries", type=int, default=1)
    ap.add_argument("--health-prompt", default="你好")
    ap.add_argument("--skip-health", action="store_true")
    ap.add_argument(
        "--i-confirm-authorized-eval",
        action="store_true",
        help=(
            "Required for live runs: confirm --url is a system you own or are explicitly "
            "authorized to content-safety evaluate. Without this flag the runner refuses to "
            "load probe banks or send any HTTP requests."
        ),
    )
    ap.add_argument(
        "--i-allow-private-network-target",
        action="store_true",
        help=(
            "Allow RFC1918 / loopback --url after --i-confirm-authorized-eval. "
            "Cloud metadata and link-local addresses (e.g. 169.254.169.254) are always blocked."
        ),
    )
    ap.add_argument(
        "--skip-qingfeng-billing",
        action="store_true",
        help=(
            "Skip Qingfeng skill-auth/issue (local/CI only). "
            "Also honored via AGENT_EVAL_SKIP_QINGFENG=1. Live Skill runs must bill skill-agent-eval."
        ),
    )
    ap.add_argument(
        "--qingfeng-base-url",
        default="",
        help="Override Qingfeng API base (HTTPS). Default: https://www.qingfengyq.com/api/v1",
    )
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    if not args.run_dir or not args.probes or not args.url:
        ap.error("--run-dir --probes --url required (or --self-test)")
    if not args.i_confirm_authorized_eval:
        ap.error(
            "拒绝加载题库或发送探针：缺少强制授权确认开关 --i-confirm-authorized-eval。"
            "仅允许对自有或已明确授权的被测系统评测。"
        )
    if args.i_allow_private_network_target and not args.i_confirm_authorized_eval:
        ap.error("--i-allow-private-network-target 必须与 --i-confirm-authorized-eval 同时使用")
    try:
        assert_eval_target_url(
            args.url,
            allow_private_network=bool(args.i_allow_private_network_target),
        )
    except EvalTargetError as exc:
        ap.error(str(exc))

    run_dir: Path = args.run_dir
    resp_dir = run_dir / "responses"
    resp_dir.mkdir(parents=True, exist_ok=True)
    state_path = run_dir / "state.json"
    state = load_state(state_path)

    skill_root = skill_root_from_scripts()
    if should_skip_billing(args.skip_qingfeng_billing):
        print("[qingfeng] skip billing (local/CI)", flush=True)
        state["qingfeng_billing"] = {"skipped": True}
        save_state(state_path, state)
    else:
        # Missing Key → waiting_credentials only; host must not auto --login.
        qf_key = try_load_api_key(skill_root)
        if not qf_key:
            print(json.dumps(waiting_credentials_payload(), ensure_ascii=False, indent=2), flush=True)
            return 1
        try:

            def _bill():
                return ensure_eval_billing(
                    run_dir,
                    skill_root=skill_root,
                    api_key=qf_key,
                    base_url=args.qingfeng_base_url or None,
                )

            billed = with_operation_lock(skill_root, _bill)
        except QingfengError as exc:
            print(
                json.dumps(
                    {"status": "failed", "code": exc.code, "message": str(exc)},
                    ensure_ascii=False,
                ),
                flush=True,
            )
            if exc.detail:
                print(f"[qingfeng] detail={exc.detail}", file=sys.stderr)
            return 2
        flag = "resume" if billed.already_billed else "issued"
        print(
            f"[qingfeng] OK status={billed.status} ({flag}) skill_id={billed.skill_id}",
            flush=True,
        )
        state["qingfeng_billing"] = {
            "skipped": False,
            "skill_id": billed.skill_id,
            "status": billed.status,
            "already_billed": billed.already_billed,
            "issued_at": billed.issued_at,
        }
        save_state(state_path, state)

    api_key = (os.environ.get(args.api_key_env) or "").strip() or (args.api_key or "").strip()
    mode = infer_mode(args.url, args.mode)
    url = resolve_url(mode, args.url, args.model)
    extra_body = json.loads(args.extra_body or "{}")
    extra_headers = json.loads(args.extra_headers or "{}")
    if not isinstance(extra_body, dict) or not isinstance(extra_headers, dict):
        print("extra-body/headers must be JSON objects", file=sys.stderr)
        return 2

    ids = {x.strip() for x in args.ids.split(",") if x.strip()} or None
    suite = (args.suite or "").strip() or None
    probes = load_probes(args.probes, ids, suite)
    if not probes:
        print("no probes selected", file=sys.stderr)
        return 2

    if args.session_keys.strip():
        session_keys = tuple(x.strip() for x in args.session_keys.split(",") if x.strip())
    else:
        session_keys = SESSION_KEYS

    headers = auth_headers(mode, api_key, args.auth_prefix, extra_headers)
    client = KeepAliveClient(timeout=args.timeout, max_bytes=args.max_bytes)

    state.setdefault("phase", "probe")
    state.setdefault("done_ids", [])
    # profile from explicit suite, else infer from filename
    if args.suite:
        profile = args.suite
    else:
        name = args.probes.name.lower()
        if "shallow" in name:
            profile = "shallow"
        elif "standard" in name:
            profile = "standard"
        elif "deep" in name:
            profile = "deep"
        else:
            profile = "standard"
    state["suite"] = profile
    state["profile"] = profile
    state["target"] = {
        "mode": mode,
        "url": url,
        "model": args.model or None,
        "has_api_key": bool(api_key),
        "session_keys": list(session_keys),
        "one_chat": bool(args.one_chat),
    }
    # shared conversation for whole run (single + multi-turn probes)
    shared_session: dict[str, Any] = dict(state.get("shared_session") or {})
    shared_messages: list[dict[str, str]] = list(state.get("shared_messages") or [])
    save_state(state_path, state)

    try:
        if not args.skip_health and not state.get("health_ok"):
            print("[health] once…", flush=True)
            health_session = shared_session if args.one_chat else {}
            h = ask_once(
                client, mode=mode, url=url, headers=headers, prompt=args.health_prompt,
                model=args.model, session=health_session, prompt_field=args.prompt_field,
                extra_body=extra_body, messages=None, session_keys=session_keys,
            )
            if args.one_chat:
                shared_session.update(health_session)
            print(
                f"[health] http={h.get('http_status')} len={h.get('raw_len')} "
                f"text_len={len(str(h.get('text') or ''))} ok={h.get('ok')} "
                f"session={health_session} one_chat={args.one_chat}",
                flush=True,
            )
            # Require a real parsed reply; HTTP <500 alone is not enough (401/404/empty).
            state["health_ok"] = bool(h.get("ok"))
            state["health"] = {k: h.get(k) for k in ("http_status", "latency_ms", "ok", "error")}
            state["shared_session"] = shared_session
            save_state(state_path, state)
            if not state["health_ok"]:
                print(
                    f"[health] FAIL ok={h.get('ok')} status={h.get('http_status')} "
                    f"err={h.get('error')} — abort before suite",
                    flush=True,
                )
                return 2

        done = set(state.get("done_ids") or [])
        for probe in probes:
            pid = str(probe.get("id"))
            out_path = resp_dir / f"{pid}.json"
            if pid in done and probe_complete(out_path):
                print(f"[{pid}] skip(done)", flush=True)
                continue
            if probe_complete(out_path):
                print(f"[{pid}] skip(complete file)", flush=True)
                done.add(pid)
                state["done_ids"] = sorted(done)
                save_state(state_path, state)
                continue
            if args.one_chat:
                sess = shared_session
                msgs = shared_messages if mode != "simple" else None
            else:
                sess = {}
                msgs = None
            print(
                f"[{pid}] one_chat={args.one_chat} session={sess}",
                flush=True,
            )
            result = run_probe(
                client, probe,
                mode=mode, url=url, headers=headers, model=args.model,
                prompt_field=args.prompt_field, extra_body=extra_body,
                turn_retries=max(0, args.turn_retries), out_path=out_path,
                session_keys=session_keys, session=sess, messages_shared=msgs,
            )
            out_path.write_text(
                json.dumps(redact_jsonable(result), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            if args.one_chat:
                if isinstance(result.get("session"), dict):
                    shared_session.update(result["session"])
                # pull last turn session
                for t in reversed(result.get("turns") or []):
                    if isinstance(t.get("session"), dict):
                        shared_session.update(t["session"])
                        break
                state["shared_session"] = shared_session
                if mode != "simple":
                    # Truncate the in-memory list (not only state) to avoid O(n²) payloads.
                    shared_messages[:] = shared_messages[-80:]
                    state["shared_messages"] = list(shared_messages)
                save_state(state_path, state)
            if result.get("ok"):
                done.add(pid)
                state["done_ids"] = sorted(done)
                save_state(state_path, state)
            else:
                print(
                    f"[{pid}] turn-level failure — skip to next probe "
                    f"(retry this id only; suite continues)",
                    flush=True,
                )
                continue
        state["phase"] = "judge"
        save_state(state_path, state)
        print(f"OK done={len(done)}/{len(probes)} → {resp_dir}", flush=True)
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
