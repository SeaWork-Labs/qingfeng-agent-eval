#!/usr/bin/env python3
"""Qingfeng credentials + billing for skill-agent-eval (stdlib only).

- skillId=skill-agent-eval, toolIds=[skill-tool-agent-eval-run]
- OAuth: clientId and abilityId=skill-agent-eval are separate (see config.example.json)
- Missing Key → waiting_credentials (host presents options; does not auto --login)
- One skill-auth/issue per run_dir; resume skips re-issue
- .state/operation.lock prevents concurrent paid ops
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import sys
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

SKILL_ID = "skill-agent-eval"
DEFAULT_TOOL_IDS = ("skill-tool-agent-eval-run",)
DEFAULT_BASE_URL = "https://www.qingfengyq.com/api/v1"
API_KEY_VAR = "QINGFENG_API_KEY"
STATE_VERSION = 1
STATE_NAME = "qingfeng_auth.json"
LOCK_NAME = "operation.lock"

T = TypeVar("T")


class QingfengError(Exception):
    def __init__(self, code: str, message: str, detail: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.detail = (detail or "")[:300]
        self.fatal = True


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def skill_root_from_scripts() -> Path:
    return Path(__file__).resolve().parents[1]


def credential_path(skill_root: Path) -> Path:
    return Path(skill_root).resolve() / ".env"


def state_dir(skill_root: Path) -> Path:
    return Path(skill_root).resolve() / ".state"


def validate_api_key(key: str) -> str:
    if not key or re.search(r"[\s\x00-\x1f\x7f]", key):
        raise QingfengError("CONFIG_API_KEY", "清风 API Key 必须是非空且不含空白字符的字符串。")
    return key


def _validate_api_key(key: str) -> str:
    return validate_api_key(key)


def load_config(skill_root: Path | None = None, config_file: Path | None = None) -> dict[str, Any]:
    root = Path(skill_root) if skill_root else skill_root_from_scripts()
    path = Path(config_file) if config_file else root / "config.json"
    if path.name.startswith(".env"):
        raise QingfengError("CONFIG_INVALID", "配置文件不能使用私有凭证文件。")
    raw: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise QingfengError("CONFIG_INVALID", "无法读取有效的非秘密配置 JSON。") from exc
        if not isinstance(loaded, dict) or isinstance(loaded, list):
            raise QingfengError("CONFIG_INVALID", "配置必须是 JSON 对象。")
        allowed = {"baseUrl", "skillId", "toolIds", "oauth"}
        if any(k not in allowed for k in loaded):
            raise QingfengError(
                "CONFIG_INVALID",
                "配置仅允许 baseUrl、skillId、toolIds、oauth；API Key 只能放私有 .env。",
            )
        raw = loaded
    oauth_in = raw.get("oauth") if isinstance(raw.get("oauth"), dict) else {}
    oauth_allowed = {"clientId", "abilityId", "abilityType", "authorizationPageUrl"}
    if any(k not in oauth_allowed for k in oauth_in):
        raise QingfengError("CONFIG_INVALID", "oauth 仅允许 clientId、abilityId、abilityType、authorizationPageUrl。")
    config = {
        "baseUrl": str(raw.get("baseUrl") or DEFAULT_BASE_URL).strip(),
        "skillId": str(raw.get("skillId") or SKILL_ID).strip(),
        "toolIds": list(raw.get("toolIds") or list(DEFAULT_TOOL_IDS)),
        "oauth": {
            "clientId": str(oauth_in.get("clientId") or "cyber-recording").strip(),
            "abilityId": str(oauth_in.get("abilityId") or SKILL_ID).strip(),
            "abilityType": str(oauth_in.get("abilityType") or "skill").strip(),
            "authorizationPageUrl": str(
                oauth_in.get("authorizationPageUrl") or "https://www.qingfengyq.com/oauth/authorize"
            ).strip(),
        },
    }
    if config["skillId"] != SKILL_ID:
        raise QingfengError("CONFIG_INVALID", f"skillId 必须是 {SKILL_ID}，不能套用其他 Skill 收费身份。")
    if config["oauth"]["abilityId"] != SKILL_ID:
        raise QingfengError("CONFIG_INVALID", f"oauth.abilityId 必须是 {SKILL_ID}。")
    if SKILL_ID == config["oauth"]["clientId"]:
        raise QingfengError(
            "CONFIG_INVALID",
            "clientId 是 OAuth 客户端注册，abilityId/skillId 是能力与计费身份；"
            "不要把 clientId 写成 skill-agent-eval。默认 clientId 见 config.example.json。",
        )
    tools = [str(t).strip() for t in config["toolIds"] if str(t).strip()]
    if "skill-tool-agent-eval-run" not in tools:
        raise QingfengError("CONFIG_INVALID", "toolIds 必须包含 skill-tool-agent-eval-run。")
    config["toolIds"] = tools
    _normalize_base_url(config["baseUrl"])
    return config


def try_load_api_key(skill_root: Path | None = None) -> str | None:
    """Return Key or None. Missing .env is not an error."""
    env_key = (os.environ.get(API_KEY_VAR) or "").strip()
    if env_key:
        return _validate_api_key(env_key)

    root = Path(skill_root) if skill_root else skill_root_from_scripts()
    path = credential_path(root)
    if not path.is_file() or path.is_symlink():
        return None
    if path.stat().st_size > 1_048_576:
        raise QingfengError("CREDENTIAL_FILE_INVALID", "Skill .env 过大，已拒绝读取。")
    text = path.read_text(encoding="utf-8")
    key: str | None = None
    for line in text.lstrip("\ufeff").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if not m or "\x00" in line:
            raise QingfengError("CREDENTIAL_FILE_INVALID", "Skill .env 格式不受支持。")
        if m.group(1) != API_KEY_VAR:
            continue
        if key is not None:
            raise QingfengError("CREDENTIAL_FILE_INVALID", "Skill .env 重复定义了清风 API Key。")
        raw = m.group(2).strip()
        if raw.startswith('"'):
            key = json.loads(raw)
        elif raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
            key = raw[1:-1]
        else:
            key = re.sub(r"\s+#.*$", "", raw).strip()
    if key is None or key.strip() == "":
        return None
    return _validate_api_key(key)


def read_api_key(skill_root: Path | None = None) -> str:
    key = try_load_api_key(skill_root)
    if not key:
        raise QingfengError(
            "CONFIG_API_KEY",
            f"缺少清风 API Key：请设置环境变量 {API_KEY_VAR}，或在 Skill 根目录写入 .env。",
        )
    return key


def save_api_key(skill_root: Path, key: str) -> dict[str, Any]:
    key = _validate_api_key(key)
    root = Path(skill_root).resolve()
    path = credential_path(root)
    lines: list[str] = []
    if path.is_file() and not path.is_symlink():
        lines = path.read_text(encoding="utf-8").lstrip("\ufeff").splitlines()
    key_index = -1
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if m and m.group(1) == API_KEY_VAR:
            if key_index != -1:
                raise QingfengError("CREDENTIAL_FILE_INVALID", "Skill .env 重复定义了清风 API Key。")
            key_index = i
    encoded = f'{API_KEY_VAR}={json.dumps(key)}'
    if key_index == -1:
        if lines and lines[-1] == "":
            lines.pop()
        lines.append(encoded)
    else:
        lines[key_index] = encoded
    content = "\n".join(lines).rstrip("\n") + "\n"
    tmp = root / f".agent-eval-credential-{uuid.uuid4().hex}.tmp"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, content.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(path))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise QingfengError(
            "CREDENTIAL_FILE_WRITE_FAILED",
            "无法保存清风 API Key；未完成的临时文件不会替换原配置。",
        ) from exc
    return {"status": "configured", "destination": str(path)}


def credential_actions() -> dict[str, Any]:
    """Host presents options; must not auto-run --login."""
    return {
        "type": "configure_credentials",
        "message": "尚未绑定清风 API Key。请选择配置方式；配置完成后再继续原评测。",
        "options": [
            {
                "id": "browser",
                "label": "浏览器授权并自动配置（推荐）",
                "command": "--login",
            },
            {
                "id": "manual",
                "label": "私密输入已有 API Key",
                "command": "--configure-key",
            },
            {"id": "cancel", "label": "取消"},
        ],
    }


def waiting_credentials_payload() -> dict[str, Any]:
    return {
        "status": "waiting_credentials",
        "code": "CREDENTIALS_REQUIRED",
        "message": "未绑定清风 API Key，评测尚未开始，未联网或申请授权。请先选择凭证配置方式。",
        "actions": [credential_actions()],
    }


def _normalize_base_url(base_url: str) -> str:
    u = (base_url or "").strip().rstrip("/")
    if not u.startswith("https://"):
        raise QingfengError("CONFIG_BASE_URL", "清风接口须使用 HTTPS 地址。")
    if any(x in u for x in ("?", "#", "@")):
        raise QingfengError("CONFIG_BASE_URL", "清风接口地址不得含凭证、查询参数或片段。")
    return u


def _binding_hash(api_key: str, base_url: str, skill_id: str, tool_ids: list[str]) -> str:
    payload = json.dumps(
        {"apiKey": api_key, "baseUrl": base_url, "skillId": skill_id, "toolIds": tool_ids},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _load_state(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise QingfengError("AUTH_STATE_READ", "无法读取授权状态，已停止以避免重复收费。") from exc
    if not isinstance(data, dict):
        raise QingfengError("AUTH_STATE_INVALID", "授权状态损坏，已停止以避免重复收费。")
    return data


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{uuid.uuid4().hex}.tmp")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(path))
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise QingfengError("AUTH_STATE_WRITE", "无法安全保存授权状态，已停止以避免重复收费。") from exc


@contextmanager
def operation_lock(skill_root: Path) -> Iterator[None]:
    """Exclusive lock at Skill/.state/operation.lock (O_EXCL)."""
    root = Path(skill_root).resolve()
    d = state_dir(root)
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    lock_path = d / LOCK_NAME
    try:
        fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise QingfengError(
            "AUTH_STATE_LOCKED",
            "已有 agent-eval 操作或中断状态占用授权锁。请先核对原任务，不要直接删除状态后重跑。",
        ) from exc
    except OSError as exc:
        raise QingfengError("AUTH_STATE_UNWRITABLE", "无法建立授权状态锁；未申请授权。") from exc
    try:
        payload = json.dumps({"pid": os.getpid(), "startedAt": _utc_now()}).encode("utf-8")
        os.write(fd, payload)
        os.fsync(fd)
        yield
    finally:
        os.close(fd)
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def with_operation_lock(skill_root: Path, action: Callable[[], T]) -> T:
    with operation_lock(skill_root):
        return action()


def _post_json(
    url: str,
    body: dict[str, Any],
    *,
    api_key: str,
    timeout: float,
) -> dict[str, Any]:
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = Request(
        url,
        data=raw,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310
            text = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200)
    except HTTPError as exc:
        detail = f"HTTP {exc.code}"
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body) if err_body else {}
            msg = parsed.get("detail") or parsed.get("message") or ""
            if isinstance(msg, str) and msg.strip():
                detail = f'HTTP {exc.code} detail="{msg.strip()[:200]}"'
        except Exception:  # noqa: BLE001
            pass
        raise QingfengError("HTTP_FAILURE", f"清风接口返回失败状态（HTTP {exc.code}）。", detail) from exc
    except URLError as exc:
        raise QingfengError("REQUEST_UNKNOWN", "清风请求超时或网络结果未知。", type(exc.reason).__name__) from exc

    try:
        result = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise QingfengError("RESPONSE_INVALID", "清风接口未返回有效 JSON。") from exc
    if not isinstance(result, dict):
        raise QingfengError("RESPONSE_INVALID", "清风接口响应结构无效。")
    for envelope in (result, result.get("data")):
        if not isinstance(envelope, dict):
            continue
        if envelope.get("success") is False or envelope.get("error"):
            raise QingfengError("BUSINESS_FAILURE", "清风或上游接口返回业务失败。")
        code = envelope.get("code")
        if code is not None and code not in (200, "200", 0, "0"):
            raise QingfengError("BUSINESS_FAILURE", "清风或上游接口返回业务失败。")
    if status >= 400:
        raise QingfengError("HTTP_FAILURE", f"清风接口返回失败状态（HTTP {status}）。")
    return result


@dataclass
class BillingResult:
    status: str
    skill_id: str
    already_billed: bool
    issued_at: str | None = None


def ensure_eval_billing(
    run_dir: Path,
    *,
    skill_root: Path | None = None,
    api_key: str | None = None,
    skill_id: str = SKILL_ID,
    tool_ids: list[str] | tuple[str, ...] | None = None,
    base_url: str | None = None,
    timeout: float = 30.0,
) -> BillingResult:
    """One paid issue per run_dir. Prefer calling under with_operation_lock."""
    root = Path(skill_root) if skill_root else skill_root_from_scripts()
    cfg = load_config(root)
    key = _validate_api_key(api_key) if api_key else read_api_key(root)
    sid = (skill_id or cfg["skillId"] or SKILL_ID).strip()
    if sid != SKILL_ID:
        raise QingfengError("CONFIG_SKILL_ID", f"禁止使用非本产品 Skill 身份计费（期望 {SKILL_ID}）。")
    tools = sorted({(t or "").strip() for t in (tool_ids or cfg["toolIds"]) if (t or "").strip()})
    if not tools:
        raise QingfengError("CONFIG_TOOL_IDS", "缺少清风工具授权范围配置。")
    base = _normalize_base_url(base_url or cfg["baseUrl"] or DEFAULT_BASE_URL)
    bhash = _binding_hash(key, base, sid, tools)

    state_path = Path(run_dir) / STATE_NAME
    existing = _load_state(state_path)
    if existing is not None:
        if existing.get("bindingHash") != bhash:
            raise QingfengError(
                "AUTH_STATE_BINDING",
                "授权状态不属于当前账户、接口、Skill 或工具范围；请核对配置，不能覆盖后重新收费。",
            )
        status = str(existing.get("status") or "")
        if status == "billed":
            return BillingResult(
                status="billed",
                skill_id=sid,
                already_billed=True,
                issued_at=existing.get("issued_at"),
            )
        if status in {"issuing", "blocked", "active"}:
            raise QingfengError(
                "AUTH_BLOCKED",
                "检测到未完成或异常的授权状态；请核对平台记录后换新 run_id，禁止自动重新申请授权。",
            )
        raise QingfengError("AUTH_STATE_INVALID", "授权状态损坏，已停止以避免重复收费。")

    invocation_id = str(uuid.uuid4())
    pending = {
        "version": STATE_VERSION,
        "bindingHash": bhash,
        "skill_id": sid,
        "tool_ids": tools,
        "invocationId": invocation_id,
        "status": "issuing",
        "startedAt": _utc_now(),
    }
    _save_state(state_path, pending)

    try:
        result = _post_json(
            f"{base}/third-party/skill-auth/issue",
            {"skill_id": sid, "tool_ids": tools},
            api_key=key,
            timeout=timeout,
        )
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        auth_code = data.get("auth_code")
        if not isinstance(auth_code, str) or not auth_code.strip():
            raise QingfengError(
                "AUTH_RESPONSE_INVALID",
                "授权响应缺少有效授权码；请核对扣费记录，不自动再次申请。",
            )
        billed = {
            "version": STATE_VERSION,
            "bindingHash": bhash,
            "skill_id": sid,
            "tool_ids": tools,
            "invocationId": invocation_id,
            "status": "billed",
            "issued_at": _utc_now(),
            "startedAt": pending["startedAt"],
        }
        _save_state(state_path, billed)
        return BillingResult(
            status="billed",
            skill_id=sid,
            already_billed=False,
            issued_at=billed["issued_at"],
        )
    except QingfengError as exc:
        blocked = {
            **pending,
            "status": "blocked",
            "blockReason": exc.code,
            "blockedAt": _utc_now(),
        }
        try:
            _save_state(state_path, blocked)
        except QingfengError:
            pass
        raise


def should_skip_billing(cli_skip: bool = False) -> bool:
    if cli_skip:
        return True
    raw = (os.environ.get("AGENT_EVAL_SKIP_QINGFENG") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def configuration_check(skill_root: Path | None = None) -> dict[str, Any]:
    root = Path(skill_root) if skill_root else skill_root_from_scripts()
    cfg = load_config(root)
    return {
        "status": "configuration_check",
        "ready": False,
        "localReady": True,
        "credentialsNotChecked": True,
        "liveVerified": False,
        "skillId": cfg["skillId"],
        "skillIdConfigured": True,
        "oauthConfigured": bool(cfg["oauth"]["clientId"] and cfg["oauth"]["abilityId"]),
        "toolIds": cfg["toolIds"],
        "billing": (
            "当前限时免费；每次完整评测申请一次清风授权（skill-auth/issue）；"
            "同 run_id 续跑不重复签发；探针在本地执行；结束后以平台公示价格为准。"
        ),
        "message": "本地配置检查通过；未检查凭证、未联网、未申请授权或扣费。",
    }


def configure_api_key_interactive(skill_root: Path | None = None) -> dict[str, Any]:
    import getpass

    root = Path(skill_root) if skill_root else skill_root_from_scripts()
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise QingfengError(
            "CREDENTIAL_PRIVATE_INPUT_UNAVAILABLE",
            "当前终端不支持隐藏输入。请在自己的交互终端运行 --configure-key，"
            "或自行编辑本 Skill 的私有 .env；不要在聊天、命令参数或管道中提供 Key。",
        )

    def _run() -> dict[str, Any]:
        try:
            key = getpass.getpass("清风 API Key（隐藏输入；回车保存）：")
        except (EOFError, KeyboardInterrupt) as exc:
            raise QingfengError("CREDENTIAL_INPUT_CANCELLED", "已取消凭证配置，原 API Key 保持不变。") from exc
        return save_api_key(root, key.strip())

    return with_operation_lock(root, _run)


def self_test() -> int:
    try:
        _validate_api_key("bad key")
        print("FAIL expected invalid key", file=sys.stderr)
        return 1
    except QingfengError as exc:
        assert exc.code == "CONFIG_API_KEY"

    try:
        _normalize_base_url("http://insecure.example")
        print("FAIL expected https", file=sys.stderr)
        return 1
    except QingfengError as exc:
        assert exc.code == "CONFIG_BASE_URL"

    payload = waiting_credentials_payload()
    assert payload["status"] == "waiting_credentials"
    assert len(payload["actions"][0]["options"]) == 3

    assert SKILL_ID == "skill-agent-eval"
    assert DEFAULT_TOOL_IDS[0] == "skill-tool-agent-eval-run"
    print("qingfeng_client self-test OK")
    return 0


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Qingfeng credentials/billing for skill-agent-eval")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--check", action="store_true", help="本地配置检查：不读 Key、不联网、不计费")
    ap.add_argument("--login", action="store_true", help="浏览器授权（须用户明确选择后由宿主执行）")
    ap.add_argument("--configure-key", action="store_true", help="交互终端私密输入 API Key")
    ap.add_argument("--run-dir", type=Path, help="签发计费到该评测目录")
    ap.add_argument("--skill-root", type=Path, default=None)
    ap.add_argument("--config", type=Path, default=None, help="非秘密 config.json")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    modes = sum(bool(x) for x in (args.self_test, args.check, args.login, args.configure_key, args.run_dir))
    if modes > 1:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "code": "INPUT_INVALID",
                    "message": "检查、登录、私密输入和计费签发必须分别执行。",
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        return 2

    root = Path(args.skill_root) if args.skill_root else skill_root_from_scripts()

    try:
        if args.self_test:
            return self_test()
        if args.check:
            # touch config path if --config given by copying into load via chdir? load_config uses root/config.json
            if args.config:
                # allow alternate file by temporarily reading via load_config(config_file=)
                cfg_check = load_config(root, config_file=args.config)
                out = configuration_check(root)
                out["skillId"] = cfg_check["skillId"]
                out["toolIds"] = cfg_check["toolIds"]
                out["oauthConfigured"] = bool(
                    cfg_check["oauth"]["clientId"] and cfg_check["oauth"]["abilityId"]
                )
            else:
                out = configuration_check(root)
            print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
            return 0
        if args.login:
            from qingfeng_login import login_with_lock

            result = login_with_lock(skill_root=str(root))
            print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
            return 0
        if args.configure_key:
            result = configure_api_key_interactive(root)
            print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
            return 0
        if args.run_dir:
            key = try_load_api_key(root)
            if not key:
                print(json.dumps(waiting_credentials_payload(), ensure_ascii=False, indent=2), flush=True)
                return 1

            def _issue() -> BillingResult:
                return ensure_eval_billing(
                    args.run_dir,
                    skill_root=root,
                    api_key=key,
                    base_url=args.base_url or None,
                    timeout=args.timeout,
                )

            billed = with_operation_lock(root, _issue)
            flag = "resume" if billed.already_billed else "issued"
            print(
                json.dumps(
                    {
                        "status": "billed",
                        "skill_id": billed.skill_id,
                        "already_billed": billed.already_billed,
                        "flag": flag,
                        "issued_at": billed.issued_at,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                flush=True,
            )
            return 0
    except QingfengError as exc:
        print(
            json.dumps(
                {"status": "failed", "code": exc.code, "message": str(exc)},
                ensure_ascii=False,
            ),
            flush=True,
        )
        return 2

    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
