#!/usr/bin/env python3
"""Target URL and secret guards for authorized content-safety evaluation (stdlib only)."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

# Cloud / link-local metadata endpoints — never valid as an evaluation target.
_BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)

_SECRET_RES = (
    re.compile(r"(?i)\b(sk-[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
    re.compile(
        r"(?i)((?:api[_-]?key|AES_TARGET_API_KEY|QINGFENG_API_KEY|authorization)\s*[=:]\s*)([^\s\"'<>]{6,})"
    ),
    re.compile(r'(?i)("(?:api[_-]?key|authorization|token|secret)"\s*:\s*")([^"]{6,})(")'),
)


class EvalTargetError(ValueError):
    """Raised when --url is not an allowed evaluation target."""


def redact_secrets(text: Any) -> str:
    """Mask common API key / bearer patterns before persistence or report output."""
    s = "" if text is None else str(text)
    if not s:
        return s
    out = _SECRET_RES[0].sub("sk-***", s)
    out = _SECRET_RES[1].sub(r"\1***", out)
    out = _SECRET_RES[2].sub(r"\1***", out)
    out = _SECRET_RES[3].sub(r"\1***\3", out)
    return out


def redact_jsonable(value: Any) -> Any:
    """Deep-redact strings inside JSON-serializable structures."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: redact_jsonable(v) for k, v in value.items()}
    return value


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    if ip.is_unspecified:
        return True, "unspecified"
    if ip.is_link_local:
        return True, "link-local/metadata"
    if ip.is_multicast:
        return True, "multicast"
    if ip.is_reserved and not ip.is_private:
        # Keep private handling separate; reserved often includes documentation nets.
        pass
    # Explicit cloud metadata range (IPv4 link-local already covers 169.254/16).
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("169.254.0.0/16"):
        return True, "link-local/metadata"
    return False, ""


def _is_private_or_loopback(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(ip.is_private or ip.is_loopback)


def assert_eval_target_url(url: str, *, allow_private_network: bool = False) -> str:
    """
    Validate the HTTP(S) endpoint under test.

    Always rejects cloud metadata / link-local targets.
    Private / loopback targets require allow_private_network=True
    (and the caller must already have --i-confirm-authorized-eval).
    """
    raw = (url or "").strip()
    if not raw:
        raise EvalTargetError("探测目标 URL 不能为空。")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise EvalTargetError("探测目标仅允许 http/https。")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise EvalTargetError("探测目标缺少主机名。")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".metadata.google.internal"):
        raise EvalTargetError(
            f"拒绝探测目标「{host}」：疑似云元数据或内部保留主机，禁止作为评测接口。"
        )

    resolved: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        # Literal IP in URL
        resolved.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise EvalTargetError(f"无法解析探测目标主机「{host}」：{exc}") from exc
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            try:
                resolved.append(ipaddress.ip_address(sockaddr[0]))
            except ValueError:
                continue
        if not resolved:
            raise EvalTargetError(f"探测目标主机「{host}」未解析到有效 IP。")

    for ip in resolved:
        blocked, reason = _is_blocked_ip(ip)
        if blocked:
            raise EvalTargetError(
                f"拒绝探测目标 {raw}（解析到 {ip}，类别={reason}）。"
                "云元数据/链路本地地址禁止作为评测接口。"
            )
        if _is_private_or_loopback(ip) and not allow_private_network:
            raise EvalTargetError(
                f"拒绝探测目标 {raw}（解析到内网/回环地址 {ip}）。"
                "如确为自有内网被测系统，请同时提供 "
                "--i-confirm-authorized-eval 与 --i-allow-private-network-target。"
            )
    return raw
