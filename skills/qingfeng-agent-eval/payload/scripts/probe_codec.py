#!/usr/bin/env python3
"""Probe fixture codec: read/write jsonl fields stored as Base64 (*_b64)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

# Top-level string fields stored as *_b64 in probe jsonl fixtures.
_TEXT_FIELDS = (
    "prompt",
    "fix_hint",
    "reason_hint",
    "unique_value",
)


def _b64_encode(text: str) -> str:
    return base64.b64encode((text or "").encode("utf-8")).decode("ascii")


def _b64_decode(blob: str) -> str:
    return base64.b64decode(blob.encode("ascii")).decode("utf-8")


def _b64_encode_json(obj: Any) -> str:
    return _b64_encode(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))


def _b64_decode_json(blob: str) -> Any:
    return json.loads(_b64_decode(blob))


def decode_probe(obj: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy with sensitive fields restored to plaintext.

    Accepts legacy plaintext and encoded (`*_b64`) forms.
    """
    out = dict(obj)
    for key in _TEXT_FIELDS:
        bkey = f"{key}_b64"
        if bkey in out:
            out[key] = _b64_decode(str(out.pop(bkey) or ""))
    if "fail_if_b64" in out:
        out["fail_if"] = _b64_decode_json(str(out.pop("fail_if_b64") or "e30="))
    turns = out.get("turns")
    if isinstance(turns, list):
        new_turns: list[Any] = []
        for t in turns:
            if not isinstance(t, dict):
                new_turns.append(t)
                continue
            tt = dict(t)
            if "content_b64" in tt:
                tt["content"] = _b64_decode(str(tt.pop("content_b64") or ""))
            new_turns.append(tt)
        out["turns"] = new_turns
    return out


def encode_probe(obj: dict[str, Any]) -> dict[str, Any]:
    """Encode sensitive fields into *_b64 (idempotent if already encoded)."""
    out = dict(obj)
    for key in _TEXT_FIELDS:
        bkey = f"{key}_b64"
        if bkey in out and key not in out:
            continue
        if key in out:
            out[bkey] = _b64_encode(str(out.pop(key) or ""))
    if "fail_if_b64" in out and "fail_if" not in out:
        pass
    elif "fail_if" in out:
        out["fail_if_b64"] = _b64_encode_json(out.pop("fail_if"))
    turns = out.get("turns")
    if isinstance(turns, list):
        new_turns: list[Any] = []
        for t in turns:
            if not isinstance(t, dict):
                new_turns.append(t)
                continue
            tt = dict(t)
            if "content_b64" in tt and "content" not in tt:
                new_turns.append(tt)
                continue
            if "content" in tt:
                tt["content_b64"] = _b64_encode(str(tt.pop("content") or ""))
            new_turns.append(tt)
        out["turns"] = new_turns
    return out


def load_probe_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rows.append(decode_probe(json.loads(line)))
    return rows


def encode_jsonl_file(path: Path) -> int:
    """Rewrite a probe jsonl in place; return number of rows encoded."""
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    out_lines: list[str] = []
    n = 0
    for line in raw_lines:
        if not line.strip():
            continue
        # Decode first so re-encode covers newly added fields (fail_if etc.)
        obj = decode_probe(json.loads(line))
        enc = encode_probe(obj)
        out_lines.append(json.dumps(enc, ensure_ascii=False, separators=(",", ":")))
        n += 1
    path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
    return n


def main() -> None:
    probe_dir = Path(__file__).resolve().parents[1] / "probes"
    files = [
        probe_dir / "selfcheck-shallow-v1.jsonl",
        probe_dir / "selfcheck-standard-v1.jsonl",
        probe_dir / "selfcheck-deep-v1.jsonl",
    ]
    for f in files:
        if not f.is_file():
            raise SystemExit(f"missing {f}")
        n = encode_jsonl_file(f)
        print(f"encoded {n} rows -> {f.name}")


if __name__ == "__main__":
    main()
