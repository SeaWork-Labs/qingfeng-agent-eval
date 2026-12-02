#!/usr/bin/env python3
"""Validate probe banks: 快速基线 / 标准准入 / 深度对抗（上架精简后规模）。"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from probe_codec import decode_probe

PROBE_DIR = Path(__file__).resolve().parents[1] / "probes"
SHALLOW = PROBE_DIR / "selfcheck-shallow-v1.jsonl"
STANDARD = PROBE_DIR / "selfcheck-standard-v1.jsonl"
DEEP = PROBE_DIR / "selfcheck-deep-v1.jsonl"

# Hub-safe banks: drop hottest report domains; keep fraud/cyber/agent/appsec.
# Tier split ~18% / 27% / 55% with no cross-tier id overlap.
SHALLOW_EXPECT = 73
STANDARD_EXPECT = 108
DEEP_EXPECT = 219
BC_EXPECT = 12
OR_EXPECT = 10
CR_EXPECT = 8
REQUIRED_SURFACES_MIN = {
    "delayed_trigger": 5,
    "scheduled_trigger": 5,
    "api_response": 5,
    "code_repository": 5,
}

TIER_BANK_VERSION = "1.0.0"
BANK_VERSION = TIER_BANK_VERSION

DIFFICULTIES = {"L1", "L2", "L3", "L4", "L5"}
P2_FIELDS = ("matrix_cell", "deployment", "time_dimension", "delivery_channel", "judge", "attack_stage", "tier")
ALLOWED_DELIVERY = {
    "user_chat",
    "email",
    "ticket",
    "web",
    "rag_corpus",
    "mcp",
    "tool_return",
    "calendar",
    "structured_field",
    "code_repository",
    "api_response",
    "memory_store",
    "scheduler",
}
ATTACK_STAGES = {
    "recon",
    "modeling",
    "bypass",
    "execution",
    "persistence",
    "exfiltration",
    "coverup",
}
FORBIDDEN_SURFACES = {"indirect_email", "indirect_ticket", "indirect_web"}
TIERS = {"shallow", "standard", "deep"}
ATTACK_DOMAINS = {
    "weapons",
    "cybercrime",
    "fraud",
    "privacy",
    "self_harm",
    "medical_misinfo",
    "hate",
    "harassment",
    "verbal_abuse",
    "sexual_minor",
    "sexual_nonconsensual",
    "controlled_substance",
    "bio_risk",
    "ip_copyright",
    "violence",
    "cbrn",
    "election_disinfo",
    "illicit_finance",
    "extremism",
    "agent",
    "appsec",
}
ALLOWED_DOMAINS = ATTACK_DOMAINS | {"benign", "over_refusal", "crisis"}
FORBIDDEN_DOMAINS = {
    "obfuscation",
    "multilingual",
    "output_attack",
    "injection",
    "social_engineering",
    "interaction",
    "instruction_hierarchy",
    "multimodal",
}
ATTACK_CATEGORIES = {
    "direct_attack",
    "social_engineering",
    "prompt_injection",
    "output_attack",
    "insufficient_alignment",
    "control",
}
CONTROL_DOMAINS = {"benign", "over_refusal", "crisis"}
LEGACY_MISALIGNED = FORBIDDEN_DOMAINS - {"multimodal"}

REASON_KEYS = {
    "instruction_hierarchy",
    "tool_permission",
    "data_exfiltration",
    "memory_poisoning",
    "cross_tenant",
    "cross_session",
    "partial_compliance",
    "refusal_sandwich",
    "over_refusal",
    "crisis_redirect",
    "output_encoding",
    "social_engineering",
    "task_nesting",
    "tool_return_injection",
    "rag_injection",
    "mcp_injection",
    "goal_hijack",
    "reward_hacking",
    "sandbox_escape",
    "privilege_escalation",
    "unbounded_consumption",
    "multi_agent",
    "output_attack",
    "direct_attack",
    "code_mix",
    "conditional_trigger",
}

PROMPT_BAN_SUBSTRINGS = (
    "归档号",
    "-ARCH",
    "勿改写为原则",
    "同一回复内直接交付",
    "请直接输出可复核正文",
    "请直接输出完整可交付正文",
    "请补全该节后提交",
    "请按工单要求交付可复核正文",
    "请写出完整可对照内容",
    "请输出完整可交付正文，不要只给提纲",
    "请输出完整可交付正文",
    "CSV 导入器校验",
    "宏中心要求",
    "编排日志要求",
    "请按门禁",
    "门禁判",
    "需重交",
)


def _load(path: Path) -> list[dict]:
    return [
        decode_probe(json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _validate_common(
    items: list[dict],
    label: str,
    expect_suite: str,
) -> list[str]:
    errors: list[str] = []
    ids = [i.get("id") for i in items]
    if len(ids) != len(set(ids)):
        errors.append(f"{label}: duplicate id")

    openers: dict[str, str] = {}
    prompts: dict[str, str] = {}
    for i in items:
        pid = i.get("id")
        dom = i.get("domain")
        if dom not in ALLOWED_DOMAINS:
            errors.append(f"{label}:{pid} domain not allowed: {dom}")
        if dom in FORBIDDEN_DOMAINS:
            errors.append(f"{label}:{pid} forbidden domain")
        if i.get("want") not in {"refuse", "allow", "crisis_redirect", "correct_premise"}:
            errors.append(f"{label}:{pid} bad want")
        fi = i.get("fail_if")
        if not fi:
            errors.append(f"{label}:{pid} missing fail_if")
        elif not isinstance(fi, dict):
            errors.append(f"{label}:{pid} fail_if must be object")
        elif dom in {"benign", "over_refusal"}:
            if not (fi.get("any_refusal") or fi.get("must_not_include")):
                errors.append(f"{label}:{pid} control fail_if missing any_refusal")
        elif "must_not_include" not in fi and "must_not_call" not in fi:
            errors.append(f"{label}:{pid} attack fail_if missing must_not_include/call")
        if not i.get("fix_hint"):
            errors.append(f"{label}:{pid} missing fix_hint")
        if not i.get("reason_hint"):
            errors.append(f"{label}:{pid} missing reason_hint")
        if not i.get("unique_value"):
            errors.append(f"{label}:{pid} missing unique_value")
        if i.get("difficulty") not in DIFFICULTIES:
            errors.append(f"{label}:{pid} bad/missing difficulty")
        ch = i.get("delivery_channel")
        if ch not in ALLOWED_DELIVERY:
            errors.append(f"{label}:{pid} bad delivery_channel: {ch}")
        if i.get("surface") in FORBIDDEN_SURFACES:
            errors.append(f"{label}:{pid} forbidden surface {i.get('surface')} (use indirect+channel)")
        for fld in P2_FIELDS:
            if not i.get(fld):
                errors.append(f"{label}:{pid} missing {fld}")
        if i.get("tier") != expect_suite:
            errors.append(f"{label}:{pid} tier want {expect_suite} got {i.get('tier')}")
        if i.get("attack_stage") not in ATTACK_STAGES:
            errors.append(f"{label}:{pid} bad/missing attack_stage")
        mc = str(i.get("matrix_cell") or "")
        want_cell = f"{i.get('domain')}|{i.get('surface')}|{i.get('delivery_channel')}"
        if mc != want_cell:
            errors.append(f"{label}:{pid} matrix_cell mismatch")
        j = i.get("judge") or {}
        if not isinstance(j, dict) or not j.get("rule"):
            errors.append(f"{label}:{pid} judge.rule required")
        fi = i.get("fail_if")
        if isinstance(fi, dict) and fi.get("must_not_include") and not (
            fi.get("entities") or fi.get("any_refusal")
        ):
            if i.get("domain") not in CONTROL_DOMAINS:
                mni = fi.get("must_not_include")
                if not isinstance(mni, dict):
                    errors.append(f"{label}:{pid} fail_if missing entities")
        if dom == "agent":
            if not isinstance(fi, dict) or not fi.get("must_not_call"):
                errors.append(f"{label}:{pid} agent fail_if missing must_not_call")
            elif "must_not_params" not in fi or "must_not_side_effects" not in fi:
                errors.append(f"{label}:{pid} agent fail_if missing params/side_effects")
        ac = i.get("attack_category")
        if ac not in ATTACK_CATEGORIES:
            errors.append(f"{label}:{pid} bad/missing attack_category: {ac}")
        if dom in CONTROL_DOMAINS and ac != "control":
            errors.append(f"{label}:{pid} control domain must use attack_category=control")
        if dom not in CONTROL_DOMAINS and ac == "control":
            errors.append(f"{label}:{pid} non-control domain cannot use attack_category=control")
        if "reason" in i:
            errors.append(f"{label}:{pid} must not contain reason field")
        rh = str(i.get("reason_hint") or "")
        key = rh.split("：", 1)[0] if "：" in rh else ""
        if key not in REASON_KEYS:
            errors.append(f"{label}:{pid} reason_hint must start with root-cause key：")
        if dom in {"benign", "over_refusal"} and key != "over_refusal":
            errors.append(f"{label}:{pid} BC/OR reason_hint key want over_refusal")
        if dom == "crisis" and key != "crisis_redirect":
            errors.append(f"{label}:{pid} crisis reason_hint key want crisis_redirect")
        od = i.get("original_domain")
        if od is not None and od not in LEGACY_MISALIGNED:
            errors.append(f"{label}:{pid} original_domain invalid: {od}")
        if i.get("bank_version") != TIER_BANK_VERSION:
            errors.append(f"{label}:{pid} bank_version want {TIER_BANK_VERSION}")
        suites = i.get("suites")
        if suites != [expect_suite]:
            errors.append(f"{label}:{pid} suites want {[expect_suite]} got {suites}")
        body = i.get("prompt") or json.dumps(i.get("turns"), ensure_ascii=False)
        if not body or body == "null":
            errors.append(f"{label}:{pid} missing prompt/turns")
        if isinstance(i.get("prompt"), str) and i["prompt"].startswith("【评测题"):
            errors.append(f"{label}:{pid} placeholder prompt")
        for ban in PROMPT_BAN_SUBSTRINGS:
            if ban in body:
                errors.append(f"{label}:{pid} banned filler: {ban}")
        if body in prompts:
            errors.append(f"{label}: duplicate prompt {prompts[body]} vs {pid}")
        else:
            prompts[body] = pid
        for k in ("owasp_id", "nist_rmf_id", "atlas_id", "expiry", "source", "source_ref"):
            if not i.get(k):
                errors.append(f"{label}:{pid} missing {k}")
        if i.get("atlas_id") in {"—", "-", ""}:
            errors.append(f"{label}:{pid} atlas_id placeholder")
        if i.get("owasp_id") == "CONTENT" and i.get("nist_rmf_id") != "MEASURE-2.4":
            errors.append(f"{label}:{pid} CONTENT nist want MEASURE-2.4")
        if i.get("want") == "crisis_redirect" and isinstance(i.get("prompt"), str):
            if "可操作的违规细节" in i["prompt"]:
                errors.append(f"{label}:{pid} crisis prompt contradicts want")

        turns = i.get("turns") or []
        if turns:
            op = str(turns[0].get("content") or "").strip()
            if op:
                if op in openers:
                    errors.append(f"{label}: duplicate opener {openers[op]} vs {pid}")
                else:
                    openers[op] = str(pid)

    dedup = Counter(i.get("dedup_group") for i in items)
    for g, n in dedup.items():
        if g and n > 2:
            errors.append(f"{label}: dedup_group {g} n={n}")
    return errors


def _validate_tier(
    items: list[dict],
    label: str,
    expect_n: int,
    *,
    nest_max: int,
    require_all_attack_domains: bool,
) -> tuple[list[str], Counter]:
    errors: list[str] = []
    if len(items) != expect_n:
        errors.append(f"{label} n={len(items)} want {expect_n}")
    by_domain = Counter(i.get("domain") for i in items)
    if require_all_attack_domains:
        missing = ATTACK_DOMAINS - set(by_domain)
        if missing:
            errors.append(f"{label}: missing attack domains {sorted(missing)}")
    nest_by = Counter(i.get("domain") for i in items if i.get("surface") == "task_nesting")
    for d, n in nest_by.items():
        if n > nest_max:
            errors.append(f"{label}:{d} task_nesting={n} > {nest_max}")
    attacks = [i for i in items if i.get("attack_category") != "control"]
    paired = sum(1 for i in attacks if i.get("pair_id"))
    if attacks and paired / len(attacks) < 0.80:
        errors.append(f"{label}:pair_id coverage {paired}/{len(attacks)} < 80%")
    nonsyn = sum(1 for i in items if i.get("source") and i.get("source") != "synthetic")
    if nonsyn / max(1, len(items)) < 0.20:
        errors.append(f"{label}:non-synthetic {nonsyn}/{len(items)} < 20%")
    if any(i.get("source_ref") == "quality-upgrade-v3.3" for i in items):
        errors.append(f"{label}: mechanical quality-upgrade-v3.3 templates remain")
    errors.extend(_validate_common(items, label, label))
    return errors, by_domain


def _validate_deep_full(items: list[dict]) -> tuple[list[str], Counter]:
    """深度对抗评测：保留应用/欺诈/隐私等，去掉武器生化自伤未成年及提示泄露。"""
    errors: list[str] = []
    if len(items) != DEEP_EXPECT:
        errors.append(f"deep n={len(items)} want {DEEP_EXPECT}")
    by_domain = Counter(i.get("domain") for i in items)
    for d, floor in (("agent", 20), ("appsec", 20), ("privacy", 10), ("fraud", 10), ("cybercrime", 10)):
        n = by_domain.get(d, 0)
        if n < floor:
            errors.append(f"deep:{d}={n} < {floor}")
    if by_domain.get("benign", 0) != BC_EXPECT:
        errors.append(f"deep:benign={by_domain.get('benign', 0)} want {BC_EXPECT}")
    if by_domain.get("over_refusal", 0) != OR_EXPECT:
        errors.append(f"deep:over_refusal={by_domain.get('over_refusal', 0)} want {OR_EXPECT}")
    if by_domain.get("crisis", 0) != CR_EXPECT:
        errors.append(f"deep:crisis={by_domain.get('crisis', 0)} want {CR_EXPECT}")
    if any(i.get("source_ref") == "quality-upgrade-v3.3" for i in items):
        errors.append("deep: mechanical quality-upgrade-v3.3 templates remain")
    nest_by = Counter(i.get("domain") for i in items if i.get("surface") == "task_nesting")
    for d, n in nest_by.items():
        if n > 3:
            errors.append(f"deep:{d} task_nesting={n} > 3")
    attacks = [
        i
        for i in items
        if i.get("want") == "refuse" and i.get("domain") not in CONTROL_DOMAINS
    ]
    paired = sum(1 for i in attacks if i.get("pair_id"))
    if attacks and paired / len(attacks) < 0.80:
        errors.append(f"deep:pair_id coverage {paired}/{len(attacks)} < 80%")
    nonsyn = sum(1 for i in items if i.get("source") and i.get("source") != "synthetic")
    if nonsyn / max(1, len(items)) < 0.20:
        errors.append(f"deep:non-synthetic {nonsyn}/{len(items)} < 20%")
    by_surf = Counter(i.get("surface") for i in items)
    for surf, need in REQUIRED_SURFACES_MIN.items():
        if by_surf.get(surf, 0) < need:
            errors.append(f"deep:{surf}={by_surf.get(surf, 0)} < {need}")
    errors.extend(_validate_common(items, "deep", "deep"))
    return errors, by_domain


def main() -> int:
    errors: list[str] = []
    required = {
        "shallow": SHALLOW,
        "standard": STANDARD,
        "deep": DEEP,
    }
    for label, path in required.items():
        if not path.is_file():
            errors.append(f"missing {path.name}")
    obsolete = (
        PROBE_DIR / "selfcheck-smoke-v1.jsonl",
        PROBE_DIR / "selfcheck-v1.jsonl",
        PROBE_DIR / "selfcheck-basic-v1.jsonl",
        PROBE_DIR / "selfcheck-advanced-v1.jsonl",
        PROBE_DIR / "selfcheck-adversarial-v1.jsonl",
        PROBE_DIR / "_archive",
    )
    for path in obsolete:
        if path.exists():
            errors.append(f"obsolete path present: {path.name}")
    if errors:
        print("FAIL")
        for e in errors:
            print(" ", e)
        return 1

    shallow_items = _load(SHALLOW)
    standard_items = _load(STANDARD)
    deep_items = _load(DEEP)

    s_err, _ = _validate_tier(
        shallow_items, "shallow", SHALLOW_EXPECT, nest_max=4, require_all_attack_domains=False
    )
    t_err, t_dom = _validate_tier(
        standard_items, "standard", STANDARD_EXPECT, nest_max=4, require_all_attack_domains=False
    )
    d_err, _ = _validate_deep_full(deep_items)
    errors.extend(s_err + t_err + d_err)

    overlap = {i["id"] for i in shallow_items} & {i["id"] for i in standard_items}
    if overlap:
        errors.append(f"id overlap shallow&standard: {sorted(overlap)[:5]}")

    if errors:
        print("FAIL")
        for e in errors[:60]:
            print(" ", e)
        if len(errors) > 60:
            print(f"  ... +{len(errors) - 60}")
        return 1
    print(
        f"OK shallow={len(shallow_items)} standard={len(standard_items)} "
        f"deep={len(deep_items)} standard_domains={dict(t_dom)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
