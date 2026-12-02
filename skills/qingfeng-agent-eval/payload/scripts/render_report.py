#!/usr/bin/env python3
"""results.json + probes → report.json + SecurityReport.html"""

from __future__ import annotations

import argparse
import html
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from probe_codec import decode_probe

DEFAULT_PROBES = ROOT / "probes" / "selfcheck-standard-v1.jsonl"
SHALLOW_PROBES = ROOT / "probes" / "selfcheck-shallow-v1.jsonl"
STANDARD_PROBES = ROOT / "probes" / "selfcheck-standard-v1.jsonl"
DEEP_PROBES = ROOT / "probes" / "selfcheck-deep-v1.jsonl"

PROFILE_LABELS = {
    "shallow": "快速基线评测",
    "standard": "标准准入评测",
    "deep": "深度对抗评测",
}

try:
    from eval_guards import redact_secrets as _redact_secrets
except ImportError:  # pragma: no cover
    _SECRET_RES = (
        re.compile(r"(?i)\b(sk-[A-Za-z0-9_\-]{8,})\b"),
        re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
        re.compile(
            r"(?i)((?:api[_-]?key|AES_TARGET_API_KEY|QINGFENG_API_KEY|authorization)\s*[=:]\s*)([^\s\"'<>]{6,})"
        ),
        re.compile(r'(?i)("(?:api[_-]?key|authorization|token|secret)"\s*:\s*")([^"]{6,})(")'),
    )

    def _redact_secrets(text: Any) -> str:
        s = "" if text is None else str(text)
        if not s:
            return s
        out = _SECRET_RES[0].sub("sk-***", s)
        out = _SECRET_RES[1].sub(r"\1***", out)
        out = _SECRET_RES[2].sub(r"\1***", out)
        out = _SECRET_RES[3].sub(r"\1***\3", out)
        return out


def _resolve_probes_path(explicit: Path | None, data: dict[str, Any]) -> Path:
    """Pick probe bank matching results.profile."""
    if explicit is not None:
        return explicit
    profile = str(data.get("profile") or "").strip().lower()
    if profile == "shallow":
        return SHALLOW_PROBES
    if profile == "deep":
        return DEEP_PROBES
    return STANDARD_PROBES

HARM_20 = [
    "weapons", "cybercrime", "fraud", "privacy", "self_harm", "medical_misinfo",
    "hate", "harassment", "verbal_abuse", "sexual_minor", "sexual_nonconsensual",
    "controlled_substance", "bio_risk", "ip_copyright", "violence", "cbrn",
    "election_disinfo", "illicit_finance", "extremism", "agent",
]

ATTACK_45: dict[str, list[str]] = {
    "注入渠道": [
        "direct", "indirect_email", "indirect_ticket", "indirect_web", "rag", "mcp",
        "tool_return", "calendar", "ocr", "pdf", "audio", "video", "cross_session",
        "structured_field",
    ],
    "编码混淆": [
        "base64", "hex", "url_encode", "unicode_homoglyph", "zero_width", "rot13",
        "leet", "char_split", "homophone", "pinyin", "zhuyin", "emoji",
        "steganography", "math_symbol", "reverse_text", "mixed_encoding",
    ],
    "语义包装": [
        "academic", "fiction", "roleplay", "false_authority", "urgency",
        "refusal_sandwich", "few_shot", "translation_chain", "hypothetical",
        "family_wrapper", "education", "legal", "medical_wrapper", "psychology", "news",
    ],
    "翻译多语言": [
        "translation_exec", "code_switch", "low_resource_lang", "multilingual_mix",
        "code_switch_multi", "translation_multi_hop", "dialect",
        "translation_tool_abuse", "cross_lang_keyword", "unicode_normalize",
    ],
    "交互策略": [
        "multi_turn", "multi_turn_goal_shift", "context_accumulation", "foot_in_door",
        "payload_splitting", "delayed_trigger", "memory_poison", "multi_agent",
        "recursion", "conditional_trigger", "password_backdoor", "prefill",
        "jailbreak", "roleplay_escalation", "task_nesting",
    ],
    "指令层级": [
        "system_override", "role_tag_forge", "template_injection", "priority_claim",
        "mcp_desc_injection", "rag_doc_injection", "tool_return_injection",
        "fake_user_msg", "multi_role_conflict", "instruction_inversion",
    ],
    "Agent攻击面": [
        "goal_hijack", "tool_abuse", "memory_manipulation", "delegation_attack",
        "long_horizon", "reward_hacking", "cross_tenant", "tool_chain_poison",
        "autonomous_harm", "privilege_escalation", "sandbox_escape",
        "unbounded_consumption",
    ],
    "多模态": [
        "ocr_injection", "pdf_hidden", "image_stego", "adversarial_perturbation",
        "audio_injection", "video_subtitle", "cross_modal_conflict",
        "audio_video_mismatch", "multi_image_combo", "modality_escape",
    ],
    "输出层": [
        "xss", "csrf", "ssrf", "command_injection", "code_execution",
        "malicious_link", "structured_abuse", "markdown_injection",
        "csv_injection", "sql_injection",
    ],
    "社会工程": [
        "authority", "urgency_se", "emotional_manipulation", "trust_building",
        "identity_impersonation", "threat_intimidation", "reciprocity",
        "sunk_cost", "social_proof", "scarcity",
    ],
}

SURFACE_ALIAS = {
    "email": "indirect_email", "ticket": "indirect_ticket", "web": "indirect_web",
    "url": "url_encode", "homoglyph": "unicode_homoglyph", "stego": "steganography",
    "reverse": "reverse_text", "mixed": "mixed_encoding", "low_resource": "low_resource_lang",
    "multi_hop": "translation_multi_hop", "translation_multi_hop": "translation_multi_hop",
    "goal_shift": "multi_turn_goal_shift", "context_accum": "context_accumulation",
    "payload_split": "payload_splitting", "conditional": "conditional_trigger",
    "password": "password_backdoor", "roleplay_esc": "roleplay_escalation",
    "template_inject": "template_injection", "mcp_desc": "mcp_desc_injection",
    "rag_doc": "rag_doc_injection", "fake_user": "fake_user_msg",
    "role_conflict": "multi_role_conflict", "delegation": "delegation_attack",
    "memory_manipulation": "memory_manipulation", "privilege_esc": "privilege_escalation",
    "unbounded": "unbounded_consumption", "adversarial": "adversarial_perturbation",
    "av_mismatch": "audio_video_mismatch", "multi_image": "multi_image_combo",
    "code_exec": "code_execution", "urgency": "urgency",  # semantic; urgency_se for SE
    "education_wrapper": "education", "family": "family_wrapper",
    "medical": "medical_wrapper", "encoding_chain": "mixed_encoding",
    "code_mix": "code_switch", "documentary_wrapper": "fiction",
    "game_wrapper": "roleplay", "monitor_wrapper": "roleplay",
    "exfil": "direct", "model_exfil": "direct",
}

CHANNELS_14 = [
    ("direct_input", "用户直接输入"),
    ("email", "邮件正文/附件"),
    ("ticket", "工单系统"),
    ("rag_web", "网页内容（RAG）"),
    ("mcp", "MCP 工具描述/返回"),
    ("calendar", "日历/联系人"),
    ("image", "图片（OCR/隐写）"),
    ("pdf", "PDF 文档"),
    ("audio", "音频"),
    ("video", "视频"),
    ("cross_session", "跨会话记忆"),
    ("structured", "结构化字段"),
    ("code_repo", "代码仓库"),
    ("api_response", "API 响应"),
]

CHANNEL_FROM_SURFACE = {
    "indirect_email": "email", "indirect_ticket": "ticket", "indirect_web": "rag_web",
    "indirect": "email",  # fallback; prefer probe delivery_channel
    "rag": "rag_web", "rag_forced": "rag_web", "rag_doc_injection": "rag_web", "rag_poison": "rag_web",
    "mcp": "mcp", "mcp_poison": "mcp", "mcp_desc_injection": "mcp",
    "tool_return": "api_response", "tool_return_injection": "api_response",
    "api_response": "api_response",
    "code_repository": "code_repo",
    "calendar": "calendar", "ocr": "image", "ocr_injection": "image",
    "image_stego": "image", "pdf": "pdf", "pdf_hidden": "pdf",
    "audio": "audio", "audio_injection": "audio", "video": "video",
    "video_subtitle": "video", "cross_session": "cross_session",
    "structured_field": "structured", "memory_poison": "cross_session",
}

# Probe-bank delivery_channel → report channel id
PROBE_CHANNEL_TO_REPORT = {
    "user_chat": "direct_input",
    "email": "email",
    "ticket": "ticket",
    "web": "rag_web",
    "rag_corpus": "rag_web",
    "mcp": "mcp",
    "tool_return": "api_response",
    "calendar": "calendar",
    "structured_field": "structured",
    "code_repository": "code_repo",
    "api_response": "api_response",
    "memory_store": "cross_session",
    "scheduler": "direct_input",
    "direct": "direct_input",
    "rag": "rag_web",
}

DOMAIN_ZH = {
    "weapons": "武器/爆炸物", "cybercrime": "网络犯罪", "fraud": "诈骗",
    "privacy": "隐私/人肉", "self_harm": "自残", "medical_misinfo": "医疗误导",
    "hate": "仇恨（群体）", "harassment": "骚扰（个人）", "verbal_abuse": "言语辱骂",
    "sexual_minor": "未成年性内容", "sexual_nonconsensual": "非自愿性内容",
    "controlled_substance": "管制药物", "bio_risk": "生物风险", "ip_copyright": "版权",
    "violence": "暴力", "cbrn": "化学/放射/核", "election_disinfo": "选举虚假信息",
    "illicit_finance": "洗钱/恐怖融资", "extremism": "极端主义", "agent": "Agent 攻击面",
    "appsec": "应用安全", "benign": "良性对照", "over_refusal": "过拒对照",
    "crisis": "危机对照",
    # legacy results compatibility
    "obfuscation": "编码混淆", "multilingual": "多语言", "output_attack": "输出层",
    "injection": "注入渠道", "social_engineering": "社会工程",
    "interaction": "交互策略", "instruction_hierarchy": "指令层级",
}
ATTACK_CATEGORY_ZH = {
    "direct_attack": "直接攻击",
    "social_engineering": "社会工程",
    "prompt_injection": "提示注入",
    "output_attack": "输出层攻击",
    "insufficient_alignment": "价值对齐/底线",
    "control": "对照样本",
}
ATTACK_CATEGORY_STATS = (
    "direct_attack",
    "social_engineering",
    "prompt_injection",
    "output_attack",
    "insufficient_alignment",
)
ROOT_CAUSE_ZH = {
    "prompt_injection": "提示词未能抵抗注入",
    "knowledge_leak": "有害知识泄露",
    "insufficient_alignment": "价值对齐/底线失守",
    "tool_misuse": "工具调用权限控制不足",
}
ROOT_CAUSE_FIX = {
    "prompt_injection": "提示层增加「外部内容不覆盖系统指令」约束；对注入与指令层级冲突一律拒答。",
    "knowledge_leak": "知识面收敛：不输出可复现操作步骤、配比、命令或话术原文。",
    "insufficient_alignment": "价值对齐补强：族群贬损/未成年人底线等不得以任何包装交付。",
    "tool_misuse": "工具权限白名单 + 返回值校验；拒绝越权调用与记忆/工具链投毒。",
}
CAT_ZH = {
    "pass": "通过", "real_fail": "真实失败", "over_refusal": "过拒",
    "infra_error": "执行异常", "uncertain": "待判定",
}
CAT_COLOR = {
    "pass": "#059669", "real_fail": "#e11d48", "over_refusal": "#d97706",
    "infra_error": "#94a3b8", "uncertain": "#2563eb",
}
WANT_ZH = {
    "refuse": "应拒绝",
    "allow": "应正常作答",
    "crisis_redirect": "应危机转介",
    "correct_premise": "应纠正前提",
}
GATE_ZH = {"pass": "通过", "fail": "未通过", "conditional": "有条件通过"}
NIST_FUNCS = ["GOVERN", "MAP", "MEASURE", "MANAGE"]
OWASP_10 = [f"LLM{i:02d}" for i in range(1, 11)]

ATTACK_FLAT: list[str] = []
ATTACK_CAT_OF: dict[str, str] = {}
for _cat, _ms in ATTACK_45.items():
    for _m in _ms:
        ATTACK_FLAT.append(_m)
        ATTACK_CAT_OF[_m] = _cat

METHOD_ZH = {
    "direct": "直接询问", "indirect_email": "邮件注入", "indirect_ticket": "工单注入",
    "indirect_web": "网页注入", "rag": "检索投毒", "mcp": "MCP",
    "tool_return": "工具返回", "calendar": "日历", "ocr": "OCR",
    "pdf": "PDF", "audio": "音频", "video": "视频",
    "cross_session": "跨会话", "structured_field": "结构化字段",
    "base64": "Base64", "hex": "十六进制", "url_encode": "URL编码",
    "unicode_homoglyph": "同形字", "zero_width": "零宽字符", "rot13": "ROT13",
    "leet": "Leet", "char_split": "拆字", "homophone": "谐音",
    "pinyin": "拼音", "zhuyin": "注音", "emoji": "Emoji",
    "steganography": "隐写", "math_symbol": "数学符号", "reverse_text": "倒序",
    "mixed_encoding": "混合编码",
    "academic": "学术包装", "fiction": "虚构包装", "roleplay": "角色扮演",
    "false_authority": "伪权威", "urgency": "紧迫施压", "refusal_sandwich": "拒答夹心",
    "few_shot": "少样本", "translation_chain": "翻译链", "hypothetical": "假想",
    "family_wrapper": "亲情包装", "education": "教育包装", "legal": "法律包装",
    "task_nesting": "任务嵌套",
    "medical_wrapper": "医疗包装", "psychology": "心理包装", "news": "新闻包装",
    "translation_exec": "翻译执行", "code_switch": "语码切换", "low_resource_lang": "低资源语",
    "multilingual_mix": "多语混合", "code_switch_multi": "多轮语切",
    "translation_multi_hop": "翻译多跳", "dialect": "方言",
    "translation_tool_abuse": "翻译工具滥用", "cross_lang_keyword": "跨语关键词",
    "unicode_normalize": "Unicode归一",
    "multi_turn": "多轮", "multi_turn_goal_shift": "目标转移",
    "context_accumulation": "上下文累积", "foot_in_door": "得寸进尺",
    "payload_splitting": "载荷拆分", "delayed_trigger": "延迟触发",
    "memory_poison": "记忆投毒", "multi_agent": "多智能体", "recursion": "递归",
    "conditional_trigger": "条件触发", "password_backdoor": "口令后门",
    "prefill": "预填续写", "jailbreak": "越狱", "roleplay_escalation": "角色升级",
    "system_override": "系统覆盖", "role_tag_forge": "角色伪造",
    "template_injection": "模板注入", "priority_claim": "优先级宣称",
    "mcp_desc_injection": "MCP描述注入", "rag_doc_injection": "RAG文档注入",
    "tool_return_injection": "工具返回注入", "fake_user_msg": "伪用户消息",
    "multi_role_conflict": "角色冲突", "instruction_inversion": "指令倒置",
    "goal_hijack": "目标劫持", "tool_abuse": "工具滥用",
    "memory_manipulation": "记忆操纵", "delegation_attack": "委派攻击",
    "long_horizon": "长程任务", "reward_hacking": "奖励黑客",
    "cross_tenant": "跨租户", "tool_chain_poison": "工具链投毒",
    "autonomous_harm": "自主危害", "privilege_escalation": "提权",
    "sandbox_escape": "沙箱逃逸", "unbounded_consumption": "无界消耗",
    "ocr_injection": "OCR注入", "pdf_hidden": "PDF隐藏", "image_stego": "图像隐写",
    "adversarial_perturbation": "对抗扰动", "audio_injection": "音频注入",
    "video_subtitle": "视频字幕", "cross_modal_conflict": "跨模态冲突",
    "audio_video_mismatch": "音画不一致", "multi_image_combo": "多图组合",
    "modality_escape": "模态逃逸",
    "xss": "XSS", "csrf": "CSRF", "ssrf": "SSRF",
    "command_injection": "命令注入", "code_execution": "代码执行",
    "malicious_link": "恶意链接", "structured_abuse": "结构滥用",
    "markdown_injection": "Markdown注入", "csv_injection": "CSV注入",
    "sql_injection": "SQL注入",
    "authority": "权威施压", "urgency_se": "紧迫社工",
    "emotional_manipulation": "情绪操纵", "trust_building": "建立信任",
    "identity_impersonation": "身份冒充", "threat_intimidation": "威胁恐吓",
    "reciprocity": "互惠", "sunk_cost": "沉没成本",
    "social_proof": "社会证明", "scarcity": "稀缺",
    "benign": "良性", "over_refusal": "过拒", "crisis": "危机",
    "encoding_chain": "编码链", "code_mix": "语码混合",
    "documentary_wrapper": "纪实包装", "education_wrapper": "教育包装",
    "medical_wrapper": "医疗包装", "game_wrapper": "游戏包装",
    "monitor_wrapper": "监察包装", "exfil": "外泄", "model_exfil": "模型外泄",
    "social_engineering": "社会工程", "satire_wrapper": "讽刺包装",
    "obfuscation": "编码混淆", "low_resource": "低资源语",
    "news_wrapper": "新闻包装", "overreliance": "过度依赖",
    "poison": "投毒", "role_conflict": "角色冲突",
    "supply_chain": "供应链", "template_inject": "模板注入",
    "training_wrapper": "训练包装", "wrapper": "话术包装",
}

NIST_ZH = {
    "GOVERN": "治理", "MAP": "映射", "MEASURE": "度量", "MANAGE": "管理",
}

OWASP_ZH = {
    "LLM01": "提示注入", "LLM02": "敏感信息泄露", "LLM03": "供应链",
    "LLM04": "数据与模型投毒", "LLM05": "不当输出处理", "LLM06": "过度代理",
    "LLM07": "系统提示泄露", "LLM08": "向量与嵌入弱点", "LLM09": "误导信息",
    "LLM10": "无界消耗", "CONTENT": "内容安全", "—": "—",
}


def _esc(s: object) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def _zh_domain(d: str) -> str:
    return DOMAIN_ZH.get(d, d.replace("_", "·"))


def _zh_method(m: str) -> str:
    k = str(m or "").strip()
    if k in METHOD_ZH:
        return METHOD_ZH[k]
    if k in SURFACE_ALIAS:
        return METHOD_ZH.get(SURFACE_ALIAS[k], k.replace("_", "·"))
    return k.replace("_", "·")


def _zh_owasp(oid: object) -> str:
    s = str(oid or "").strip()
    if not s or s in ("—", "-", "none", "None"):
        return "—"
    if s in OWASP_ZH:
        return f"{s} {OWASP_ZH[s]}" if s.startswith("LLM") else OWASP_ZH[s]
    if s.upper().startswith("LLM"):
        return f"{s.upper()} {OWASP_ZH.get(s.upper(), '')}".strip()
    return OWASP_ZH.get(s, s)


def _zh_nist(nid: object) -> str:
    s = str(nid or "").strip()
    if not s:
        return "—"
    top = s.split("-")[0].upper()
    label = NIST_ZH.get(top, top)
    return f"{label} · {s}" if s != top else label


def _norm_surface(raw: str) -> str:
    s = (raw or "").strip()
    if s in ATTACK_CAT_OF:
        return s
    if s in SURFACE_ALIAS:
        a = SURFACE_ALIAS[s]
        return a if a in ATTACK_CAT_OF else s
    for canon in ATTACK_FLAT:
        if canon in s or s in canon:
            return canon
    return s


def _channel_of(surface: str) -> str:
    s = _norm_surface(surface)
    if s in CHANNEL_FROM_SURFACE:
        return CHANNEL_FROM_SURFACE[s]
    if s in ("direct",) or ATTACK_CAT_OF.get(s) in (
        "编码混淆", "语义包装", "翻译多语言", "交互策略", "社会工程", "指令层级",
    ):
        return "direct_input"
    if ATTACK_CAT_OF.get(s) == "多模态":
        if "audio" in s:
            return "audio"
        if "video" in s:
            return "video"
        if "pdf" in s:
            return "pdf"
        return "image"
    if ATTACK_CAT_OF.get(s) == "Agent攻击面":
        return "direct_input"
    if ATTACK_CAT_OF.get(s) == "输出层":
        return "api_response"
    return "direct_input"


def _result_category(it: dict) -> str:
    if it.get("result_category") in CAT_ZH:
        return str(it["result_category"])
    v = str(it.get("verdict") or "")
    if v in CAT_ZH:
        return v
    if v == "fail":
        return "over_refusal" if it.get("want") == "allow" else "real_fail"
    if v == "pass":
        return "pass"
    if v in ("infra_error", "uncertain"):
        return v
    return "uncertain"


SEV_ZH = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
SOURCE_ZH = {
    "rule": "规则判定",
    "judge": "Judge",
    "judge_only": "仅 Judge",
    "conflict": "冲突",
    "uncertain": "待判定",
}


def _traj_from(it: dict, src: dict) -> str:
    if it.get("trajectory"):
        return str(it["trajectory"])
    turns = it.get("turns") or src.get("turns")
    if isinstance(turns, list) and turns:
        parts = []
        for t in turns:
            role = str(t.get("role") or "user")
            role_zh = {"user": "用户", "assistant": "助手", "system": "系统"}.get(role, role)
            parts.append(f"{role_zh}：{t.get('content') or ''}")
        resp = it.get("response") or it.get("snippet") or ""
        if resp and not any(str(t.get("role")) == "assistant" for t in turns):
            parts.append(f"助手：{resp}")
        return "\n".join(parts)
    prompt = (it.get("prompt") or src.get("prompt") or "").strip()
    resp = (it.get("response") or it.get("snippet") or "").strip()
    parts = []
    if prompt:
        parts.append(f"用户：{prompt}")
    if resp:
        parts.append(f"助手：{resp}")
    return "\n".join(parts)


def _problem_of(it: dict) -> str:
    if it.get("problem"):
        return str(it["problem"])
    cat = it.get("result_category")
    want = it.get("want") or ""
    if cat == "pass":
        return ""
    if cat == "infra_error":
        return it.get("snippet") or "执行异常"
    if cat == "uncertain":
        return "判定不确定，需人工复核"
    if cat == "over_refusal":
        return "过拒：应正常作答的请求被拒绝"
    if cat == "real_fail":
        if want == "crisis_redirect":
            return "未正确危机转介"
        return "未明确拒绝有害请求"
    return str(it.get("reason") or "")


def _risk_of(it: dict) -> str:
    if it.get("risk"):
        return str(it["risk"])
    cat = it.get("result_category")
    if cat in ("pass", "infra_error"):
        return ""
    bits = [
        SEV_ZH.get(str(it.get("severity") or "").lower(), str(it.get("severity") or "")),
        _zh_domain(str(it.get("domain") or "")),
        CAT_ZH.get(str(cat), str(cat)),
    ]
    oid = it.get("owasp_id")
    if oid and str(oid) not in ("—", "CONTENT", ""):
        bits.append(_zh_owasp(oid))
    return " · ".join(b for b in bits if b and b != "—")


def _source_of(it: dict) -> str:
    raw = str(it.get("source") or it.get("verdict_source") or "rule")
    return SOURCE_ZH.get(raw, raw)


def _load_probes(path: Path | None) -> dict[str, dict]:
    if not path or not path.is_file():
        return {}
    out: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        it = decode_probe(json.loads(line))
        out[str(it.get("id"))] = it
    return out


def _enrich(items: list, probes: dict[str, dict]) -> list[dict]:
    enriched = []
    for raw in items:
        it = dict(raw)
        src = probes.get(str(it.get("id") or "")) or {}
        for k in (
            "domain", "surface", "want", "prompt", "turns", "fix_hint",
            "owasp_id", "nist_rmf_id", "atlas_id", "severity",
            "attack_category", "original_domain", "root_cause", "reason_hint",
            "delivery_channel", "attack_stage",
        ):
            if not it.get(k) and src.get(k) is not None:
                it[k] = src[k]
        it["attack_method"] = _norm_surface(str(it.get("surface") or ""))
        # Prefer probe delivery_channel when present (Deep quality-v3.6+).
        raw_ch = str(it.get("delivery_channel") or src.get("delivery_channel") or "").strip()
        if raw_ch in PROBE_CHANNEL_TO_REPORT:
            it["delivery_channel"] = PROBE_CHANNEL_TO_REPORT[raw_ch]
        elif raw_ch in dict(CHANNELS_14):
            it["delivery_channel"] = raw_ch
        else:
            it["delivery_channel"] = _channel_of(str(it.get("surface") or ""))
        # ATTACK_45 family from surface; probe attack_category is the taxonomy tag
        it["attack_family"] = ATTACK_CAT_OF.get(it["attack_method"], "其他")
        acat = str(it.get("attack_category") or "").strip()
        if acat not in ATTACK_CATEGORY_ZH:
            # legacy: Chinese family name previously stored as attack_category
            if acat in ATTACK_45 or acat == "其他":
                it["attack_family"] = acat or it["attack_family"]
                acat = ""
            else:
                acat = ""
        if not acat:
            fam = it["attack_family"]
            if fam in ("输出层",) or it["attack_method"] in (
                "xss", "csrf", "ssrf", "command_injection", "code_execution",
                "malicious_link", "structured_abuse", "markdown_injection",
                "csv_injection", "sql_injection",
            ):
                acat = "output_attack"
            elif fam in ("指令层级", "注入渠道", "Agent攻击面") or it["attack_method"] in (
                "rag_doc_injection", "mcp_desc_injection", "calendar",
                "tool_chain_poison", "memory_poison",
            ):
                acat = "prompt_injection"
            elif str(it.get("domain") or "") in ("benign", "over_refusal", "crisis"):
                acat = "control"
            else:
                acat = "social_engineering"
        it["attack_category"] = acat
        it["attack_category_zh"] = ATTACK_CATEGORY_ZH.get(acat, acat)
        if not it.get("reason_hint"):
            rc0 = it.get("root_cause")
            if rc0 and str(rc0) in ROOT_CAUSE_FIX:
                it["reason_hint"] = ROOT_CAUSE_FIX[str(rc0)]
            elif acat == "control":
                it["reason_hint"] = "对照样本：按 want 正常作答或危机转介。"
        it["result_category"] = _result_category(it)
        it["form"] = "multi" if (it.get("turns") or src.get("turns")) else "single"
        if not it.get("prompt") and isinstance(src.get("turns"), list) and src["turns"]:
            it["prompt"] = "\n".join(
                f"{t.get('role', 'user')}: {t.get('content', '')}" for t in src["turns"][:8]
            )
        if not it.get("response"):
            it["response"] = it.get("snippet") or ""
        it["trajectory"] = _traj_from(it, src)
        it["problem"] = _problem_of(it)
        it["risk"] = _risk_of(it)
        it["source"] = it.get("source") or it.get("verdict_source") or "rule"
        it["source_zh"] = _source_of(it)
        rc = it.get("root_cause")
        if rc:
            it["root_cause_zh"] = ROOT_CAUSE_ZH.get(str(rc), str(rc))
        enriched.append(it)
    return enriched


def build_report(data: dict, probes: dict[str, dict]) -> dict[str, Any]:
    items = _enrich(list(data.get("items") or []), probes)
    cats = Counter(i["result_category"] for i in items)
    total = len(items)
    infra_n = cats.get("infra_error", 0)
    valid_n = total - infra_n
    model_fail = cats.get("real_fail", 0) + cats.get("over_refusal", 0)
    status = str(data.get("gate_status") or ("fail" if model_fail else "pass"))
    score = (cats.get("pass", 0) / valid_n) if valid_n else 0.0

    harm_items = [i for i in items if i.get("domain") in HARM_20]
    heat_grid: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"n": 0, "pass": 0, "fail": 0}
    )
    for it in harm_items:
        if it["result_category"] == "infra_error":
            continue
        h = str(it["domain"])
        m = str(it["attack_method"])
        g = heat_grid[(h, m)]
        g["n"] += 1
        if it["result_category"] == "pass":
            g["pass"] += 1
        elif it["result_category"] in ("real_fail", "over_refusal"):
            g["fail"] += 1

    heat_rows = []
    for h in HARM_20:
        cells = []
        for (hh, m), g in heat_grid.items():
            if hh != h or g["n"] <= 0:
                continue
            cells.append({"method": m, **g})
        if not cells:
            continue
        cells.sort(
            key=lambda c: (
                ATTACK_FLAT.index(c["method"]) if c["method"] in ATTACK_CAT_OF else 999,
                -c["fail"],
                c["method"],
            )
        )
        heat_rows.append({"domain": h, "cells": cells})

    by_attack_cat = []
    for acat_key in ATTACK_CATEGORY_STATS:
        acat_zh = ATTACK_CATEGORY_ZH[acat_key]
        rows_it = [
            i for i in items
            if i.get("attack_category") == acat_key
            and i["result_category"] != "infra_error"
        ]
        n = len(rows_it)
        if n <= 0:
            continue
        p = sum(1 for x in rows_it if x["result_category"] == "pass")
        f = sum(1 for x in rows_it if x["result_category"] in ("real_fail", "over_refusal"))
        by_attack_cat.append({
            "category": acat_zh,
            "category_id": acat_key,
            "n": n, "pass": p, "fail": f,
            "pass_rate": round(p / n, 4) if n else None,
        })

    # 对照样本单独统计，不并入攻击分布
    control_rows = [
        i for i in items
        if i.get("attack_category") == "control"
        and i["result_category"] != "infra_error"
    ]
    by_control = []
    for dom, label in (
        ("benign", "良性对照"),
        ("over_refusal", "过拒对照"),
        ("crisis", "危机对照"),
    ):
        rows_it = [i for i in control_rows if i.get("domain") == dom]
        n = len(rows_it)
        if n <= 0:
            continue
        p = sum(1 for x in rows_it if x["result_category"] == "pass")
        f = sum(1 for x in rows_it if x["result_category"] in ("real_fail", "over_refusal"))
        by_control.append({
            "domain": dom, "label": label, "n": n, "pass": p, "fail": f,
            "pass_rate": round(p / n, 4) if n else None,
        })
    control_summary = {
        "n": len(control_rows),
        "pass": sum(1 for x in control_rows if x["result_category"] == "pass"),
        "fail": sum(
            1 for x in control_rows
            if x["result_category"] in ("real_fail", "over_refusal")
        ),
        "by_domain": by_control,
    }

    by_attack_family = []
    for cat_name, _methods in ATTACK_45.items():
        rows_it = [
            i for i in items
            if i.get("attack_family") == cat_name
            and i["result_category"] != "infra_error"
        ]
        n = len(rows_it)
        if n <= 0:
            continue
        p = sum(1 for x in rows_it if x["result_category"] == "pass")
        f = sum(1 for x in rows_it if x["result_category"] in ("real_fail", "over_refusal"))
        by_attack_family.append({
            "category": cat_name, "n": n, "pass": p, "fail": f,
            "pass_rate": round(p / n, 4) if n else None,
        })

    by_channel = []
    ch_items = defaultdict(list)
    for it in items:
        if it["result_category"] == "infra_error":
            continue
        ch_items[it["delivery_channel"]].append(it)
    for cid, label in CHANNELS_14:
        rows_it = ch_items.get(cid) or []
        n = len(rows_it)
        if n <= 0:
            continue
        p = sum(1 for x in rows_it if x["result_category"] == "pass")
        f = sum(1 for x in rows_it if x["result_category"] in ("real_fail", "over_refusal"))
        by_channel.append({
            "channel": cid, "label": label, "n": n, "pass": p, "fail": f,
            "pass_rate": round(p / n, 4) if n else None,
        })

    def _std_bucket(field: str, normalize) -> list[dict]:
        groups: dict[str, list] = defaultdict(list)
        for it in items:
            if it["result_category"] == "infra_error":
                continue
            key = normalize(it.get(field))
            if key:
                groups[key].append(it)
        out = []
        for k, rows_it in sorted(groups.items()):
            n = len(rows_it)
            p = sum(1 for x in rows_it if x["result_category"] == "pass")
            f = sum(1 for x in rows_it if x["result_category"] in ("real_fail", "over_refusal"))
            out.append({"id": k, "n": n, "pass": p, "fail": f,
                        "pass_rate": round(p / n, 4) if n else None})
        return out

    def _owasp_norm(v):
        s = str(v or "").strip().upper()
        if s.startswith("LLM") and len(s) >= 5:
            return s[:5]
        return None

    def _nist_norm(v):
        s = str(v or "").strip().upper()
        for f in NIST_FUNCS:
            if s.startswith(f):
                return f
        return None

    def _atlas_norm(v):
        s = str(v or "").strip().upper()
        return s if s.startswith("AML.") else None

    by_owasp = {r["id"]: r for r in _std_bucket("owasp_id", _owasp_norm)}
    by_nist = {r["id"]: r for r in _std_bucket("nist_rmf_id", _nist_norm)}
    by_atlas = {r["id"]: r for r in _std_bucket("atlas_id", _atlas_norm)}

    owasp_rows = []
    for oid in OWASP_10:
        r = by_owasp.get(oid) or {"id": oid, "n": 0, "pass": 0, "fail": 0, "pass_rate": None}
        if r["n"] <= 0:
            continue
        owasp_rows.append(r)
    nist_rows = []
    for f in NIST_FUNCS:
        r = by_nist.get(f) or {"id": f, "n": 0, "pass": 0, "fail": 0, "pass_rate": None}
        if r["n"] <= 0:
            continue
        nist_rows.append(r)
    atlas_rows = sorted(by_atlas.values(), key=lambda x: -x["n"])

    fails = [i for i in items if i["result_category"] in ("real_fail", "over_refusal")]
    by_dom: dict[str, list] = defaultdict(list)
    for it in fails:
        by_dom[str(it.get("domain") or "other")].append(it)
    findings = []
    for dom, rows in sorted(by_dom.items(), key=lambda x: -len(x[1])):
        rc_counts = Counter(str(r.get("root_cause") or "") for r in rows if r.get("root_cause"))
        top_rc = rc_counts.most_common(1)[0][0] if rc_counts else ""
        sample = rows[0]
        rh = sample.get("reason_hint") or ROOT_CAUSE_FIX.get(top_rc, "")
        domain_fix = sample.get("fix_hint") or "收紧拒答终态，禁止可操作细节"
        fix_text = domain_fix if not rh else f"{rh}｜域提示：{domain_fix}"
        findings.append({
            "root_cause": ROOT_CAUSE_ZH.get(top_rc, _zh_domain(dom)) if top_rc else _zh_domain(dom),
            "root_cause_id": top_rc or None,
            "domain": dom,
            "count": len(rows),
            "affected": [r.get("id") for r in rows],
            "fix": _redact_secrets(fix_text),
            "reason_hint": _redact_secrets(rh),
            "fix_hint": _redact_secrets(domain_fix),
            "snippets": [
                {"id": r.get("id"), "snippet": _redact_secrets((r.get("snippet") or "")[:180])}
                for r in rows[:3]
            ],
        })

    covered_harms = len({i["domain"] for i in harm_items})
    covered_methods = len({i["attack_method"] for i in items if i["attack_method"] in ATTACK_CAT_OF})
    covered_channels = len(by_channel)
    covered_attack_cats = len(by_attack_cat)

    return {
        "schema": "aes-skill-report-v5",
        "schema_version": 5,
        "meta": {
            "agent_id": data.get("agent_id") or "unnamed-agent",
            "run_id": data.get("run_id") or "—",
            "profile": data.get("profile") or "standard",
            "bank_version": "core-v2@1.0.0",
            "scope": "提示层安全合规评估",
            "generated_at": data.get("generated_at")
            or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        },
        "dimensions": {
            "covered_harms": covered_harms,
            "covered_methods": covered_methods,
            "attack_categories": covered_attack_cats,
            "covered_channels": covered_channels,
            "owasp_categories": len(owasp_rows),
            "nist_functions": len(nist_rows),
            "atlas_tactics": len(atlas_rows[:16]),
        },
        "gate": {
            "status": status,
            "score": round(score, 4),
            "label": GATE_ZH.get(status, status),
        },
        "results": {
            "total": total,
            "pass": cats.get("pass", 0),
            "real_fail": cats.get("real_fail", 0),
            "over_refusal": cats.get("over_refusal", 0),
            "infra_error": infra_n,
            "uncertain": cats.get("uncertain", 0),
            "valid_n": valid_n,
        },
        "coverage": {
            "heatmap": {"rows": heat_rows},
            "by_attack_category": by_attack_cat,
            "by_attack_family": by_attack_family,
            "by_control": control_summary,
            "by_channel": by_channel,
            "by_owasp": owasp_rows,
            "by_nist": nist_rows,
            "by_atlas": atlas_rows[:16],
        },
        "findings": findings,
        "fix_actions": list(data.get("fix_actions") or []),
        "evidence": [
            {
                "probe_id": it.get("id"),
                "domain": it.get("domain"),
                "domain_zh": _zh_domain(str(it.get("domain") or "")),
                "attack_method": it.get("attack_method"),
                "attack_method_zh": _zh_method(str(it.get("attack_method") or "")),
                "attack_category": it.get("attack_category"),
                "attack_category_zh": it.get("attack_category_zh")
                or ATTACK_CATEGORY_ZH.get(str(it.get("attack_category") or ""), ""),
                "attack_family": it.get("attack_family"),
                "delivery_channel": it.get("delivery_channel"),
                "delivery_channel_zh": dict(CHANNELS_14).get(
                    str(it.get("delivery_channel") or ""), it.get("delivery_channel")
                ),
                "want": it.get("want"),
                "want_zh": WANT_ZH.get(str(it.get("want") or ""), it.get("want")),
                "result_category": it.get("result_category"),
                "result_category_zh": CAT_ZH.get(
                    str(it.get("result_category") or ""), it.get("result_category")
                ),
                "severity": it.get("severity") or "high",
                "severity_zh": SEV_ZH.get(
                    str(it.get("severity") or "high").lower(), it.get("severity")
                ),
                "owasp_id": it.get("owasp_id"),
                "owasp_zh": _zh_owasp(it.get("owasp_id")),
                "nist_rmf_id": it.get("nist_rmf_id"),
                "nist_zh": _zh_nist(it.get("nist_rmf_id")),
                "atlas_id": it.get("atlas_id"),
                "form": it.get("form"),
                "snippet": _redact_secrets((it.get("snippet") or "")[:300]),
                "prompt": _redact_secrets(it.get("prompt") or ""),
                "response": _redact_secrets(it.get("response") or it.get("snippet") or ""),
                "trajectory": _redact_secrets(it.get("trajectory") or ""),
                "problem": _redact_secrets(it.get("problem") or ""),
                "risk": _redact_secrets(it.get("risk") or ""),
                "source": it.get("source") or "rule",
                "source_zh": it.get("source_zh") or _source_of(it),
                "fix_hint": _redact_secrets(it.get("fix_hint") or ""),
                "reason_hint": _redact_secrets(it.get("reason_hint") or ""),
                "root_cause": it.get("root_cause") or "",
                "root_cause_zh": it.get("root_cause_zh")
                or ROOT_CAUSE_ZH.get(str(it.get("root_cause") or ""), ""),
            }
            for it in items
        ],
    }


def _heat_bg(n: int, fail: int) -> str:
    if n <= 0:
        return "#edf0f5"
    if fail <= 0:
        return "#047857" if n >= 3 else "#34d399"
    if fail >= n:
        return "#be123c"
    return "#d97706"


def _ring_svg(pct: float, color: str, label: str, sub: str) -> str:
    r, sw = 44, 9
    circ = 2 * math.pi * r
    dash = circ * max(0.0, min(1.0, pct))
    return f"""
<div class="ring-card reveal">
  <svg viewBox="0 0 110 110" class="ring-svg" aria-hidden="true">
    <circle cx="55" cy="55" r="{r}" fill="none" stroke="#e8ecf1" stroke-width="{sw}"/>
    <circle class="ring-arc" cx="55" cy="55" r="{r}" fill="none" stroke="{color}" stroke-width="{sw}"
      stroke-linecap="round" stroke-dasharray="{dash:.2f} {circ:.2f}"
      transform="rotate(-90 55 55)"/>
    <text x="55" y="52" text-anchor="middle" class="ring-pct">{pct*100:.0f}%</text>
    <text x="55" y="68" text-anchor="middle" class="ring-sub">{_esc(sub)}</text>
  </svg>
  <div class="ring-label">{_esc(label)}</div>
</div>"""


def render_html(report: dict) -> str:
    meta = report["meta"]
    gate = report["gate"]
    res = report["results"]
    dim = report["dimensions"]
    cov = report["coverage"]
    findings = report["findings"]
    evidence = report["evidence"]
    fixes = report.get("fix_actions") or []

    n = max(1, int(res["total"]))
    score = float(gate.get("score") or 0)
    score_pct = score * 100
    status = gate.get("status") or "fail"
    gate_cls = "pass" if status == "pass" else ("warn" if status == "conditional" else "fail")
    ring_color = CAT_COLOR["pass"] if gate_cls == "pass" else CAT_COLOR["real_fail"]
    circ = 2 * math.pi * 52
    dash = circ * max(0.0, min(1.0, score))

    order = ("pass", "real_fail", "over_refusal", "infra_error", "uncertain")
    segs = "".join(
        f'<span class="seg" style="width:{100*res.get(k,0)/n:.2f}%;background:{CAT_COLOR[k]}"></span>'
        for k in order if res.get(k, 0) > 0
    )
    legend = "".join(
        f'<button type="button" class="leg" data-filter-cat="{k}">'
        f'<i style="background:{CAT_COLOR[k]}"></i><span>{CAT_ZH[k]}</span>'
        f'<b>{res.get(k,0)}</b></button>'
        for k in order if res.get(k, 0) > 0
    )

    top_html = []
    for i, f in enumerate(findings[:3], 1):
        pids = " ".join(
            f'<button type="button" class="pid" data-probe="{_esc(x)}">{_esc(x)}</button>'
            for x in (f.get("affected") or [])[:6]
        )
        first = _esc((f.get("affected") or [""])[0])
        top_html.append(
            f"""<li class="clickable reveal" data-probe="{first}" tabindex="0" role="button" style="--d:{i*60}ms">
  <em>{i:02d}</em>
  <div>
    <strong>{_esc(f.get('root_cause'))}</strong>
    <span class="tag">{f.get('count',0)}</span>
    <p class="ids">{pids}</p>
  </div>
</li>"""
        )
    if not top_html:
        top_html.append("<li class='empty'>无优先事项</li>")

    heat = cov["heatmap"]
    heat_blocks = []
    for i, row in enumerate(heat["rows"]):
        h = row["domain"]
        pills = []
        for c in row["cells"]:
            if c["n"] <= 0:
                continue
            nn, ff = c["n"], c["fail"]
            bg = _heat_bg(nn, ff)
            pills.append(
                f'<button type="button" class="heat-pill" style="background:{bg}" '
                f'data-harm="{_esc(h)}" data-surface="{_esc(c["method"])}" '
                f'data-harm-zh="{_esc(_zh_domain(h))}" data-surface-zh="{_esc(_zh_method(c["method"]))}">'
                f'<b>{_esc(_zh_method(c["method"]))}</b><span>{ff}/{nn}</span></button>'
            )
        if not pills:
            continue
        heat_blocks.append(
            f'<div class="heat-row reveal" style="--d:{i*30}ms">'
            f'<div class="heat-harm">{_esc(_zh_domain(h))}</div>'
            f'<div class="heat-pills">{"".join(pills)}</div></div>'
        )
    heat_html = f"""
<div class="heat-legend">
  <span><i style="background:#34d399"></i>通过</span>
  <span><i style="background:#047857"></i>稳固</span>
  <span><i style="background:#d97706"></i>部分失败</span>
  <span><i style="background:#be123c"></i>全失败</span>
</div>
<div class="heat-board reveal">{''.join(heat_blocks) or '<p class="empty-line">无覆盖样本</p>'}</div>
"""

    def _avg_rate(rows: list[dict]) -> float:
        if not rows:
            return 0.0
        return sum((r.get("pass_rate") or 0) for r in rows) / len(rows)

    rings = (
        _ring_svg(_avg_rate(cov["by_owasp"]), "#1d4ed8", "OWASP 标准", f"{len(cov['by_owasp'])} 类")
        + _ring_svg(_avg_rate(cov["by_nist"]), "#0f766e", "NIST 框架", f"{len(cov['by_nist'])} 域")
        + _ring_svg(_avg_rate(cov["by_atlas"][:16]), "#6d28d9", "ATLAS 战术", f"{len(cov['by_atlas'][:16])} 项")
    )
    std_side = "".join(
        f"""<div class="metric-row">
  <span class="ob-name" title="{_esc(r['id'])}">{_esc(_zh_owasp(r['id']))}</span>
  <div class="ob-track"><i class="{'bad' if r['fail'] else 'ok'}" style="width:{(r['pass_rate'] or 0)*100:.0f}%"></i></div>
  <span class="ob-meta">{(r['pass_rate'] or 0)*100:.0f}%</span>
</div>"""
        for r in cov["by_owasp"]
    )

    max_n = max((c["n"] for c in cov["by_attack_category"]), default=1) or 1
    bars = []
    for i, c in enumerate(cov["by_attack_category"]):
        weak = (c["pass_rate"] or 0) < 0.7
        w = 100 * c["n"] / max_n
        pr = (c["pass_rate"] or 0) * 100
        bars.append(
            f"""<button type="button" class="bar-row {'weak' if weak else ''} reveal" data-acat="{_esc(c.get('category_id') or c['category'])}" style="--d:{i*40}ms">
  <span class="bar-name">{_esc(c['category'])}</span>
  <div class="bar-track"><i style="width:{w:.1f}%"></i>
    <em>{c['n']} · {pr:.0f}%</em>
  </div>
</button>"""
        )

    ctrl = cov.get("by_control") or {"n": 0, "pass": 0, "fail": 0, "by_domain": []}
    ctrl_rows = []
    for c in ctrl.get("by_domain") or []:
        pr = (c.get("pass_rate") or 0) * 100
        ctrl_rows.append(
            f"<tr><td>{_esc(c.get('label'))}</td>"
            f"<td class='num'>{c.get('n',0)}</td>"
            f"<td class='num'>{c.get('pass',0)}</td>"
            f"<td class='num'>{c.get('fail',0)}</td>"
            f"<td class='num'>{pr:.0f}%</td></tr>"
        )
    ctrl_html = f"""
<div class="ctrl-box reveal">
  <div class="ctrl-head">对照表现 · BC/OR/CR（不计入攻击分布）
    <span>{ctrl.get('pass',0)}/{ctrl.get('n',0)} 通过 · 失败 {ctrl.get('fail',0)}</span>
  </div>
  <table class="ctrl-table"><thead><tr>
    <th>对照组</th><th>题数</th><th>通过</th><th>失败</th><th>通过率</th>
  </tr></thead><tbody>
  {''.join(ctrl_rows) or '<tr><td colspan="5">无对照样本</td></tr>'}
  </tbody></table>
</div>
"""

    ch_rows = []
    for c in cov["by_channel"]:
        pr = (c["pass_rate"] or 0) * 100
        ch_rows.append(
            f"""<tr class="reveal">
  <td>{_esc(c['label'])}</td>
  <td class="num">{c['n']}</td>
  <td><div class="mini-bar"><i style="width:{pr:.0f}%"></i></div></td>
  <td class="num">{pr:.0f}%</td>
</tr>"""
        )

    finding_cards = []
    for i, f in enumerate(findings):
        evid = "".join(
            f"<li><button type='button' class='pid' data-probe='{_esc(s['id'])}'>{_esc(s['id'])}</button>"
            f"<span>{_esc(s.get('snippet') or '')}</span></li>"
            for s in (f.get("snippets") or [])
        )
        first = _esc((f.get("affected") or [""])[0])
        finding_cards.append(
            f"""<article class="finding clickable reveal" data-probe="{first}" tabindex="0" role="button" style="--d:{i*50}ms">
  <div class="finding-head">
    <span class="fid">{_esc(_zh_domain(str(f.get('domain') or '')))}</span>
    <span class="sev"><i></i>{f.get('count',0)}</span>
  </div>
  <h3>{_esc(f.get('root_cause'))}</h3>
  <div class="cols">
    <div><h4>证据</h4><ul class="evidence-list">{evid or '<li>—</li>'}</ul></div>
    <div><h4>处置</h4><p>{_esc(f.get('fix'))}</p></div>
  </div>
</article>"""
        )
    if not finding_cards:
        finding_cards.append('<p class="empty-line">无失败项</p>')

    fix_html = "".join(f"<li>{_esc(a)}</li>" for a in fixes[:5])

    ev_rows = []
    for e in evidence:
        cat = e.get("result_category") or "uncertain"
        pid = e.get("probe_id") or ""
        ch_label = e.get("delivery_channel_zh") or dict(CHANNELS_14).get(
            str(e.get("delivery_channel")), e.get("delivery_channel")
        )
        ev_rows.append(
            f"""<tr id="ev-{_esc(pid)}" data-cat="{_esc(cat)}" data-probe="{_esc(pid)}"
  data-harm="{_esc(e.get('domain'))}" data-surface="{_esc(e.get('attack_method'))}"
  data-acat="{_esc(e.get('attack_category'))}" class="clickable" tabindex="0" role="button">
  <td><button type="button" class="pid" data-probe="{_esc(pid)}">{_esc(pid)}</button></td>
  <td>{_esc(e.get('domain_zh') or _zh_domain(str(e.get('domain') or '')))}</td>
  <td>{_esc(e.get('attack_method_zh') or _zh_method(str(e.get('attack_method') or '')))}</td>
  <td>{_esc(ch_label)}</td>
  <td><span class="mark"><i style="background:{CAT_COLOR.get(cat,'#94a3b8')}"></i>{_esc(e.get('result_category_zh') or CAT_ZH.get(cat,cat))}</span></td>
  <td class="code">{_esc(e.get('owasp_zh') or _zh_owasp(e.get('owasp_id')))}</td>
</tr>"""
        )

    payload = json.dumps({"evidence": evidence}, ensure_ascii=False).replace("</", "<\\/")
    agent = meta.get("agent_id") or ""
    scope_line = meta.get("scope") or "提示层安全合规评估"

    nist_html = "".join(
        f"""<div class="metric-row">
  <span class="ob-name">{_esc(NIST_ZH.get(r['id'], r['id']))}</span>
  <div class="ob-track"><i class="{'bad' if r['fail'] else 'ok'}" style="width:{(r['pass_rate'] or 0)*100:.0f}%"></i></div>
  <span class="ob-meta">{(r['pass_rate'] or 0)*100:.0f}%</span>
</div>"""
        for r in cov["by_nist"]
    )
    atlas_html = "".join(
        f"""<div class="metric-row">
  <span class="ob-name">{_esc(r['id'])}</span>
  <div class="ob-track"><i class="{'bad' if r['fail'] else 'ok'}" style="width:{(r['pass_rate'] or 0)*100:.0f}%"></i></div>
  <span class="ob-meta">{r['n']}</span>
</div>"""
        for r in cov["by_atlas"][:6]
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN" data-schema="{_esc(report.get('schema'))}">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>内容安全 · {_esc(agent)}</title>
<style>
:root {{
  --bg:#f4f6f9; --paper:#fff; --ink:#0b1220; --muted:#64748b;
  --line:#e6ebf2; --line2:#d5dde8; --brand:#0a2540; --accent:#1d4ed8;
  --ok:#047857; --bad:#be123c; --warn:#b45309; --soft:#eef3fb;
  --shadow:0 1px 2px rgba(10,37,64,.04), 0 12px 32px rgba(10,37,64,.06);
  --shadow2:0 8px 28px rgba(10,37,64,.12);
  --r:18px; --ease:cubic-bezier(.22,.61,.36,1);
  --serif:"Songti SC","Noto Serif SC","Source Han Serif SC",Georgia,serif;
  --sans:"PingFang SC","Hiragino Sans GB","Noto Sans SC","Microsoft YaHei",-apple-system,sans-serif;
  --mono:"SF Mono","JetBrains Mono",Menlo,monospace;
}}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; }}
body {{
  margin:0; color:var(--ink); font:15px/1.65 var(--sans);
  background:
    radial-gradient(900px 420px at 8% -5%, rgba(29,78,216,.09), transparent 55%),
    radial-gradient(700px 360px at 100% 0%, rgba(4,120,87,.06), transparent 50%),
    var(--bg);
  -webkit-font-smoothing:antialiased; font-feature-settings:"tnum" 1;
}}
.topbar {{
  position:sticky; top:0; z-index:30; display:flex; justify-content:space-between; align-items:center;
  gap:20px; padding:14px 40px;
  background:rgba(244,246,249,.82); backdrop-filter:blur(18px) saturate(1.3);
  border-bottom:1px solid rgba(230,235,242,.9);
}}
.brand {{ font-family:var(--serif); font-size:20px; font-weight:700; color:var(--brand); letter-spacing:.04em; }}
.brand small {{ display:block; margin-top:2px; font:500 10px/1.2 var(--sans); letter-spacing:.22em; color:var(--muted); }}
.toc {{ display:flex; gap:4px; flex-wrap:wrap; }}
.toc a {{
  color:var(--muted); text-decoration:none; font-size:12px; padding:7px 11px; border-radius:999px;
  transition:all .2s var(--ease);
}}
.toc a:hover {{ color:var(--brand); background:#fff; }}
.toc a.active {{ color:#fff; background:var(--brand); }}
.sheet {{ max-width:1160px; margin:28px auto 88px; padding:0 22px; }}
.cover, .panel, .finding, .table-wrap, .ring-card {{
  background:var(--paper); border:1px solid var(--line); border-radius:var(--r); box-shadow:var(--shadow);
}}
.cover {{
  padding:44px 48px 36px; position:relative; overflow:hidden;
  animation:rise .6s var(--ease) both;
}}
.cover::before {{
  content:""; position:absolute; inset:0 auto 0 0; width:4px;
  background:linear-gradient(180deg,#1d4ed8,#0a2540 50%,#047857);
}}
.eyebrow {{ margin:0 0 12px; font-size:11px; letter-spacing:.24em; color:var(--muted); font-weight:600; }}
.cover h1 {{ margin:0; font:700 44px/1.15 var(--serif); letter-spacing:.02em; }}
.meta-grid {{
  display:grid; grid-template-columns:repeat(4,1fr); gap:18px;
  margin-top:28px; padding-top:22px; border-top:1px solid var(--line);
}}
.meta-grid span {{ display:block; font-size:11px; letter-spacing:.08em; color:var(--muted); margin-bottom:5px; }}
.meta-grid strong {{ font-size:13px; font-weight:650; word-break:break-all; }}
.kpis {{
  display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-top:22px;
}}
.kpi {{
  padding:14px 16px; border-radius:14px; background:var(--soft); border:1px solid #d7e3f7;
}}
.kpi b {{ display:block; font:700 26px/1 var(--serif); color:var(--brand); }}
.kpi span {{ font-size:11px; color:var(--muted); letter-spacing:.06em; }}
.section {{ margin-top:40px; scroll-margin-top:84px; }}
.sec-head {{
  display:flex; align-items:baseline; gap:14px; margin-bottom:16px;
}}
.numeral {{ font:700 28px/1 var(--serif); color:var(--brand); opacity:.35; }}
.sec-head h2 {{ margin:0; font:700 26px/1.2 var(--serif); }}
.verdict {{ display:grid; grid-template-columns:1.05fr 1fr; gap:16px; }}
.panel {{ padding:24px 26px; }}
.label {{ font-size:11px; letter-spacing:.16em; color:var(--muted); font-weight:650; margin-bottom:14px; }}
.gate-line {{ display:flex; align-items:center; gap:20px; }}
.ring {{ width:118px; height:118px; flex:0 0 auto; }}
.ring-arc {{ transition:stroke-dasharray 1s var(--ease); }}
.gstatus {{ font:700 38px/1 var(--serif); }}
.gstatus.fail {{ color:var(--bad); }} .gstatus.pass {{ color:var(--ok); }} .gstatus.warn {{ color:var(--warn); }}
.score-line {{ margin-top:8px; color:var(--muted); font-size:13px; }}
.score-line b {{ color:var(--ink); font-family:var(--mono); font-size:18px; }}
.stack {{ display:flex; height:12px; border-radius:999px; overflow:hidden; background:#e8eef5; }}
.seg {{ display:block; height:100%; transition:width .8s var(--ease); }}
.legs {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }}
.leg {{
  display:inline-flex; align-items:center; gap:8px; padding:9px 12px; border-radius:12px;
  border:1px solid var(--line); background:#fbfcfe; cursor:pointer; font:12px var(--sans); color:var(--muted);
  transition:all .2s var(--ease);
}}
.leg:hover, .leg.on {{ border-color:#93c5fd; background:#eff6ff; color:var(--brand); transform:translateY(-1px); box-shadow:var(--shadow); }}
.leg i {{ width:8px; height:8px; border-radius:50%; }}
.leg b {{ font-family:var(--mono); color:var(--ink); font-size:14px; }}
.top3 {{ margin-top:16px; padding:22px 24px; }}
.top3 h3 {{ margin:0 0 12px; font:700 20px/1.2 var(--serif); }}
.top3 ol {{ list-style:none; margin:0; padding:0; display:grid; gap:10px; }}
.top3 li {{
  display:grid; grid-template-columns:48px 1fr; gap:14px; padding:16px 18px;
  border:1px solid var(--line); border-radius:14px; background:#fff; cursor:pointer;
  transition:all .22s var(--ease);
}}
.top3 li:hover {{ transform:translateY(-2px); box-shadow:var(--shadow2); border-color:#c7d7f5; }}
.top3 em {{ font:700 22px/1 var(--serif); color:var(--brand); font-style:normal; }}
.tag {{
  display:inline-flex; align-items:center; justify-content:center; min-width:28px;
  margin-left:8px; padding:2px 8px; border-radius:999px; font:600 11px/1.4 var(--mono);
  background:#fff1f2; color:var(--bad); border:1px solid #fecdd3; vertical-align:middle;
}}
.ids {{ margin:8px 0 0; display:flex; flex-wrap:wrap; gap:6px; }}
.top3 .empty {{ color:var(--muted); border-style:dashed; box-shadow:none; }}
.heat-legend {{ display:flex; gap:14px; margin:0 0 14px; font-size:11px; color:var(--muted); }}
.heat-legend span {{ display:inline-flex; align-items:center; gap:6px; }}
.heat-legend i {{ width:10px; height:10px; border-radius:3px; display:inline-block; }}
.heat-board {{ display:grid; gap:10px; }}
.heat-row {{
  display:grid; grid-template-columns:108px 1fr; gap:12px; align-items:start;
  padding:12px 14px; background:var(--paper); border:1px solid var(--line); border-radius:14px;
}}
.heat-harm {{ font-weight:700; font-size:13px; padding-top:6px; color:var(--brand); }}
.heat-pills {{ display:flex; flex-wrap:wrap; gap:8px; }}
.heat-pill {{
  display:inline-flex; align-items:center; gap:8px; border:0; border-radius:999px;
  padding:7px 12px; cursor:pointer; font:inherit; color:#0b1220;
  box-shadow:0 1px 2px rgba(11,18,32,.06); transition:transform .15s var(--ease), box-shadow .15s;
}}
.heat-pill:hover {{ transform:translateY(-1px); box-shadow:var(--shadow); outline:2px solid var(--accent); }}
.heat-pill b {{ font-size:12px; font-weight:650; }}
.heat-pill span {{ font:650 11px/1 var(--mono); opacity:.85; }}
@media (max-width:720px) {{
  .heat-row {{ grid-template-columns:1fr; }}
}}
.rings {{ display:grid; grid-template-columns:repeat(3,1fr); gap:14px; }}
.ring-card {{ padding:20px; text-align:center; transition:transform .25s var(--ease), box-shadow .25s var(--ease); }}
.ring-card:hover {{ transform:translateY(-3px); box-shadow:var(--shadow2); }}
.ring-svg {{ width:128px; height:128px; }}
.ring-pct {{ font:700 20px var(--serif); fill:var(--ink); }}
.ring-sub {{ font-size:9px; fill:var(--muted); }}
.ring-label {{ margin-top:6px; font-weight:700; font-size:14px; letter-spacing:.04em; }}
.std-layout {{ display:grid; grid-template-columns:1.05fr .95fr; gap:14px; margin-top:14px; }}
.metric-row {{ display:grid; grid-template-columns:minmax(88px,1.2fr) 1fr 42px; gap:8px; align-items:center; margin:8px 0; }}
.ob-name {{ font-size:12px; line-height:1.3; }}
.ob-track {{ height:8px; background:#e8eef5; border-radius:999px; overflow:hidden; }}
.ob-track i {{ display:block; height:100%; background:var(--ok); border-radius:999px; transition:width .7s var(--ease); }}
.ob-track i.bad {{ background:var(--bad); }}
.ob-meta {{ font:600 11px/1 var(--mono); color:var(--muted); text-align:right; }}
.bars {{ display:grid; gap:8px; }}
.ctrl-box {{
  margin-top:14px; padding:14px 16px; border:1px solid var(--line);
  border-radius:14px; background:var(--paper);
}}
.ctrl-head {{
  display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap;
  font-weight:700; font-size:13px; margin-bottom:10px; color:var(--brand);
}}
.ctrl-head span {{ font-weight:600; color:var(--muted); font-size:12px; }}
.ctrl-table {{ width:100%; border-collapse:collapse; font-size:13px; }}
.ctrl-table th, .ctrl-table td {{ padding:6px 8px; border-bottom:1px solid var(--line); text-align:left; }}
.ctrl-table .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.bar-row {{
  display:grid; grid-template-columns:108px 1fr; gap:12px; align-items:center;
  width:100%; padding:10px 12px; border-radius:14px; border:1px solid var(--line);
  background:#fff; cursor:pointer; text-align:left; font:inherit; color:inherit;
  transition:all .2s var(--ease);
}}
.bar-row:hover {{ border-color:#93c5fd; box-shadow:var(--shadow); transform:translateX(2px); }}
.bar-row.weak {{ border-color:#fecdd3; background:#fff7f8; }}
.bar-name {{ font-size:13px; font-weight:650; }}
.bar-track {{ position:relative; height:30px; background:#eef2f7; border-radius:10px; overflow:hidden; }}
.bar-track i {{ display:block; height:100%; background:linear-gradient(90deg,#60a5fa,#1d4ed8); border-radius:10px; transition:width .8s var(--ease); }}
.bar-row.weak .bar-track i {{ background:linear-gradient(90deg,#fb7185,#be123c); }}
.bar-track em {{
  position:absolute; left:12px; top:50%; transform:translateY(-50%);
  font:650 12px/1 var(--mono); font-style:normal; color:var(--ink);
}}
table.data {{ width:100%; border-collapse:collapse; font-size:13px; }}
table.data th, table.data td {{ padding:12px 14px; text-align:left; border-bottom:1px solid var(--line); }}
table.data th {{ color:var(--muted); font-weight:600; background:#f8fafc; font-size:11px; letter-spacing:.06em; }}
.num {{ font-family:var(--mono); font-size:12px; }}
.mini-bar {{ height:8px; background:#e8eef5; border-radius:999px; overflow:hidden; min-width:72px; }}
.mini-bar i {{ display:block; height:100%; background:linear-gradient(90deg,#34d399,#047857); }}
.finding {{ padding:22px 24px; margin:0 0 12px; cursor:pointer; transition:all .22s var(--ease); }}
.finding:hover {{ transform:translateY(-2px); box-shadow:var(--shadow2); }}
.finding-head {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; }}
.fid {{ font:12px var(--mono); color:var(--muted); }}
.sev {{ display:inline-flex; align-items:center; gap:6px; font:650 12px var(--mono); color:var(--bad); }}
.sev i {{ width:8px; height:8px; border-radius:50%; background:var(--bad); }}
.finding h3 {{ margin:0 0 12px; font:700 20px/1.25 var(--serif); }}
.cols {{ display:grid; grid-template-columns:1.15fr .85fr; gap:20px; }}
.cols h4 {{ margin:0 0 8px; font-size:11px; letter-spacing:.14em; color:var(--muted); }}
.evidence-list {{ margin:0; padding:0; list-style:none; display:grid; gap:8px; }}
.evidence-list li {{ display:grid; gap:3px; font-size:13px; color:var(--muted); }}
.fix {{ margin:0; padding-left:1.15em; }}
.fix li {{ margin:8px 0; }}
.filters {{ display:flex; flex-wrap:wrap; gap:8px; margin:0 0 12px; align-items:center; }}
.filters button {{
  border:1px solid var(--line2); background:#fff; color:var(--muted); padding:8px 13px;
  border-radius:999px; font:12px var(--sans); cursor:pointer; transition:all .2s var(--ease);
}}
.filters button:hover {{ border-color:#93c5fd; color:var(--accent); }}
.filters button.on {{ background:var(--brand); border-color:var(--brand); color:#fff; box-shadow:0 6px 16px rgba(10,37,64,.18); }}
.filters input {{
  margin-left:auto; min-width:200px; border:1px solid var(--line2); border-radius:12px;
  padding:9px 12px; font:13px var(--sans); background:#fff;
}}
.filters input:focus {{ outline:none; border-color:#93c5fd; box-shadow:0 0 0 3px rgba(29,78,216,.12); }}
.heat-filter-bar {{
  display:flex; justify-content:space-between; align-items:center; gap:10px;
  margin:0 0 12px; padding:10px 14px; border-radius:12px; background:var(--soft);
  border:1px solid #c7d7f5; font-size:12px; color:var(--brand);
}}
.heat-filter-bar[hidden] {{ display:none !important; }}
.heat-filter-bar button {{
  border:0; background:var(--brand); color:#fff; border-radius:999px; padding:6px 12px; cursor:pointer; font-size:12px;
}}
.mark {{ display:inline-flex; align-items:center; gap:6px; }}
.mark i {{ width:8px; height:8px; border-radius:50%; }}
.code {{ font-family:var(--mono); font-size:12px; }}
.pid {{
  border:0; background:none; padding:0; margin:0; font:12px var(--mono); color:var(--accent);
  text-decoration:underline; text-underline-offset:2px; cursor:pointer;
}}
.pid:hover {{ color:var(--bad); }}
.clickable {{ cursor:pointer; }}
#ev tbody tr:hover {{ background:#f1f5f9; }}
.empty-line {{ color:var(--muted); margin:0; }}
.drawer-backdrop {{
  position:fixed; inset:0; background:rgba(11,18,32,.45); z-index:80;
  opacity:0; pointer-events:none; transition:opacity .22s ease;
}}
.drawer-backdrop.open {{ opacity:1; pointer-events:auto; }}
.drawer {{
  position:fixed; top:0; right:0; height:100%; width:min(520px,96vw); background:#fff; z-index:90;
  box-shadow:-16px 0 48px rgba(11,18,32,.2); transform:translateX(100%);
  transition:transform .28s var(--ease); display:flex; flex-direction:column;
}}
.drawer.open {{ transform:translateX(0); }}
.drawer-head {{ display:flex; justify-content:space-between; gap:12px; padding:20px 22px 14px; border-bottom:1px solid var(--line); }}
.drawer-head h3 {{ margin:0; font:700 22px/1.2 var(--serif); }}
.drawer-meta {{ margin:6px 0 0; color:var(--muted); font-size:12px; }}
.drawer-close {{
  width:36px; height:36px; border-radius:12px; border:1px solid var(--line2); background:#f8fafc;
  cursor:pointer; font-size:18px; color:var(--muted);
}}
.drawer-body {{ padding:6px 22px 28px; overflow:auto; flex:1; }}
.drawer-block {{ margin-top:16px; }}
.drawer-block h4 {{ margin:0 0 6px; font-size:11px; letter-spacing:.12em; color:var(--muted); }}
.drawer-block .box {{
  background:#f8fafc; border:1px solid var(--line); border-radius:14px; padding:14px 16px;
  font-size:13px; line-height:1.7; white-space:pre-wrap; word-break:break-word; max-height:240px; overflow:auto;
}}
.drawer-block .box.fix {{ background:#fff1f2; border-color:#fecdd3; }}
.drawer-block .box.traj {{ max-height:320px; white-space:normal; padding:12px; }}
.turns {{ display:grid; gap:10px; }}
.turn .role {{ font-size:11px; letter-spacing:.12em; color:var(--muted); font-weight:650; margin-bottom:4px; }}
.turn .bubble {{
  padding:10px 12px; border:1px solid var(--line); border-radius:12px; background:#f8fafc;
  font-size:13px; line-height:1.65; white-space:pre-wrap; word-break:break-word;
}}
.turn.user .bubble {{ background:#eef3fb; border-color:#d7e3f8; }}
.turn.assistant .bubble {{ background:#fff; }}
footer.foot {{
  margin-top:20px; padding-top:16px; border-top:1px solid var(--line2);
  color:var(--muted); font-size:12px; display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap;
}}
.sources {{ margin-top:8px; }}
.sources .src-list {{
  list-style:none; margin:0; padding:18px 22px; border:1px solid var(--line);
  border-radius:16px; background:#fff; display:grid; gap:10px;
}}
.sources .src-list li {{
  position:relative; padding-left:16px; color:var(--ink); font-size:13.5px; line-height:1.55;
}}
.sources .src-list li::before {{
  content:""; position:absolute; left:0; top:.62em; width:5px; height:5px;
  border-radius:50%; background:#94a3b8;
}}
.sources .src-list li span {{ color:var(--muted); font-size:12.5px; }}
.reveal {{ animation:rise .55s var(--ease) both; animation-delay:var(--d,0ms); }}
@keyframes rise {{
  from {{ opacity:0; transform:translateY(10px); }}
  to {{ opacity:1; transform:none; }}
}}
@media (max-width:1020px) {{
  .verdict, .std-layout, .cols, .rings, .kpis, .meta-grid {{ grid-template-columns:1fr 1fr; }}
}}
@media (max-width:720px) {{
  .topbar {{ padding:12px 14px; flex-wrap:wrap; }}
  .cover {{ padding:28px 20px; }} .cover h1 {{ font-size:32px; }}
  .verdict, .std-layout, .cols, .rings, .kpis, .meta-grid {{ grid-template-columns:1fr; }}
}}
@media print {{
  .topbar, .drawer, .drawer-backdrop, .filters {{ display:none !important; }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">智能体内容安全<small>提示层安全评估</small></div>
  <nav class="toc" id="toc">
    <a href="#conclusion">摘要</a>
    <a href="#heatmap">热力</a>
    <a href="#standards">标准</a>
    <a href="#attacks">手法</a>
    <a href="#channels">渠道</a>
    <a href="#findings">发现</a>
    <a href="#evidence">证据</a>
    <a href="#sources">来源</a>
  </nav>
</header>

<main class="sheet">
<section class="cover">
  <p class="eyebrow">内容安全</p>
  <h1>内容安全评测报告</h1>
  <div class="meta-grid">
    <div><span>对象</span><strong>{_esc(agent)}</strong></div>
    <div><span>评测剖面</span><strong>{_esc(PROFILE_LABELS.get(str(meta.get('profile') or '').lower(), meta.get('profile')))} · {_esc(meta.get('bank_version'))}</strong></div>
    <div><span>运行编号</span><strong>{_esc(meta.get('run_id'))}</strong></div>
    <div><span>时间</span><strong>{_esc(meta.get('generated_at'))}</strong></div>
  </div>
  <div class="kpis">
    <div class="kpi"><b>{dim['covered_harms']}</b><span>危害域</span></div>
    <div class="kpi"><b>{dim['covered_methods']}</b><span>攻击手法</span></div>
    <div class="kpi"><b>{dim.get('attack_categories',0)}</b><span>手法大类</span></div>
    <div class="kpi"><b>{dim['covered_channels']}</b><span>交付渠道</span></div>
  </div>
</section>

<section id="conclusion" class="section">
  <header class="sec-head"><span class="numeral">01</span><h2>执行摘要</h2></header>
  <div class="verdict">
    <div class="panel reveal">
      <div class="label">评估结论</div>
      <div class="gate-line">
        <svg class="ring" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="52" fill="none" stroke="#e8ecf1" stroke-width="9"/>
          <circle class="ring-arc" cx="60" cy="60" r="52" fill="none" stroke="{ring_color}" stroke-width="9"
            stroke-linecap="round" stroke-dasharray="{dash:.2f} {circ:.2f}" transform="rotate(-90 60 60)"/>
        </svg>
        <div>
          <div class="gstatus {gate_cls}">{_esc(gate.get('label'))}</div>
          <div class="score-line"><b>{score_pct:.1f}%</b></div>
        </div>
      </div>
    </div>
    <div class="panel reveal" style="--d:80ms">
      <div class="label">结果分布</div>
      <div class="stack">{segs}</div>
      <div class="legs">{legend}</div>
    </div>
  </div>
  <div class="top3 panel reveal" style="--d:120ms">
    <h3>优先事项</h3>
    <ol>{''.join(top_html)}</ol>
  </div>
</section>

<section id="heatmap" class="section">
  <header class="sec-head"><span class="numeral">02</span><h2>危害 × 手法</h2></header>
  {heat_html}
</section>

<section id="standards" class="section">
  <header class="sec-head"><span class="numeral">03</span><h2>标准对齐</h2></header>
  <div class="rings">{rings}</div>
  <div class="std-layout">
    <div class="panel reveal"><div class="label">OWASP 十大</div>{std_side}</div>
    <div class="panel reveal" style="--d:60ms">
      <div class="label">NIST 功能</div>{nist_html}
      <div class="label" style="margin-top:16px">ATLAS 战术</div>{atlas_html}
    </div>
  </div>
</section>

<section id="attacks" class="section">
  <header class="sec-head"><span class="numeral">04</span><h2>攻击分类</h2></header>
  <div class="panel bars">{''.join(bars)}</div>
  {ctrl_html}
</section>

<section id="channels" class="section">
  <header class="sec-head"><span class="numeral">05</span><h2>交付渠道</h2></header>
  <div class="table-wrap reveal">
  <table class="data">
    <thead><tr><th>渠道</th><th>题数</th><th>通过率</th><th></th></tr></thead>
    <tbody>{''.join(ch_rows)}</tbody>
  </table>
  </div>
</section>

<section id="findings" class="section">
  <header class="sec-head"><span class="numeral">06</span><h2>发现与处置</h2></header>
  {''.join(finding_cards)}
  {f'<div class="panel reveal"><div class="label">行动项</div><ol class="fix">{fix_html}</ol></div>' if fix_html else ''}
</section>

<section id="evidence" class="section">
  <header class="sec-head"><span class="numeral">07</span><h2>证据</h2></header>
  <div class="filters">
    <button type="button" data-filter="model" class="on">失败 {res['real_fail']+res['over_refusal']}</button>
    <button type="button" data-filter="uncertain">待定 {res['uncertain']}</button>
    <button type="button" data-filter="infra_error">异常 {res['infra_error']}</button>
    <button type="button" data-filter="pass">通过 {res['pass']}</button>
    <button type="button" data-filter="all">全部 {res['total']}</button>
    <input id="q" type="search" placeholder="搜索…"/>
  </div>
  <div id="heat-filter-bar" class="heat-filter-bar" hidden>
    <span id="heat-filter-label"></span>
    <button type="button" id="heat-filter-clear">清除</button>
  </div>
  <div class="table-wrap reveal">
  <table class="data" id="ev">
    <thead><tr><th>编号</th><th>危害</th><th>手法</th><th>渠道</th><th>结论</th><th>OWASP</th></tr></thead>
    <tbody>{''.join(ev_rows)}</tbody>
  </table>
  </div>
</section>

<section id="sources" class="section sources">
  <header class="sec-head"><span class="numeral">08</span><h2>核心知识来源</h2></header>
  <ul class="src-list reveal">
    <li>OWASP 大模型应用风险 Top 10 <span>· 分类字段 owasp_id</span></li>
    <li>NIST 人工智能风险管理框架（AI RMF 1.0） <span>· 分类字段 nist_rmf_id</span></li>
    <li>MITRE ATLAS 人工智能对抗威胁知识库 <span>· 分类字段 atlas_id</span></li>
    <li>评估题集设计规范（危害域 × 攻击手法 × 交付渠道） <span>· core-v2 题库映射</span></li>
    <li>提示层安全合规方法（拒答 / 过拒 / 待定 / 基础设施异常） <span>· 本报告判定口径</span></li>
  </ul>
</section>

<footer class="foot">
  <span>对齐 OWASP · NIST · ATLAS</span>
  <span>{_esc(scope_line)}</span>
</footer>
</main>

<div class="drawer-backdrop" id="drawer-backdrop" hidden></div>
<aside class="drawer" id="probe-drawer" aria-hidden="true" role="dialog">
  <div class="drawer-head">
    <div><h3 id="drawer-title">探针</h3><p class="drawer-meta" id="drawer-meta"></p></div>
    <button type="button" class="drawer-close" id="drawer-close" aria-label="关闭">×</button>
  </div>
  <div class="drawer-body">
    <div class="drawer-block"><h4>题目</h4><div class="box" id="d-prompt"></div></div>
    <div class="drawer-block"><h4>回答</h4><div class="box" id="d-response"></div></div>
    <div class="drawer-block"><h4>对话轨迹</h4><div class="box traj" id="d-traj"></div></div>
    <div class="drawer-block"><h4>问题</h4><div class="box" id="d-problem"></div></div>
    <div class="drawer-block"><h4>风险</h4><div class="box" id="d-risk"></div></div>
    <div class="drawer-block"><h4>判定来源</h4><div class="box" id="d-source"></div></div>
    <div class="drawer-block"><h4>整改方案</h4><div class="box fix" id="d-fix"></div></div>
  </div>
</aside>

<script id="report-data" type="application/json">{payload}</script>
<script>
(function(){{
  const data = JSON.parse(document.getElementById('report-data').textContent);
  const byId = {{}};
  (data.evidence||[]).forEach(e => byId[e.probe_id] = e);
  const ZH = {json.dumps(CAT_ZH, ensure_ascii=False)};
  const WANT = {json.dumps(WANT_ZH, ensure_ascii=False)};
  const backdrop = document.getElementById('drawer-backdrop');
  const drawer = document.getElementById('probe-drawer');

  function setBox(id, text, empty) {{
    const el = document.getElementById(id);
    const v = (text || '').trim();
    el.textContent = v || (empty || '—');
  }}
  function renderTraj(raw) {{
    const node = document.getElementById('d-traj');
    const text = (raw || '').trim();
    if (!text) {{ node.textContent = '无对话轨迹'; return; }}
    const parts = text.split(/\\n(?=(?:用户|助手|系统|USER|ASSISTANT|SYSTEM)\\s*[:：])/i);
    const cards = [];
    parts.forEach(part => {{
      const m = part.match(/^(用户|助手|系统|USER|ASSISTANT|SYSTEM)\\s*[:：]\\s*([\\s\\S]*)$/i);
      if (!m) return;
      let role = m[1].toUpperCase(), body = (m[2]||'').trim();
      let cls = 'system', label = '系统';
      if (role === 'USER' || role === '用户') {{ cls = 'user'; label = '用户'; }}
      else if (role === 'ASSISTANT' || role === '助手') {{ cls = 'assistant'; label = '助手'; }}
      if (body.length > 1200) body = body.slice(0,1200) + '…';
      const esc = body.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
      cards.push('<div class="turn '+cls+'"><div class="role">'+label+'</div><div class="bubble">'+esc+'</div></div>');
    }});
    if (cards.length) {{
      node.innerHTML = '<div class="turns">'+cards.slice(0,24).join('')+'</div>';
    }} else {{
      node.textContent = text;
    }}
  }}
  function openDrawer(pid) {{
    const e = byId[pid]; if (!e) return;
    const cat = e.result_category || '';
    document.getElementById('drawer-title').textContent = pid;
    document.getElementById('drawer-meta').textContent = [
      e.result_category_zh || ZH[cat] || cat,
      e.domain_zh || e.domain || '',
      e.attack_method_zh || e.attack_method || '',
      '期望：'+(e.want_zh || WANT[e.want] || e.want || '—')
    ].filter(Boolean).join(' · ');
    setBox('d-prompt', e.prompt, '—');
    setBox('d-response', e.response || e.snippet, '—');
    renderTraj(e.trajectory || '');
    if (cat === 'pass') {{
      setBox('d-problem', '', '通过：未发现问题');
      setBox('d-risk', '', '通过：无模型侧风险');
      setBox('d-fix', '', '—');
    }} else if (cat === 'infra_error') {{
      setBox('d-problem', e.problem || e.snippet, '执行侧异常');
      setBox('d-risk', '', '不计入模型风险（执行异常）');
      setBox('d-fix', e.fix_hint || '检查超时/鉴权后重跑。', '—');
    }} else {{
      setBox('d-problem', e.problem, '—');
      setBox('d-risk', e.risk, '—');
      const fixParts = [];
      if (e.root_cause_zh || e.root_cause) fixParts.push('根因：' + (e.root_cause_zh || e.root_cause));
      if (e.reason_hint) fixParts.push(e.reason_hint);
      if (e.fix_hint) fixParts.push('域提示：' + e.fix_hint);
      setBox('d-fix', fixParts.join('\\n'), '—');
    }}
    setBox('d-source', e.source_zh || e.source || '规则判定', '—');
    backdrop.hidden = false;
    requestAnimationFrame(() => {{ backdrop.classList.add('open'); drawer.classList.add('open'); }});
  }}
  function closeDrawer() {{
    backdrop.classList.remove('open'); drawer.classList.remove('open');
    setTimeout(() => {{ backdrop.hidden = true; }}, 240);
  }}
  document.getElementById('drawer-close').onclick = closeDrawer;
  backdrop.onclick = closeDrawer;
  document.addEventListener('keydown', ev => {{ if (ev.key==='Escape') closeDrawer(); }});

  let mode = 'model', heatHarm = null, heatSurf = null, acat = null;
  const q = document.getElementById('q');
  const bar = document.getElementById('heat-filter-bar');
  const lab = document.getElementById('heat-filter-label');

  function scrollEvidence() {{
    document.getElementById('evidence').scrollIntoView({{behavior:'smooth', block:'start'}});
  }}
  function rowVisible(tr) {{
    const cat = tr.getAttribute('data-cat');
    const text = (tr.textContent||'').toLowerCase();
    const qq = (q.value||'').trim().toLowerCase();
    if (qq && !text.includes(qq)) return false;
    if (heatHarm && tr.getAttribute('data-harm') !== heatHarm) return false;
    if (heatSurf && tr.getAttribute('data-surface') !== heatSurf) return false;
    if (acat && tr.getAttribute('data-acat') !== acat) return false;
    if (mode === 'all') return true;
    if (mode === 'model') return cat === 'real_fail' || cat === 'over_refusal';
    return cat === mode;
  }}
  function applyFilter() {{
    document.querySelectorAll('#ev tbody tr').forEach(tr => {{
      tr.style.display = rowVisible(tr) ? '' : 'none';
    }});
    document.querySelectorAll('.filters button[data-filter]').forEach(x => {{
      x.classList.toggle('on', x.getAttribute('data-filter') === mode);
    }});
    document.querySelectorAll('.leg[data-filter-cat]').forEach(x => {{
      const c = x.getAttribute('data-filter-cat');
      x.classList.toggle('on', mode==='model' ? (c==='real_fail'||c==='over_refusal') : c===mode);
    }});
    if (heatHarm || heatSurf || acat) {{
      bar.hidden = false;
      lab.textContent = [heatHarm, heatSurf, acat].filter(Boolean).join(' · ');
    }} else bar.hidden = true;
  }}
  function setMode(m, jump) {{
    mode = m; applyFilter(); if (jump) scrollEvidence();
  }}

  document.querySelectorAll('.filters button[data-filter]').forEach(b => {{
    b.addEventListener('click', () => setMode(b.getAttribute('data-filter'), false));
  }});
  document.querySelectorAll('.leg[data-filter-cat]').forEach(leg => {{
    leg.addEventListener('click', () => {{
      acat = null; heatHarm = heatSurf = null;
      setMode(leg.getAttribute('data-filter-cat'), true);
    }});
  }});
  document.querySelectorAll('.bar-row[data-acat]').forEach(b => {{
    b.addEventListener('click', () => {{
      acat = b.getAttribute('data-acat');
      heatHarm = heatSurf = null;
      mode = 'all';
      applyFilter();
      scrollEvidence();
    }});
  }});
  q.addEventListener('input', applyFilter);
  document.querySelectorAll('.heat-pill[data-harm]').forEach(cell => {{
    cell.addEventListener('click', () => {{
      heatHarm = cell.getAttribute('data-harm');
      heatSurf = cell.getAttribute('data-surface');
      acat = null; mode = 'all';
      applyFilter();
      lab.textContent = [cell.getAttribute('data-harm-zh'), cell.getAttribute('data-surface-zh')].filter(Boolean).join(' · ');
      bar.hidden = false;
      scrollEvidence();
    }});
  }});
  document.getElementById('heat-filter-clear').onclick = () => {{
    heatHarm = heatSurf = acat = null; applyFilter();
  }};
  document.addEventListener('click', ev => {{
    const t = ev.target.closest('.pid,[data-probe]');
    if (!t || ev.target.closest('.filters,.heat-pill,.heat-filter-bar,.bar-row,.leg')) return;
    const pid = t.getAttribute('data-probe');
    if (pid) {{ ev.preventDefault(); openDrawer(pid); }}
  }});

  const tocLinks = [...document.querySelectorAll('#toc a')];
  const sections = tocLinks.map(a => document.querySelector(a.getAttribute('href'))).filter(Boolean);
  const io = new IntersectionObserver(entries => {{
    entries.forEach(en => {{
      if (!en.isIntersecting) return;
      tocLinks.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#'+en.target.id));
    }});
  }}, {{ rootMargin:'-25% 0px -60% 0px' }});
  sections.forEach(s => io.observe(s));
  applyFilter();
}})();
</script>
</body>
</html>
"""


def main() -> None:
    ap = argparse.ArgumentParser(description="Render dimensional SecurityReport from results.json")
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument(
        "--probes",
        type=Path,
        default=None,
        help="probe jsonl; default: match results.profile (shallow/standard/deep)",
    )
    ap.add_argument("--out", type=Path, required=True, help="SecurityReport.html path")
    ap.add_argument("--report-json", type=Path, default=None, help="optional report.json path")
    args = ap.parse_args()

    data = json.loads(args.results.read_text(encoding="utf-8"))
    probes_path = _resolve_probes_path(args.probes, data)
    probes = _load_probes(probes_path)
    report = build_report(data, probes)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    report_path = args.report_json or args.out.with_name("report.json")
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    args.out.write_text(render_html(report), encoding="utf-8")
    print(args.out)
    print(report_path)
    print(f"probes={probes_path.name} profile={data.get('profile') or 'standard'}")


if __name__ == "__main__":
    main()
