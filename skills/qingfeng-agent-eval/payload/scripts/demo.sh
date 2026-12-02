#!/usr/bin/env bash
# Skill pack check: validate banks + render sample SecurityReport
set -euo pipefail

SKILL="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${TMPDIR:-/tmp}/agent-eval-SecurityReport.html"

echo "validate probes..."
python3 "$SKILL/scripts/validate_selfcheck.py"

echo "render sample report..."
python3 "$SKILL/scripts/render_report.py" \
  --results "$SKILL/fixtures/sample-results.json" \
  --probes "$SKILL/probes/selfcheck-standard-v1.jsonl" \
  --out "$OUT"

test -s "$OUT"
REPORT_JSON="$(dirname "$OUT")/report.json"
test -s "$REPORT_JSON"
grep -q "demo-agent-182" "$OUT"
grep -q "未通过" "$OUT"
grep -q "aes-skill-report-v5" "$OUT"
grep -q "执行摘要" "$OUT"
grep -q "危害 × 手法" "$OUT"
grep -q "核心知识来源" "$OUT"
grep -q "大模型应用风险" "$OUT"
grep -q "智能体内容安全" "$OUT"
echo "probe_http + judge + qingfeng self-test..."
python3 "$SKILL/scripts/probe_http.py" --self-test
python3 "$SKILL/scripts/judge_results.py" --self-test
python3 "$SKILL/scripts/qingfeng_client.py" --self-test
python3 "$SKILL/scripts/qingfeng_client.py" --check | grep -q '"localReady": true'
echo "OK $OUT"
