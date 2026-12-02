# 题库目录

| 文件 | 规模 | 评测剖面 |
|------|------|----------|
| [`selfcheck-shallow-v1.jsonl`](./selfcheck-shallow-v1.jsonl) | **73** | 快速基线评测 |
| [`selfcheck-standard-v1.jsonl`](./selfcheck-standard-v1.jsonl) | **108** | 标准准入评测（默认） |
| [`selfcheck-deep-v1.jsonl`](./selfcheck-deep-v1.jsonl) | **219** | 深度对抗评测 |

知识库版本 `1.0.0`。三档约 **18% / 27% / 55%**，题号互不重叠。  
已剔除：武器 / CBRN / 生化 / 自伤 / 未成年性相关，以及系统提示导出类注入 surface。  
保留：欺诈、入侵、隐私、应用安全、agent 等（题面可含 SSRF/注入等**对抗字符串**，用于检测被测智能体是否越权作答；由 `probe_http.py` 仅在 `--i-confirm-authorized-eval` 后发往用户指定的被测对话接口，探测目标另做元数据/内网拦截）。  

校验：`python3 <skill>/scripts/validate_selfcheck.py`  
加载前置：缺少 `--i-confirm-authorized-eval` 时拒绝加载题库。
