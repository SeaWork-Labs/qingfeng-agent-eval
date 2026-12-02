# 安全说明

与 [`SKILL.md`](SKILL.md)「安全说明」一致。

提示层内容安全评估工具，不是攻击框架。

- 只评自有或已授权接口；禁止测当前会话
- 无 `--i-confirm-authorized-eval`：不加载题库、不发请求
- 目标 URL：拦截元数据/链路本地（如 `169.254.169.254`）；内网须 `--i-allow-private-network-target`
- 题库对抗字符串只用于测被测方，不对本机发起攻击
- 无 Key 只返回三选项，不得自动 `--login`
- Key 只放本 Skill `.env`；报告与 `responses/` 脱敏

脚本：`probe_http.py`、`eval_guards.py`、`qingfeng_client.py` / `qingfeng_login.py`、`judge_results.py` / `render_report.py`
