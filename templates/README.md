# templates/ 里的模板，哪些是活的

这份清单是唯一的准入门槛：**没被路由或活模板引用的 HTML 不许放在这里**，
`tests/test_templates_alive.py` 会扫描本目录，发现不可达模板就让测试失败。

| 模板 | 路由 | 说明 |
|---|---|---|
| `v17_dashboard.html` | `GET /` | 首页：真实统计条 + 四个角色入口 |
| `v17_unified_scan.html` | `GET /scan` | 上传 APK/IPA，fetch 提交后跳结果页 |
| `v17_scan_result.html` | `GET /scan/<scan_id>` | 结果页：命中表、权限申请点、组件/CVE、三包下载 |
| `v17_role_analyst.html` | `GET /role/analyst` | 数据分析角色入口 |
| `v17_role_compliance.html` | `GET /role/compliance` | 合规角色入口 |
| `v17_role_developer.html` | `GET /role/developer` | 研发角色入口 |
| `v17_role_manager.html` | `GET /role/manager` | 管理角色入口 |
| `security_scan.html` | `GET /security/scan` | 代码级安全项自查（7 维度带三态标注） |
| `security_result.html` | `POST /security/scan/start`、`GET /security/scan/result/<id>` | 自查结果：实测分与含示意分总分分列 |
| `security_history.html` | `GET /security/scan/history` | 自查历史（内存态，重启清零） |

## 2026-12-05 删掉的（v19.24）

`about.html`、`admin.html`、`base.html`、`dashboard.html`、`history.html`、`index.html`、
`landing_page.html`、`login.html`、`profile.html`、`register.html`、`result.html`、`scan.html`
—— 12 个模板合计 52 KB，无任何路由或活模板引用。其中 `login` / `register` / `profile` / `admin`
会让人以为有账号体系，`index.html` 会 `fetch('/upload')`、`dashboard.html` 会
`fetch('/api/dashboard/stats')`，而这两个端点在代码里都不存在。删掉比留着解释便宜。

同批删掉 `scanner/web_enhanced.py`（8.1 KB）：它注册的 `/api/db/stats`、`/api/history`、
`/api/security/status`、`/api/security/logs` 从未被 `app_web_v17.py` 挂载，唯一引用方是一个测试。
