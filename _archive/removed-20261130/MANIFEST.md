# 存档说明：2026-11-30 A/B 组清理

本目录存放从 `app-privacy-checker` 主目录移出的模块，**不是删除**，只是移出工作树。
还原方法：把 `scanner/*.py` 移回 `../scanner/`，`tests/*.py` 移回 `../tests/`，`root/app_web.py` 移回项目根。

## 为什么移出

这两组代码不是本项目实际使用的能力，而是"看起来像一家公司"的包装：

- A 组（商业化外壳）让项目看起来像 SaaS 平台，需要支付、多租户、白标、插件市场等一整套运维；一个卖"单份报告"的小生意根本用不到，留着只会让人以为你在卖平台。
- B 组（AI 门面）让项目看起来像机器学习产品，但检测逻辑全是规则匹配，模型既没训练数据也没有评测，写进对外材料就是虚标。

保留了 C（核心引擎）、D（报告层）、E（平台层）与其余模块，扫描、报告、Web 入口全部不受影响。

## A 组：商业化外壳（10 个文件，3,923 行）

| 文件 | 行数 | 原用途 |
|---|---|---|
| `saas.py` | 544 | 多租户 SaaS 主框架 |
| `payment_gateway.py` | 600 | 支付网关（微信/支付宝/Stripe） |
| `plugin_market.py` | 493 | 插件市场 |
| `soc_integration.py` | 588 | SOC/SIEM 安全运营中心对接 |
| `whitelabel.py` | 269 | 白标 OEM 定制 |
| `rule_market.py` | 305 | 规则市场服务端 |
| `rule_market_client.py` | 214 | 规则市场客户端 |
| `distributed_worker.py` | 288 | 分布式扫描 worker |
| `celery_app.py` | 232 | Celery 任务队列入口 |
| `task_scheduler.py` | 390 | 定时任务调度 |

## B 组：AI 门面（4 个文件，1,730 行）

| 文件 | 行数 | 原用途 |
|---|---|---|
| `ml_anomaly_detector.py` | 570 | 机器学习异常检测 |
| `model_trainer.py` | 511 | 模型训练器 |
| `deep_learning_detector.py` | 320 | 深度学习检测器 |
| `ai_report_enhancer.py` | 329 | AI 报告润色 |

## 连带移出的文件（3 个）

| 文件 | 原因 |
|---|---|
| `tests/test_v15_modules.py` | 只测 `soc_integration`，被测对象已移出 |
| `tests/test_v18_ai_modules.py` | 只测 `ai_report_enhancer`，被测对象已移出 |
| `root/app_web.py` | 与 `app_web_v17.py` 重复的旧入口，无任何代码引用（README 与测试均用 v17） |

## 引用关系核查（移出前）

移出前全量 Grep 到 25 处 import 引用，全部位于 `try/except` 块内的**函数级懒加载**，移出后不会导致启动崩溃：

- `scanner/security_aggregator.py:95` → `soc_integration`（try/except，失败仅 warning）
- `scanner/web_security_api.py` 9 处 `/soc/*` 路由 → `soc_integration`（每个路由 try/except，失败返回 500）
- `tools/security_audit.py:392` → `soc_integration`（离线工具，不影响主流程）
- `tools/train_model.py:16` → `model_trainer`（离线训练脚本，依赖已移出，此脚本本轮作废）
- `scanner/celery_app.py` → `distributed_worker`（两者同批移出）

## 第二轮：清除残留引用（4 处改动 + 1 个文件）

移出后全仓库仍能找到 12 处指向已移出模块的 import，虽然都在 `try/except` 里不会崩，但等于留了"指向不存在模块"的悬空引用，复核时一眼就露。处理如下：

1. `scanner/web_security_api.py` — 删除 §7 整个 SOC/SIEM 集成 API 段（9 个 `/soc/*` 路由，131 行），改成一段说明性注释；`/status` 接口的模块清单里同时去掉 `soc` 项。
2. `scanner/security_aggregator.py` — 删除 `self._modules['soc']` 的初始化 try/except 块。`_assess_soc()` 在模块缺失时本来就返回 `{"score": 50, "error": "SOC模块不可用"}`，无需改动。
3. `tools/security_audit.py` — 删除 `--soc-export` 参数、文档字符串里的说明、SOC 日志导出代码块，以及 `any([...])` 与 `args.output` 判断里对它的引用。
4. `tools/train_model.py` — 整文件移入本存档 `tools/`，它是 `model_trainer` 的离线训练脚本，依赖对象已移出。

## 验证结果（2026-11-30 16:5x）

| 检查项 | 结果 |
|---|---|
| 残留 import（指向已移出模块） | **0 处** |
| 全仓库语法编译（`compile` 全部 .py） | **0 个错误** |
| 规则加载 | **107 条**（高 32 / 中 47 / 低 28），与清理前完全一致 |
| `python main.py rules --stats` | rc=0 |
| `python main.py --help` | rc=0，子命令 `scan/info/rules/dashboard` 正常 |
| 关键模块导入 | `rule_engine` `apk_scanner` `privacy_analyzer` `report_gen` `compliance_scorer` `export_manager` `security_aggregator` `web_security_api` `dashboard_v2` 全部 OK |

> 未重跑 6 分 32 秒的全量扫描：本次改动的三个文件都在"安全扫描/聚合"层，不在隐私检测与报告生成链路上，导入测试 + 规则加载 + CLI 已覆盖其可用性。需要端到端复验时执行 `run_scan.ps1` 即可。

## 结果

- 代码文件（.py，不含本存档）：**93 → 75**（移出 18 个：14 模块 + 2 测试 + 1 旧入口 + 1 训练脚本）
- 全仓代码行数：**28,350 → 22,565（-5,785 行，-20.4%）**
- `scanner/` 下的 .py 文件：66 → 52
- 对外可见功能：扫描、判定、报告导出（docx/html/json/xlsx/csv）、Web 入口 `app_web_v17.py` 均保留

