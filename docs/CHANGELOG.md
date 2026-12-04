# 更新日志

## v19.8 (2026-12-04) — 组件漏洞与硬编码密钥：从「宣称有」变成报告里的一节

这两条能力在文档里写了很久（CVE 漏洞库 79 条 / 42 个组件、硬编码密钥检测），
但真实扫描里从来没出现过：`_run_security_scan` 传给漏洞扫描器的 `components` 键在 scan_data 里
根本不存在（永远是空列表），密钥检测把 APK 当文本文件读（扩展名不在支持清单里，直接返回空），
而且两段结果**任何一份报告都不渲染**。等于报告里没有、结论里也没有。

这一版把它们做成真结果，并且按"证据能自证"的方式落地：

- 新增 `scanner/security_section.py`：
  - **组件清单**：拿本地漏洞库的 42 个包前缀，在 APK 类描述符里做**边界匹配**（`prefix/`，不是子串），
    命中几条、命中的类描述符样本全部记下来；同一库换包名的情况（`com.squareup.okhttp` → `okhttp3`）
    用显式别名表，`matched_prefixes` 写明命中的是哪个包路径。
  - **CVE**：只到「需人工确认」这一档——组件在包内是事实，但 Android 包里通常取不到 Maven 版本号，
    所以 `confirmed_affected = 0`、每条带 `verdict=need_version_check`，**不计入高/中/低统计，也不进 P0/P1/P2**。
  - **硬编码密钥**：改成扫 DEX 字符串表（`all_strings`），输出只保留打码后的值与类型，不带原始行。
- 接线：`main.py` 的 CLI 扫描与 Web 扫描服务都走同一个入口；CLI 控制台打印「组件 N 个 / 待确认 CVE M 条 / 密钥命中 K 条」。
- 呈现：**Word 第七节**、**PDF 第三节**（权限表顺延为四、逐条结果为五）、**HTML 报告卡片**、
  **Web 结果页卡片**、**JSON `security` 块**；每处都写清「不并入风险统计」与「不从字符串猜版本」。
- 开发版交付包的 `sbom.json` 升级：原来只有规则指纹识别的 SDK（`scope=fingerprint-only`），
  现在追加 `scope=class-descriptor` 的库组件与 `known_cves`（含 verdict / fixed_version）。
- 新增 `tests/test_security_section.py` 9 条：边界匹配不认子串、计数与证据可复核、
  CVE 恒为 need_version_check、不进风险统计、密钥打码且无原始行、无字符串表时明说"未执行"、
  库缺失时降级、三条呈现路径都带这一节；`test_report_generators` 的 PDF 节号断言同步更新。
- 实扫 fossifysms.apk（6.8 MB）验证：识别 6 个组件（Material 39 / AppCompat 19 / Jackson 9 / RxJava 5 /
  EventBus 3 / OkHttp 2 条类命中），关联 11 条 CVE 全部「需版本确认」，密钥 0 条；Word/PDF/HTML/JSON 四份产物均含此节。

## v19.7 (2026-12-04) — 剩下的对外文档补齐，并把这三处钉进测试

v19.5/v19.6 清的是界面、接口和中文主文档，接口文档与英文 README 没跟上，等于「代码已经诚实、说明书还没」。
这一版把最后三处残留改掉，并加测试防止回潮：

- **`docs/openapi.yaml`**：结果接口的描述里原来写着「包括……OWASP映射、**合规评分**等」，
  而该接口返回的 `ai_analysis` 早在 v19.5 就没有 `score`/`level` 了。改为「命中结构与整改排序
  （不含合规评分与合规等级）」；schema 里那个 `compliance_score` 字段改名为 `analysis`，
  描述写明它是高危占比、三档数量、优先级与整改建议，配了 LLM 时另含未核验的大模型补充。
- **`QUICKSTART.md`**：核心功能里的「**AI智能分析**：合规评分(0-100) + 风险优先级(P0-P3) + 整改计划 + 误报过滤」
  改为「**命中结构分析**：高危占比 + 三档数量 + 整改优先级(P0/P1/P2) + 整改计划 + 误报过滤」，
  并注明是本地规则推算、配了 Key 才追加未核验的大模型补充、不产出合规评分。
- **`README.en.md`**：`graded score.`（隐私政策分析）改为说明该指数只用于排序、不是合规评级；
  `compliance dashboard` 改为 `risk dashboard (internal weighted index, not a compliance rating)`。
- **`tests/test_honest_claims.py` 加 3 条**（共 19 条）：openapi 里不许再出现 `compliance_score`
  与「OWASP映射、合规评分」，QUICKSTART 不许再出现「合规评分(0-100)」且必须写「命中结构分析」，
  英文 README 不许再出现 `graded score.` 与 `compliance dashboard`、必须写 `internal index`。
- 24 个文件版本号 19.6→19.7；`scan_results/`、`reports/test_e2e_v171_*` 这类本机历史产物仍是
  gitignore + 不进包（zip 内 `reports/`、`scan_results/` 命中数为 0）。

## v19.6 (2026-12-04) — 大模型增强的降级行为有测试盯住，徽标不再只亮灯

「可选大模型增强」这条路径平时不会开，正因为不常开，坏了也没人发现。这一版把它钉住：

- 新增 `tests/test_llm_enhancement.py` 7 条，覆盖四种现实情况：
  1. **接口不可达**（`urllib` 抛 `URLError`）：`analyze()` 必须退回本地规则结果，`llm_enhanced=False`、
     不出现 `llm_insights`，而命中结构 / 优先级 / 高管摘要这些本地部分必须完好；
  2. **返回不是 JSON**（模型回了一句"抱歉"）：保留 `raw_response` 原文，不冒充结构化结论；
  3. **返回正常 JSON**：`llm_enhanced=True` 且必须带免责声明；
  4. **误报过滤层接口失败**：`filter_results` 照常返回规则层结论，不抛异常。
  另外两条盯提示词本身（不许要行业对标、不许预测罚款金额）和一条盯模板（徽标必须配可见内容 + 免责声明）。
- **提示词改了口径**：原来让模型输出 `industry_benchmark`（与同类应用相比的合规水平）和
  `legal_exposure` 的"处罚类型和金额范围"——前者没有基线数据，后者是替监管报价。现在明确写
  "不要做行业对标、不要预测罚款金额、不要给是否合规的结论"，`legal_exposure` 改为"涉及哪些条款 +
  哪些点必须人工核实"。
- **徽标不再只是亮个灯**：此前 `llm_enhanced=True` 时页面只把徽标改成「+ 大模型增强」，
  `llm_insights` 一个字都不显示——等于宣称有增强却看不见。现在结果页新增「大模型补充（仅供参考，未核验）」
  小节，渲染模型给的整体判断、关键风险与整改排序，并固定打印
  `llm_insights_notice`：「未与命中证据逐条核对，不作为结论或合规判断……报告与三套场景化包不收这段内容」。
  报告与场景化包确实不读 `llm_insights`，这一点由现有包测试保证。

规则、基准、报告格式未动：仍是 119 条规则、20 样本 / 560 项、召回 100%；未配 Key 时行为与 v19.5 完全一致。

## v19.5 (2026-12-04) — 不再自称给合规评级；AI 状态改成如实报告

对外说有三件事没兑现，这一版一起收掉：

- **`/api/v17/health` 与 `/api/v17/stats` 写死 `ai_enabled: true` + 五项"AI 能力"清单**。
  实际只有配置了 LLM API Key 才谈得上大模型，默认跑的是本地规则推算。现在这两个端点一律读
  `scanner/ai_config`，输出 `enabled / analysis_enabled / fp_filter_enabled / llm_enabled / engine`
  （`rule-based` 或 `rule-based + llm`）与真实 features；状态取的 `ai_enabled` 为假时如实报假。
- **分析器里的行业对标是编的**：`_analyze_compliance_trend` 曾写"行业平均高危占比约 15-20%"，
  并据此输出"优于/接近/低于行业平均"。工具既没有行业样本库也没有外部基线，这个判断没有依据，
  已删除；现在只给 `high_risk_ratio` 这个算得出来的数，`benchmark: null` + 一句"无行业基线样本，不做行业对标"。
- **结果页把内部指数当成"AI 合规评分"**：面板曾显示 `AI 合规评分 85` 与"优秀/一般/较差"等级，
  分母还是 `100 - 10×高 - 5×中 - 2×低`——与 v19.3 在场景化包里删掉的那个公式是同一个。
  现在面板叫「命中结构分析」，只显示高危占比、命中总数与三档数量、整改排序建议；
  标题徽标写明「本地规则推算 · 未启用大模型」，只有真的配了 Key 才显示「+ 大模型增强」。

同一条"说实话"的线，顺手把长在别处的同类表述收口：

- 「合规评分」这套叫法整体改为**风险指数（内部加权口径）**：`compliance_scorer`、桌面 GUI、
  `dashboard` / `dashboard_v2`、i18n、`compliance_report` 的标题与字段说明。分数算法、档位阈值、
  字段名（`total_score` / `grade`）一律不动，外部脚本不会断；只把"这是合规评级"的暗示去掉。
- 页面与角色卡里不再宣称"等保 2.0 映射""监管报告生成"（代码里没有等保映射，报告也不是监管备案材料）；
  `about` / `index` / `v17_dashboard` / `v17_role_compliance` / `scan` / `result` 六个模板同步。
- README 与产品页说"PDF 含合规评分"——PDF 从来就没有评分，改为"风险汇总 + 法规依据 + 整改优先级 + 权限对照表"；
  Word 那行"适合提交监管"也去掉，改成"适合交付客户或内部归档（不是监管备案材料）"。
- 用户手册 §4.1 重写：六种报告与三套场景化包里没有评分也没有合规等级；风险指数只用于同批应用排序与整改前后对比，
  并写明口径（维度加权、10/5/2 扣分、单条最多计 3 次）与"不用于监管报备、投标资格证明"。

新增 `tests/test_honest_claims.py` 16 条守卫：health 必须与配置一致（配了假的配置必须报 false）、
没配 Key 不许出现"大模型增强"、分析器源码不许再出现那串编造基线、模板与手册不许再出现"合规评分"字样。
全量 784 passed；实扫 fossifysms 验证：结果页显示「命中结构分析 / 本地规则推算」，页面上再无"合规评分"，
`health.ai` 报 `engine: rule-based`、`llm_enabled: false`。

规则、基准、报告格式未动：仍是 119 条规则、20 样本 / 560 项、召回 100%。

## v19.4 (2026-12-04) — 交付包自检：一条命令确认这包能交付

卖出去的是源码包。客户（或半年后的自己）拿到 zip，第一件事应该是"这包是不是它声称的那一版、
数字对不对、规则锁在不在、报告还生不生成得出来"，而不是翻 README 猜。

- 新增 `tools/verify_package.py`：解包后跑一条命令，逐项打印通过/失败，任何一项不对退非零。
  1. **版本**：`scanner/version.py` 与 CHANGELOG 顶部标题一致，可选 `--expect-version` 核对；
  2. **口径**：`tools/check_numbers.py` 退 0（对外材料数字与 `docs/numbers.json` 一致）；
  3. **规则锁**：规则已冻结，且 `scanner.ruleset` 算出的指纹与冻结锁 combined 逐位相同；
  4. **报告栈冒烟**：用合成数据跑 Word/HTML/PDF/JSON/CSV/Excel/Markdown 七种产物 + 三套场景化包，
     断言文件真的生成、大小在阈值以上、开发版 findings 带 P0；
  5. 可选 `--with-tests`：额外跑一次全量 pytest。
- 用法：`python tools/verify_package.py --expect-version 19.4`，通过时最后一行是「全部 N 项通过：这包能交付。」
- `tests/test_verify_package.py` 5 条：当前版本必过、期望版本不符必失败、规则锁与报告指纹一致、
  报告栈冒烟真出文件、在本仓库跑 main() 退 0。

版本号 19.3 → 19.4 一并对齐。规则未动、基准未重跑：仍是 119 条规则、20 样本召回 100%。

## v19.3 (2026-12-04) — 场景化报告包改成真产物

原来「三套场景化报告包」是个空壳：Web 结果页上三个按钮点了只返回 `{"status":"generating"}`，
`scanner/report_packager.py` 也只写一份 `package.json`，把 5 个 PDF 的文件名列进去，文件一个都不生成。
内容还是自造的——「合规评分 = 100 - 10×高 - 5×中 - 2×低」、「等保 8 个类目全部待整改」、
「投入预算建议」——客户的安全团队一问权重怎么来的就答不上。这一版整模块重写。

- **只切真实结果，不新增判定**：三包都从同一次扫描的 `scan_data / results / summary` 切，
  优先级复用 `scanner/priority.py`（加固包 P0 降 P1 的口径与报告一致）。
- **监管版**：`01_检测报告.pdf`（复用 `ExportManager.to_pdf`）+ `02_原始数据.json` +
  `03_逐条结果.csv` + `README.txt`。监管要的是"报告 + 可独立核算的底稿"，
  不是五个拆开的 PDF —— 旧清单里那五个文件名到此作废。
- **开发版**：`findings.json`（每条含 rule_id / 证据级别 / call_sites / priority / priority_reason）+
  `fix_list.md`（按 P0 → P2 分组，每条写位置、为什么是这个优先级、动作）+ `sbom.json`
  （CycloneDX 1.4 形状，SDK 命中清单，`scope=fingerprint-only`，注明"不证明应用调用了敏感接口"）。
- **管理版**：`dashboard.html` + `risk_summary.xlsx` + `一页纸.pdf`（合计/高/中/低 + P0·P1·P2 计数 + P0 清单 + 两枚指纹）。
- **删掉编造项**：合规评分、等保映射、投入建议一并删除；三包 README 各写了「能证明什么 / 不能证明什么」。
- **Web 路由真的发文件**：`/report/<scan_id>/<type>` 现在从扫描任务里取真实结果现生成三包并发 zip；
  任务不存在 404、未完成 409、服务未开 503 —— 不再返回"正在生成"这种永远不落地的状态。
- **命令行**：新增 `python main.py package --file app.apk`，一次扫描出三包。
- **测试**：`tests/test_report_packager.py` 重写为 9 条（真文件存在、PDF/XLSX 大小、
  findings 与 P0 对应、加固包降级、README 免责、旧编造项不再出现）；e2e 的报告包用例改为校验真产物。

版本号 19.2 → 19.3 一并对齐（`scanner/version.py` 单一来源，命令行、报告页脚、API 文档、README、手册同步）。
规则未动、基准未重跑：仍是 119 条规则、20 样本召回 100%。

## v19.2 (2026-12-04) — 补齐规则集指纹的落地

v19.1 的更新日志已经写了「报告带上规则集指纹」，但这一项在当天收口时只落了文字、没落代码：
`scanner/ruleset.py` 不存在，报告里也没有 `ruleset` 块。v19.1 的交付包（tag `release-19.1-20261204`）
因此带着一条"文档有、产物没有"的描述。这里把它补上，并单独出 19.2 —— 不把新代码塞回同一个版本号，
避免 19.1 对应两棵不同的树。

- `scanner/ruleset.py`：与 `tools/rule_lock.py` 同 targets、同排序拼接算法的规则集 sha256。
- 呈现：HTML（应用基本信息卡）、Word（一、应用基本信息）、PDF（二、检测范围）、
  Excel（汇总页）、JSON 顶层 `ruleset` 块。CSV 不动 —— 它是逐条结果表，同一份规则集在每行重复一遍
  没有意义，需要规则集口径就看配套 JSON 或三种人读报告。
- 老缓存命中时补算（`main.py`），与包指纹同一处逻辑。
- 新增 `tests/test_ruleset_fingerprint.py` 3 条：逐位等于冻结锁的 combined、形状与规则数计数、
  四种格式都出现指纹。

规则未动、基准未重跑：仍是 119 条规则、20 样本召回 100%。

## v19.1 (2026-12-04) — 报告呈现：整改顺序、权限对照表、包指纹

这一版不动规则、不重跑基准（仍是 119 条规则、20 样本召回 100%），只改「结果怎么交给客户」。
版本号 19.0 → 19.1，`scanner/version.py` 单一来源，命令行、报告页脚、API 文档、README 同步。

### 新增
- **整改顺序 P0/P1/P2（三种报告都有）**：风险等级回答"多严重"，这一层回答"先动哪一条"。
  排序只用两件已经定下的事实——调用点是否落在应用自有代码里、规则本身给的风险等级，
  不新增任何判定、不改风险等级。P0 = 高风险且能指到具体调用（改掉那一处就消除）；
  P1 = 高风险但调用方还没落到自有代码，或中风险但有明确落点（限 BEH/NET/DATA/PERM 族，
  组件存在性没有"改这个调用"的说法）；P2 = 归不到自有代码、类指纹、纯清单声明。
  加固包（`static_complete is False`）里 P0 一律降 P1 并写明先脱壳复核。
  口径在 `scanner/priority.py`，HTML（汇总卡之后 + 每条徽标 + 排序改优先级优先）、
  Word（同名小节 + 表格 + 每条一行）、PDF（风险汇总后的表 + 每条编号下角标）三处共用。
  7 个国内包实测合计 P0 7 / P1 34 / P2 312，P0 恰好等于"高风险且有自有调用点"那 7 条。
- **报告带上「检测对象指纹」**：以前报告说「扫描了某某 App」，但没写扫的是哪个文件——客户手里
  有好几个版本、或者怀疑你没真跑过时，没法对。现在 APK/IPA 的 sha256、字节数进 HTML（应用基本信息卡）、
  Word（一、应用基本信息）、PDF（二、检测范围）三张表，JSON 顶层多一个 `artifact` 块。
  分块读、只用标准库；读不到就留空不报错。**老缓存命中时会补算指纹**，所以断言缓存也不会出没指纹的报告。
  新增 3 条用例（哈希与 hashlib 一致、文件不存在不炸、HTML/Word 里确实出现该 sha）。
- **权限申请点对照表补进 Word 与 PDF**：原来只有 HTML 报告有这张五列表（权限 / 风险 / 证据级别 /
  申请或引用的类 / 归属），Word 只有「都是哪些权限」的声明清单，PDF 连这个都没有——监管版和
  打印版反而少了最要紧的那列证据。现在三处共用 `scanner/permission_view.py` 同一套口径。
  PDF 里它占第四节，逐条结果顺延为第五节；申报权限但没有权限类命中的包仍是三节结构，不会空一节。
- **整改顺序现在六种格式都有**：JSON（每条 `priority` / `priority_reason` / `priority_action` +
  顶层 `priority_counts`）、CSV（多一列「整改优先级」，按优先级排序）、Excel（详细结果与整改清单
  都加「整改优先级」列，整改清单 P0 排最前）。机器读的格式不再和给人看的报告说法不一致。
- **HTML 报告里直接给权限申请点表**：报告原来只有一枚权限标签云，客户看完不知道哪条是自己代码要的。
  现在多一节「权限申请点对照表」——每条权限给证据级别（方法级精确 / 类内引用 / 混淆或 SDK 申请点 /
  仅清单声明 / 未分级）、申请或引用它的类、以及归属（本包命名空间 / R8 混淆短名 / 第三方 SDK /
  非本包命名空间）。判级与归属口径抽到 `scanner/permission_view.py`，命令行
  `tools/permission_map.py` 与 HTML 报告共用同一套，避免两处各写一份慢慢漂移。

## v19.0 (2026-12-02) — 版本口径收敛与主版本升版

### 新增
- **归属判定改为命名空间锚定**：不再只靠 `LIB_PREFIXES` 手写白名单判断"是不是应用自有代码"，
  改为从清单推导应用自身命名空间（包名 + 主 Activity + 四大组件），自身命名空间优先于任何库白名单。
  大厂根域取到三段（`com.google.android.apps.*`）避免误收 `com.google.android.material`；
  SDK 在清单注册的组件（极光 service、Bugly receiver）不会把 SDK 命名空间提升成自有；
  既不在自身命名空间、也不在台账里的调用方按"待确认"（`partial`）处理并写明来源；
  随包发布的库（如 `com.owncloud.android.lib`）算应用行为、报告注明"应用打包的库"。
  补齐国内常用 SDK 台账（腾讯 IMSDK/Bugly/开放平台、阿里/淘宝/支付宝、极光、个推、华为 HMS、
  小米/OPPO/vivo、高德/百度地图、GMS 等）。新增 6 条边界用例（`tests/test_call_sites.py`）。
- **调用点证据（高风险必带调用方）**：新增 scanner/call_sites.py，直接解析 DEX invoke-* 指令，建立"被调用 API → 调用方类"索引；api 规则改为按调用点定级，应用自有类在调才保留高/中风险，只有依赖库在调则降为线索并注明来源库；类引用（如 ContactsContract.CONTENT_URI）同样计入调用点，采集型 SDK（ACRA 等）与混淆类名降为中风险待确认
- **整改验证（`main.py diff`）**：对比整改前后两次扫描结果，输出新增问题、已修复、
  持续存在问题三类清单，并给出“改善 / 恶化 / 略有改善 / 略有恶化 / 无变化”判定。
  支持 `--format text|markdown|json` 与 `--output` 落盘，Markdown 可直接作为整改验证材料交付；
  `--fail-on-regress`（问题数或高风险高于基线即失败）与 `--fail-on-added`（出现新增问题即失败）
  可接入 CI。结果文件缺失 `summary` 时按明细现场推算，避免对比结果为全 0 的假一致。
  新增 8 条回归用例（`tests/test_cli_diff.py`）。

### 改进
- **版本单一来源**（`scanner/version.py`）：CLI 横幅、`--help`、JSON 报告 `tool_version`、
  Web 页面、GUI 标题/关于框、报告落款、SBOM/SPDX 产物全部由 `__version__` 统一输出，
  消除"官网、命令行、报告、界面版本号各写一份"的口径分裂。
- **对外产物对齐**：Web 模板、报告生成器、扫描子模块产物、打包脚本 PE 资源、部署配置、
  API 文档与用户手册的版本号收敛到同一来源；静态文档与配置同步标注 v19.0。
- **打包口径**：PyInstaller 打包为无控制台窗口（`console=False`），PE 文件版本资源
  映射到 `19.0.0.0`。
- **SDK 集成风险封顶中风险**：纯"包内存在该 SDK 类"的集成事实证明不了应用调用了其敏感接口，
  高风险位只留给有调用点或行为证据的条目。7 条广告/归因 SDK 规则（穿山甲、优量汇、百度广告、
  TalkingData、数字联盟、AppsFlyer、Adjust）由 high 降为 medium；引擎对 sdk 类型命中再兜底压成
  中风险，并补"清单事实、需在隐私政策披露并核对采集范围"备注。新增引擎兜底与规则完整性两条断言，
  禁止后续新增 SDK 规则再占高风险位。
- **权限声明风险封顶中风险**：Manifest 里声明某权限只说明清单写了它，证明不了运行时会申请、
  更证明不了采集了数据。高风险位只留给能落到代码的条目：引擎校验应用自有代码里是否存在
  `requestPermissions` 运行时申请调用点——有调用点按应用行为定级并备注调用类，纯清单声明的
  规则封顶中风险并注明"仅 Manifest 声明、未定位到自有申请调用"。7 条声明型权限规则（通讯录读写、
  短信收发、后台定位、录音、安装应用）由 high 降为 medium；运行时申请调用点只认应用自有类，
  SDK/依赖库里的申请不计为应用行为。新增引擎兜底与规则完整性断言，禁止后续 permission 声明规则
  再占高风险位。
- **权限申请点条级证据**：在进程级"是否存在运行时申请"之外，DEX 索引细化到具体权限条目：
  方法体内同时出现 `requestPermissions` 调用与权限名 const-string，记为方法体精确命中
  （`perm_requests`）；同类内有申请与权限名、但不在同一方法体（常量数组/字段传入）记为类级线索
  （`perm_class_requests`）。权限规则据此分档：精确命中留应用行为证据并指到自有类；类级命中记
  strong 线索；申请点落在混淆类名或第三方 SDK、归不到应用自有代码时，记 `partial` 待确认并
  说清所在调用方；存在进程级申请但未以该权限名直落，注明可能由常量数组/动态字符串传入；纯清单声明
  维持中风险。调用方归属复用 app/lib/sdk/unknown 分类，SDK 与依赖库申请不计为应用行为。
  新增对应判定回归用例（`tests/test_engine_noise.py`）。

### 授权
- **LICENSE 改为商业授权**：由 MIT 改为按份商业授权（内部使用、可交付报告，禁止转售/再分发/再许可）；
  此前按 MIT 发出的副本不受影响。对外材料中"开源/可直接复用"的表述同步收敛。

### 影响
- 本轮**未改规则库、未改引擎判定逻辑**；基准基线不变：规则 119、SDK 规则 50、
  18 个基准样本平均召回 100.0%、检出 396 项（高 48 / 中 86 / 低 262），
  权限误报 0/179、SDK 误报 0/695。回归 257 项全过。

## v18.3 (2026-11-30) — 真实 App 误报治理

### 背景
用 4 个真实 APK（Mullvad VPN、Termux、FitAI-Coach、F-Droid 客户端）实测，v18.0 的
高风险结论误报率约 85%：把 Sentry 的 `getDeviceId` 判成读 IMEI、把 Android XML
命名空间判成 HTTP 明文、把 Compose 的 `getChildren` 判成处理未成年人信息。

### 改进
- **证据分级**（`scanner/rule_engine.py`）：新增 `evidence` / `evidence_note` /
  `dropped_items` 字段。命中全部来自第三方库（27 个框架前缀）时按"不计为 App 自身行为"处理，
  通用单词类证据降为低风险。
- **结构性噪声过滤**：XML 命名空间、intent 通配、类描述符、资源键不再作为命中。
- **字符串规则只作线索**：`type: string` 的规则不参与高/中风险定级。
- **规则精度修正**：BEH-001 只认 `TelephonyManager` 上的 `getDeviceId/getImei/getMeid`；
  NET-003 去掉裸 `TrustManager`，只认 `checkServerTrusted` / `setHostnameVerifier`。

### 授权
- **LICENSE 改为商业授权**：由 MIT 改为按份商业授权（内部使用、可交付报告，禁止转售/再分发/再许可）；
  此前按 MIT 发出的副本不受影响。对外材料中"开源/可直接复用"的表述同步收敛。

### 影响
- Mullvad VPN：18 项（高 7）→ 14 项（高 **0**）
- FitAI-Coach：20 项（高 8）→ 17 项（高 **1**，为真实声明的录音权限）
- F-Droid 客户端（test_app.apk）：34 项（高 10 / 中 15 / 低 9）→ **23 项（高 1 / 中 6 / 低 16）**
  （首次落测为 25 项，随后规则去重把 BEH-015、COMP-012 并入 NET-001、PERM-014，再减 2 项）
- 规则总数 **119 条**（高 31 / 中 57 / 低 31）：SDK 50、api 26、string 24、permission 15、component 4。

### 二次降噪与规则去重（同日补充）
- **重复规则合并**：COMP-012（安装权限）并入 PERM-014；BEH-015（HTTP 明文）并入 NET-001，宽匹配兜底保留，避免漏报。
- **引擎逐条剔库**：混合命中时把第三方 SDK 内部条目逐条剔除，只保留业务自有代码证据；库前缀补 facebook/common、huawei/secure、unionpay、baidu/location、baidu/mshield。
- **字符串噪声收紧**：Kotlin 合成成员（`$delegate`/`$default$`）、纯 Base64 长串判弱证据；minor/children/teen/DPA/acquisition/dissolve/AI 框架名等加词边界；copy/download/delete 收紧到业务语义；去掉裸 `getPhoneNumber` Bean getter 误报。
- **双样本回归**：Jellyfin 开源包 15→14 项、安居客商业包 49→47 项；13 条国内/国际 SDK 召回无漏报，剪贴板读取、凭证存储、推荐 API 等真命中保留；46 项自测全过。

### 结果可复现性（同批修复）
- **DEX 解析不再静默丢数据**（`scanner/apk_scanner.py`）：原先把整个 DEX 的类/方法遍历包在一个
  `try/except` 里，中途任一元素解码失败就会把后面的类全部跳过且不报错，同一份 APK 多次扫描
  会得到 34 / 27 / 16 项不同结果。现改为异常收敛到单条，并输出
  `parse_diagnostics`（类/方法/字符串/失败计数）随 JSON 报告一起落盘。
- **规则库完整性校验**（`rules/rules_manifest.json` + `RuleEngine._load_rules`）：每个 YAML 的
  规则条数与清单不符时会自动重读一次并打印 `[警告] 规则文件条数异常`。此前规则文件被
  同步盘截断读取时，"121 条"会静默变成 107 / 119 条，对外数字随之失真。
- **扫描缓存绑定规则版本**（`scanner/scan_cache.py`）：缓存条目记录规则库指纹，规则一改即失效，
  避免改了规则还命中旧结果；命中缓存时同时回填统计，不再出现"共 0 项"。
- **版本号单一来源**（`scanner/version.py`）：CLI 横幅、`--help`、JSON 报告 `tool_version` 统一取
  `v18.3`（此前分别是 v5.0 / v5.0 / 4.0）。
- JSON 报告新增 `rule_count` 与 `parse_diagnostics`，报告自身即可自证"用了多少条规则、解析是否完整"。

### 大包扫描（同日新增）
- **大包模式**（`scanner/dex_fast.py`）：≥ 40 MB 的安装包自动走 `fast-large`，只索引 DEX 的
  `string_ids` / `type_ids` / `method_ids` 三张表，不构建 androguard 对象、不解析字节码与注解；
  `RuleEngine.match_filters()` 先把 api / string 规则合并成大正则做预筛（方法 668,280 → 5,166，
  字符串 593,217 → 7,749），再走正常匹配。
- **实测**：安居客 89.5 MB / 11 个 DEX / 91,744 个类 → **约 148 秒、峰值 RSS 约 240 MB、56 项检出
  （高 6 / 中 19 / 低 31）、14 条 SDK 命中**。同类包此前用 androguard 全量解析必内存溢出。
- **报告可自证**：JSON 新增 `scan_mode`（standard / fast-large）与 `fast_index`（三张表规模、
  预筛后保留数），并计入 `rule_count`。
- **小包不变**：test_app 12.9 MB 仍走标准模式，23 项、约 66 秒、`scan_mode=standard`。
- **能力边界**：大包模式覆盖 api / string / sdk / permission 四类规则，不做控制流与数据流分析，
  因此不出"某权限被实际调用"这类动态结论。

### 注意
风险等级分布改变，历史报告与基准期望值需按新口径重新生成；基准已重切为 **23 项**
（`benchmark/expected/*.json`，三样本连跑一致：test_app 23 / fitai 15 / mullvad 13，
召回 100%、零误报）。相对上一版 25 项少 2 项，是规则去重把 BEH-015、COMP-012 合并进
PERM-014、NET-001 所致，不是引擎退化。
扫描前请把 APK 复制到本地磁盘——直接扫网盘同步目录会阻塞在 I/O。
对外数字以后统一用 `python tools/sync_numbers.py --write` 从规则库与代码实测重新对齐，
不要手改文档里的条数与行数。

### 规范命名空间 URI 排除（2026-12-02 补充）
- **NET-001 降噪试点**：引擎结构噪声表（`STRUCT_NOISE`）追加 XML/SAX/EXIF/XMP/C2PA/IPTC 等
  规范命名空间与库文档 URI 域排除（`apache.org/xml`、`xml.org/sax`、`dashif.org`、`iptc.org`、
  `cipa.jp`、`c2pa.org`、`xmlpull.org`、`javax.xml.`）；附带修复 `purl.org` 锚点缺陷
  （去 `^` 锚点、改子串域匹配，兼容前导引号包裹的字符串）。
- **守卫测试**：新增 `tests/test_engine_noise.py`，锁定规范 URI 剔除、业务明文 URL 保留、
  混合场景不误压三类边界。
- **复评**：17 样本全量重扫，平均召回 **100.0%**、漏检 **0**、权限误报 **0/169**、
  SDK 误报 **0/647**，与基线一致；四个商业包业务 URL / 内网地址 / 占位模板全部保留，未被误压。
  检出条目 **381 → 379**，减少的 2 条均为规范 URI 噪声（keepassdx 1、markor 1）。
- **真值标注纠错**：keepassdx 的 NET-001 命中仅为 `javax.xml.XMLConstants` 规范 URI，依据不足，
  已从 `must_find` 移入 `optional`。

---

## v5.0 (2026-08-23)

### 新增功能
- **命令行全面增强**：支持目录批量扫描（--dir）、递归扫描（--recursive）、静默模式（--quiet）、CI/CD退出码（--fail-on-high/--fail-on-any）、全格式导出（--format all）
- **检测规则扩充到107条**（v18 实为 121 条：SDK 规则库另有 38 条扩展规则）：新增15条隐私政策与数据合规规则（数据出境、AI算法、个性化推荐、用户画像、敏感个人信息、未成年人、删除权、查询复制权、Cookie、第三方共享、委托处理、企业变更、PIA评估）
- **打包脚本优化**：支持GUI/CLI双版本打包、版本信息嵌入、单文件模式、自动复制规则和文档
- **子命令架构**：scan/info/rules/dashboard 四个子命令，参数更清晰

### 改进
- 命令行参数全面重构，支持 argparse 子命令
- 扫描结果自动保存到历史数据库
- 错误处理更完善，单个文件失败不影响批量扫描

---

## v4.0 (2026-08-23)

### 新增功能
- **隐私政策智能分析**：自动提取隐私政策URL、抓取网页内容、10项必备条款检测、7种高风险表述识别、百分制合规评分+A-F等级
- **多格式导出**：新增JSON/CSV/Excel三种导出格式，Excel含3个Sheet（汇总/详细/整改清单）
- **GUI规则编辑器**：可视化增删改规则，无需手写YAML，自动保存到custom_rules.yaml
- **APK重打包/篡改检测**：9种重打包工具残留识别、签名一致性检测、Manifest篡改检测、DEX完整性检测、0-100风险评分+四级判定
- **扫描任务队列**：任务状态管理、暂停/继续、进度持久化到JSON、任务统计
- **数据仪表盘**：深色主题HTML、综合合规评分、6项核心指标卡片、风险趋势柱状图、高风险应用TOP10排行

### 改进
- GUI主窗口全面升级：新增规则编辑器/数据导出/仪表盘按钮，菜单栏增强，安全检测标签页显示隐私政策和重打包检测结果
- 扫描完成后自动运行隐私政策分析和重打包检测
- 依赖新增 openpyxl（Excel导出）

---

## v3.0 (2026-08-23)

### 新增功能
- **iOS IPA扫描支持**：Info.plist解析、31种权限检测、30个SDK指纹、ATS检测、URL Scheme检测
- **HTML交互式报告**：图表可视化、风险筛选、搜索、展开折叠、深色主题
- **批量对比报告**：多App横向对比矩阵、风险排名、差异分析
- **签名与加固检测**：9家加固厂商识别、混淆程度评估、硬编码密钥检测、签名验证
- **扫描历史管理**：SQLite存储、历史表格、版本对比、统计分析
- **SDK指纹扩充**：从12个扩充到36个，规则总数达到92条

### 改进
- GUI全面升级：6标签页布局、菜单栏、双平台支持
- 命令行增强：--file替代--apk、--format选项
- 报告封面页：应用信息、扫描时间、风险概览

---

## v2.0 (2026-08-23)

### 新增功能
- **PySide6 GUI界面**：文件管理、扫描进度、树形结果、详情面板、日志
- **批量扫描**：支持同时扫描多个APK
- **规则配置面板**：启用/禁用规则、按风险筛选、搜索
- **报告封面页**：应用信息、扫描时间、风险概览
- **PyInstaller打包脚本**：一键打包EXE
- **产品文档**：使用手册、产品介绍、更新日志

### 改进
- 规则扩充到68条：新增组件配置12条、网络与数据14条
- 扫描性能优化

---

## v1.0 (2026-08-23)

### 初始版本
- **APK静态扫描引擎**：androguard解析DEX、提取权限/类/方法/字符串
- **规则引擎**：YAML规则加载、多类型匹配（权限/类/方法/字符串/组件）
- **Word报告生成器**：应用信息、检测结果、整改建议
- **42条检测规则**：权限15条、SDK12条、行为15条
- **命令行接口**：--apk参数、--output参数


---

## v15.0 (2026-08-24) - 安全深度期

### 新增六大安全深度能力

1. RASP运行时保护 - 10条规则/24钩子点/7种响应/行为基线/Android iOS SDK生成
2. 深度代码审计 - 污点传播/调用图/18类漏洞/多语言
3. 漏洞扫描引擎 - 12组件30+CVE/SBOM(CycloneDX SPDX)/NVD OSV查询
4. API安全测试 - OWASP API Top10/7类测试/端点发现/OpenAPI扫描
5. 硬编码敏感信息检测 - 30+模式/熵值分析/上下文感知/30+文件类型
6. SOC SIEM集成 - CEF Syslog JSON/威胁狩猎/事件响应/等保 ISO27001

### 补齐和集成

7. 统一安全扫描聚合器 scanner/security_aggregator.py
8. Web安全API蓝图 scanner/web_security_api.py (30+ REST API)
9. 安全审计命令行工具 tools/security_audit.py
10. 移动端补齐 NativeScanScreen.js + App.js集成

### 改进
- Python模块总数: 54个
- v11-v15企业级模块: 25/25全部验证通过
- 报告格式: 6种报告 + 3种安全日志 + 2种SBOM

---
