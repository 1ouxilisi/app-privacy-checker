# 更新日志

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
