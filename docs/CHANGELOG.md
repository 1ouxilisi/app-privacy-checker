# 更新日志

## 未发布 (2026-12-15) — 在别人的机器上 clone 下来就红一片的四处自相矛盾

把仓库当名片发出去，第一件坏事不是没人看，是有人 clone 下来跑测试，看到 4 个红。
全部由「在 Linux 上从头 clone 一份」暴露：

**改法：**

- `tools/rule_lock.py` / `scanner/ruleset.py`：冻结锁的每个文件 sha256 算的是原始字节。
  锁是 Windows 上冻的（CRLF），Linux clone 出来是 LF，于是 `rules/*.yaml` 九个文件
  全报「已修改」，报告里印的规则集指纹也和 `combined` 对不上。改为摘要前把换行统一成
  CRLF（即冻结时的形态），Windows 上数值一字不变，其他平台得到同一个指纹。
- `tools/rule_lock.py`：把「只读属性丢失」从漂移判定里拿掉，只作提示。git 不保存 0444，
  任何全新 clone 都是可写，早先这一条让 `status` 在非 Windows 机器上永远退出码 1。
- `scanner/task_queue.py`：任务 id 用 `int(time.time()*1000)`，同一毫秒内连续入队会撞号，
  `remove_task` 按 id 过滤把两条一起删掉——默认并发 3、批量提交必现。改为加锁的单调递增 id，
  并从持久化状态里继承已用过的最大值。
- `app_web_v17.py`：首页统计里 `formats` 写死 6，其余数字都读 `docs/numbers.json`，
  导致界面自称「6 种报告格式」而 README、手册、徽章全是 7。改为读口径文件。

**验证：** 全量 973 项测试通过（修复前 969 通过 / 4 失败），`tools/check_numbers.py` 通过；
仓库截图同步换成 v19.32 真实界面。

**同批修正（对外可信度）：**

- `.github/workflows/ci.yml`：名为「测试与代码检查」的 job 实际只做 `py_compile`、模块导入和规则计数，
  一次 pytest 都没跑——README 写着 973 项通过，CI 却证明不了。改为安装 `requirements-dev.txt` 后
  跑 `python -m pytest -q` 与 `python tools/check_numbers.py`；README 顶部加 CI 徽章。
- `requirements-dev.txt`：补 `pymupdf`。测试要读回生成的 PDF 才能断言章节顺序与数字，此前没声明，
  在没装过它的机器上 CI 直接 4 项 ImportError。
- `scanner/task_queue.py` 与 `tools/rule_lock.py`、`scanner/ruleset.py` 的换行归一与 id 去重，
  见上一节。

## v19.32 (2026-12-06) — App Store 的 IPA 是加密的：字符串池不可信，结论必须降级

iOS 侧最大的假阴性躺在最显眼的地方：App Store 下发的 IPA，可执行文件带 FairPlay
加密（`LC_ENCRYPTION_INFO(_64)`，`cryptid=1`），`__TEXT` 段在磁盘上是密文。
`ipa_scanner._extract_strings` 照抽不误，抽出来的是随机字节；「没抽到隐私政策链接」
于是被写成「包里没有隐私政策」。此前在 IPA 链路上 grep `crypt` / `ENCRYPT` / `MH_MAGIC` /
`LC_`，命中数全是 0——这个 load command 从来没人读过。

**改法：**

- `scanner/macho.py`（新增）：只读 Mach-O 头与 load commands（前 1 MB），
  解析 32/64 位、大小端、thin 与 fat（逐 slice seek 读 256 KB），认
  `LC_ENCRYPTION_INFO`(0x21) 与 `LC_ENCRYPTION_INFO_64`(0x2C) 的 `cryptid`；
  `ncmds` 上限 4096，畸形 `cmdsize` 直接停，非 Mach-O / 截断头返回 None，绝不抛异常。
- `scanner/ipa_scanner.py`：`__init__` 增 `binary_encryption`；`_parse` 拿到
  `binary_path` 后先探测再抽字符串；`get_full_report_data()` 输出 `binary_encryption`
  （`encrypted` / `cryptid` / `cryptsize` / `fat` / `slices`）。
- `scanner/report_sections.py`：`rule_scope` 的 iOS 说明在加密时追加「FairPlay 加密、
  字符串池是随机字节、本次结论只覆盖 Info.plist 权限声明 / ATS / URL Scheme，
  要按字符串类规则判需提供已解密 IPA」；`rule_scope_short` 与 `ruleset_line` 同步在
  指纹格写「包体加密」；`privacy_policy_view` 的 iOS 空结论在加密时改成
  「读不到明文**不能**说明包里没有政策」。
- 渲染四层补齐：`html_report.py` 新增「检测范围」块（未加密 iOS 也显示平台口径，
  加密时红边），`report_gen.py`（Word）在基本信息表后加同源说明，并按 `bundle_id` /
  `version` / `min_ios` 回退——此前 Word 首页对 iOS 一直印「包名：未知 / 版本：未知」，
  与 v19.30 修过的 PDF 是同一个坑，这次一并修掉。
- `tools/ipa_fixture.py`：`make_ipa(..., encrypted=True)` 造带 `LC_ENCRYPTION_INFO_64`
  （cmd 0x2C / cmdsize 24 / cryptid=1）的 64 位头，端到端与自检共用。
- `tools/verify_package.py` 新增第 23 项 **iOS 加密包降级**：thin/fat 识别、
  非 Mach-O / 截断安全返回、加密时四处文案收回、四格式都出现 FairPlay、Android 不出现。
- 测试 964→973：`tests/test_ipa_encryption_1932.py` 9 项（thin 加密 / 未加密 /
  非 Mach-O / 截断 / 畸形 cmdsize / fat 任一片 / IPA 端到端 / 空政策口径 / 四格式）。

**验证方式与边界：** 本机没有任何真实 App Store IPA（项目内 `*.ipa` 为空），
本轮全部用程序化夹具验证——加密夹具里字符串仍是明文，所以能同时断言
「字符串抽到了」与「结论被降级」两件事；真实加密包的字符串区是随机字节，
报告不会因此改成「没有」，而是改成「读不到，需解密复扫」。

口径：119 条规则（24 条对 iOS 有输入）/ 62 个扫描模块 / 176 个 Python 文件 /
42,912 行 / **973 条测试**。

## v19.31 (2026-12-06) — 组件表一路「未取到版本」、CVE 一律「需确认」：把版本证据真取出来，判成三态

报告第七章有两个位置长期是空转的：组件表的「版本」列永远写「未取到版本」，
CVE 表的结论永远是「需人工确认」。可包里其实自带证据——test_app 的 DEX 字符串里
明明白白写着 `BouncyCastle Post-Quantum Security Provider v1.71`，库里也有
`<1.78` 这样的影响区间。缺的不是数据，是把两者接起来的那一步。

**改法：**

- `scanner/component_versions.py`（新增）：版本只从 DEX 字符串的四种自述格式取——
  `okhttp/4.10.0`（artifact/version）、`Name v1.71`（name-and-version）、
  `artifact-1.70.jar`、`RxJava 2.2.21`（紧邻写法）。同一组件多版本取出现次数最多者，
  并列取高版本；取不到就返回空，绝不从版本名、资源串里的数字猜。
- 同模块：`parse_version` / `compare_versions` / `_parse_expr` 支持库里的三种区间写法
  （`<X` 72 条、`2.0-beta9-2.15.0` 这类 beta 闭区间、`5.3.0-5.3.17,5.2.0-5.2.20`
  逗号多区间），`verdict_for` 产出 affected / not_affected / need_version_check 三态。
- 同模块：`major_lines` 识别「同一组件下 CVE 分属多个大版本线」的族级条目
  （Apache Commons 的 Text 1.x 与 Compress 3.x、OkHttp 的 3.x 与 4.x）。
  这类条目即使取到版本也只标「需版本确认」——版本号无法唯一归属到子库，
  硬判出来的「受影响」会被客户用一行 Maven 依赖当场推翻。
- `scanner/security_section.py`：组件填 `version` / `version_source` / `version_candidates`，
  CVE 填 `version` / `verdict` / `verdict_note`，返回新增 `confirmed_affected` /
  `confirmed_not_affected`，`need_version_check` 改为真实计数；notes/limits 写明
  「取到版本按区间判定」「跨版本线不硬判」「版本只认自述格式」。
- `scanner/report_sections.py`：新增 `component_version_text` / `cve_verdict_text` /
  `cve_stat_text`，四格式共用同一句，避免「docx 写 1.71、PDF 写未取到」。
- 渲染四处全部加列：`export_manager.py`（Excel 组件表加「版本（证据）」、CVE 表加「判定」，
  Markdown 同步）、`html_report.py`、`pdf_report.py`（组件表 5 列、CVE 表 6 列，8pt）、
  `report_gen.py`（Word）。Excel 的 A2 口径行改成三态统计。
- `tools/verify_package.py` 新增第 22 项**组件版本判定闭环**：`verdict_for` 必须带
  `major_set`；真实库下 BouncyCastle v1.71 必须判出至少 1 条受影响 + 1 条不受影响；
  族级组件不许硬判；无版本组件不许出现「受影响」；四个渲染文件都必须接共用文案；
  Markdown 真渲染出来必须看得见「版本（证据）」与「判定」。
- 测试 938→964：`tests/test_component_versions_1931.py` 26 项（四种自述格式 /
  英文文案误报回归 / 众数选择 / 三种区间写法 / 跨版本线降级 / 三态统计 /
  四格式表头与判定文本 / 共用函数）。

**实测（test_app.apk，29 秒 / 140,319 串）：**

- 组件 6 个，只有 Bouncy Castle 取到版本 `1.71`，证据即原始串
  `BouncyCastle Post-Quantum Security Provider v1.71`；其余 5 个如实写「未取到版本」。
- CVE 13 条：**受影响 2 条**（CVE-2024-29857 `<1.78`、CVE-2023-33201 `<1.74`）、
  **不受影响 2 条**（CVE-2018-1000180 `<1.60`、CVE-2020-28052 `<1.67`）、
  需版本确认 9 条。三种结论都不进高/中/低风险统计与 P0/P1/P2 排序。
- jellyfin（8.5 MB）：组件 2 个均未取到版本，2 条 CVE 全标「需版本确认」——
  取不到就说取不到，没有为了好看硬凑一条结论。

**中间踩过的误报：** `name-and-version` 最初允许 token 与版本号之间出现 40 个任意
非数字字符，RxJava 被英文异常文案里的 `2.0` 命中（证据串是一句英文）。收紧成
「必须带 v/version 前缀 + 中间只允许字母/空格/连字符」并单独加紧邻写法后，
RxJava 回到「未取到版本」，该串进入回归测试。

口径：119 条规则（24 条对 iOS 有输入）/ 61 个扫描模块 / 174 个 Python 文件 /
42,373 行 / **964 条测试**。版本判定只用包内字符串自述 + 本地漏洞库快照，
不是实时 NVD，也没有调用关系分析——这条边界写进了报告 limits。

## v19.30 (2026-12-06) — 同一个问题三套写法：合并 PDF、统一 Android 隐私三路、Excel 整份失败

上一轮收尾时留了三件事，这轮一起清。它们的共同点是「报告里说得有、实现里只做了一半」：

| 遗留 | 事实 | 代价 |
|---|---|---|
| PDF 两套实现 | `ExportManager.to_pdf` 519 行独立 reportlab + `pdf_report.PDFReportGenerator` 400+ 行 | 一次口径修订改两处，漏一处就是两种报告 |
| Android 隐私只看文件名 | iOS 查文件 / 链接 / 措辞三路，Android 只翻 zip 条目名 | 同一个包，两个平台给出不同结论 |
| Excel 遇控制字符整份失败 | jellyfin 实测：证据里夹 `\x00`，openpyxl 抛 IllegalCharacterError | 七种格式少一件，其余六种正常，最难发现 |

**改法：**

- `scanner/privacy_channels.py`：新增三路判据（URL / 措辞 / 文件名），Android 与 iOS
  共用一份；URL 里裸 `user` 仍不算（`/user/profile` 是接口），英文措辞要求
  `privacy\s+policy` 带空白（`getSafeBrowsingPrivacyPolicyUrl` 这类方法名不算提及，
  jellyfin 实测命中过）。`ipa_scanner` 与 `apk_scanner` 都改成调用它，Android 的
  `get_full_report_data()` 新增 `privacy_policy_urls` / `privacy_policy_mentions`，
  `privacy_policy_files` 改用同一套文件名规则。
- `scanner/export_manager.py`：`to_pdf` 从 519 行的独立实现改成委托
  `PDFReportGenerator`——PDF 只有一套渲染。合并时立刻暴露两个从没被走到的 bug：
  P0 分支里 `tbl = Table(...)` 遮蔽了同名函数，随后 OWASP 章节调用 `tbl(...)` 直接
  TypeError（有 P0 就崩）；权限申请点对照表标题少了「（N）」。两处都修了。
- `scanner/pdf_report.py`：TTF 全找不到时不再退回 Helvetica（中文会被吞成空白），
  改注册 reportlab 自带的 `STSong-Light` CID 字体，任何平台都能出中文。
- `scanner/pdf_report.py`：合并后 CLI PDF 走它渲染，两条隐藏的「首页不可信」当场暴露：
  ① 信息表只认扁平 `app_name/package_name/version_name`，而真实 `scan_data` 是
  `basic_info` 嵌套，首页三行全印「未知」；② 信息表没有「规则条数（带 iOS 平台前提）」
  「规则集指纹」「扫描模式」三行，iOS 的规则适用性说明也没有落点。现按
  `basic_info` / `app_info` 两种结构取值，三行接 `report_sections.rule_count_text` /
  `ruleset_line` 同源输出，iOS 追加规则适用性段。
- `scanner/pdf_report.py`：风险表后补**检测范围（可复核）**表——DEX 文件数、解析类数、
  方法表条数、字符串表条数、解析异常数，取自 `parse_diagnostics`。README 第 13 行
  「PDF 第二页检测范围表」的承诺从更早版本起就落空了（旧 CLI PDF 也搜不到「检测范围」），
  这次真的出现在第二页，且「解析异常 0」是自证而不是形容词。
- `scanner/export_manager.py`：`to_excel` 入库前递归清掉 Excel 不接受的控制字符
  （`\x00-\x08` 等），大字段（字符串表、调用点索引）跳过不遍历；证据原文保留，
  只去控制符。
- `tools/verify_package.py` 新增第 21 项**单一实现与交付完整性**：`to_pdf` 源码里
  不得再出现独立渲染、有 P0 的包必须能出 PDF、Excel 遇控制字符不许失败、
  Android 三路必须接上且与 iOS 同源。
- 测试 932→938：`tests/test_single_impl_1930.py` 6 项（单实现源码断言 /
  有 P0 不崩 / 两入口章节顺序一致 / Android 三路接线 / 两端文件名判据同源 /
  Excel 抗控制字符）。

**实测：**

- jellyfin-libre-release.apk（8.5 MB，39,191 串）：修复前 xlsx 失败；修复后
  **七种格式 7/7 产出**，PDF 260 KB（带封面与报告编号，旧样张 37–62 KB 是另一套渲染）。
- test_app.apk（12.3 MB，140,319 串）：7/7 产出，耗时 27.6 秒。
- 两个真实包的三路都是空：test_app 的 140,319 条字符串里只有一条孤立 `privacy`
  （无 http、无中文政策词），jellyfin 的 zip 里没有任何政策类文件名。空结论按
  Android 文案写「包内文件名、DEX 字符串里的链接与协议措辞都没有命中……不等于没有政策」，
  不冒充「未检测到文件」。

口径：119 条规则（24 条对 iOS 有输入）/ 60 个扫描模块 / 172 个 Python 文件 /
41,583 行 / **938 条测试** / 20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。
全量 **938 passed**（0 skipped）。

## v19.29 (2026-12-06) — iOS 报告永远写「未检测到隐私政策文件」，可包里明明有

前面几轮 iOS 分支一直只有 `tests/test_ipa_scanner_match.py`，它用
`object.__new__(IPAScanner)` 直接注入内存状态，把 `_parse()`（unzip、读 binary
Info.plist、找 `Payload/*.app`、按 `CFBundleExecutable` 定位 Mach-O、抽字符串、
枚举 `Frameworks/` 与 `PlugIns/`）整条真实路径绕过去了。这一轮先造一个程序化 IPA
把这条路真跑通，再顺着它查出三个缺口：

| 缺口 | 现象 | 后果 |
|---|---|---|
| `privacy_policy_urls` 只产不消 | 全仓 grep 只命中生产者 `ipa_scanner.py`，七种格式的第七章都只读 `privacy_policy_files` | iOS 报告永远写「未检测到明显的隐私政策文件」，哪怕包里有个 `https://…/privacy` |
| URL 正则含裸 `user` | `http://api.demo.com/user/profile` 被判为隐私政策链接 | 误报，把接口地址当政策地址 |
| 字符串只取 ASCII | `请阅读并同意《隐私政策》` 整句因含非 ASCII 被逐字节切断丢弃 | 「包里有政策措辞」永远查不到，假阴性 |

**改法：**

- `scanner/ipa_scanner.py`：URL 匹配收窄为 `privacy` / `agreement` / `terms` /
  `user[_-](agreement|privacy|terms)`；新增 `check_privacy_mentions()`（政策措辞文本，
  每条截断 80 字、最多 10 条）与 `_scan_privacy_files()`（`os.walk` 按文件名关键词，
  最多 20 个，相对路径）；`_extract_strings()` 改两路——第一路 ASCII 逐字节产出与旧逻辑
  完全一致，第二路新增 `_utf8_strings()` 按控制符切段做 UTF-8 解码，只收含非 ASCII、
  长度 4–300 的串作为加法追加（所以是「多查到」而不是「改变旧结果」）。
- `scanner/report_sections.py`：新增 `privacy_policy_view(scan_data)`，统一给出
  `platform / files / urls / mentions / empty / empty_note`；iOS 的空结果说明写
  「运行时从网络加载……App Store 隐私标签」，Android 保留原文案。
- 五处渲染（Markdown、CLI PDF、HTML、GUI PDF、Word）的第七章统一改成三栏：
  包内文件（N 个）/ 字符串中的隐私政策·协议链接 / 出现政策·协议措辞的文本，
  并固定一句「这三栏只证明包里有没有提过政策，不评价政策内容是否合规」。
  Android 输出不变（有反向断言）。
- `tools/verify_package.py` 新增第 20 项**iOS 隐私政策三路**：拿构造 IPA 跑
  `IPAScanner` + `privacy_policy_view`，断言文件/链接/措辞三路都非空、
  `/user/profile` 不误报、中文措辞命中、五处渲染都含三栏标题。
- 测试 926→932：`tests/test_ipa_end_to_end.py` 6 项（真包解析字段 / 隐私政策三路 /
  ASCII 行为不变 / 空结果边界说明按平台 / 七格式三栏同源 / 真空包给空结论）。

实测（程序化 IPA 1613 字节）：`strings` 14 条（12 ASCII + 2 中文）；`privacy_policy_files`
`['PrivacyInfo.xcprivacy']`；`privacy_policy_urls` `['https://example.com/privacy']`；
`privacy_policy_mentions` `['请阅读并同意《隐私政策》后继续', '已阅读用户协议']`；
`detected_sdks` 微信/友盟/极光；`RuleEngine` 3 条（NET-001、PRIV-001、PRIV-004）。

口径：119 条规则（24 条对 iOS 有输入）/ 59 个扫描模块 / 169 个 Python 文件 /
41,614 行 / **932 条测试** / 20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。
全量 **932 passed**（0 skipped）。

## v19.28 (2026-12-06) — iOS 报告印「规则 119 条」，但只有 24 条有输入

v19.27 收尾后拿构造的 iOS 数据走一遍 `ExportManager.to_markdown`，看到：

| 报告位置 | 原文 | 实际 |
|---|---|---|
| 应用基本信息表 | `规则条数 119` | rules/ 的 119 条里，iOS 包只有 string 类有输入 |
| 规则集指纹行 | `119 条规则 / 7 个规则文件` | 同上，四格式与打包 README 都这么印 |
| 免责声明 | 「仅限……Android 应用」 | iOS 报告也印这一句 |

根子在规则集只有总数、没有类型分布：`ruleset_info()` 只报 `rules: 119`，
渲染器拿到 119 就写 119。**119 条的真实构成是 api 26 / string 24 / component 4 /
permission 15 / sdk 50**——api 读 DEX 方法与调用点、component 读 Manifest 组件、
permission 读 `android.permission.*`、sdk 读 DEX 类名，iOS 包这四类输入全空；
只有 string 类读 `all_strings`，iOS 的 Mach-O 字符串池正好是它的输入。

**改法：**

- `scanner/ruleset.py`：`ruleset_info()` 增 `types` 字段，扫 rules/*.yaml 时按 `type` 计数
  （与指纹同一次遍历、同一个缓存）；`describe()` 一行不变。
- `scanner/report_sections.py`：新增
  `rule_scope()`（platform / total / applicable / note）、
  `rule_count_text()`（iOS → `119（iOS 仅 24 条字符串规则可用）`）、
  `rule_scope_short()`、`rule_scope_note()`、`ruleset_line()`；
  `disclaimer_text()` 加 `scan_data` 参数，授权范围随平台写 iOS / Android 应用。
- 渲染点全部改走这几个函数：Markdown 基本信息表 + 表后 `> 规则适用性：…`；
  PDF 首屏表头、扫描范围表 + 表后 small 段；HTML 规则集指纹行；
  Word 规则集指纹行；打包 README 的「规则集：」行；JSON 顶层增 `rule_scope`。
  Android 的输出一个字不变（有反向断言守着）。
- `tools/verify_package.py` 新增第 19 项**规则适用性**：核对 `types` 合计等于规则总数、
  iOS 的 md/JSON/README 三处同口径、Android 报告没有被加 iOS 提示（带 `--expect-version` 运行时 19 项，
  不带时 18 项——后者少「与期望版本一致」那一条）。
- 测试 921→926：`tests/test_rule_scope.py` 5 项（分布同源 / Android 不变 / iOS 只算字符串类 /
  六处同口径 / Android 输出干净）。

口径：119 条规则（24 条对 iOS 有输入）/ 59 个扫描模块 / 168 个 Python 文件 / 41,271 行 /
**926 条测试** / 20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。
全量 **926 passed**（0 skipped）。

## v19.27 (2026-12-06) — 管理版一页纸的时间还是导出时刻，同一 zip 里三个结论

v19.26 把「整改顺序」的路都收干净了，接着查场景化三包（监管/开发/管理）——发现
`report_packager._one_pager` 的「检测时间」仍是 `datetime.now()`：

| 同一个 zip 里 | 写的时间 |
|---|---|
| `README.txt` / `02_原始数据.json` | `scanned_at`（扫描完成时刻，v19.25 已修） |
| `一页纸.pdf` | 导出那一刻 |

向上汇报的一页纸，恰好是最容易被单独转发的那张；时间对不上扫描记录，整张纸失据。

**改法：**

- `scanner/report_packager.py`：`_one_pager` 的检测时间改取 `report_sections.scan_time(scan_data, "%Y-%m-%d %H:%M")`；
  P0 条数与表格本就取 `priority.counts(rows)`（rows 自 v19.26 起由 `priority_rows` 产出），这一轮把时间这一处补齐。
- `tools/verify_package.py` 新增第 18 项**管理版一页纸**：用固定历史时间戳（2020-01-02 03:04）构建管理版，
  断言一页纸印的检测时间等于 `scanned_at`、P0 条数与同包 `README.txt` 和开发版 `findings.json` 一致；
  代码回退到 `now()` 立刻失败。
- 测试 919→921：`tests/test_one_pager.py` 2 项（普通包 / 加固包），断言一页纸的时间与 P 数、以及
  README、findings.json 三处同源；加固包里一页纸 P0 必须为 0。

口径：119 条规则 / 59 个扫描模块 / 167 个 Python 文件 / 40,952 行 / **921 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **921 passed**（0 skipped）。

## v19.26 (2026-12-06) — 「先改哪条」Markdown 里没有；加固包里 CSV 不跟着降级

v19.25 之后把七种产物并排看「整改顺序」，两处说的不是同一件事：

| 现象 | 实际 | 后果 |
|---|---|---|
| Markdown 没有整改顺序块 | 第七章只有 `整改建议汇总（N）`，条目只有 `[风险] 名称：建议` | 只看 md 的读者不知道 P0 是哪几条；README 当时写「HTML/Word/PDF 三种报告都有」，等于承认 md 缺 |
| 加固包的 CSV 仍写 P0 | `to_csv(results, output_path)` 签名里没有 `scan_data`，拿不到 `packer.static_complete` | 同一个加固包，JSON 里 P0 已降 P1（静态分析不完整、确认不了调用点），CSV 还写 P0——两份并排看会以为已经改过一次 |

根子在判据散着写：`priority.assign(..., packer_limited=...)` 在 7 处各写一遍，各有各的取法，
`to_csv` 那一处干脆取不到。

**改法：**

- `scanner/report_sections.py` 新增 `packer_limited(scan_data)`（唯一判据：`packer.static_complete is False`）、
  `priority_rows(results, scan_data=None)`（内部只调一次 `priority.assign`）、`priority_stat(...)`；
  `remediation_rows(results, scan_data=None)` 每行加 `priority` / `priority_reason` / `priority_action`，按 P0→P2 再按风险排序。
- `scanner/export_manager.py`：`to_csv(results, output_path, scan_data=None)` 加第三参并改用 `priority_rows`；
  JSON / Excel / CLI PDF 三处 `priority.assign` 统一走 `priority_rows`；`auto_export` 传 `scan_data`。
  Markdown 第七章前新增「### 整改顺序（P0 x / P1 y / P2 z）」：口径引用块 + P0 表（编号 / 检测项 / 证据落点，
  取 `where` 字段）+ 无 P0 时写「本包没有 P0（多为加固包），先看 P1（共 N 条）」；第七章条目加 `[P0]/[P1]/[P2]` 徽标。
- `scanner/report_gen.py` / `scanner/html_report.py` / `scanner/pdf_report.py` 同样改走 `priority_rows`——
  五处渲染器不再各自判断 `static_complete`，判据只剩一处。
- 调用方补齐 `scan_data`：`main.py`、`scanner/report_packager.py`、`gui/main_window.py`。
- `tools/verify_package.py` 新增第 17 项**整改优先级七格式一致**：Word / HTML / Markdown / PDF / JSON / CSV / Excel
  七份真实产物各抽 P0/P1/P2，与 `priority_stat` 逐项比对；CSV 数「整改优先级」列、Excel 数「整改清单」页 B 列。
- README 与用户手册 3.2.1 改口径为「四种文档型都有整改顺序，七种输出的 P 级计数取同一份判据」。
- 测试 919（+4）：`tests/test_priority_parity.py`——判据单一来源、普通包/加固包七格式计数一致、
  「不传 scan_data 的旧路径会误报 P0」的反向断言（防止有人再把参数删掉）。

口径：119 条规则 / 59 个扫描模块 / 166 个 Python 文件 / 40,820 行 / **919 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **919 passed**（0 skipped）。

## v19.25 (2026-12-06) — 报告自证的两个数字取的是"别处的值"：时间取导出时刻、规则条数取全库

v19.24 把四格式的章节对齐了，接着核「报告里的数字能不能复核」，发现两处指向的不是本次扫描：

| 报告里印的 | 实际取的 | 后果 |
|---|---|---|
| 检测时间 | `datetime.now()`（导出那一刻） | 11:30 扫、14:00 导出，报告写 14:00，与日志、样本时间戳对不上 |
| 规则条数 / 规则集指纹 | `rules/rules_manifest.json`（全库 119 条）与默认目录的锁值 | `--rules 自定义目录` 扫描时，报告自证成"默认规则集的结果"，指纹与结论对不上 |

另外 v19.24 只修了 HTML 的"空数据也出卡"，Markdown 的组件章仍是 `if sec:`——第三方直接调
`ExportManager.to_markdown`（没跑 main 的 security 段）就少一章，四格式章节数随数据有无变化。

**改法：**

- `scanner/ruleset.py`：`ruleset_info(rules_dir=None)` 支持按本次目录算指纹（自定义目录的文件按
  `custom_rules/文件名` 参与哈希，同内容跨机可比；缓存按目录分开），返回值加 `source` / `locked`；
  `describe()` 对自定义规则集注明「非冻结锁，结论不可与 rule_lock 对齐」。
- `main.py`：扫描完成后统一覆盖 `scan_data["ruleset"] = ruleset_info(rules_dir)` 并写 `scan_data["scanned_at"]`。
- `scanner/report_sections.py` 新增 `scan_time(scan_data, fmt)`；Word / HTML / Markdown / CLI PDF 的「检测时间」都取它。
  `export_manager._rule_total(scan_data)` 优先取本次规则集条数；JSON 同时给 `scanned_at` 与 `export_time`，两个时刻分开。
- Markdown 组件章改为无条件出章：security 块缺失时写「未提供组件数据，不代表包内没有第三方组件」。
- `tools/verify_package.py` 新增第 16 项**章节顺序**：四份真实产物按契约标题逐个 find、位置严格递增，
  客户拿到包自己跑就能核实「四种格式是同一份报告」；PDF 抽文本需 pymupdf，缺失时跳过并注明。
- 测试 915（+10）：`tests/test_ruleset_dir.py`（自定义目录指纹/条数/locked、main 传参守卫）、
  `tests/test_report_time.py`（四格式检测时间、规则条数、JSON 两时刻）、
  `test_report_section_parity.py` 新增「无 security 也出齐 10 章」、`test_verify_package.py` 新增章节顺序项。

口径：119 条规则 / 59 个扫描模块 / **165 个 Python 文件 / 40,533 行** / **915 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **915 passed**（0 skipped）。

## v19.24 (2026-12-06) — 「章节都有」不等于「报告一样」：五处渲染器顺序与编号各写各的

v19.23 把章节清单统一了，可守卫只查**标题在不在**。把四份产物并排拆开看，顺序和编号全是另一套：

| 格式 | 实际顺序（实测产物） | 问题 |
|---|---|---|
| Markdown | 一应用 → 二汇总 → 三详细 → 四权限 → 五对照 → 六隐私 → 七整改 → 八组件 → 九 OWASP → 十免责 | 唯一对的 |
| Word | 一应用 → 二汇总 → 三详细 → 四权限（对照表塞成 4.1 子节）→ 五隐私 → 六整改 → 七组件 → 八 OWASP → 免责 | 对照表不是独立章、免责没编号 |
| HTML | 卡片无编号；汇总在应用信息**之前** | 客户无法按章号对照 |
| PDF（CLI） | 一应用 → 二汇总 → 三**检测范围** → 四权限 → 五**组件** → 六对照 → 七隐私 → 八**详细** → 九整改 → 十 OWASP → 十一免责 | **11 章**，详细结果排到第 8 |
| PDF（GUI） | 一**检测概述** → 二检测结果详情 → 三**风险统计与分析** → 四权限 → 五对照 → 六隐私 → 七组件 → 八**整改建议** → 九 OWASP → 十**附录** | 标题是另一套，与 CLI 版逐章对不上 |

同一份扫描、同一个客户，从 GUI 导出和从命令行导出，第 5 章一处是权限对照、另一处是组件。
这不叫「七种格式」，叫七份报告。

**改法：顺序与编号只定义一次。** `scanner/report_sections.py` 新增 `SECTION_ORDER`（= `SECTION_KEYS`）、
`numbered_sections()`、`heading(key)`、`strip_heading(text)`；五处渲染器（Word / HTML / Markdown /
CLI PDF / GUI PDF）全部改取这一份，不再各自在字符串里写「五、」「六、」。

- **CLI PDF**：11 章重排为契约 10 章，「检测范围（可复核）」降为第一章的加粗子块（规则集指纹、类数、字符串数不丢），
  详细检测结果从第 8 提到第 3，组件从第 5 移到第 8。
- **GUI PDF**：「一、检测概述」拆成「一、应用基本信息」+「二、检测结果汇总」（原「三、风险统计与分析」并入第二章），
  「十、附录」改「十、免责声明」，目录 10 项改由 `numbered_sections()` 生成；封面「检测机构」改「检测工具」——
  默认值本来就是个工具名，写「机构」等于自封机构。
- **Word**：权限申请点对照表从 4.1 子节提升为独立第 5 章，后续顺延；空结果也出章（写「未检测到」而不是整章消失）。
- **HTML**：10 张卡全部带「一、」~「十、」编号，应用信息卡移到汇总之前；权限对照、组件、隐私、OWASP 四节
  在数据为空时也出卡并说明原因（之前 `return ""` 会让整章凭空消失）。

**守卫升级**：`tests/test_report_section_parity.py` 从「标题存在」升级为「按契约顺序、带正确编号出现」
（`_assert_in_order`），并对四格式真实产物逐一断言；`test_gui_pdf_records_all_sections` 不再只读
`rendered_sections` 登记——有 pymupdf 就查真实文本（登记写全、产物却是另一套标题的情况，v19.23 就是这么漏过去的）。
新增 `test_heading_helper_is_single_source` 与 `test_four_doc_formats_share_one_order`。

口径：119 条规则 / 59 个扫描模块 / **163 个 Python 文件 / 40,196 行** / **905 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **905 passed**（0 skipped）。

## v19.23 (2026-12-06) — 七种格式，四种文档型各写各的章节；PDF 的 OWASP 表是 10 行"需人工确认"

对外口径写"七种报告格式"，客户当然以为同一份扫描换一种格式还是同一份报告。实际拆开看：

| 格式 | 实际章节 | 缺什么 |
|---|---|---|
| Word | 7 章 + 免责声明 | 没有 OWASP 映射 |
| HTML | 8 节卡片 | 没有「隐私政策文件检测」、没有免责声明 |
| Markdown | 4 节 | 没有权限清单、权限申请点、隐私政策、整改建议汇总、OWASP、免责声明 |
| PDF（CLI / 交付样张） | 5 章 | 没有应用信息章、权限清单、隐私政策、整改建议汇总、OWASP、免责声明 |
| PDF（GUI） | 6 章 | 没有权限清单、权限申请点、隐私政策、组件与 CVE、整改建议汇总 |

最刺眼的是 GUI PDF 的 OWASP：10 行全部写死"需人工确认"，正文却说"将本次检测结果映射到
OWASP Mobile Top 10"——一张与本次扫描无关的表，摆在报告里冒充映射结果。

**做两件事。**

1. **章节契约**。新增 `scanner/report_sections.py`：10 个章节 key（应用基本信息 / 检测结果汇总 /
   详细检测结果 / 声明权限清单 / 权限申请点对照表 / 隐私政策文件检测 / 整改建议汇总 /
   组件与硬编码密钥 / OWASP 映射 / 免责声明）、每格式覆盖集、`REPORT_FORMATS` 与
   `main.SCAN_FORMATS` 的一致性；行数据（权限行、对照表、隐私文件、整改项、组件视图）一次算好，
   四格式共用，避免同一段口径抄四遍再各自漂移。
   四种文档型全部补齐：Markdown 从 4 节扩到 10 章；HTML 补隐私政策与免责；Word 补 OWASP；
   PDF 补应用信息标题、权限清单、隐私政策、整改建议汇总、OWASP、免责声明，并把原来"四/五"
   随条件漂移的编号改成固定 一~十一；GUI PDF 补权限清单、权限申请点、隐私政策、组件与 CVE、
   整改建议汇总、OWASP，章节顺序与 CLI 版对齐（两套 PDF 并存是历史事实，合并留待后续）。

2. **OWASP 变真**。`OWASP_RULE_MAP` 把 7 个类别映射到具体规则 ID（M1←DATA-005、M3←PERM-*、
   M5←NET-001/003、M6←DATA-001/002/003、M7←PRIV-*、M8←COMP-002、M9←DATA-007），
   M2 按组件与 SDK 指纹计数，M10 按加固检测；每行给命中数与规则 ID，客户可以对着
   「详细检测结果」数。没有对应规则的 M4 与未采集的维度如实写「本次未覆盖」，
   不再出现整表「需人工确认」。实测 F-Droid 结果：M1 1 项、M3 4 项、M5 2 项、M6 3 项、
   M7 6 项、M8 1 项、M9 1 项、M2 6 个组件，M4/M10 未覆盖。

**守卫**：新增 `tests/test_report_section_parity.py`（9 条）——四格式各生成真实产物再断言
10 章齐全（Word 用 python-docx、HTML 去标签、Markdown 要求每章是 `## 一、…` 形式的二级标题、
CLI PDF 用 pymupdf 取文本、GUI PDF 用生成时的章节登记）、`SCAN_FORMATS == REPORT_FORMATS`、
CSV/JSON 不得含章节标题、OWASP 不得整表「需人工确认」、空结果不得凭空出现命中。

**顺带堵住一个口径缺口**：`docs/PRODUCT_INFO.md` 写着"报告格式 6 种；扫描引擎 59 个"，
两个数都是旧的，而它不在 `check_numbers` 的检查范围。现在
`numbers.json` 增加 `report_formats` / `doc_formats`（由 `REPORT_FORMATS` 与 `DOC_FORMATS`
的长度算出，不手填），`check_numbers` 增加两条"报告格式 N 种"的正则并把 PRODUCT_INFO
纳入检查；`sync_numbers` 的替换表同步支持 `6 种→7 种`。实测把 README 改回"6 种报告格式"
校验立刻变红。README / QUICKSTART / 用户手册 / 定价文 / ROLE_FEATURES 的"六种"一并改成七种，
用户手册新增「3.2.1 七种格式的章节覆盖」，并补上漏写的 csv。

口径：119 条规则 / 59 个扫描模块 / **163 个 Python 文件 / 40,104 行** / **903 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **903 passed**（0 skipped）。

## v19.22 (2026-12-06) — 对外材料三处"照抄即错"，和一张自己失真的自检表

**`docs/openapi.yaml` 里的 15 条路径，14 条在代码里不存在。** 它是 v16 时代的设想：`/api/upload`、
`/api/status/{scan_id}`、`/api/result/{scan_id}`、`/api/download/{scan_id}/{format}`、`/api/history`、
`/login`、`/register`、`/logout`、`/profile`、`/admin`、`/about`、`/api/info`、`/health`——
除了 `/`，没有一条能在 `app_web_v17.py` 的 `url_map` 里找到。客户照这份"接口文档"写对接，
第一步就 404；而真实存在的 22 个机器接口（`/api/v17/*`、`/api/v18/ai/*`、`/report/*`、
`/security/api/*`、20 条 `/api/v1/security/*`）反而一条没写。

现在整份重写：只列真实挂载的路由，参数、状态码、`report_type` 与 `format` 的枚举都对着代码抄；
新增 `tests/test_openapi_matches_routes.py` 双向校验——文档里每条必须存在（连方法一起对），
代码里每个 `/api/*`、`/report/*`、`/security/api/*` 与 `POST /scan` 必须写进文档，
另钉住 13 条幽灵路径不许回来、`report_type` 与 `format` 枚举必须与代码一致、版本号必须等于
`scanner/version.py`。YAML 用自定义 Loader 拒绝重复键（`/api/v18/ai/config` 写了两个 key 时
PyYAML 会静默丢掉前一个）。

**英文手册三条命令照抄跑不通。** `docs/USER_MANUAL.md` 写 `python main.py scan --apk app.apk`，
而 scan / info 只有 `-f/--file`；`--output report.docx` 把"输出目录"当成了文件名。三处改为
`--file`，`-o` 示例改成目录。新增 `tests/test_cli_docs_match_flags.py`：按行找出实际调用的脚本，
把该行所有 `--flag` 跟那个脚本的 argparse 定义比对——顺带抓出
`docs/分层规则噪声复核.md` 教人用 `python tools/rule_lock.py unfreeze --confirm <8位>`，
而 `unfreeze` 的参数是 `--pass`（口令）与 `--reason`，`--confirm` 从未存在。

**对外数字被本机临时目录污染，且自检表自己失真。**
1. `tools/sync_numbers.py` 只排除 `_archive`，于是 `relcheck42/`（解压复验目录）里那份完整副本
   被一起统计：`py_files` 158 → 318、`code_lines` 38,917 → 78,052，`check_numbers` 再拿这个
   假数字去"对齐"文档。现在按目录名排除 `relcheck*` / `dist` / `build` / `output`，
   新增 `tests/test_numbers_scope.py` 在临时目录里造文件验证排除生效。
2. `pytest --collect-only` 在这台机器要 ~115 s，`test_count()` 旧超时 120 s 偶发触发，
   异常分支返回 **0** → 0 写进 `numbers.json` → 下一轮 sync 把"892 项测试"改成"0 项测试"。
   现在超时 420 s，取不到一律返回 `None` 并由主流程沿用旧值（宁可不动，不写假数字）。
3. `check_numbers.py` 只校验 README / README.en / 用户手册，于是
   `docs/工程体检清单.md` 还写着"扫描引擎 59 个 / 149 个 Python 文件 / 810 项测试"、
   `docs/定价策略与商业模式.md` 还写着"报告格式 6 种、扫描引擎 59 个"——**自检表自己失真却一路绿灯**。
   两份文档加入检查范围，数字改为 58 / 161 / 894 / 7 种。
4. 误报分母：基准快照 12-03 21:02 扩分母后是 **权限 0/236、SDK 0/942**，而对外材料一直写
   0/199、0/792（扩分母前那轮）。`sync_numbers` 现在从快照读 `fp_perm` / `fp_sdk` 并纳入替换表，
   体检清单与覆盖台账同步。误报数仍是 0，但分母说小了 19%，客户一对快照就对不上。

口径：119 条规则 / 58 个扫描模块 / **161 个 Python 文件 / 39,265 行** / **894 条测试** /
20 样本 560 项召回 100.0% / 权限 0/236、SDK 0/942。全量 **894 passed**（2 skipped）。

## v19.21 (2026-12-05) — 包里躺着 12 个打不开的页面，其中登录、注册、个人中心会让人以为有账号体系

交付包里有 22 个模板，真正挂到路由上的只有 10 个（v19.20 之后）。其余 12 个是历次改版留下的，
一直随包发出。客户解开源码会看到一个"完整产品"：

| 死模板 | 它会让人以为什么 |
|---|---|
| `login.html` / `register.html` / `profile.html` / `admin.html` | 有账号体系、有权限分级 |
| `index.html` | 首页有个上传框，`fetch('/upload')`——该路由不存在 |
| `dashboard.html` | 有个管理看板，`fetch('/api/dashboard/stats')`——该端点不存在 |
| `about.html` | "✅ 隐私政策智能分析"，实际未接入 |
| `landing_page.html` | 一个 14.5 KB 的落地页，没有任何路由指过来 |
| `result.html` / `scan.html` / `history.html` | v16 的旧结果页/扫描页/历史页，已被 `v17_*` 取代 |
| `base.html` | 只被上面这些死模板 `extends`，本身也随之失效 |

合计 52 KB。它们不是"暂时没接"，是**永远到不了**——`app_web_v17.py` 只有 4 处 `render_template`，
另有 `security_*` 三个由 v16 蓝图注册。

**处理**：12 个模板全部删除；同批删掉 `scanner/web_enhanced.py`（8.1 KB）——它注册的
`/api/db/stats`、`/api/history`、`/api/security/status`、`/api/security/logs` 从未被
`app_web_v17.py` 挂载，唯一引用方是 `tests/test_web_api_routes.py` 里给它单独起 Flask app 的 4 条测试
（这 4 条也一并删除，其余打 `web_security_api` 的 8 条保留）。

**加一道闸门**：新增 `tests/test_templates_alive.py`，扫 `templates/*.html`，逐个要求
①被某个 `.py` 的 `render_template('x.html')` 或 `render_template(f'prefix_{…}.html')` 引用，
②或被另一个活模板 `extends`/`include`；两条都不满足就测试失败并打印清单。另加三条：
主干 10 个模板必须在、删掉的 12 个不许回来、`templates/README.md` 必须逐个写清活模板对应哪个路由。

实测（重启后 v19.21）：`/` 200、`/scan` 200、`/role/analyst` 200、`/security/scan` 200、
`/security/scan/history` 200，删除未影响任何一条路由。包从 259 文件降到 247 文件，代码行 39,126 → 38,917，
扫描模块 59 → 58。

全量 **881 passed**（`test_honest_claims.py` 里扫页面"合规评分"表述的参数化列表同步换成现存 6 个页面）。

## v19.20 (2026-12-05) — `/security/scan` 写着"六大安全能力一键全维度"，其中四个不是真跑

顺着路由表走查时发现一条完全没被首页链接、但**能直接访问**的第二套入口：`/security/scan`
（v16 的 blueprint，`app_web_v17.py` 第 91 行真的注册了它）。页面副标题是：

> 整合RASP运行时保护、深度代码审计、漏洞扫描、API安全测试、硬编码检测、SOC集成**六大安全能力，一键全维度扫描**

逐维度对代码，7 个维度里只有 3 个是拿输入真跑的：

| 维度 | 页面写的 | 代码实际 |
|---|---|---|
| 静态隐私合规 | 扫描 | `score = scan_data["compliance_score"]`，**用户自己填的分**，不填默认 80 |
| RASP 运行时保护 | 评估 | 常数公式：base 70，高危 >5 减 10，规则数 ≥10 加 10；不接触任何运行时数据 |
| 深度代码审计 | 审计 | 真跑，但 `score` 直接用审计模块的 **risk_score（越高越危险）**，方向反了 |
| 组件漏洞扫描 | 扫描 | 真跑（按包名查本地库） |
| API 安全测试 | 测试 | 路由里写死 `api_endpoints=[]`，表单也没有该输入 → **恒跳过**，但复选框默认勾选 |
| 硬编码敏感信息 | 检测 | 真跑 |
| SOC 安全运营 | 集成 | `_init_modules` **从未注册 soc 模块** → 永远失败返回 50 分，且这 50 分照样进加权总分；`soc_capabilities` 里 cef_export / syslog_export / webhook_alerts / incident_response / compliance_reporting **硬编码 True** |

最刺眼的是最后一行：一个"CEF 导出 / Syslog 导出 / Webhook 告警 / 事件响应 / 合规报告"全 ✓ 的能力表，
代码里一个都没实现。客户把结果页截图发出去，就是拿不存在的能力对外承诺。

**修法**（不改任何真跑逻辑，只把身份说清）：

1. 每个维度加 `mode` 与一句话说明：`scan`（真扫描）/ `user_input`（自报分）/ `heuristic`（示意分）/
   `needs_input`（需外部输入，本页没有）/ `unavailable`（模块不存在）。页面按 mode 渲染徽章，
   **只有"真扫描"默认勾选**。
2. `_assess_soc` 模块缺失时返回 `skipped` + `score: None`，不再给 50 分、不再进总分；
   能力布尔值改为从模块真读，读不到就是 `false`（原来那张全 ✓ 的表已删）。
3. `_assess_rasp` 标 `measured: false` + `method: heuristic_from_findings`，并写明推算依据。
4. `_scan_static` 标 `score_source: compliance_score(user input, default 80)`。
5. **修方向错误**：`_scan_code_audit` 的 `score` 改为 `100 - risk_score`（原来风险 90 分显示成安全 90 分）。
6. 新增 `measured_security_score`（只统计真跑维度）与 `score_scope`（哪些维度被排除、为什么），
   结果页把"实测分"做大字、"含示意分的综合评分"降为小字并注明不可对外引用；历史页表头改"综合评分（含示意分）"。
7. 页面与标题去掉"全维度安全扫描 / 六大能力"，改成"安全项自查（代码级）"，并在页头给一条指引：
   要传 APK 出合规报告走 `/scan`。

实测（真实提交一次：一段含硬编码口令的代码 + 一个包名）：

- `/security/scan`：7 个维度分别标 真扫描 3 / 自报分 1 / 示意分 1 / 未接入 1 / 需外部输入 1，默认只勾 3 个
- 结果页：`实测分 42.6（code_audit / vulnerability / secrets）`，`综合评分 56.2`（排除 static / rasp / soc）
- 维度卡：静态 80「自报分 · 不计入实测分」、RASP 70「示意分 · 不计入实测分」、SOC 不出现分数

新增 `tests/test_security_dimension_honesty.py` 9 条（SOC 不计分、能力不硬编码 True、RASP/静态不标实测、
实测分排除示意维度、mode 齐全、页面无"六大能力"、审计分方向），并把
`test_vuln_aggregator_threat_modules.py` 的维度键断言跟到新契约。全量 **879 passed**。

## v19.19 (2026-12-05) — `--format all` 只出六种格式，而帮助文本和 README 都写"七种全出"

起因是给交付样张做复核：`交付样张\README.md` 让客户照下面这条命令自己跑一遍——

```
python main.py scan -f test_app.apk -o out/F-Droid --format all
```

跑出来只有 6 个文件，没有 Markdown。`main.py` 第 212 行：

```python
if "all" in formats:
    formats = ["word", "pdf", "html", "json", "csv", "excel"]
```

两个问题叠在一起：`all` 的展开列表漏了 `markdown`；而且它是**整体覆盖**，客户写
`--format all,markdown` 想补回来也没用——`markdown` 照样被丢掉。而 `--help`、
`main.py` 顶部示例、README 三处写的都是 `word/pdf/html/json/csv/excel/markdown/all`，
`docs/PRICING` 与报价里也把 Markdown（进 Git、进工单系统）算成一档交付物。

**修法**：把格式展开抽成 `SCAN_FORMATS` 常量 + `expand_scan_formats(raw)`，
`all` = 七种全出，其余显式项去重保序追加（`all,markdown` 不再被吞），非法值仍在
`cmd_scan` 里报中文错误并 `exit(1)`。

**实测**：三个样张包用 `--format all` 重跑，各出 7 个文件（F-Droid 47 s / 安居客 76 s / 知乎 116 s）。

**顺带把交付样张从 v19.12 重出到本版**。三包数字跨 6 个版本零漂移，只有工具版本标签变了：

| 样张 | 命中 | 高/中/低 | 组件 | 库内 CVE | 规则 | scan_mode | 解析异常 |
|---|---|---|---|---|---|---|---|
| F-Droid | 28 | 0/11/17 | 6 | 13 | 119 | standard | 0 |
| 安居客 | 55 | 3/21/31 | 15 | 29 | 119 | fast-large | 0 |
| 知乎 | 63 | 5/25/33 | 14 | 27 | 119 | fast-large | 0 |

这组"数字不变、只有版本号前进"本身就是可复核的证据：v19.12 → v19.19 改的是部署、
上传卫生、并发闸门、角色页、磁盘回落、报告 security 接线与格式展开，没有一条动到规则与
报告内容口径。样张 README 里原先"v19.13–v19.15 未重扫"的说明随之删掉。

新增 `tests/test_export_formats.py` +4（`all` 展开 7 种、`all,markdown` 不被吞、
去重保序、帮助文本与实现一致），全量 **870 passed**。

## v19.18 (2026-12-05) — 报告里"组件与硬编码密钥"那一章，一直是空的

顺着结果页往下点，发现三套交付报告的核心章节对不上账。逐个说：

**1）security 段没进报告（最重）**
`download_report` 把 `result["scan_data"]` 交给 packager，而组件 / CVE / 硬编码是并列在 `result`
顶层的另一块。`report_packager` 第 194 行从 `scan_data["security"]` 取——永远是 `{}`。所以：
监管版 PDF 没有"组件与硬编码密钥"表、开发版 `sbom.json` 的 `components` 与 `known_cves` 都是 `[]`、
管理版看板没有组件段。命令行 `python main.py package` 在 main.py:148 自己塞过这一步，Web 漏了。
实测（F-Droid 包，扫出 6 组件 / 13 条 CVE）：修复前 sbom `components: []`；修复后
`components: 6`、`known_cves: 13`，监管版 PDF 出现 6 行组件表 + 13 行 CVE 表 + 硬编码 0 条说明，
管理版看板同样成表，监管版 zip 从 31.1 KB → 34.9 KB。

**2）扫描页的上传流程是断的**
`/scan` 表单是原生 POST，后端返回 JSON，浏览器就把 `{"scan_id": …}` 摊在页面上——用户得自己复制
任务号拼 URL 才看得到结果。改成内联 fetch 提交，拿到 `scan_id` 直接跳 `/scan/<id>`，失败弹后端
的中文 error；上传中按钮置灰。原来那句"拖拽 APK/IPA 到此处"也没有任何拖拽实现，删掉。

**3）两个下拉选项，后端一个都没读**
"扫描类型（全维度/隐私合规/安全审计/漏洞扫描）"和"扫描深度（深度/标准/快速）"只被存进
`ScanTask.scan_type/depth`，`_run_scan` 从头到尾没用过——选什么都是同一条全量扫描。选项收起，
页面改写成一句实话："统一执行全量静态扫描，不设快速/深度档位"。

**4）中文包名在报告里显示成"apk"**
`secure_filename("客户应用.apk")` 会删掉全部中文，而 `display_name` 用的就是它。现在落盘用
secure 名、展示用原始文件名（去路径、截 120 字），结果页"文件"与报告抬头都是"客户应用.apk"。

**5）刚扫完的任务查不到计数；落盘一失败连结果都没了**
`ScanTask.to_dict()` 不带 `summary`，只有磁盘恢复的任务带——于是"刚扫完 total 为空、重启后才冒出数字"。
补上 `summary` 与 `from_disk: false`。另外新增的"把 display_name 写进结果"第一版取错属性
（`task.display_name` 不存在，实际字段是 `filename`），`_save_result` 抛异常被兜住，等于整份结果
没存下来——已修，并补了回归测试（存盘返回 True 且文件里有原名）。

新增 `tests/test_report_security_wiring.py`(4)、`tests/test_scan_page_flow.py`(3)、
`test_web_disk_fallback.py` +2，全量 **866 passed**。实测链路：中文名上传 → 40 s 完成 → 结果页
`F-Droid / org.fdroid.fdroid / 1.19.2 / 28 命中` → 重启进程后同一链接仍完整 → 三包下载 200。

## v19.17 (2026-12-05) — 服务重启一次，报告下载就 404：同一份结果三种命

走查报告下载时撞上的：`/report/<id>/regulatory` 返回 404（81 字节的 `{"error":"扫描任务不存在"}`），
而同一份结果的 `/api/v17/scan/<id>/result` 是 200、`/scan/<id>` 结果页也是 200。三种入口对同一份
落盘结果给出三种答案，因为三条路径对"结果在哪"的判断不一致：

- 结果接口 v19.15 加了磁盘回落，认；
- 报告路由第一道门是 `get_task(scan_id) is None → 404`，只认内存任务表，不认；
- 状态接口 `get_task_status` 同样只读内存，不认；
- 任务列表 `list_tasks` 只列内存任务，重启后直接空列表。

客户扫完、机器重启（或服务进程被杀）再回来：结果页能看，报告下不了，状态说"不存在"，列表一片空。

**1）`_disk_status()`：从落盘结果恢复状态**
`scan_id` 先过 `_SCAN_ID_RE`（`^\d{8}_\d{6}_\d+$`，挡住 `../config/settings` 这类路径穿越），
按 mtime 做缓存（同一文件不重复读 1.4 MB），从 JSON 取 `summary`/`app_info` 拼出与 `to_dict()` 同形状的
状态，带 `from_disk: true` 与 message"服务重启后从磁盘结果恢复"。

**2）状态、列表、报告三处统一认磁盘**
`get_task_status` 内存没有就回落 `_disk_status`；`list_tasks` 内存任务排前面、磁盘里没被占位的补后面
（去重，仍受 limit 约束）；report 路由改成先 `get_task_result`，取不到才区分"内存没有且磁盘没有 = 404"
与"有任务但没扫完 = 409"。

**3）实测（重启进程后，用 20261205_154538_8398 这份 28 项结果）**
`/status` → 200 `completed`、`from_disk=true`、`total=28`、`filename=F-Droid`；`/list` → 9 条（此前是 0）；
三份报告全部 200：监管版 31,137 B / 开发版 14,075 B / 管理版 35,402 B，解压共 12 个文件，
监管版 PDF 22.3 KB、开发版 findings 29.8 KB、管理版 dashboard 54.5 KB，与内存路径生成的包同构。

新增 `tests/test_web_disk_fallback.py` 5 条（状态回落、列表补磁盘、未知/穿越 id 返回 None、mtime 缓存失效、
report 路由不再拿内存当第一道门），全量 **857 passed**。

## v19.16 (2026-12-05) — 四个角色仪表板，24 项能力全标"可用"，实际 6 项没实现

本轮做 Web 页面走查：全部路由状态码 200、无空白页，但点进 `/role/*` 才发现问题不在"能不能开"，
在"开了是不是真的"。四个角色页共 24 项能力，每项后面都挂一个绿色"可用"徽章；页头四格统计全是
写死的 `0`（"今日扫描 0 / 累计扫描 0 / 待处理问题 0 / 平均评分 -"），而 `scan_results` 里已经躺着
9 份真实结果。也就是说：客户点开仪表板，看到的是"0 次扫描、全部功能可用"，两个数字都假。

**1）统计卡换成真实数据，并标清口径**
`/role/<role>` 新增 `_dashboard_stats()`：累计扫描取 `scan_results` 目录 JSON 份数（持久，重启不清零）、
今日扫描按 `scan_id` 日期前缀统计、"已完成问题合计"取本进程任务 `summary`（并在小字里写明"重启清零"）、
"运行中/排队"取 `running+pending+waiting` 并显示并发上限。没数据来源的"我的项目""修复任务""API调用"
三格直接删掉，不编。

**2）24 项能力按真实入口分三态**
`ROLE_FEATURES` 每项带 `state`（`ready` / `partial` / `planned`）与一句口径说明，页面按态渲染
"可用 / 部分可用 / 未接入"，有入口的挂链接，未实现的点不进去。核对结果：**真实可用 13 项、部分可用
5 项、未接入 6 项**——
- 未接入：RASP 运行时保护、SOC 集成、IDE 插件、整改进度、部门对比、审计日志；
- 部分可用：深度代码审计（规则级静态，非人工审计）、API 安全测试（模块在，未进报告）、
  隐私政策分析（只识别文本/链接，不做条款比对）、增量扫描（文件哈希缓存，非只扫变更段）、
  趋势分析（有整改前后差异对比，无时间序列）；
- "API 文档"这类容易含混的，写明 `docs/openapi.yaml` 随包交付、页面链接指向的是健康检查接口。

**3）验证**
新增 `tests/test_role_pages.py` 5 条（三态合法且全局必须有 planned、模板里禁止出现写死的
`class="value">0`、四个角色页真实渲染 200 且不含未渲染的 Jinja、未知角色 302），全量 **852 passed**。
实测重启服务后 `/role/analyst` 显示"累计扫描 9 / 今日 9 / 并发上限 3"，徽章 2 可用 + 2 部分 + 2 未接入。

## v19.15 (2026-12-05) — "4C8G 约 3 并发"这句话，代码里一直没人管

上一版回答算力问题时给的是"4C8G 大约 3 并发（单次 standard 峰值内存约 650 MB）"。翻代码才发现：
`submit_scan` 每来一个请求就 `threading.Thread(...).start()`，没有任何并发限制；结果对象一直挂在
`self.tasks` 里不释放。也就是说十个人同时传包，就是十份 650 MB 同时跑——"3 并发"只是嘴上的。

**1）并发闸门，默认 3**
`PRIVACY_CHECKER_MAX_CONCURRENCY`（默认 3）控制同时扫描数，超出立刻拿到 `pending` 并在状态里写明
"排队中（前面还有 N 个，并发上限 3）"，名额释放后自动转 running。`/api/v17/stats` 增加 `waiting`
与 `max_concurrency` 两个字段，排队是看得见的，不是静默卡住。

**2）结果写盘后释放内存**
`_save_result` 改成返回成功与否，只有写盘成功才把 `task.result` 置空（失败则保留，不能丢结果）；
`summary` 常驻内存供状态接口与统计使用，`has_result` 改看 summary。之前每份结果几十 MB 常驻，
连扫十个包内存只涨不落。

**3）内存任务表封顶 200 条**
只保留最近 200 条任务元信息（结果在磁盘，页面照样能读），避免长期运行后任务表无限增长。

实测：本机 127.0.0.1:5000 同时提交 4 个 `test_app.apk`，稳定 3 个 running、1 个 pending 且显示
"排队中（前面还有 1 个，并发上限 3）"，两批跑完后 4 份结果全部 28 项、落盘各 1.41 MB；
内存里 `result` 已释放，结果页仍从磁盘读得出。新增 `tests/test_web_concurrency.py` 6 条，全量 847 passed。

## v19.14 (2026-12-05) — 一个隐私检测工具，把客户的 APK 一直留在自己硬盘上

查上传目录时看到的：`uploads/` 里躺着一份 12.3 MB 的 `test_app.apk`，从上一版扫完一直没走。
顺带还有第二个问题：上传时按原文件名落盘，两个人同时传 `app.apk`，后一个直接覆盖前一个，
A 的任务扫到的是 B 的文件——报告张冠李戴，且没有任何报错。

**1）扫完即删**
`_release_upload()` 在 `_run_scan` 的 `finally` 里执行，成功、失败两条路都删；
服务启动时 `_prune_uploads()` 把上次进程遗留的包清掉（结果已落盘，报告不依赖原文件）。
排查问题时可设 `PRIVACY_CHECKER_KEEP_UPLOADS=1` 保留。

**2）落盘名加前缀，展示名不变**
上传保存为 `<HHMMSS>_<6位随机>_<原名>`，`submit_scan(..., display_name=原名)` 只影响展示与报告抬头，
所以并发传同名包不会互相覆盖，报告里的文件名仍是客户上传的那个名字。

实测：本机 `uploads/` 12.3 MB → 0 字节；同一份 `test_app.apk` 上传后 28 项、`rule_count=119` 不变；
用坏包走失败分支，包同样被删。新增 `tests/test_web_upload_hygiene.py` 6 条，全量 841 passed。

## v19.13 (2026-12-05) — 网页版的三个默认值是给演示用的，不是给交付用的

v19.12 把网页版跑通了，但跑通不等于能给客户。这一版只改默认值，判据还是那一条：
文档/界面上写的东西，代码里是不是真有。

**1）默认绑 0.0.0.0 → 改 127.0.0.1**
旧实现 `app.run(host='0.0.0.0')` 写死。这台机器上没有登录态、没有鉴权，绑 0.0.0.0 意味着
同网段任何人都能上传包、翻看别人的报告——演示方便，交付是漏洞。现在默认只听本机，
启动日志明写"仅本机可访问"；要对外开放必须显式 `HOST=0.0.0.0`，此时日志打警告并提示
自备反向代理与访问控制。

**2）上传上限 500 MB → 200 MB，并与对外口径对齐**
对外说"200 MB 以内 4 分钟出报告"，代码却收 500 MB，超口径的包进来只会把进程拖住。
现在 `MAX_UPLOAD_MB` 默认 200，超限由 413 处理器直接返回中文 JSON（`max_mb` 字段），
`/scan` 与 `/api/*` 都走同一条。上传页与 `openapi.yaml` 的"最大 500MB"同步改成 200MB。

**3）结果只增不减 → 默认保留最近 50 份**
`scan_results/` 每份 1–2 MB，跑久了没有上限。`_prune_results()` 按 mtime 只留最近
`PRIVACY_CHECKER_KEEP_RESULTS`（默认 50）份，且只删文件名符合 `YYYYMMDD_HHMMSS_xxxx`
的 json，同目录的 `benchmark.json` 之类一律不动。实测把本机 7 份 67.4 MB 按 keep=3 清到
3 份 23.2 MB，扫描结果页与三套报告包不受影响。

**4）`.env.example` / QUICKSTART 里写了一批没人读的变量**
`MAX_CONTENT_LENGTH` / `WEB_HOST` / `WEB_PORT` / `ENABLE_AUTH` 在代码里根本没有读取入口，
照着配了也不生效——典型的"文档声称有、代码里没有"。已换成真实变量：
`SECRET_KEY` / `HOST` / `PORT` / `MAX_UPLOAD_MB` / `PRIVACY_CHECKER_KEEP_RESULTS` / `FLASK_DEBUG`。

实测（本机 127.0.0.1:5000，v19.13）：`test_app.apk` 28 项 / `rule_count=119` /
`scan_mode=standard` / `kept_targets=455`，落盘 1.41 MB；结果页 41.7 KB，三包
30.4 / 13.7 / 34.6 KB 全 200；205 MB 假包返回 413 且未建任务。新增
`tests/test_web_deploy_defaults.py` 6 条，全量 835 passed。

## v19.12 (2026-12-05) — 网页版跑一次就暴露的四个缺陷：命中少 10 条、可复核字段缺、结果页缺表、落盘 20 MB

这一版没有新功能，全是"把 Web 入口真的跑一遍"才浮出来的问题。起因很朴素：按对外说法把
`python app_web_v17.py` 起来、上传同一份 `test_app.apk`，网页版报 18 项，命令行报 28 项。

**1）网页版没把规则过滤器交给扫描器（根因）**
`web_scan_service` 直接 `APKScanner(path)`，而 `apk_scanner._build_call_sites()` 开头是
`if not self.filters: return`。于是网页版的 `call_sites` / `perm_requests` 恒为 `{}`：
- 依赖"应用自有代码调用点"的 10 条规则全部漏掉（BEH-001/004/005/009/011/013/014、DATA-002/003、NET-003）；
- 权限申请点对照表在网页侧没有任何数据（v19.1 的能力只在 PDF/Word 生效）。
修法：先建 `RuleEngine`，取 `engine.match_filters()`，再构造 `APKScanner(path, filters=...)`；
失败时打警告继续，不把整个扫描拖死。

**2）网页版结果没有"可复核三行"**
命令行 JSON 一直有 `rule_count` / `scan_mode` / `parse_diagnostics` / `ruleset`，网页结果顶层只有
12 个键，这些全缺——产品页写的"客户不信结论就看这三行"在网页版查不到。现在与命令行同构，
另加 `version` / `artifact` / `call_site_stats`。

**3）结果页从未渲染权限申请点对照表**
PDF 第三节、Word 有，网页结果页没有。现在加两张卡：`本次扫描的可复核三行`（规则条数 / 扫描模式 /
解析异常 / 版本 / 规则集指纹）与 `权限申请点对照表`（前 10 条，按证据级别从强到弱，标申请点与归属）。
权限行由 `permission_view.permission_rows()` 现算，和 PDF/Word 同一套口径，不另写一份。

**4）重启后历史结果页变空壳 + 每次扫描落盘 20.3 MB**
`scan_result` 路由先判断内存里的 `task_status == completed`，重启后任务不在内存，落盘结果读不到，
页面成了 11 KB 的空壳。改为直接从 `get_task_result()` 取（它有磁盘回读），`task_status` 缺失时补一个完成态。
落盘则加上 `_trim_for_disk()`：`all_methods` / `all_strings` 两张原始表清空，长度记进
`trimmed_for_disk`，`parse_diagnostics` 的计数不动。实测同一包 20.30 MB → 1.41 MB，页面与三套报告包不变。

**实测（test_app.apk，同一规则集）**
- 修前网页：18 项（高 0 / 中 2 / 低 16），`call_sites=0`、`perm_requests=0`、无 scan_mode
- 修后网页：28 项（高 0 / 中 11 / 低 17），与命令行逐条一致；`call_sites.kept_targets=455`、
  `perm_requests=5`、`rule_count=119`、`scan_mode=standard`、`parse_errors=0`
- 结果页 41.7 KB，`权限申请点对照表` / `可复核三行` / `组件与硬编码密钥` 三块都在；重启后仍能打开
- 三套包 `regulatory` 30.4 KB、`developer` 13.7 KB、`manager` 34.6 KB，全部 200

新增 6 条测试（`tests/test_web_v1912_parity.py`），钉住：过滤器必须传给 scanner 且顺序正确、
结果字段同构、瘦身只裁原始表不动计数、落盘确实写裁剪后的内容、模板两块与路由传参、
重启后走磁盘回读。

## v19.11 (2026-12-04) — 「组件 6 个」不等于「包里只有 6 个库」

v19.8 起报告里有「组件与硬编码密钥」一节，组件来自本地漏洞库的 42 个包前缀做边界匹配。
问题出在读者视角：这一节只列了漏洞库**认识**的库，客户拿到报告看到"组件 6 个"，很容易读成
"这个包里只有 6 个第三方库"——而规则库其实另外识别到了十几个 SDK（推送通道、统计、支付、地图…），
只是没出现在这一节里。同一份报告里两块证据各说一半，是可复核性上的漏洞，不是表述问题。

这一版把两套口径拆开写：

- `scanner/security_section.py` 新增 `sdk_fingerprints(results)`：从规则结果里挑 `type=sdk` 的命中，
  去重后输出 `label / rule_id / risk / evidence / evidence_note`，并明确 `scope=rule-fingerprint`。
- `run_security_section` 新增 `results` 参数与返回块 `sdk_fingerprints`（含 `count` 与口径说明）；
  说明原文写死结论边界：这类指纹只证明包内有该 SDK 的类，**不在本地漏洞库覆盖范围内，没有 CVE 关联，
  也不能据此断言调用了其敏感接口**。
- 七处呈现全部加这一段：Word（第七节）、PDF（第三节）、HTML 报告、Web 结果页、JSON `security` 块、
  Excel 第 4 页（新增「二、规则侧 SDK 指纹」整块，CVE 顺延三、密钥四）、Markdown（第三节内新增一段）。
- CLI 控制台同步打印：`组件 N 个（库内 CVE 待版本确认 M 条）　规则侧 SDK 指纹 K 个（无 CVE 关联）`。
- 两个入口都把规则结果传进去（`main.py`、`web_scan_service._run_security_scan`）——不传就会永远显示 0，
  所以 `tests/test_security_section.py` 里专门有一条断言两个入口的调用形式。
- 新增 6 条测试（该文件共 21 条）：SDK 与组件互不污染、重复规则去重、非 sdk 类型忽略、
  不传 results 时不断言"零 SDK"、iOS 上组件不适用但 SDK 指纹照常、渲染源都含该块。
- 实测（安居客 APK）：漏洞库组件 15 个 / 库内 CVE 29 条，规则侧 SDK 指纹 14 个
  （百度地图、腾讯 Bugly、微信、支付宝、个推、五家推送通道、声网 Agora、腾讯云 TRTC、科大讯飞、Meta）。
  两个数并列写进报告，读者可以自己核对哪一块是哪一块。

## v19.10 (2026-12-04) — iOS 包不再把「不适用」写成「没命中组件」

v19.8/v19.9 的「组件与硬编码密钥」是按 Android 的类描述符设计的。但 `ipa_scanner` 对 IPA 明确返回
`all_classes: []`（iOS 包里没有 DEX），于是这一节在 IPA 上会走到"零组件"分支，报告原话是
**「本包没有命中漏洞库覆盖的组件」**——这句话对 iOS 是错的：不是扫了没命中，是这段对 iOS 根本不成立。
买家拿一份 IPA 报告来对，看到"扫了 6 个组件的库、一个都没命中"，很容易以为工具在 iOS 上也能做组件识别。

这一版把话说清：

- `run_security_section` 增加平台判定：非 Android 时输出 `components_applicable=False` 与
  `components_note`（「iOS 包没有 DEX 类描述符，组件与 CVE 两段不适用……密钥段照常执行，扫的是 Mach-O 字符串表」），
  并把这条同时写进 `notes`。
- 五个呈现处（Word / PDF / HTML / Web 结果页 / Markdown+Excel）在"零组件"分支前先看这个开关：
  不适用就直说不适用，不再说"没命中"。
- 密钥段在 iOS 上**不关**：iOS 走 `ipa_scanner` 的字符串表，凭据模式照样能扫出来，这条通路是真的，没必要一起砍掉。
- 新增 3 条测试（`tests/test_security_section.py` 共 15 条）：iOS 必须 `components_applicable=False`
  且文案含「不适用」、密钥段仍然执行；Android 保持 applicable；四个渲染源都必须读这个开关。
- 一处诚实的边界：本轮没有 IPA 样本，iOS 分支只用构造数据 + 静态渲染源验证，
  真机 IPA 实测留待拿到样本后再补（写在这里，避免以后被当成已验证）。

## v19.9 (2026-12-04) — 组件与密钥补齐到 Excel / Markdown，八种产物口径一致

v19.8 把「组件 / CVE / 硬编码密钥」做成了真结果，但只进了 Word、PDF、HTML、Web 结果页、JSON 五处。
两种客户最常拿去改的产物还是缺的：**Excel**（客户给研发分活用的台账）和 **Markdown**（贴进工单/PR 描述）。
本节补上这两处，让同一份扫描在八种产物里的说法完全一致。

- **Excel** 新增第 4 页「组件与密钥」：组件表（组件 / 包前缀 / 语言 / 命中类数 / 库内 CVE）、
  库内 CVE 表（CVE / 组件 / 严重度 / 影响版本 / 修复版本 / 判定）、密钥表（类型 / 名称 / 严重度 / 打码值 / 长度）；
  页首一行写清「边界匹配、CVE 需版本确认、不并入高/中/低统计」，客户不用回正文找口径。
- **Markdown** 新增「三、组件与硬编码密钥」：口径引用块 + 组件表 + CVE 表（超上限标出未列出条数）+ 密钥表或
  「未命中凭据类模式（丢弃 N 条弱信号）」。
- **CSV 仍然只放逐条结果**：CSV 是给 `pandas` / 表格工具读的平表，塞章节会让 `read_csv` 直接裂开；
  这一条写进用户手册，不再含糊说「全部格式都有」。
- 顺手修掉一处双写：漏洞库 version 本身已带 `v`（`v16.0`），Excel/Markdown 又补了一个 `v`，曾打印成 `vv16.0`。
- 新增 2 条测试：Excel 必须有「组件与密钥」页且含 CVE 与「需版本确认」、且汇总页合计不被污染；
  Markdown 必须有「三、组件与硬编码密钥」并写明不计入风险统计。
- 实扫 fossifysms.apk 复核：Excel 4 页（检测汇总 / 详细结果 / 整改清单 / 组件与密钥），
  6 个组件、13 条 CVE 全部「需版本确认」、密钥 0 条；Markdown 同内容同口径。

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
- 实扫三份交付样张时发现两类噪声，当场收掉：
  1. **弱信号模式**：邮箱、内部 URL、手机号在 DEX 字符串里到处都是（F-Droid 一个开源包就能报 6 条），
     全部不进报告——只报凭据类模式（`CREDENTIAL_TYPES` 白名单）；
  2. **整段配置被当成 token**：知乎包里报了 5 条"Access Token"，实际是几 KB 的映射表被模式命中，
     加长度边界（12–256 字符）与"含换行即丢弃"两道过滤后归零，并且同类值按打码结果去重。
- 交付样张三份全部重出（F-Droid 28 项 / 安居客 55 项 / 知乎 63 项，7 种格式），
  与 v19.8 报告结构一致；样张里「组件与硬编码密钥」一节：6 / 15 / 14 个组件、13 / 29 / 27 条待确认 CVE、密钥 0 条。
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
