# App Privacy Checker

**Static privacy-compliance self-check for Android APK / iOS IPA.** Point it at a build and get a report where every finding traces back to evidence — 119 rules, 7 output formats, 973 passing tests.

[![version](https://img.shields.io/badge/version-19.32-blue.svg)](https://github.com/1ouxilisi/app-privacy-checker/releases/latest)
![rules](https://img.shields.io/badge/rules-119-informational.svg)
![tests](https://img.shields.io/badge/tests-973%20passing-brightgreen.svg)
[![CI](https://github.com/1ouxilisi/app-privacy-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/1ouxilisi/app-privacy-checker/actions/workflows/ci.yml)
![reports](https://img.shields.io/badge/reports-7%20formats-informational.svg)
![platform](https://img.shields.io/badge/platform-Android%20%7C%20iOS-lightgrey.svg)
![license](https://img.shields.io/badge/license-Commercial-lightgrey.svg)

一款面向企业和开发者的 **App 隐私合规自动化检测工具**，支持 Android APK 和 iOS IPA 双平台静态扫描，119 条检测规则，7 种报告格式（4 种文档型章节一致 + 3 种数据载体），静态代码与配置分析，隐私政策智能分析，重打包检测，数据仪表盘。

> 这是静态自查工具，不是 CMA/CNAS 检测报告，不能替代机构出证。

**English** → [`README.en.md`](README.en.md)　·　**文档索引** → [`docs/README.md`](docs/README.md)

## 界面预览

| 首页（角色选择） | 统一扫描页 |
|---|---|
| ![首页](docs/screenshots/privacy-checker-home-1932.png) | ![统一扫描页](docs/screenshots/privacy-checker-scan-1932.png) |

**看一份真实报告** → [F-Droid 客户端（开源，13 MB，28 项发现）](https://1ouxilisi.github.io/samples/fdroid-report.html)

不用装任何东西就能看到产物长什么样：十章结构、权限声明与申请点对照、每条结论带规则编号与证据位置。选 F-Droid 是因为它开源、可自行下载比对，报告里的每个数字都能按仓库里的命令原样复现——示例报告只是产物展示，不构成对该应用的合规结论。

## 核心特性

### 双平台支持
- **Android APK**：DEX 解析、权限检测、SDK 识别、组件配置、网络与数据、签名加固、重打包检测
- **iOS IPA**：Info.plist 解析、31 种权限检测、30 个 SDK 指纹、ATS 检测、URL Scheme 检测

### 119 条检测规则
| 类别 | 数量 | 说明 |
|---|---|---|
| 权限检测 | 15 | 危险权限、敏感权限、过度授权 |
| SDK 检测 | 50 | 主流第三方 SDK 指纹识别 |
| 敏感行为 | 14 | 通讯录、位置、相机、麦克风等 |
| 组件配置 | 11 | Activity/Service/Receiver 导出风险 |
| 网络与数据 | 14 | HTTP 明文、硬编码密钥、数据存储 |
| 隐私合规 | 15 | 数据出境、AI算法、个性化推荐、用户画像等 |

### 7 种报告格式

分两类，不是同一件事：

**文档型（章节完全一致，同一份扫描换格式不丢内容）**
- **Word**：正式报告，适合交付客户或内部归档（不是监管备案材料）
- **PDF**：分页报告，编号固定，适合直接发甲方
- **HTML**：交互式报告，图表可视化，筛选搜索
- **Markdown**：贴进工单 / 文档系统用，`--format markdown`

文档型四格式统一覆盖 10 章，**顺序与编号（一~十）也完全一致**：应用基本信息、检测结果汇总、详细检测结果、声明权限清单、权限申请点对照表、隐私政策文件检测、整改建议汇总、组件与硬编码密钥、OWASP Mobile Top 10 映射、免责声明。顺序只在 `scanner/report_sections.py` 定义一次，五处渲染器共用；`tests/test_report_section_parity.py` 用真实产物逐格式断言「在、顺序对、编号对」。

**数据载体（不含章节标题，是设计如此）**
- **JSON**：结构化数据，适合 CI/CD 集成
- **CSV**：明细表，适合 Excel 分析
- **Excel**：3 个 Sheet（汇总/详细/整改清单），带颜色标注

### 智能分析
- **隐私政策分析**：URL 提取、内容抓取、10 项必备条款检测、高风险表述识别、内部加权指数与档位（不代表合规评级）
- **重打包检测**：9 种工具残留识别、签名一致性、Manifest 篡改、DEX 完整性、风险评分
- **签名加固检测**：9 家加固厂商识别、混淆程度评估
- **组件漏洞与硬编码密钥**：本地漏洞库 42 个组件 / 79 条 CVE 按类描述符边界匹配识别包内组件；版本号取不到时只标「需人工确认」，不计入风险统计；密钥扫 DEX 字符串表，命中值打码、不输出原始字符串。Word / PDF / HTML / 结果页 / JSON / Excel / Markdown 七处呈现一致（CSV 只放逐条结果，避免破坏 `read_csv`）；iOS 包无类描述符，组件与 CVE 两段明写「不适用」，密钥段照常扫 Mach-O 字符串表

### 企业级功能
- **批量扫描**：目录批量、递归扫描、任务队列
- **历史管理**：SQLite 存储、版本对比、趋势分析
- **数据仪表盘**：风险指数（内部加权口径）、风险趋势图、高风险应用 TOP10
- **规则编辑器**：GUI 可视化增删改规则，无需手写 YAML
- **CI/CD 集成**：静默模式、退出码、命令行全功能
- **整改验证**：对比整改前后两次扫描结果，输出新增/已修复/持续问题清单，可直接进 CI 门禁
- **调用点证据**：高风险项必须指到调用它的应用自有类（方法调用与类引用都算）；只有框架/依赖库在调的自动降为线索并写明是哪个库；采集型 SDK（ACRA 等）与混淆类名降为中风险待确认
- **整改顺序 P0/P1/P2**：风险等级说"多严重"，这一层说"先动哪条"。P0 = 高风险且指到自有调用点，改掉那处就消除；P1 = 需先确认调用方，或中风险但有明确落点；P2 = 归不到自有代码、类指纹、纯清单声明。Word/HTML/PDF/Markdown 四种报告都有这一块，七种输出（含 JSON/CSV/Excel）的 P 级计数取同一份判据；不新增判定、不改风险等级

## 快速开始

### 环境要求
- Python 3.8+
- Windows / macOS / Linux

### 安装依赖
```bash
pip install -r requirements.txt
```

### 一条命令自证（比看徽章有用）

徽章上的数字不需要信我，clone 下来自己跑：

```bash
git clone https://github.com/1ouxilisi/app-privacy-checker.git
cd app-privacy-checker
pip install -r requirements.txt
python -m pytest -q                                    # 973 项，约 20 秒
python tools/verify_package.py --expect-version 19.32  # 23 项交付自检，退非零即不可交付
```

在 Windows 与 Linux（全新 clone）上都跑过：973 项通过。哪个平台红了，那是 bug，欢迎开 Issue。

连报告本身也可复现：拿同一个 APK（示例页那个 F-Droid 客户端），在另一台干净机器上全新 clone + 独立 venv 重扫，两个指纹与示例报告逐位相同——安装包 `cb3f3ed4d18277537da1f19bfab16a59adbb734b0986bf0fb59e30df7173de3d`，规则集 `f680aacee5c24726d9dc3ba47edbcee9a55bbd995bed60fa5d5d56243a501e92`。指纹对不上，说明规则被改过，不是同一套结论。

### 解包后先自检
```bash
python tools/verify_package.py --expect-version 19.32
# 23 项逐条打勾：版本 / 口径 / 规则锁 / 七种报告产物 / 三套场景化包 / 四格式章节顺序 / 七格式整改优先级一致 / 管理版一页纸时间与 P 数 / iOS 规则适用性 / iOS 隐私政策三路（包内文件·政策链接·文本措辞）/ 单一实现与交付完整性（PDF 一套、Excel 抗控制字符、Android 三路）/ 组件版本判定闭环（版本证据·CVE 三态·族级组件不硬判）/ iOS 加密包降级（FairPlay 识别·结论收回·四格式披露）
# 通过时最后一行是「全部 N 项通过：这包能交付。」，任何一项不对退非零
```

### Web 模式（主入口）
```bash
python app_web_v17.py
# 访问 http://127.0.0.1:5000 （可用环境变量 PORT 改端口，FLASK_DEBUG=true 开调试）
```

### GUI 模式
```bash
python app.py
```

### 命令行模式

```bash
# 扫描单个 APK，导出 Word
python main.py scan --file app.apk

# 扫描 IPA，导出 HTML 和 JSON
python main.py scan --file app.ipa --format html,json

# 批量扫描目录，导出全部格式
python main.py scan --dir ./apps --recursive --format all

# CI/CD 模式：静默扫描，有高风险返回非零退出码
python main.py scan --file app.apk --quiet --fail-on-high

# 查看应用信息
python main.py info --file app.apk

# 列出所有高风险规则
python main.py rules --list --risk high

# 生成数据仪表盘
python main.py dashboard --output dashboard.html

# 一次扫描，出三套场景化报告包（监管版 / 开发版 / 管理版，目录 + zip）
python main.py package --file app.apk --output output/packages
```

### 整改验证（对比整改前后）

先各导一份 JSON，再对比两次结果。输出新增问题、已修复、持续存在问题三类清单，
避免“改完不复测、不知道到底修没修干净”。

```bash
# 基线：整改前扫一次，导出 JSON
python main.py scan --file app_v1.apk --format json -o before/

# 整改后再扫一次
python main.py scan --file app_v2.apk --format json -o after/

# 生成整改验证报告（Markdown，可直接交付客户）
python main.py diff --old before/app_v1.json --new after/app_v2.json \
  --format markdown -o 整改验证.md

# CI 门禁：问题数或高风险比基线多、或出现新增问题，返回非零退出码
python main.py diff --old before/app_v1.json --new after/app_v2.json --fail-on-regress
```

判定规则：高风险减少记为“改善”，高风险增加记为“恶化”；高风险持平时按问题总数变化判
“略有改善 / 略有恶化 / 无变化”。报告只反映同一规则集下的命中变化，不等同于整改完成。

### 大包模式（≥ 40 MB 自动启用）

安装包超过 40 MB 时，扫描器自动切到 `fast-large` 模式：只用 `scanner/dex_fast.py` 索引 DEX 的
字符串表 / 类型表 / 方法表三张表，不构建 androguard 对象、不解析字节码与注解，规则匹配走
`RuleEngine.match_filters()` 合并大正则预筛。

```bash
# 不需要额外参数，按体积自动判断
python main.py scan -f Anjuke.apk -o out --format json

# 报告里可自证走的是哪种模式
# "scan_mode": "fast-large", "fast_index": {...}, "rule_count": 119
```

实测（安居客 89.5 MB / 11 个 DEX / 91,744 个类）：**92–141 秒、峰值内存约 240 MB、55 项检出、14 条 SDK 命中**；
知乎 165.0 MB 118–183 秒、峰值约 341 MB、63 项检出。改动前该包用 androguard 全量解析会内存溢出。≤ 40 MB 的包仍走标准模式，结果与之前一致。

大包模式的边界要讲清楚：它能覆盖 api / string / sdk / permission 四类规则，不做控制流与数据流分析，
因此报告里不会出现"某权限被实际调用"这类动态结论。

### 稳定性与内存实测

```bash
python tools/stability_check.py path/to/app.apk --runs 2
```

同一个包连扫多次，比对 `rule_id` 集合、耗时与子进程峰值内存；不一致直接非零退出，可挂 CI。

| 样本 | 体积 | 模式 | 耗时 | 峰值内存 | 连扫一致性 |
|---|---|---|---|---|---|
| F-Droid 客户端 | 12.9 MB | standard | 48–59 s | 约 650 MB | 2 次 rule_id 完全一致 |
| Mullvad VPN | 39.0 MB | standard | 21–23 s | 约 300 MB | 2 次一致 |
| 安居客 | 89.5 MB | fast-large | 92–141 s | 约 240 MB | 2 次一致（另跑过 3 次） |
| 知乎 | 165.0 MB | fast-large | 118–183 s | 约 341 MB | 2 次一致 |

耗时按区间看：同机多次实测可差 2 倍以上（云盘首读、后台杀毒/索引）。对外承诺按最坏值——200 MB 内
5 分钟出报告（2026-12-02 11:04 这轮里最慢的是 165 MB 的知乎，293 秒；178 MB 的支付宝 218 秒）。

### 证据独立复核

```bash
python tools/verify_evidence.py --apk app.apk --report 报告.json --out verify.json
```

绕过规则引擎，直接用 AXMLPrinter 读 `AndroidManifest` 的 uses-permission 全集，再把 DEX 当字节流
搜每条命中的类描述符、方法名、权限串、SDK 特征前缀（`Lcls;->method` 拆成两段分别搜，DEX 字符串表
里本来就是两条字符串）。**退出码 0 = 每条命中都能在原始字节里再次找到**；非 0 表示有未通过项，
需人工看。四个商业包（安居客/知乎/京东/支付宝）累计 **234/234** 条命中全部通过（安居客 55、知乎 63、京东 58、支付宝 58），见
`docs/证据复核_商业包.md`。

报告侧也带证据：PDF / Excel / Markdown 每条命中附 1–3 条原始命中物，客户可以自己搜。

### 权限申请点对照表

```bash
python tools/permission_map.py --report 报告.json --format markdown
python tools/permission_map.py --report reports/*.json --output 权限对照表.md
```

只读扫描报告、不重扫包，把每条权限整理成「权限 → 申请它的类 → 归属」。证据分五级（方法级精确 /
类内引用 / 混淆或 SDK 申请点 / 仅清单声明 / 未分级），归属再回答最后那个问题——这个类是谁的：
本包命名空间（含同厂商命名空间）、R8 混淆短名（仍是自家代码，需回符号表）、第三方 SDK、非本包命名空间。
七个国内商业包实测：54 条权限里 5 条到方法级、11 条落在第三方组件或混淆类上。

### 规则冻结（数字对应哪版规则）

```bash
python tools/rule_lock.py status     # 规则是否变动，漂移则退出码 1；同时打印口令状态
python tools/rule_lock.py setpass    # 首次：在终端里交互设置解锁口令（只存 PBKDF2 哈希）
python tools/rule_lock.py freeze --note "v19.0 终版"
python tools/rule_lock.py unfreeze --pass '***' --reason "为什么要改"
```

`freeze` 把 `rules/*.yaml`、`rules/rules_manifest.json`、`scanner/rule_engine.py` 的 sha256 写进
`rules/.rule_lock.json` 并置只读；`tests/test_rule_lock.py` 会在规则漂移时让 pytest 直接红。

`unfreeze` 是闸门，要**本人在场**：必须提供 `setpass` 设过的口令（PBKDF2-SHA256，20 万次迭代，
不存明文）+ 不少于 10 个字的原因，否则退出码 2、文件一个都不动。`setpass` 只在真实终端里可用
（`sys.stdin.isatty()`），所以无人值守的会话既开不了锁、也没法偷偷先设一个口令。解冻成功会写
`rules/.rule_unfrozen.json`（谁、何时、原因、原 combined）并追加进 `docs/规则冻结记录.md`；此时
`status` 会直接说"规则处于解冻状态、这期间跑出的数字不代表冻结口径"。

> **口令不要发给任何会话，包括我。** `unfreeze --pass` 不要求交互终端——拿到口令的会话就能自己开锁，
> 闸门当场失效。要改规则时，你自己在终端跑 `setpass` 设一个只有你知道的口令，再自己跑 `unfreeze`；
> 我接手改文件时规则已经是解冻状态，改完你（或我）再 `freeze` 重锁。
>
> 也就是说：**没设口令 = 谁都解不开 = 最严状态**，这不是待办，是正常状态。只有真要改规则那天才需要设。
>
> 为什么不做"存盘的 TOTP / 密钥文件"这类免终端方案：密钥落在本机磁盘上，助手以同一用户身份运行就能读，
> 于是能自己算码、自己开锁——那是个看起来更严、实际更松的闸门。能让助手拿不到的东西，只存在人脑子里。

### 对外数字一致性（发材料前跑一次）

```bash
python tools/check_numbers.py        # 退出码非 0 = 有文档还在写旧数字
```

以 `docs/numbers.json` 为唯一口径（由 `tools/sync_numbers.py` 生成，基准数字读
`case/benchmark/benchmark_snapshot.json`），扫 README / 产品信息 / 定价 / 案例包 / 产品页里的
样本数、合计发现数、误报分母、模块数与代码行数，对不上就列出来。历史章节
（`04_口径修订记录.md`、`检测能力对照表.md`、`性能基线报告.md`）按设计跳过。

它还会比对**规则版本**：`benchmark_snapshot.json` 记着这轮数字对应的
`rule_lock_combined`，与 `rules/.rule_lock.json` 当前冻结值不一致（或规则处于解冻状态）就报
冲突——文档里的数字互相自洽，并不代表它们还成立。

`benchmark.py` 现在也是安全的：整体跑会先把上一版报告备份到 `history/`，`--sample <name>`
只写 `benchmark_report__<name>.md`、不碰整体口径文件，且带 `.run.lock` 互斥——两个会话同时跑
不会再互相覆盖成"样本数 1"。

`check_numbers.py` 还盯两件"文档自洽但口径已过期"的事：

- **样本集合**：`samples/` 里的 APK 必须和冻结快照里的样本完全一致。只往目录里丢一个新包、
  不改任何文档，17 样本的口径其实已经过期了，脚本会直接点出来。
- **快照↔numbers.json**：快照换了（样本数或合计变了）而没人重跑 `sync_numbers` 时，文档会继续
  引用旧数字，这里报冲突。

### 覆盖与误报的独立复核（绕开规则引擎）

```bash
python tools/audit_coverage.py       # 写 docs/覆盖与误报独立复核.md，约 1 分钟
```

两件事都不复用规则引擎的匹配结果：SDK 规则直接拿类路径指纹去 18 个 APK 的 DEX 字节流里搜，
权限直接读 `AndroidManifest`。产出：

- SDK 50 条规则分成"已覆盖且可复核 / 漏标 / 缺样本"三类，**缺样本的那批对外只能按"未验证"表述**；
- 只命中点号包名（如 `com.facebook.katana`）、没有类描述符的，单独列出来，不当集成证据；
- 误报分母三重验证：`must_not_find` 在样本里确实没有、在 DEX/Manifest 里搜不到、引擎也没报。

### 基准真值的逐条复核

```bash
python tools/audit_expected.py --all   # 写 docs/基准真值复核_全样本.md，约 20 秒
```

逐条核每个样本的 `must_find`：权限查 `AndroidManifest` 声明，SDK 查 DEX 里的类描述符
（只认 `com/x/y/` 形态），行为/隐私/网络类查报告给出的命中物能否在 DEX 原始字节里定位。
只要有一条锚定不到原始字节，就说明这条"该检出"站不住，召回率也就没有意义。

**2026-12-02 降级了 13 条**：keepassdx 4（BEH-009/010、COMP-002、DATA-006）、mullvad 2
（BEH-013、DATA-007）、test_app 7（BEH-008/010/012、COMP-002、DATA-001/007、NET-004）。
这些命中锚定的是 App 自己写的封装类同名方法（`ClipboardHelperKt->getClipboardText`、
`Apk->getDownloadUrl`、`Lmd5;->create`），不是系统框架 API，留在 `must_find` 里等于把
"自己写了个同名方法"算成"调用了系统 API"，会虚增召回。已移入 `optional`：must_find
139 → **126**（全部为可复核硬证据），发现数、误报分母不变，召回仍 100%。

`benchmark.py --no-scan` 现在会复用上一轮的实测耗时（否则复评会把报告里的耗时写成 0），
所以改完 expected 只需 `python benchmark.py --no-scan` 复评，不必重扫 20 分钟。

### 打包 EXE
```bash
build.bat
```
生成 `dist\App隐私合规检测.exe`（GUI）和 `dist\App隐私合规检测-CLI.exe`（命令行）

Web 版用 `App隐私合规检测-v18.spec` 打包，`console=False`：双击不会弹 DOS 窗口，
标准输出/错误写到程序目录下的 `logs\app_web.log`。客户报"点了没反应"时先看这个文件；
命令行调试直接 `python app_web_v17.py`，日志照常打在终端。


## 项目结构

```
app-privacy-checker/
├── app_web_v17.py            # Web 主入口（v18，Flask 蓝图注册 + 角色首页 + 统一扫描 + 结果/状态 API）
├── main.py                   # 命令行入口（scan / info / rules / dashboard / diff）
├── app.py                    # PySide6 桌面 GUI 入口
├── app_web.py                # 旧版 Web（v8，已弃用，仅保留对照）
├── build.bat / *.spec        # PyInstaller 打包脚本
├── requirements.txt          # 运行时依赖清单
├── requirements-dev.txt      # 开发/测试/打包工具（继承运行时依赖）
├── scanner/                  # 扫描引擎（59 个 Python 模块：APK/IPA 解析、规则引擎、代码审计、
│                             #   漏洞扫描、AI 分析/误报过滤、报告生成、历史管理、任务队列等）
├── gui/                      # 图形界面（主窗口、扫描工作线程、规则编辑器、批量任务对话框）
├── rules/                    # 检测规则（7 个 yaml，119 条）
│   ├── permissions.yaml      # 权限检测 15条
│   ├── sdk.yaml              # SDK 检测 12条
│   ├── sdk_extended.yaml     # SDK 扩展 38条
│   ├── behavior.yaml         # 敏感行为 14条
│   ├── component.yaml        # 组件配置 11条
│   ├── network_data.yaml     # 网络与数据 14条
│   └── privacy_compliance.yaml # 隐私合规 15条
├── templates/ static/        # Web 页面模板与静态资源
├── tests/                    # pytest 测试（Web e2e / 认证 / 规则完整性 / RASP 与 CVE 口径 / 导出格式，共 973 项测试）
└── docs/                     # 文档
    ├── 用户手册.md            # 使用手册
    └── CHANGELOG.md          # 更新日志
```

## 合规依据

- 《中华人民共和国个人信息保护法》
- 《中华人民共和国网络安全法》
- 《中华人民共和国数据安全法》
- 《App违法违规收集使用个人信息行为认定方法》
- 《信息安全技术 个人信息安全规范》（GB/T 35273）
- 《生成式人工智能服务管理暂行办法》

## 免责声明

本工具仅限检测自己拥有或已获授权的应用，不得用于未经授权的应用分析。检测结果仅供参考，不构成法律意见。

## 授权

本软件为商业授权，按份出售。源码在本仓库公开可见，用于评审与技术展示——**可见不等于开源**，除 `LICENSE` 授予的权利外，未授予任何使用、复制、修改或分发许可。一份授权对应一个购买主体，可在内部使用并按其客户数量交付检测报告；未经书面许可不得复制、分发、转售或再许可。条款见 `LICENSE`。此前以 MIT 发布的副本，其已获授权不受影响。

## 文档

全部文档在 [`docs/README.md`](docs/README.md) 有索引，标了每份是现行口径还是历史快照。最常被问到的几份：

- [`QUICKSTART.md`](QUICKSTART.md) — 最短路径跑起来
- [`docs/用户手册.md`](docs/用户手册.md) — 完整使用手册（v19.32）
- [`docs/CHANGELOG.md`](docs/CHANGELOG.md) — 40 个版本的变更记录，每版写清改了什么、为什么改
- [`docs/基准真值复核_全样本.md`](docs/基准真值复核_全样本.md) — 20 个样本 139 条 must_find 的逐条证据核验
- [`docs/numbers.json`](docs/numbers.json) — 对外数字的唯一口径

## 版本历史

完整记录（含 v18.1–v19.32 共 40 个版本）见 [`docs/CHANGELOG.md`](docs/CHANGELOG.md)。几个大的节点：

- **v19.32**：iOS IPA 接入 FairPlay 加密检测（`LC_ENCRYPTION_INFO` / `cryptid=1`），字符串类规则在加密包上一律降级为「需解密包」，不再报「缺失」
- **v19.x**：7 种报告格式章节契约统一、P0/P1/P2 七格式一致守卫、规则集指纹
- **v18.0**：Flask Web 主入口（`app_web_v17.py`），角色化首页、统一扫描上传、扫描任务状态/结果 API，接入 AI 分析与误报过滤；pytest 覆盖 Web e2e / 引擎 / AI 模块共 46 项；真实 APK 静态扫描链路实测通过，androguard 内部日志降噪，界面截图见 `docs/screenshots/`
- **v5.0**：命令行全面增强、规则扩充到121条、打包优化
- **v4.0**：隐私政策智能分析、多格式导出、规则编辑器、重打包检测、任务队列、数据仪表盘
- **v3.0**：iOS IPA 支持、HTML 报告、批量对比、签名加固、历史管理
- **v2.0**：GUI 界面、批量扫描、规则配置、打包脚本
- **v1.0**：APK 扫描引擎、规则引擎、Word 报告


