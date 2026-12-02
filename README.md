# App 隐私合规检测工具 v18.0

一款面向企业和开发者的 **App 隐私合规自动化检测工具**，支持 Android APK 和 iOS IPA 双平台静态扫描，119 条检测规则，6 种报告格式（另支持 Markdown），静态代码与配置分析，隐私政策智能分析，重打包检测，数据仪表盘。

## 界面预览

| 首页（角色选择） | 统一扫描页 |
|---|---|
| ![首页](docs/screenshots/privacy-checker-home.png) | ![统一扫描页](docs/screenshots/privacy-checker-scan.png) |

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

### 6 种报告格式
- **Word**：正式合规报告，适合提交监管
- **HTML**：交互式报告，图表可视化，筛选搜索
- **PDF**：合规评分摘要、权限清单、整改建议等分页报告
- **JSON**：结构化数据，适合 CI/CD 集成
- **CSV**：表格格式，适合 Excel 分析
- **Excel**：3 个 Sheet（汇总/详细/整改清单），带颜色标注
- **Markdown**（附加）：贴进工单 / 文档系统用，--format markdown

### 智能分析
- **隐私政策分析**：URL 提取、内容抓取、10 项必备条款检测、高风险表述识别、百分制评分+A-F 等级
- **重打包检测**：9 种工具残留识别、签名一致性、Manifest 篡改、DEX 完整性、风险评分
- **签名加固检测**：9 家加固厂商识别、混淆程度评估、硬编码密钥检测

### 企业级功能
- **批量扫描**：目录批量、递归扫描、任务队列
- **历史管理**：SQLite 存储、版本对比、趋势分析
- **数据仪表盘**：综合合规评分、风险趋势图、高风险应用 TOP10
- **规则编辑器**：GUI 可视化增删改规则，无需手写 YAML
- **CI/CD 集成**：静默模式、退出码、命令行全功能

## 快速开始

### 环境要求
- Python 3.8+
- Windows / macOS / Linux

### 安装依赖
```bash
pip install -r requirements.txt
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
```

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

### 规则冻结（数字对应哪版规则）

```bash
python tools/rule_lock.py status     # 规则是否变动，漂移则退出码 1；同时打印 combined 前 8 位
python tools/rule_lock.py freeze --note "v18.3 终版"
python tools/rule_lock.py unfreeze --confirm <combined 前 8 位> --reason "为什么要改"
```

`freeze` 把 `rules/*.yaml`、`rules/rules_manifest.json`、`scanner/rule_engine.py` 的 sha256 写进
`rules/.rule_lock.json` 并置只读；`tests/test_rule_lock.py` 会在规则漂移时让 pytest 直接红。

`unfreeze` 是闸门：必须带当前冻结 `combined` 的前 8 位（`status` 会打印）和不少于 10 个字的原因，
两者不对就退出码 2、文件一个都不动。通过后会写 `rules/.rule_unfrozen.json`（谁、何时、原因、原
combined），并把同一份信息追加到 `docs/规则冻结记录.md`；此时 `status` 会直接告诉你"规则处于解冻
状态、这期间跑出的数字不代表冻结口径"。对外材料里的每个数字都能对应到一次冻结快照，不会再出现
"报告刚发出去、规则已经变了"。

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

### 打包 EXE
```bash
build.bat
```
生成 `dist\App隐私合规检测.exe`（GUI）和 `dist\App隐私合规检测-CLI.exe`（命令行）

## 项目结构

```
app-privacy-checker/
├── app_web_v17.py            # Web 主入口（v18，Flask 蓝图注册 + 角色首页 + 统一扫描 + 结果/状态 API）
├── main.py                   # 命令行入口（v5.0 子命令架构）
├── app.py                    # PySide6 桌面 GUI 入口
├── app_web.py                # 旧版 Web（v8，已弃用，仅保留对照）
├── build.bat / *.spec        # PyInstaller 打包脚本
├── requirements.txt          # 依赖清单
├── scanner/                  # 扫描引擎（54 个 Python 模块：APK/IPA 解析、规则引擎、代码审计、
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
├── tests/                    # pytest 测试（Web e2e / 认证 / 规则完整性 / RASP 与 CVE 口径 / 导出格式，共 52 项）
└── docs/                     # 文档
    ├── USER_MANUAL.md        # 使用手册
    ├── PRODUCT_INFO.md       # 产品介绍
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

## 版本历史

- **v18.0**：Flask Web 主入口（`app_web_v17.py`），角色化首页、统一扫描上传、扫描任务状态/结果 API，接入 AI 分析与误报过滤；pytest 覆盖 Web e2e / 引擎 / AI 模块共 46 项；真实 APK 静态扫描链路实测通过，androguard 内部日志降噪，界面截图见 `docs/screenshots/`
- **v5.0**：命令行全面增强、规则扩充到121条、打包优化
- **v4.0**：隐私政策智能分析、多格式导出、规则编辑器、重打包检测、任务队列、数据仪表盘
- **v3.0**：iOS IPA 支持、HTML 报告、批量对比、签名加固、历史管理
- **v2.0**：GUI 界面、批量扫描、规则配置、打包脚本
- **v1.0**：APK 扫描引擎、规则引擎、Word 报告


