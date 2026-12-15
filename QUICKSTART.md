# App隐私合规检测系统 v19.32 - 快速开始

## 5分钟跑起来

### 方式一：本地运行（推荐新手）

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 1.5 自检（确认这包是它声称的那一版，报告栈能用）
python tools/verify_package.py --expect-version 19.32

# 2. 启动Web服务
python app_web_v17.py

# 3. 打开浏览器访问
# http://localhost:5000
```

### 方式二：Docker运行（推荐生产环境）

```bash
# 构建并启动
docker-compose up -d

# 访问
# http://localhost:5000

# 查看日志
docker-compose logs -f

# 停止
docker-compose down
```

### 方式三：Docker + Nginx（生产环境推荐）

```bash
# 生成自签名SSL证书（测试用）
mkdir -p ssl
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout ssl/key.pem -out ssl/cert.pem -subj "/CN=localhost"

# 启动（含Nginx）
docker-compose --profile with-nginx up -d

# 访问
# HTTP: http://localhost （自动跳转到HTTPS）
# HTTPS: https://localhost
```

## 系统要求

- Python 3.8+（推荐 3.10+）
- 内存：最低 2GB，推荐 4GB+
- 磁盘：200MB+
- 操作系统：Windows / Linux / macOS

## 核心功能

- **双平台扫描**：Android APK + iOS IPA
- **119条检测规则**：权限/数据收集/第三方SDK/网络传输/存储安全/代码安全
- **大包自动降级解析**：≥40MB 的包自动切快速索引模式，89.5MB 实测约 92 秒、165MB 约 120 秒，峰值内存约 240–341MB（标准模式扫 12.9MB 包峰值反而约 650MB，因为要建 androguard 对象）
- **稳定性可复现**：`python tools/stability_check.py <apk> --runs 2` 连扫比对 rule_id 集合，不一致非零退出
- **命中结构分析**：高危占比 + 三档数量 + 整改优先级(P0/P1/P2) + 整改计划 + 误报过滤（本地规则推算；配了 LLM API Key 才追加未核验的大模型补充，不产出合规评分）
- **组件与密钥**：42 个组件 / 79 条 CVE 按类描述符边界匹配（版本未知只标「需人工确认」）+ DEX 字符串表密钥扫描（命中打码），单列一节、不并入风险统计
- **7 种报告格式**：Word / PDF / HTML / Markdown（文档型，章节一致）+ JSON / CSV / Excel（数据载体）
- **Web界面 + REST API**：支持私有化部署

## 目录结构

```
AppPrivacyChecker-v18/
├── app_web_v17.py      # Web主入口
├── requirements.txt     # Python依赖
├── Dockerfile           # Docker构建
├── docker-compose.yml   # Docker Compose配置
├── nginx.conf           # Nginx反向代理配置
├── .env.example         # 环境变量示例
├── scanner/             # 核心模块（62 个扫描引擎模块）
├── templates/           # Web 页面模板（10 个 HTML，清单见 templates/README.md）
├── rules/               # 检测规则（7套YAML）
├── data/                # 数据文件（漏洞库等）
├── docs/                # 文档（用户手册/法律文件等）
├── tools/               # 工具脚本
└── tests/               # 测试用例（75 个测试文件，881 条用例）
```

## 环境变量配置

复制 `.env.example` 为 `.env` 并修改。下面这些变量在代码里真实读取，改了就生效：

```bash
SECRET_KEY=your-secret-key-here     # 不设则每次启动随机生成
HOST=127.0.0.1                      # 默认只听本机；对局域网/外网开放改成 0.0.0.0（无登录鉴权，需自备反代与访问控制）
PORT=5000
MAX_UPLOAD_MB=200                   # 超过直接 413，不会拖死进程
PRIVACY_CHECKER_KEEP_RESULTS=50     # 只留最近 N 份结果，旧的自动清
FLASK_DEBUG=false
```

## 常见问题

**Q: 启动报错 `ModuleNotFoundError: No module named 'flask'`**
A: 运行 `pip install -r requirements.txt` 安装依赖。

**Q: 扫描大APK时内存不足**
A: ≥40MB 的包会自动切大包模式（只索引三张 DEX 表，不建解析对象），实测 89.5MB 峰值内存约 240MB；标准模式（<40MB）因为走 androguard 全量解析，12.9MB 包峰值约 650MB，建议机器留 1GB 以上余量。若仍不足，先确认扫的是本地磁盘副本而不是网盘同步目录；必要时用 `python main.py scan -f big.apk --quiet` 单独跑，避免与其他任务并发。

**Q: PDF报告中文乱码**
A: Docker镜像已内置中文字体。本地运行请安装中文字体（Windows默认有，Linux需安装 `fonts-wqy-zenhei`）。

**Q: 如何开启Debug模式**
A: 设置环境变量 `FLASK_DEBUG=true` 后启动。生产环境请勿开启。

## 技术支持

- 文档：见 `docs/` 目录
- 用户手册：`docs/用户手册.md`
- 规则清单（119 条逐条）：`docs/规则清单.md`
- 文档总索引：`docs/README.md`

## 版本信息

- 当前版本：v19.32
- 代码规模：2.3 万行 / 52模块 / 46个测试
- 最后更新：2026-08-26
