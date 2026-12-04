# App 隐私合规检测工具 v19.4 - Dockerfile
# 多阶段构建，减小镜像体积

# 阶段1: 构建阶段
FROM python:3.11-slim AS builder

WORKDIR /app

# 安装编译依赖
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# 复制依赖文件
COPY requirements.txt .

# 安装Python依赖到临时目录（含gunicorn生产服务器）
RUN pip install --prefix=/install --no-cache-dir -r requirements.txt
RUN pip install --prefix=/install --no-cache-dir gunicorn

# 阶段2: 运行阶段
FROM python:3.11-slim

WORKDIR /app

# 安装运行时依赖（中文字体支持）
RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-wqy-zenhei \
    fonts-wqy-microhei \
    && rm -rf /var/lib/apt/lists/*

# 从构建阶段复制Python包
COPY --from=builder /install /usr/local

# 复制应用代码
COPY . .

# 创建必要目录
RUN mkdir -p /app/web_uploads /app/web_results /app/output /app/plugins /app/uploads /app/reports

# 设置环境变量
ENV PYTHONUNBUFFERED=1
ENV FLASK_APP=app_web_v17.py
ENV FLASK_ENV=production
ENV SECRET_KEY=change-this-in-production
ENV MAX_CONTENT_LENGTH=524288000

# 暴露端口
EXPOSE 5000

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/')" || exit 1

# 使用gunicorn运行（生产环境）
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "4", "--timeout", "300", "--access-logfile", "-", "--error-logfile", "-", "app_web_v17:app"]
