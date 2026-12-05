@echo off
chcp 65001 >nul
echo ========================================
echo   App 隐私合规检测工具 v19.19 - Web 版本
echo ========================================
echo.

REM 检查 Flask 是否已安装
python -c "import flask" 2>nul
if errorlevel 1 (
    echo [信息] 正在安装 Flask...
    pip install flask
)

REM 检查 reportlab 是否已安装（PDF导出需要）
python -c "import reportlab" 2>nul
if errorlevel 1 (
    echo [信息] 正在安装 reportlab（PDF导出）...
    pip install reportlab
)

echo.
echo [启动] Web 服务启动中...
echo [访问] http://127.0.0.1:5000
echo [提示] 按 Ctrl+C 停止服务
echo.

REM 启动 Web 服务（v18 主入口）
python app_web_v17.py

pause
