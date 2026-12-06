@echo off
chcp 65001 >nul
echo ========================================
echo   App 隐私合规检测工具 v19.28
echo   命令行模式
echo ========================================
echo.
python main.py %*
echo.
pause
