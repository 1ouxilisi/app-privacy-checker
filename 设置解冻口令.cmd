@echo off
chcp 65001 >nul
cd /d "E:\BaiduNetdiskDownload\yuanbao\app-privacy-checker"
echo.
echo 设置规则解冻口令（交互式输入，不回显，需要连输两遍）
echo 口令至少 8 位，自己现想一个——不要用聊天里说过的那几个，
echo 也不要把口令发给任何会话：拿到口令的会话就能自己开锁。
echo.
python tools\rule_lock.py setpass %*
echo.
pause