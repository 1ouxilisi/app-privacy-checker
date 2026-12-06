@echo off
chcp 65001 >nul
echo ============================================================
echo   App 隐私合规检测工具 v19.31 - PyInstaller 打包脚本
echo ============================================================
echo.

REM 检查 Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [错误] 未找到 Python，请先安装 Python 3.8+
    pause
    exit /b 1
)

REM 检查 PyInstaller
python -c "import PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo [信息] 正在安装 PyInstaller...
    pip install pyinstaller
)

REM 清理旧的构建文件
echo [信息] 清理旧的构建文件...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist "App隐私合规检测.spec" del /q "App隐私合规检测.spec"

REM 创建版本信息文件
echo [信息] 生成版本信息...
(
echo VSVersionInfo(
echo   ffi=FixedFileInfo(
echo     filevers=(19, 3, 0, 0),
echo     prodvers=(19, 3, 0, 0),
echo     mask=0x3f,
echo     flags=0x0,
echo     OS=0x40004,
echo     fileType=0x1,
echo     subtype=0x0,
echo     date=(0, 0)
echo   ),
echo   kids=[
echo     StringFileInfo(
echo       [
echo       StringTable(
echo         u'080404B0',
echo         [StringStruct(u'CompanyName', u'App Privacy Checker'),
echo         StringStruct(u'FileDescription', u'App 隐私合规检测工具'),
echo         StringStruct(u'FileVersion', u'19.31.0.0'),
echo         StringStruct(u'InternalName', u'AppPrivacyChecker'),
echo         StringStruct(u'LegalCopyright', u'Copyright (C) 2026'),
echo         StringStruct(u'OriginalFilename', u'App隐私合规检测.exe'),
echo         StringStruct(u'ProductName', u'App 隐私合规检测工具'),
echo         StringStruct(u'ProductVersion', u'19.31.0.0')])
echo       ]),
echo     VarFileInfo([VarStruct(u'Translation', [2052, 1200])])
echo   ]
echo )
) > version_info.txt

REM 打包 GUI 版本（单文件，无控制台）
echo.
echo [信息] 正在打包 GUI 版本（单文件，无控制台）...
python -m PyInstaller ^
  --onefile ^
  --windowed ^
  --name "App隐私合规检测" ^
  --version-file version_info.txt ^
  --add-data "rules;rules" ^
  --add-data "scanner;scanner" ^
  --add-data "gui;gui" ^
  --hidden-import androguard ^
  --hidden-import lxml ^
  --hidden-import jinja2 ^
  --hidden-import openpyxl ^
  --collect-submodules androguard ^
  app.py

if errorlevel 1 (
    echo [错误] GUI 版本打包失败
    pause
    exit /b 1
)

echo [成功] GUI 版本打包完成: dist\App隐私合规检测.exe

REM 打包 CLI 版本（单文件，带控制台）
echo.
echo [信息] 正在打包 CLI 版本（单文件，带控制台）...
python -m PyInstaller ^
  --onefile ^
  --console ^
  --name "App隐私合规检测-CLI" ^
  --version-file version_info.txt ^
  --add-data "rules;rules" ^
  --add-data "scanner;scanner" ^
  --add-data "gui;gui" ^
  --hidden-import androguard ^
  --hidden-import lxml ^
  --hidden-import jinja2 ^
  --hidden-import openpyxl ^
  --collect-submodules androguard ^
  main.py

if errorlevel 1 (
    echo [错误] CLI 版本打包失败
    pause
    exit /b 1
)

echo [成功] CLI 版本打包完成: dist\App隐私合规检测-CLI.exe

REM 复制规则和文档到 dist
echo.
echo [信息] 复制规则文件和文档...
if not exist "dist\rules" mkdir "dist\rules"
xcopy /s /y /q rules dist\rules\ >nul
if not exist "dist\docs" mkdir "dist\docs"
xcopy /s /y /q docs dist\docs\ >nul
copy /y README.md dist\README.md >nul
copy /y requirements.txt dist\requirements.txt >nul

REM 清理临时文件
echo [信息] 清理临时文件...
del /q version_info.txt >nul 2>&1
if exist build rmdir /s /q build

echo.
echo ============================================================
echo   打包完成！
echo ============================================================
echo   GUI 版本: dist\App隐私合规检测.exe
echo   CLI 版本: dist\App隐私合规检测-CLI.exe
echo   规则目录: dist\rules\
echo   文档目录: dist\docs\
echo ============================================================
echo.
pause
