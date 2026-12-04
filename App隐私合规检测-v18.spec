# -*- mode: python ; coding: utf-8 -*-
# v19.11 Web版 PyInstaller 打包配置
# 用法: pyinstaller App隐私合规检测-v18.spec

a = Analysis(
    ['app_web_v17.py'],
    pathex=[],
    binaries=[],
    datas=[
        ('rules', 'rules'),
        ('scanner', 'scanner'),
        ('templates', 'templates'),
        ('data', 'data'),
        ('docs', 'docs'),
        ('tools', 'tools'),
    ],
    hiddenimports=[
        'androguard', 'androguard.core', 'androguard.core.bytecodes',
        'lxml', 'jinja2', 'openpyxl', 'flask', 'reportlab',
        'yaml', 'requests', 'numpy',
        'scanner.ai_analyzer', 'scanner.ai_filter', 'scanner.ai_config',
        'scanner.ai_report_enhancer', 'scanner.web_scan_service',
        'scanner.security_hardening', 'scanner.vulnerability_db_loader',
    ],
    collect_submodules=['androguard', 'flask'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='App隐私合规检测-v18',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
