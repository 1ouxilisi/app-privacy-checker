# -*- coding: utf-8 -*-
"""打包口径护栏：防止"双击启动弹黑窗"和版本号再次写死。

背景：v18 的 PyInstaller 配置曾经是 console=True，双击 exe 会先弹一个
DOS 控制台窗口，扫描时也能看到它，客户第一眼就当成半成品。同时
版本号在多个文件里各写一份，改一次漏一处。这两条都在这里钉住。
"""
import io
import os
import re
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with io.open(os.path.join(PROJECT_ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _spec_path():
    for name in os.listdir(PROJECT_ROOT):
        if name.endswith(".spec") and "v18" in name:
            return name
    pytest.fail("找不到 v18 的 PyInstaller spec 文件")


def test_spec_is_windowed_no_console():
    spec = _read(_spec_path())
    assert re.search(r"console\s*=\s*False", spec), "打包版必须 console=False，否则双击会弹 DOS 窗口"
    assert not re.search(r"console\s*=\s*True", spec)


def test_spec_entry_is_web_launcher():
    spec = _read(_spec_path())
    assert "app_web_v17.py" in spec


def test_launcher_redirects_streams_when_frozen():
    src = _read("app_web_v17.py")
    assert "_ensure_streams()" in src, "无控制台打包后必须把 stdout/stderr 重定向到日志文件"
    assert "logs" in src and "app_web.log" in src


def test_launcher_version_from_single_source():
    src = _read("app_web_v17.py")
    assert "from scanner.version import __version__" in src
    assert 'TOOL_VERSION = "v" + __version__' in src
    # 不允许再出现写死的对外版本号字面量
    assert not re.search(r'["\']v18\.\d+["\']', src)


def test_version_module_is_loaded_and_parseable():
    sys.path.insert(0, PROJECT_ROOT)
    from scanner.version import __version__

    assert re.fullmatch(r"\d+\.\d+", __version__), "对外版本号格式应为 主.次，例如 18.3"
