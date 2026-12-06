# -*- coding: utf-8 -*-
"""交付包自检脚本（tools/verify_package.py）本身也要有测试。

它是对外承诺「这包能交付」的那条命令，自己坏了比没有更糟：
版本对不上、规则锁对不上、报告生成不出来，都必须退非零。
"""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _load():
    spec = importlib.util.spec_from_file_location(
        "verify_package_under_test", os.path.join(ROOT, "tools", "verify_package.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.results.clear()
    return mod


@pytest.mark.unit
def test_version_check_passes_for_current_version():
    from scanner.version import __version__
    vp = _load()
    assert vp.check_version(__version__) is True


@pytest.mark.unit
def test_version_check_fails_when_expect_mismatch():
    vp = _load()
    assert vp.check_version("0.0.0") is False
    failed = [r for r in vp.results if not r[1]]
    assert any("0.0.0" in name for name, _, _ in failed)


@pytest.mark.unit
def test_rule_lock_matches_report_fingerprint():
    """自检里这条最关键：报告印的规则集指纹必须等于冻结锁算的。"""
    vp = _load()
    assert vp.check_rule_lock() is True


@pytest.mark.unit
def test_report_stack_smoke(tmp_path):
    vp = _load()
    assert vp.check_reports(str(tmp_path)) is True
    names = set(os.listdir(tmp_path))
    for f in ("r.docx", "r.html", "r.pdf", "r.json", "r.csv", "r.xlsx", "r.md"):
        assert f in names
    assert "selfcheck" in names


@pytest.mark.unit
def test_section_order_check(tmp_path):
    """v19.25 新增项：四格式章节顺序。客户拿到包跑自检，靠这一项确认
    "Word/HTML/Markdown/PDF 是同一份报告"，不是四个长得像的东西。"""
    vp = _load()
    assert vp.check_section_order(str(tmp_path)) is True
    assert any("章节顺序" in name and ok for name, ok, _ in vp.results)
    for f in ("r.docx", "r.html", "r.md", "r.pdf"):
        assert f in set(os.listdir(tmp_path))


@pytest.mark.unit
def test_main_exit_zero_on_this_repo():
    vp = _load()
    sys.argv = ["verify_package.py", "--expect-version",
                __import__("scanner.version", fromlist=["__version__"]).__version__]
    assert vp.main() == 0
