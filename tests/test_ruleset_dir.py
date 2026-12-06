# -*- coding: utf-8 -*-
"""自定义规则集（CLI --rules 目录）的指纹与条数。

报告自证"用的是哪一版规则"——但如果本次扫描用的是自定义规则目录，
报告印默认目录的锁值就是在自证成另一套规则的结果。这里钉住：
  · 传目录时指纹按该目录算、条数按该目录 manifest、locked=False；
  · 默认目录不受影响，仍等于 rule_lock 的 combined；
  · main.py 必须把本次 rules_dir 传进去，而不是让 scanner 自己算默认的。
"""
import json
import os
import shutil
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import ruleset  # noqa: E402


def _make_custom_dir(tmp_path, count=3):
    d = tmp_path / "my_rules"
    d.mkdir()
    src = sorted(n for n in os.listdir(os.path.join(ROOT, "rules")) if n.endswith(".yaml"))[0]
    shutil.copy(os.path.join(ROOT, "rules", src), str(d / src))
    (d / "rules_manifest.json").write_text(
        json.dumps({"_total": {"count": count}}), encoding="utf-8")
    return str(d)


@pytest.mark.unit
def test_custom_dir_has_own_fingerprint(tmp_path):
    custom = _make_custom_dir(tmp_path)
    cinfo = ruleset.ruleset_info(custom)
    dinfo = ruleset.ruleset_info()
    assert cinfo["locked"] is False
    assert cinfo["rules"] == 3
    assert cinfo["rule_files"] == 1
    assert cinfo["sha256"] and cinfo["sha256"] != dinfo["sha256"]
    assert cinfo["source"].endswith("my_rules")


@pytest.mark.unit
def test_default_dir_stays_locked():
    info = ruleset.ruleset_info()
    assert info["locked"] is True
    assert info["source"] == "rules/"


@pytest.mark.unit
def test_describe_marks_custom_ruleset(tmp_path):
    custom = _make_custom_dir(tmp_path)
    assert "自定义规则集" in ruleset.describe(ruleset.ruleset_info(custom))
    assert "自定义" not in ruleset.describe(ruleset.ruleset_info())


@pytest.mark.unit
def test_main_passes_rules_dir_into_report_fingerprint():
    """源码级守卫：main 必须用本次 --rules 目录覆盖 scan_data.ruleset。

    早先 scan_data 的 ruleset 是 scanner 内部无参算的，用自定义目录扫描时
    报告会印默认目录的锁值——指纹和结论对不上，复核就断了。
    """
    src = open(os.path.join(ROOT, "main.py"), encoding="utf-8").read()
    assert 'scan_data["ruleset"] = ruleset_info(rules_dir)' in src
    assert 'scan_data["scanned_at"]' in src
