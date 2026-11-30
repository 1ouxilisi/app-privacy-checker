# -*- coding: utf-8 -*-
"""RASP 与 CVE 口径自证：对外说"35 RASP 规则 / 79 条 CVE"必须能和数据文件对上。

这两个数字以前是"头上有、引擎里没有"：dashboard 写 35 RASP，引擎实际只跑代码里的
10 条内置规则；写 200+ CVE，数据库里只有 79 条。测试把它们钉住，改数据不回头改
文档就会红。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def load_json(name):
    with io.open(os.path.join(ROOT, "data", name), encoding="utf-8") as f:
        return json.load(f)


def test_rasp_engine_loads_all_rules_from_file():
    from scanner.runtime_protection import RASPEngine

    data = load_json("rasp_rules.json")
    engine = RASPEngine()
    assert len(engine.rules) == len(data["rules"]), (
        "RASP 引擎规则数 %d 与 data/rasp_rules.json 的 %d 不一致"
        % (len(engine.rules), len(data["rules"]))
    )


def test_rasp_rules_have_required_fields():
    data = load_json("rasp_rules.json")
    for r in data["rules"]:
        assert r.get("rule_id"), r
        assert r.get("hook_point"), r
        assert int(r.get("threshold") or 1) >= 1, r


def test_cve_database_count_matches_documented_number():
    db = load_json("vulnerability_database.json")
    total = db.get("total_cves")
    comps = db.get("components") or {}
    comps = list(comps.values()) if isinstance(comps, dict) else comps
    counted = sum(len(c.get("cves") or c.get("vulnerabilities") or []) for c in comps)
    assert total == counted, "声明 %s 条 CVE，组件里实际 %d 条" % (total, counted)

    # 文档/模板里不允许再出现旧的虚标
    stale = []
    for rel in ["templates/v17_dashboard.html", "templates/landing_page.html"]:
        p = os.path.join(ROOT, rel)
        if os.path.exists(p):
            t = io.open(p, encoding="utf-8").read()
            if "200+" in t:
                stale.append(rel)
    assert not stale, "以下模板仍在使用虚标的 200+ CVE: %s" % stale
