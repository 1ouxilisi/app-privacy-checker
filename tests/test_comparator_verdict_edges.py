# -*- coding: utf-8 -*-
"""版本对比器的边界分支隔离测试。

既有测试覆盖 added/fixed/persisted 拆分、风险统计与 improved/regressed/unchanged
判定；这里补齐：
- ``_signed`` 正负号格式（零不带号、正带 +、负带 -）
- high 持平但总数增减时的 slightly_improved / slightly_regressed 判定
- 纯文本差异报告结构
- ``compare_from_files`` 两文件静态对比
"""
import json

from scanner.result_comparator import ResultComparator, _signed


def _result(rid, risk, match_count=1):
    return {"id": rid, "name": "问题" + rid, "risk_level": risk,
            "match_count": match_count}


def test_signed_format():
    assert _signed(0) == "0"
    assert _signed(2) == "+2"
    assert _signed(-3) == "-3"


def test_verdict_slightly_improved_when_high_flat_total_down():
    cmp = ResultComparator()
    cmp.set_old([], summary={"total": 3, "high": 0})
    cmp.set_new([], summary={"total": 1, "high": 0})
    assert cmp.compare()["verdict"] == "slightly_improved"


def test_verdict_slightly_regressed_when_high_flat_total_up():
    cmp = ResultComparator()
    cmp.set_old([], summary={"total": 1, "high": 0})
    cmp.set_new([], summary={"total": 3, "high": 0})
    assert cmp.compare()["verdict"] == "slightly_regressed"


def test_generate_report_text_structure():
    cmp = ResultComparator()
    cmp.set_old([_result("A", "high"), _result("B", "medium")],
                summary={"total": 2, "high": 1, "medium": 1},
                scan_data={"version_name": "1.0.0"})
    cmp.set_new([_result("B", "medium"), _result("C", "low")],
                summary={"total": 2, "high": 0, "medium": 1, "low": 1},
                scan_data={"version_name": "1.0.1"})
    text = cmp.generate_report()
    assert "检测结果版本差异对比报告" in text
    assert "1.0.0" in text and "1.0.1" in text
    assert "总体判定" in text
    assert "新增问题" in text and "已修复" in text


def test_compare_from_files(tmp_path):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps({
        "summary": {"total": 2, "high": 1, "medium": 1},
        "results": [_result("A", "high"), _result("B", "medium")],
    }, ensure_ascii=False), encoding="utf-8")
    new.write_text(json.dumps({
        "summary": {"total": 2, "medium": 1, "low": 1},
        "results": [_result("B", "medium"), _result("C", "low")],
    }, ensure_ascii=False), encoding="utf-8")

    diff = ResultComparator.compare_from_files(str(old), str(new))
    assert [r["id"] for r in diff["added"]] == ["C"]
    assert [r["id"] for r in diff["fixed"]] == ["A"]
    assert [p["id"] for p in diff["persisted"]] == ["B"]
