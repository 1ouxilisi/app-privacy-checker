# -*- coding: utf-8 -*-
"""check_numbers 的规则版本护栏：数字 ↔ 规则版本必须对得上。"""

import json
import os

import tools.check_numbers as cn


def _fake(tmp_path, snap_combined, lock_combined):
    bench = tmp_path / "bench"
    bench.mkdir()
    (bench / "benchmark_snapshot.json").write_text(
        json.dumps({"samples": 17, "findings_total": 379,
                    "rule_lock_combined": snap_combined}), encoding="utf-8")
    root = tmp_path / "repo"
    (root / "rules").mkdir(parents=True)
    if lock_combined is not None:
        (root / "rules" / ".rule_lock.json").write_text(
            json.dumps({"combined": lock_combined}), encoding="utf-8")
    old_root, old_bench = cn.ROOT, cn.BENCH_DIR
    cn.ROOT, cn.BENCH_DIR = str(root), str(bench)
    return old_root, old_bench


def test_same_version_passes(tmp_path):
    old = _fake(tmp_path, "b41d1bc5" + "0" * 56, "b41d1bc5" + "0" * 56)
    try:
        assert cn.check_rule_version() == []
    finally:
        cn.ROOT, cn.BENCH_DIR = old


def test_version_mismatch_flags(tmp_path):
    old = _fake(tmp_path, "18bb86fe" + "0" * 56, "b41d1bc5" + "a" * 56)
    try:
        out = cn.check_rule_version()
        assert out, "规则版本不一致时必须报冲突"
        assert "18bb86fe" in out[0][3] and "b41d1bc5" in out[0][3]
    finally:
        cn.ROOT, cn.BENCH_DIR = old


def test_unfrozen_rules_flag(tmp_path):
    old = _fake(tmp_path, "b41d1bc5" + "0" * 56, None)
    try:
        out = cn.check_rule_version()
        assert out and "未冻结" in out[0][3]
    finally:
        cn.ROOT, cn.BENCH_DIR = old


def _write_doc(tmp_path, text):
    p = tmp_path / "README.md"
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_py_files_mismatch_flags(tmp_path):
    p = _write_doc(tmp_path, "- 54 scanner modules, 99 Python files, 26,354 lines\n")
    out = cn.check(p, {"py_files": 95, "tests": 108})
    assert out, "文件数不一致必须报冲突"
    assert any("文件数" in o[2] for o in out)


def test_tests_mismatch_flags(tmp_path):
    p = _write_doc(tmp_path, "- 99 tests passing; 18 benchmark samples\n")
    out = cn.check(p, {"py_files": 95, "tests": 108})
    assert out, "测试数不一致必须报冲突"
    assert any("测试数" in o[2] for o in out)


def test_matching_scale_passes(tmp_path):
    p = _write_doc(tmp_path, "- 95 Python files, 26,354 lines; 108 tests passing\n")
    out = cn.check(p, {"py_files": 95, "tests": 108, "code_lines": 26354})
    assert out == []

