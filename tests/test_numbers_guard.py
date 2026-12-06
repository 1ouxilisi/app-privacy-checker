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


def test_merge_bench_fallback_keeps_old():
    """取不到基准快照时，不能把已有基准口径写成空。"""
    import tools.sync_numbers as sn

    nums, kept = sn.merge_bench_fallback(
        {"py_files": 98, "tests": 189},
        {"bench_samples": 18, "bench_recall": 100.0, "bench_findings": 396,
         "fp_perm": "236", "fp_sdk": "942"},
    )
    assert kept == list(sn.BENCH_KEYS)
    assert nums["bench_samples"] == 18
    assert nums["bench_recall"] == 100.0
    assert nums["bench_findings"] == 396
    assert nums["fp_perm"] == "236"
    assert nums["fp_sdk"] == "942"


def test_merge_bench_fallback_prefers_fresh_values():
    """实测值优先，旧值只在缺字段时兜底。"""
    import tools.sync_numbers as sn

    nums, kept = sn.merge_bench_fallback(
        {"bench_samples": 19, "bench_recall": 99.5, "bench_findings": 410},
        {"bench_samples": 18, "bench_recall": 100.0, "bench_findings": 396},
    )
    assert kept == []
    assert nums["bench_samples"] == 19


def test_numbers_json_has_bench_keys():
    """docs/numbers.json 必须始终带着基准口径，否则对外证据会静默消失。"""
    import tools.sync_numbers as sn

    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "docs", "numbers.json")
    d = json.load(open(p, encoding="utf-8"))
    for k in sn.BENCH_KEYS:
        assert d.get(k) is not None, "docs/numbers.json 缺少基准字段 %s" % k
    # 样本数 / 检出数的具体数值与快照一致性由 check_numbers.check_snapshot_vs_numbers 守卫，
    # 这里不再复制快照数字，避免基准扩样后测试钉值滞后。

