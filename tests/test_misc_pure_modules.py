#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二批纯/半纯模块单元测试：i18n 国际化、扫描缓存、批量对比报告、漏洞库加载器。

- i18n：纯字典查找与语言切换，无 IO。
- ScanCache：哈希/指纹/缓存判定为纯计算，持久化用 tmp_path 隔离临时缓存文件，
  不触碰工程根真实 scan_cache.json。
- CompareReportGenerator：矩阵渲染为纯字符串，产物写到 tmp_path。
- VulnerabilityDBLoader：查询为纯计算，数据源用 tmp_path 下构造的小型 JSON，
  不耦合真实漏洞库。
"""
import json
import os

import pytest

from scanner.i18n import I18n, get_i18n, SUPPORTED_LANGUAGES
from scanner.scan_cache import ScanCache
from scanner.compare_report import CompareReportGenerator
from scanner.vulnerability_db_loader import VulnerabilityDBLoader


# ---------------------------------------------------------------------------
# i18n 国际化
# ---------------------------------------------------------------------------

def test_default_language_is_zh():
    i18n = I18n()
    assert i18n.get_language() == "zh"
    assert i18n.t("scan") == "扫描"


def test_invalid_language_falls_back_to_zh():
    i18n = I18n("fr")
    assert i18n.get_language() == "zh"


def test_switch_language_to_en():
    i18n = I18n("zh")
    i18n.set_language("en")
    assert i18n.get_language() == "en"
    assert i18n.t("scan") == "Scan"
    assert i18n.t("high_risk") == "High Risk"


def test_set_invalid_language_keeps_current():
    i18n = I18n("zh")
    i18n.set_language("xx")
    assert i18n.get_language() == "zh"


def test_t_unknown_key_falls_back_to_key():
    i18n = I18n()
    assert i18n.t("no_such_key") == "no_such_key"


def test_t_format_kwargs_safe_without_placeholder():
    # 模板里没有占位符时传 kwargs 不应抛错
    i18n = I18n()
    assert i18n.t("scan", name="x") == "扫描"


def test_supported_languages():
    assert I18n().get_supported_languages() == SUPPORTED_LANGUAGES == ["zh", "en"]


@pytest.mark.parametrize("lang,expected", [("zh", "中文"), ("en", "English"), ("xx", "xx")])
def test_language_name(lang, expected):
    assert I18n().get_language_name(lang) == expected


def test_get_i18n_singleton_is_identity():
    a = get_i18n()
    b = get_i18n()
    assert a is b


# ---------------------------------------------------------------------------
# ScanCache 缓存判定与统计（tmp_path 隔离）
# ---------------------------------------------------------------------------

def _make_sample(tmp_path, name="sample.bin", content=b"hello privacy"):
    p = tmp_path / name
    p.write_bytes(content)
    return str(p)


def test_file_hash_stable_and_hex(tmp_path):
    fp = _make_sample(tmp_path)
    h1 = ScanCache.calculate_file_hash(fp)
    h2 = ScanCache.calculate_file_hash(fp)
    assert h1 == h2
    assert len(h1) == 64
    assert all(c in "0123456789abcdef" for c in h1)


def test_file_hash_missing_returns_empty():
    assert ScanCache.calculate_file_hash("E:/no/such/file.apk") == ""


def test_file_info(tmp_path):
    fp = _make_sample(tmp_path)
    info = ScanCache.get_file_info(fp)
    assert info["path"] == fp
    assert info["size"] == len(b"hello privacy")
    assert "mtime_str" in info
    assert ScanCache.get_file_info("E:/no/such/file.apk") == {}


def test_rules_signature(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "a.yaml").write_text("rule: a")
    (rules_dir / "b.yml").write_text("rule: b")
    sig = ScanCache.rules_signature(str(rules_dir))
    assert len(sig) == 16
    assert ScanCache.rules_signature("E:/no/such/dir") == ""

    # 内容变化 -> 指纹变化
    (rules_dir / "a.yaml").write_text("rule: a-changed-more-bytes")
    sig2 = ScanCache.rules_signature(str(rules_dir))
    assert sig2 != sig


def test_set_and_get_cache_roundtrip(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path)
    cache.set_cache(fp, {"issues": [1]}, summary={"total": 1}, rules_sig="sig-1")
    assert cache.is_cached(fp, "sig-1") is True

    entry = cache.get_cache(fp, "sig-1")
    assert entry["issues"] == [1]
    assert entry["summary"] == {"total": 1}


def test_cache_invalid_when_rules_sig_mismatch(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path)
    cache.set_cache(fp, {"issues": []}, rules_sig="old-sig")
    assert cache.is_cached(fp, "old-sig") is True
    assert cache.is_cached(fp, "new-sig") is False


def test_invalidate_and_clear(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path)
    cache.set_cache(fp, {"issues": []})
    cache.invalidate(fp)
    assert cache.is_cached(fp) is False

    cache.set_cache(fp, {"issues": []})
    cache.clear()
    assert cache.get_stats()["total_cached"] == 0


def test_get_stats(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path)
    cache.set_cache(fp, {"issues": []}, summary={"total": 0})
    stats = cache.get_stats()
    assert stats["total_cached"] == 1
    assert stats["total_file_size"] == len(b"hello privacy")
    assert stats["by_date"]  # 非空按日期统计


def test_cleanup_removes_missing_files(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path, "keep.bin")
    cache.set_cache(fp, {"issues": []})
    # 伪造一条指向已删除文件的缓存
    cache.cache["deadhash"] = {
        "file_path": "E:/no/such/dead.apk", "file_size": 10,
        "scan_time": "2026-12-02 10:00:00", "result": {}, "result_summary": {},
    }
    removed = cache.cleanup()
    assert removed == 1
    assert "deadhash" not in cache.cache
    assert cache.is_cached(fp) is True


def test_check_batch_split(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    hit = _make_sample(tmp_path, "hit.bin")
    miss = _make_sample(tmp_path, "miss.bin")
    cache.set_cache(hit, {"issues": [1]}, summary={"total": 1})

    to_scan, cached, results = cache.check_batch([hit, miss])
    assert cached == [hit]
    assert to_scan == [miss]
    assert hit in results and results[hit]["summary"] == {"total": 1}


def test_cache_info_miss_returns_none(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path, "info-miss.bin")
    assert cache.get_cache_info(fp) is None


def test_cache_info_hit_returns_metadata_without_result(tmp_path):
    cache = ScanCache(str(tmp_path / "cache.json"))
    fp = _make_sample(tmp_path, "info-hit.bin")
    cache.set_cache(fp, {"issues": [1, 2]}, summary={"total": 2}, rules_sig="s")
    info = cache.get_cache_info(fp)
    assert info is not None
    assert info["file_hash"] == ScanCache.calculate_file_hash(fp)
    assert info["file_path"] == fp
    assert info["file_size"] == len(b"hello privacy")
    assert info["result_summary"] == {"total": 2}
    # 元数据不含扫描结果本体
    assert "issues" not in info


# ---------------------------------------------------------------------------
# CompareReportGenerator 矩阵渲染（产物写到 tmp_path）
# ---------------------------------------------------------------------------

def _scan_results():
    return [
        {
            "apk_name": "AppA",
            "results": [
                {"id": "PERM-001", "name": "读取位置", "risk_level": "high", "match_count": 2},
                {"id": "SDK-010", "name": "统计 SDK", "risk_level": "low", "match_count": 1},
            ],
            "summary": {"high": 1, "medium": 0, "low": 1, "info": 0, "total": 2},
        },
        {
            "apk_name": "AppB",
            "results": [
                {"id": "PERM-001", "name": "读取位置", "risk_level": "high", "match_count": 1},
            ],
            "summary": {"high": 1, "medium": 1, "low": 0, "info": 0, "total": 2},
        },
    ]


def test_generate_empty_raises():
    gen = CompareReportGenerator()
    with pytest.raises(ValueError):
        gen.generate([], "E:/x/out.html")


def test_generate_writes_html_with_apps_and_rules(tmp_path):
    gen = CompareReportGenerator()
    out = tmp_path / "compare.html"
    gen.generate(_scan_results(), str(out))
    html = out.read_text(encoding="utf-8")
    assert "AppA" in html
    assert "AppB" in html
    assert "读取位置" in html
    assert "统计 SDK" in html
    assert f"v{CompareReportGenerator.VERSION}" in html


def test_render_matrix_row_found_and_missing():
    gen = CompareReportGenerator()
    row = {
        "rule_id": "PERM-001",
        "rule_name": "读取位置",
        "AppA": {"found": True, "risk": "high", "count": 2},
        "AppB": {"found": False, "risk": "", "count": 0},
    }
    html = gen._render_matrix_row(row, ["AppA", "AppB"])
    assert "badge badge-high" in html
    assert ">2<" in html
    assert "risk-none" in html
    assert "—" in html


# ---------------------------------------------------------------------------
# VulnerabilityDBLoader（临时小 JSON 隔离真实库）
# ---------------------------------------------------------------------------

def _write_fake_db(tmp_path):
    db = {
        "version": "16.0",
        "updated": "2026-11-30",
        "components": {
            "com.example.fastjson": {
                "name": "Fastjson",
                "language": "java",
                "vulnerabilities": [
                    {"cve": "CVE-2022-1234", "severity": "critical", "summary": "rce"},
                ],
            },
            "org.example.okhttp": {
                "name": "OkHttp",
                "language": "java",
                "vulnerabilities": [
                    {"cve": "CVE-2021-9999", "severity": "high", "summary": "tls"},
                ],
            },
        },
    }
    p = tmp_path / "fake_db.json"
    p.write_text(json.dumps(db), encoding="utf-8")
    return str(p)


def test_missing_db_is_empty():
    loader = VulnerabilityDBLoader("E:/no/such/vuln_db.json")
    assert loader.version == "unknown"
    assert loader.component_count == 0
    assert loader.cve_count == 0
    assert loader.search_component("com.x") is None
    assert loader.get_vulnerabilities_for_package("com.x") == []


def test_db_counts_and_search_component(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    assert loader.version == "16.0"
    assert loader.component_count == 2
    assert loader.cve_count == 2
    # 精确匹配（大小写不敏感）
    hit = loader.search_component("COM.EXAMPLE.FASTJSON")
    assert hit is not None and hit["name"] == "Fastjson"
    assert loader.search_component("com.nope.missing") is None


def test_search_cve_case_insensitive(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    cve = loader.search_cve("cve-2022-1234")
    assert cve is not None
    assert cve["component_prefix"] == "com.example.fastjson"
    assert cve["component_name"] == "Fastjson"
    assert loader.search_cve("CVE-0000-0000") is None


def test_vulnerabilities_for_package(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    vulns = loader.get_vulnerabilities_for_package("com.example.fastjson")
    assert len(vulns) == 1
    assert vulns[0]["severity"] == "critical"


def test_filter_by_language_and_severity(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    java = loader.get_components_by_language("Java")
    assert set(java.keys()) == {"com.example.fastjson", "org.example.okhttp"}
    assert len(loader.get_critical_vulnerabilities()) == 1
    assert len(loader.get_high_vulnerabilities()) == 1


def test_stats_summary(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    stats = loader.get_stats()
    assert stats["total_components"] == 2
    assert stats["total_cves"] == 2
    assert stats["critical_count"] == 1
    assert stats["high_count"] == 1
    assert stats["by_severity"]["critical"] == 1
    assert stats["by_language"]["java"] == 2


def test_check_for_updates(tmp_path):
    db_path = _write_fake_db(tmp_path)
    loader = VulnerabilityDBLoader(db_path)
    info = loader.check_for_updates()
    assert info is not None
    assert info["update_available"] is False
    assert info["current_version"] == "16.0"

    empty = VulnerabilityDBLoader("E:/no/such/vuln_db.json")
    assert empty.check_for_updates() is None


def test_db_updated_field_and_all_components_copy(tmp_path):
    loader = VulnerabilityDBLoader(_write_fake_db(tmp_path))
    assert loader.updated == "2026-11-30"
    all_components = loader.get_all_components()
    assert set(all_components.keys()) == {"com.example.fastjson", "org.example.okhttp"}
    # 返回的是索引副本：篡改副本不影响内部索引
    all_components.pop("com.example.fastjson")
    assert loader.search_component("com.example.fastjson") is not None
