#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十七批（上）：沙箱分析器纯字典/文件哈希方法单元测试。

SandboxAnalyzer 仅在构造时初始化一个 sqlite 缓存库，cache_db 注入 tmp_path 临时路径；
本批只覆盖不触网络、不上报样本的纯方法：VT 行为解析、恶意行为与 C2 指标判定、
IOC 提取、动静结果对比、文件 SHA-256 哈希。
"""
import hashlib
import os

from scanner.sandbox_analyzer import SandboxAnalyzer


def _analyzer(tmp_path):
    return SandboxAnalyzer(cache_db=str(tmp_path / "sandbox_cache.db"))


def test_parse_behavior_extracts_network_and_iocs(tmp_path):
    analyzer = _analyzer(tmp_path)
    behavior = {
        "dns": [{"hostname": "c2.example.com", "resolved_ips": ["1.2.3.4"]}],
        "http": [{"url": "https://x.com/api", "method": "GET", "response_code": 200}],
        "processes": [{"name": "sh", "pid": 1, "parent": "init", "command_line": "ls"}],
    }

    parsed = analyzer._parse_virustotal_behavior(behavior)

    assert parsed["network"]["dns"][0]["hostname"] == "c2.example.com"
    assert parsed["network"]["http"][0]["url"] == "https://x.com/api"
    assert parsed["iocs"]["domains"] == ["c2.example.com"]
    assert parsed["iocs"]["urls"] == ["https://x.com/api"]
    assert len(parsed["processes"]) == 1


def test_analyze_behavior_flags_malicious_and_c2(tmp_path):
    analyzer = _analyzer(tmp_path)
    report = {
        "behavior": {
            "network": {"dns": [{"hostname": "bad-c2.example.com"}],
                         "http": [{"url": "https://x.com/a"}]},
            "filesystem": {"created": ["/tmp/a"]},
            "processes": [{"name": "sh", "command_line": "cmd /c whoami"}],
        },
        "threat_score": 80,
    }

    result = analyzer.analyze_behavior(report)

    # 可疑命令行计入恶意行为
    assert result["malicious_behavior_count"] == 1
    # 可疑 C2 域名命中指标
    assert len(result["c2_indicators"]) == 1
    assert result["c2_indicators"][0]["type"] == "domain"
    # IOC 至少覆盖域名、URL、文件三类
    assert result["ioc_count"] >= 3
    # 威胁评分封顶 100，且不低于基线
    assert 80 <= result["behavior_threat_score"] <= 100


def test_analyze_behavior_empty_report(tmp_path):
    analyzer = _analyzer(tmp_path)
    result = analyzer.analyze_behavior({})

    assert result["malicious_behaviors"] == []
    assert result["c2_indicators"] == []
    assert result["ioc_count"] == 0
    assert result["behavior_threat_score"] == 0


def test_compare_with_static_returns_grouping_structure(tmp_path):
    analyzer = _analyzer(tmp_path)
    report = {
        "behavior": {"processes": [{"name": "sh", "command_line": "cmd /c whoami"}]},
    }
    static_results = [
        {"id": "CMD-1", "name": "命令执行", "description": "命令行调用"},
        {"id": "CONTACT-2", "name": "通讯录读取", "description": "读取联系人"},
    ]

    comparison = analyzer.compare_with_static(report, static_results)

    for field in ("confirmed_count", "new_dynamic_count", "static_only_count",
                  "correlation_score"):
        assert field in comparison
    assert comparison["confirmed_count"] >= 0
    assert comparison["static_only_count"] >= 0
    assert 0 <= comparison["correlation_score"] <= 100


def test_calculate_file_hash_matches_sha256(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"hello sandbox")

    digest = SandboxAnalyzer.calculate_file_hash(str(target))
    assert len(digest) == 64
    expect = hashlib.sha256(b"hello sandbox").hexdigest()
    assert digest == expect
