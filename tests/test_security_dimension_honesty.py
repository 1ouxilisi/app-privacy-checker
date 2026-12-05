# -*- coding: utf-8 -*-
"""v19.21：/security 这套自查入口，7 个维度里有 4 个不是"真跑"，页面上不能再写成六大能力一键全维度。

关键事实（2026-12-05 前）：
- `_init_modules` 从未注册 'soc'，所以 SOC 维度永远失败，却仍返回 score=50 且计入总分；
- `_assess_soc` 里 cef_export / syslog_export / webhook_alerts / incident_response /
  compliance_reporting 五个能力硬编码为 True；
- `_assess_rasp` 是按条目数算的公式分，却和真跑维度一起进"综合评分"；
- `_scan_static` 的分数直接取用户填的 compliance_score（默认 80）。
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.security_aggregator import SecurityAggregator

TPL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")

SCAN_DATA = {"platform": "android", "app_name": "demo", "issues": [{"severity": "high"}] * 6}
CODE = 'String pwd = "hunter2";\n'


def _run():
    agg = SecurityAggregator()
    return agg, agg.full_security_scan(scan_data=SCAN_DATA, code=CODE,
                                       packages=["com.alibaba.fastjson"])


def test_soc_not_scored_when_module_missing():
    agg, rep = _run()
    soc = rep["results"]["soc"]
    assert agg._modules.get("soc") is None
    assert soc.get("skipped") is True
    assert soc.get("score") is None
    assert soc.get("capabilities_implemented") is False


def test_soc_capabilities_never_hardcoded_true():
    """即使塞一个空壳 soc 模块，五个能力也必须是 False（原来写死 True）。"""
    agg = SecurityAggregator()
    agg._modules["soc"] = object()  # 无任何能力属性
    out = agg._assess_soc({})
    caps = out["soc_capabilities"]
    for name in ("cef_export", "syslog_export", "webhook_alerts",
                 "incident_response", "compliance_reporting", "threat_hunting"):
        assert caps[name] is False, name
    assert out["capabilities_implemented"] is False
    assert out["measured"] is False


def test_rasp_and_static_are_not_measured():
    _, rep = _run()
    rasp = rep["results"]["rasp"]
    static = rep["results"]["static"]
    assert rasp["measured"] is False
    assert rasp["method"] == "heuristic_from_findings"
    assert static["measured"] is False
    assert "compliance_score" in static["score_source"]


def test_measured_score_excludes_heuristic_dimensions():
    _, rep = _run()
    scope = rep["score_scope"]
    assert "static" in scope["excluded_dimensions"]
    assert "rasp" in scope["excluded_dimensions"]
    assert "soc" in scope["excluded_dimensions"]
    assert "api_security" in scope["excluded_dimensions"]
    # 实测分只由真跑维度构成，不能与含示意分的总分相等
    if rep["measured_security_score"] is not None:
        assert rep["measured_security_score"] != rep["overall_security_score"] or \
            set(scope["measured_dimensions"]) == {"code_audit", "vulnerability", "secrets"}


def test_dimension_config_carries_mode():
    agg = SecurityAggregator()
    cfg = agg.get_dimension_config()
    assert cfg["rasp"]["mode"] == "heuristic"
    assert cfg["soc"]["mode"] == "unavailable"
    assert cfg["api_security"]["mode"] == "needs_input"
    assert cfg["code_audit"]["mode"] == "scan"
    assert cfg["static"]["mode"] == "user_input"


def test_scan_page_no_fake_six_capability_claim():
    html = io.open(os.path.join(TPL, "security_scan.html"), encoding="utf-8").read()
    assert "整合RASP运行时保护" not in html
    assert "六大安全能力" not in html
    assert "一键全维度" not in html
    # 三态标签与指向合规扫描入口的指引必须都在
    for token in ("真扫描", "自报分", "示意分", "未接入", 'href="/scan"'):
        assert token in html, token
    # 只有真跑维度默认勾选
    assert "{% if dim_info.mode == 'scan' %}checked{% endif %}" in html


def test_result_page_shows_measured_score():
    html = io.open(os.path.join(TPL, "security_result.html"), encoding="utf-8").read()
    assert "measured_security_score" in html
    assert "实测分" in html
    assert "不要把这个数字当作扫描器实测评分" in html


def test_code_audit_score_direction():
    """审计模块给的是风险分（越高越危险），安全分必须反过来；2026-12-05 前直接当 score 用。"""
    class FakeAuditor:
        def audit(self, code, lang, path):
            return {"summary": {"risk_score": 90}, "vulnerabilities": [{"x": 1}]}

    agg = SecurityAggregator()
    agg._modules["code_audit"] = FakeAuditor()
    out = agg._scan_code_audit("code", "")
    assert out["score"] == 10
    assert out["risk_score"] == 90


def test_pages_do_not_claim_full_dimension_scan():
    for name in ("security_scan.html", "security_result.html", "security_history.html"):
        html = io.open(os.path.join(TPL, name), encoding="utf-8").read()
        assert "全维度安全扫描" not in html, name
