# -*- coding: utf-8 -*-
"""对外口径守卫：接口与文案不许声称工具做不到的事。

这些断言盯着的是"有没有吹牛"，不是功能本身：
- health/stats 不许硬编码 AI 已启用；
- 分析器不许编造行业基线；
- 结果页与手册不许把内部风险指数说成合规评级。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


@pytest.fixture()
def client():
    import app_web_v17
    return app_web_v17.app.test_client()


def _read(rel):
    return io.open(os.path.join(ROOT, rel), encoding="utf-8").read()


# ---------------------------------------------------------------------------
# health / stats 反映真实配置
# ---------------------------------------------------------------------------

def test_health_ai_block_reflects_config(client):
    from scanner.ai_config import AIConfig
    cfg = AIConfig()  # 读当前配置，不做假设
    data = json.loads(client.get("/api/v17/health").data)
    ai = data["ai"]
    assert ai["enabled"] is bool(cfg.is_ai_enabled())
    assert ai["llm_enabled"] is bool(cfg.is_llm_enabled())
    # 没配 Key 时必须是 rule-based，不能自称大模型
    assert ai["engine"] == ("rule-based + llm" if cfg.is_llm_enabled() else "rule-based")


def test_health_ai_disabled_when_config_off(monkeypatch, client):
    import app_web_v17
    from scanner import ai_config as mod

    real = mod.get_ai_config()

    class _Off:
        def is_ai_enabled(self):
            return False

        def is_analysis_enabled(self):
            return False

        def is_fp_filter_enabled(self):
            return False

        def is_llm_enabled(self):
            return False

    monkeypatch.setattr(mod, "get_ai_config", lambda: _Off())
    data = json.loads(client.get("/api/v17/health").data)
    assert data["ai"]["enabled"] is False
    assert data["ai"]["features"] == []


def test_stats_ai_fields_match_health(client):
    health = json.loads(client.get("/api/v17/health").data)["ai"]
    stats = json.loads(client.get("/api/v17/stats").data)
    assert stats["ai_enabled"] == health["enabled"]
    assert stats["ai_features"] == health["features"]


def test_ai_features_do_not_claim_llm_by_default(client):
    ai = json.loads(client.get("/api/v17/health").data)["ai"]
    if not ai["llm_enabled"]:
        assert "大模型增强" not in ai["features"]
        assert "智能分析" not in ai["features"]


# ---------------------------------------------------------------------------
# 分析器：不许编造行业基线，不许出合规评分
# ---------------------------------------------------------------------------

def _code_lines(rel):
    """去掉纯注释行后的源码：注释里可以解释"曾经编过什么"，代码里不行。"""
    out = []
    for line in _read(rel).splitlines():
        s = line.strip()
        if s.startswith("#"):
            continue
        out.append(line)
    return "\n".join(out)


def test_analyzer_source_has_no_fake_benchmark():
    src = _code_lines("scanner/ai_analyzer.py")
    assert "行业平均高危占比约" not in src
    assert '"industry_position"' not in src
    assert "100 - high*10" not in src


def test_analyzer_trend_has_no_industry_position():
    from scanner.ai_analyzer import AIAnalyzer
    trend = AIAnalyzer()._analyze_compliance_trend([], {"total": 0})
    assert "industry_position" not in trend
    assert trend["benchmark"] is None


# ---------------------------------------------------------------------------
# 页面与手册：风险指数 ≠ 合规评级
# ---------------------------------------------------------------------------

def test_result_page_drops_compliance_score():
    html = _read("templates/v17_scan_result.html")
    assert "AI合规评分" not in html
    assert "合规评分" not in html


def test_manual_says_not_a_rating():
    manual = _read("docs/用户手册.md")
    assert "不是合规评级" in manual
    assert "### 4.1 合规评分" not in manual


def test_readme_does_not_promise_score_in_pdf():
    readme = _read("README.md")
    assert "PDF：合规评分摘要" not in readme
    assert "适合提交监管" not in readme


@pytest.mark.parametrize("rel", [
    "templates/v17_dashboard.html",
    "templates/v17_role_compliance.html",
    "templates/v17_unified_scan.html",
    "templates/v17_scan_result.html",
    "templates/security_scan.html",
    "templates/security_result.html",
])
def test_pages_do_not_advertise_compliance_score(rel):
    # v19.25：about.html / index.html / scan.html 已删（不可达模板），改为扫现存全部页面
    html = _read(rel)
    assert "合规评分" not in html
    assert "等保2.0映射" not in html


def test_scan_progress_does_not_say_ai_analysis():
    src = _read("scanner/web_scan_service.py")
    assert "AI智能分析" not in src
    assert "命中结构" in src


def test_role_card_does_not_claim_baoxiang_or_regulatory_report():
    src = _read("app_web_v17.py")
    assert "等保2.0映射" not in src
    assert "监管报告生成" not in src


def test_openapi_does_not_declare_compliance_score():
    """接口不许把合规评分当输出。v19.24 起它作为"自报分"输入出现时，必须写明不计入实测分。"""
    spec = _read("docs/openapi.yaml")
    assert "OWASP映射、合规评分" not in spec
    assert "命中结构" in spec
    if "compliance_score" in spec:
        assert "自报分" in spec, "提到 compliance_score 就必须说明它是自报分"
        assert "不计入实测分" in spec, "提到 compliance_score 就必须说明它不进实测分"


def test_quickstart_does_not_promise_compliance_score():
    qs = _read("QUICKSTART.md")
    assert "合规评分(0-100)" not in qs
    assert "命中结构分析" in qs


def test_readme_en_does_not_promise_graded_score_or_compliance_dashboard():
    en = _read("README.en.md")
    assert "graded score." not in en
    assert "compliance dashboard" not in en
    assert "internal index" in en

def test_pricing_is_not_corrupted_by_version_bumps():
    """版本号批量替换曾把「按次付费 19.9 元」跟着版本号一起改掉。
    价格是真金白银，钉一条：按次价必须还是 19.9，且全仓不许出现被改写的价格。"""
    import io
    import os

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # 定价文档不随源码包发布（商业材料单独走），包内没有这个文件就跳过这一半检查
    BAD = "19.28" + " 元"
    pricing_path = os.path.join(root, "docs", "定价策略与商业模式.md")
    if os.path.exists(pricing_path):
        pricing = io.open(pricing_path, encoding="utf-8").read()
        assert "19.9 元/次" in pricing
        assert BAD not in pricing
    bad = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in
                       {".git", "dist", "reports", "scan_results", "_archive", "__pycache__"}]
        for fn in filenames:
            if not fn.endswith((".md", ".py", ".html", ".yaml", ".json")):
                continue
            p = os.path.join(dirpath, fn)
            try:
                t = io.open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            if BAD in t or BAD.replace(" ", "") in t:
                bad.append(os.path.relpath(p, root))
    assert not bad, bad
