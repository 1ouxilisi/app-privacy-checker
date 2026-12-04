# -*- coding: utf-8 -*-
"""大模型增强（可选）必须有降级行为，且不能把没核过的文字当结论。

这一层没人会天天开——正因为不常开，坏了也发现不了：
配了 Key、接口挂了、返回的不是 JSON，任何一种都必须退回本地规则结果，
而不是抛异常把整次扫描带崩，也不是把大模型的话直接塞进报告。
"""
import json
import os
import sys
import urllib.error

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.ai_analyzer import AIAnalyzer  # noqa: E402
from scanner.ai_filter import AIFalsePositiveFilter  # noqa: E402


SCAN_RESULT = {
    "scan_id": "llm-check-1",
    "scan_data": {"basic_info": {"app_name": "Demo", "package_name": "com.demo", "version_name": "1.0"}},
    "summary": {"total": 2, "high": 1, "medium": 1, "low": 0},
    "results": [
        {"id": "BEH-001", "name": "通讯录读取", "risk_level": "high",
         "description": "读取通讯录", "legal_basis": "个人信息保护法第十三条"},
        {"id": "NET-002", "name": "HTTP 明文", "risk_level": "medium",
         "description": "明文传输", "legal_basis": ""},
    ],
}


def _llm_analyzer():
    return AIAnalyzer({"llm_enabled": True, "llm_api_key": "sk-fake-for-test",
                       "llm_provider": "doubao", "llm_model": "doubao-pro"})


# ---------------------------------------------------------------------------
# 失败路径：接口不可用必须静默降级
# ---------------------------------------------------------------------------

def _raise(*a, **kw):
    raise urllib.error.URLError("network down (simulated)")


def test_analyze_falls_back_when_llm_unreachable(monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen", _raise)
    a = _llm_analyzer()
    out = a.analyze(dict(SCAN_RESULT))
    assert out["llm_enhanced"] is False
    assert "llm_insights" not in out
    # 本地那一层必须完好
    assert out["overall_assessment"]["total_issues"] == 2
    assert out["risk_priority"]
    assert out["executive_summary"]["one_liner"]


def test_call_llm_api_returns_none_on_error(monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen", _raise)
    assert _llm_analyzer()._call_llm_api("hi") is None


def test_llm_bad_json_degrades_to_raw_response(monkeypatch):
    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"choices": [{"message": {"content": "抱歉我不能回答"}}]}).encode()

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **kw: _Resp())
    out = _llm_analyzer().analyze(dict(SCAN_RESULT))
    # 非 JSON 输出：原文保留但不冒充结构化结论
    assert out["llm_enhanced"] is True
    assert "raw_response" in out["llm_insights"]
    assert out["llm_insights_notice"]


# ---------------------------------------------------------------------------
# 成功路径：有输出就带免责声明，且提示词里不许要行业对标
# ---------------------------------------------------------------------------

def test_llm_success_carries_notice(monkeypatch):
    payload = json.dumps({"choices": [{"message": {"content": json.dumps(
        {"overall_verdict": "存在高危通讯录读取", "key_risks": ["BEH-001"],
         "remediation_priority": ["先修 BEH-001"]}, ensure_ascii=False)}}]}).encode()

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return payload

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **kw: _Resp())
    out = _llm_analyzer().analyze(dict(SCAN_RESULT))
    assert out["llm_enhanced"] is True
    assert out["llm_insights"]["key_risks"] == ["BEH-001"]
    assert "不作为结论" in out["llm_insights_notice"]


def test_prompt_does_not_ask_for_benchmark_or_fines():
    a = _llm_analyzer()
    captured = {}

    def _fake(prompt):
        captured["p"] = prompt
        return None

    a._call_llm_api = _fake
    a._llm_enhanced_analysis(dict(SCAN_RESULT))
    p = captured["p"]
    assert "industry_benchmark" not in p
    assert "行业对标" in p  # 明确要求"不要做行业对标"
    assert "罚款金额" in p  # 明确禁止预测金额


# ---------------------------------------------------------------------------
# 误报过滤层：LLM 失败不影响规则层结论
# ---------------------------------------------------------------------------

def test_fp_filter_survives_llm_failure(monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen", _raise)
    f = AIFalsePositiveFilter({"llm_enabled": True, "llm_api_key": "sk-fake-for-test"})
    assert f.llm_enabled and f.llm_api_key
    out = f.filter_results({
        "results": [{"id": "PERM-001", "name": "申请定位权限", "risk_level": "high",
                     "confidence": 40, "type": "permission"}],
        "scan_data": {"basic_info": {"app_name": "Demo"}},
    })
    assert out["filtered_results"]
    assert out["fp_stats"]
    assert out["filter_summary"]

def test_result_page_renders_llm_block_with_notice():
    """大模型徽标必须配一段可见的补充内容与免责声明，不能只亮灯。"""
    import io
    tpl = io.open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "templates", "v17_scan_result.html"), encoding="utf-8").read()
    assert "ai.llm_enhanced and ai.llm_insights" in tpl
    assert "llm_insights_notice" in tpl
    assert "未核验" in tpl
