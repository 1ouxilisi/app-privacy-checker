# -*- coding: utf-8 -*-
"""调用点证据回归自测（不依赖 APK）。

冻结「高风险必须有调用点」的边界：
  1. 应用自有类在调 -> 保持原风险等级，证据 strong
  2. 只有框架/依赖库在调 -> 降为低风险、证据 weak，并写明是谁在调
  3. 没有调用点索引（旧数据/索引失败）-> 退回旧口径，不能把已有检出清零
另外覆盖 JSON 导出必须带 call_sites 字段，避免报告里看不到调用点。
"""
import json
import os

import pytest

from scanner.rule_engine import RuleEngine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

RULE = {
    "id": "BEH-TEST",
    "name": "检测到获取 IMEI 设备标识符",
    "type": "api",
    "risk": "high",
    "description": "test",
    "legal_basis": "test",
    "suggestion": "test",
    "patterns": ["android/telephony/TelephonyManager;->getImei"],
}

API = "Landroid/telephony/TelephonyManager;->getImei"


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(RULES_DIR)


def _scan(call_sites):
    data = {"permissions": [], "all_methods": [], "all_strings": [], "all_classes": []}
    if call_sites is not None:
        data["call_sites"] = call_sites
    return data


@pytest.mark.unit
def test_app_caller_keeps_high(engine):
    res = engine._match_rule(RULE, _scan({API: {"Lcom/example/app/DeviceInfo;"}}))
    assert res is not None
    assert res["risk_level"] == "high"
    assert res["evidence"] == "strong"
    assert res["call_sites"] == ["Lcom/example/app/DeviceInfo;"]


@pytest.mark.unit
def test_library_caller_downgraded(engine):
    res = engine._match_rule(
        RULE, _scan({API: {"Landroidx/core/telephony/TelephonyManagerCompat$Api26Impl;"}}))
    assert res is not None
    assert res["risk_level"] == "low", "只有依赖库在调，不应保留高风险"
    assert res["evidence"] == "weak"
    assert res["call_sites"] == []
    assert res["library_call_sites"], "必须留下调用方证据"
    assert "依赖库" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_mixed_callers_keep_high(engine):
    res = engine._match_rule(RULE, _scan({API: {
        "Lokhttp3/internal/platform/Platform;",
        "Lcom/example/app/DeviceInfo;",
    }}))
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/example/app/DeviceInfo;"]
    assert res["library_call_sites"] == ["Lokhttp3/internal/platform/Platform;"]


@pytest.mark.unit
def test_without_call_sites_falls_back(engine):
    """没有调用点索引时按旧口径判定：命中即保留原等级，不能静默清零。"""
    data = _scan(None)
    data["all_methods"] = [API]
    res = engine._match_rule(RULE, data)
    assert res is not None
    assert res["risk_level"] == "high"


@pytest.mark.unit
def test_is_app_caller_domains(engine):
    assert engine._is_app_caller("Lcom/example/app/Foo;") is True
    assert engine._is_app_caller("Landroidx/core/Thing;") is False
    assert engine._is_app_caller("Lokhttp3/OkHttpClient;") is False
    assert engine._is_app_caller("Landroid/telephony/TelephonyManager;") is False


@pytest.mark.unit
def test_two_letter_tld_is_not_obfuscated(engine):
    """io.* / de.* 这类两字母顶级域是真实包名，不能当成 R8 混淆短名。

    实测把 io.ktor.network.tls.TLSClientHandshake 判成"混淆类"，
    会让整个 io.* / de.* 生态的应用自有代码全部掉到"待复核"。
    """
    assert engine._caller_kind("Lio/ktor/network/tls/TLSClientHandshake;") == "lib"
    assert engine._caller_kind("Lde/westnordost/streetcomplete/MainActivity;") == "app"
    assert engine._caller_kind("Lcom/example/app/DeviceInfo;") == "app"


@pytest.mark.unit
def test_obfuscated_caller_is_unknown(engine):
    """整条路径都短 -> 混淆产物，按 unknown 处理（高风险降到中风险）。"""
    for obf in ("Lda;->F", "LK6/h;", "La/b/c;", "Lf3a;"):
        assert engine._caller_kind(obf) == "unknown", obf


@pytest.mark.unit
def test_obfuscated_caller_high_to_medium(engine):
    res = engine._match_rule(RULE, _scan({API: {"Lda;->F"}}))
    assert res is not None
    assert res["risk_level"] == "medium", "混淆调用方不能直接判高风险"
    assert res["evidence"] == "partial"
    assert "混淆" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_markdown_has_call_site_column(tmp_path):
    from scanner.export_manager import ExportManager

    res = {
        "id": "BEH-TEST", "name": "n", "type": "api", "risk_level": "high",
        "risk_level_cn": "高风险", "description": "d", "legal_basis": "l",
        "suggestion": "s", "match_count": 1, "matched_items": [API],
        "evidence": "strong", "evidence_note": "", "evidence_source": "system",
        "call_sites": ["Lcom/example/app/DeviceInfo;"], "library_call_sites": [],
    }
    out = tmp_path / "r.md"
    ExportManager.to_markdown({"basic_info": {}, "platform": "android"}, [res], {"total": 1}, str(out))
    text = out.read_text(encoding="utf-8")
    assert "调用点（应用自有代码）" in text
    assert "com.example.app.DeviceInfo" in text


@pytest.mark.unit
def test_json_export_contains_call_sites(tmp_path):
    from scanner.export_manager import ExportManager

    res = {
        "id": "BEH-TEST", "name": "n", "type": "api", "risk_level": "high",
        "risk_level_cn": "高风险", "description": "d", "legal_basis": "l",
        "suggestion": "s", "match_count": 1, "matched_items": [API],
        "evidence": "strong", "evidence_note": "", "evidence_source": "app",
        "call_sites": ["Lcom/example/app/DeviceInfo;"], "library_call_sites": [],
    }
    out = tmp_path / "r.json"
    ExportManager.to_json({"basic_info": {}, "platform": "android"}, [res], {"total": 1}, str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["results"][0]["call_sites"] == ["Lcom/example/app/DeviceInfo;"]
    assert data["results"][0]["library_call_sites"] == []