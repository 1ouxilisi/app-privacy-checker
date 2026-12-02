# -*- coding: utf-8 -*-
"""类引用证据（ref_sites）与混淆调用方分级的回归自测。

背景：
  1. 读通讯录的代码通常只把 ContactsContract 当常量用（CONTENT_URI），
     没有 invoke，只看调用点会漏掉真实采集行为 —— 需要类型/字段引用证据。
  2. R8/ProGuard 会把依赖库重打包成 LK6/h; 这种短包名，
     这类调用方既不能直接当"应用自有"，也不能当"依赖库"，只能标为待复核。
"""

import os

import pytest

from scanner.rule_engine import RuleEngine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

CONTACTS_RULE = {
    "id": "BEH-005",
    "name": "检测到通讯录读取",
    "type": "api",
    "risk": "high",
    "description": "test",
    "legal_basis": "test",
    "suggestion": "test",
    "patterns": ["Landroid/provider/ContactsContract"],
}

OWNER = "Landroid/provider/ContactsContract$Contacts;"
IMEI_API = "Landroid/telephony/TelephonyManager;->getImei"
IMEI_RULE = {
    "id": "BEH-001", "name": "检测到获取 IMEI 设备标识符", "type": "api",
    "risk": "high", "description": "t", "legal_basis": "t", "suggestion": "t",
    "patterns": ["android/telephony/TelephonyManager;->getDeviceId|getImei"],
}


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(RULES_DIR)


def _data(**kw):
    d = {"permissions": [], "all_methods": [], "all_strings": [], "all_classes": []}
    d.update(kw)
    return d


@pytest.mark.unit
def test_class_reference_from_app_keeps_high(engine):
    """只有类引用（没有 invoke）也要能定成高风险，并给出调用方。"""
    res = engine._match_rule(CONTACTS_RULE, _data(
        call_sites={IMEI_API: {"Lcom/example/app/Other;"}},
        ref_sites={OWNER: {"Lcom/example/app/ContactsBackup;"}},
    ))
    assert res is not None
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/example/app/ContactsBackup;"]


@pytest.mark.unit
def test_class_reference_from_library_downgraded(engine):
    res = engine._match_rule(CONTACTS_RULE, _data(
        call_sites={IMEI_API: {"Lcom/example/app/Other;"}},
        ref_sites={OWNER: {"Lcom/bumptech/glide/load/data/StreamLocalUriFetcher;"}},
    ))
    assert res is not None
    assert res["risk_level"] == "low"
    assert "依赖库" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_obfuscated_caller_becomes_medium(engine):
    """混淆后的调用方（LK6/h;）不能算应用自有，高风险降到中风险待复核。"""
    res = engine._match_rule(IMEI_RULE, _data(call_sites={IMEI_API: {"LK6/h;"}}))
    assert res is not None
    assert res["risk_level"] == "medium"
    assert res["evidence"] == "partial"
    assert "混淆" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_obfuscated_plus_app_keeps_high(engine):
    res = engine._match_rule(IMEI_RULE, _data(call_sites={IMEI_API: {
        "LK6/h;", "Lcom/example/app/DeviceInfo;"}}))
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/example/app/DeviceInfo;"]


@pytest.mark.unit
def test_caller_kind(engine):
    assert engine._caller_kind("Lcom/example/app/Foo;") == "app"
    assert engine._caller_kind("Landroidx/core/Thing;") == "lib"
    assert engine._caller_kind("Landroid/app/Activity;") == "lib"
    assert engine._caller_kind("LK6/h;") == "unknown"
    assert engine._caller_kind("La/b;") == "unknown"


@pytest.mark.unit
def test_match_filters_exposes_class_prefixes(engine):
    _, _, prefixes, _pats = engine.match_filters()
    assert any(p.startswith("Landroid/provider/ContactsContract") for p in prefixes)
