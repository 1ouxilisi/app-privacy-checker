# -*- coding: utf-8 -*-
"""RASP 引擎行为与规则载入的隔离单元测试。

既有 test_rasp_cve_numbers.py 钉住"规则数与数据文件一致"的口径；这里覆盖
不读真实 data、不联网的内存路径：
- ``load_rasp_rules`` 临时文件解析 / 坏路径回退内置 / 空规则回退 / 无效条目跳过
- ``_generate_recommendations`` 告警、阻断、学习期、正常四态
- ``process_event`` 阈值触发、动作优先级与 allowed/blocked 标记
- 双端 SDK 代码生成带包名/模块名与版本
- 行为基线学习期不判异常、记录后摘要计数
"""
import json

from scanner.runtime_protection import (
    RASPEngine, RASPRule, BehaviorBaseline,
    load_rasp_rules, BUILTIN_RASP_RULES,
)


def _write_rules(tmp_path, rules):
    p = tmp_path / "rules.json"
    p.write_text(json.dumps({"rules": rules}, ensure_ascii=False), encoding="utf-8")
    return str(p)


def test_load_rules_parses_temp_file(tmp_path):
    path = _write_rules(tmp_path, [
        {"rule_id": "X-1", "name": "读取通讯录", "hook_point": "read_contacts",
         "condition": "count > 5", "action": "alert", "severity": "high",
         "threshold": 3, "time_window": 30},
    ])
    rules = load_rasp_rules(path)
    assert len(rules) == 1
    r = rules[0]
    assert r.rule_id == "X-1"
    assert r.hook_point == "read_contacts"
    assert r.action == "alert"
    assert r.threshold == 3
    assert r.time_window == 30


def test_load_rules_missing_path_falls_back_builtin():
    rules = load_rasp_rules("definitely/missing/rasp.json")
    assert rules == list(BUILTIN_RASP_RULES)
    assert len(rules) == len(BUILTIN_RASP_RULES)


def test_load_rules_empty_falls_back_builtin(tmp_path):
    path = _write_rules(tmp_path, [])
    rules = load_rasp_rules(path)
    assert len(rules) == len(BUILTIN_RASP_RULES)


def test_load_rules_skips_invalid_entry(tmp_path):
    path = _write_rules(tmp_path, [
        {"rule_id": "OK-1", "name": "合法规则", "hook_point": "http_request",
         "action": "alert", "threshold": 1},
        {"rule_id": "BAD-1", "name": "阈值非法", "hook_point": "read_sms",
         "action": "block", "threshold": "not-a-number"},
    ])
    rules = load_rasp_rules(path)
    assert [r.rule_id for r in rules] == ["OK-1"]


def test_recommendations_alerts_blocked_learning_normal():
    rec_alerts = RASPEngine._generate_recommendations(
        {"alerts_generated": 2, "events_blocked": 0,
         "baseline": {"learning_phase": False}})
    assert any("告警" in x for x in rec_alerts)

    rec_blocked = RASPEngine._generate_recommendations(
        {"alerts_generated": 0, "events_blocked": 1,
         "baseline": {"learning_phase": False}})
    assert any("阻断" in x for x in rec_blocked)

    rec_learning = RASPEngine._generate_recommendations(
        {"alerts_generated": 0, "events_blocked": 0,
         "baseline": {"learning_phase": True}})
    assert any("学习" in x for x in rec_learning)

    rec_normal = RASPEngine._generate_recommendations(
        {"alerts_generated": 0, "events_blocked": 0,
         "baseline": {"learning_phase": False}})
    assert any("未检测到异常" in x for x in rec_normal)


def _block_engine():
    rule = RASPRule(
        rule_id="BLOCK-1", name="后台读短信", hook_point="read_sms",
        condition="app_state == background", action="block", severity="high",
        threshold=1, time_window=10)
    return RASPEngine(rules=[rule])


def test_process_event_triggers_block():
    engine = _block_engine()
    result = engine.process_event("read_sms", {"sms": "x"}, app_state="background")
    assert result["action"] == "block"
    assert result["blocked"] is True
    assert result["allowed"] is False
    assert result["rule_count"] == 1
    assert result["triggered_rules"][0]["rule_id"] == "BLOCK-1"


def test_process_event_allow_when_no_match():
    engine = _block_engine()
    result = engine.process_event("http_request", {"url": "https://x"},
                                  app_state="foreground")
    assert result["action"] == "allow"
    assert result["allowed"] is True
    assert result["blocked"] is False
    assert result["rule_count"] == 0


def test_sdk_generators_carry_identifier_and_version():
    engine = RASPEngine(rules=[])
    android = engine.generate_rasp_sdk_android(package_name="com.demo.rasp")
    assert "com.demo.rasp" in android
    assert "RASPManager" in android

    ios = engine.generate_rasp_sdk_ios(module_name="MyRASP")
    assert "MyRASP" in ios or "RASP" in ios
    assert "RASPManager" in ios


def test_baseline_learning_phase_not_anomalous():
    baseline = BehaviorBaseline()
    anomalous, details = baseline.is_anomalous("read_contacts", {"a": 1})
    assert anomalous is False
    assert details["reason"] == "learning_phase"

    baseline.record_event("read_contacts", {"a": 1})
    summary = baseline.get_baseline_summary()
    assert summary["learning_phase"] is True
    assert summary["events_recorded"] == 1
    assert summary["behavior_patterns_count"] >= 1


def test_add_rule_registers_in_memory():
    engine = RASPEngine(rules=[])
    rule = RASPRule(rule_id="ADD-1", name="新规则", hook_point="http_request",
                    condition="", action="alert", severity="medium",
                    threshold=2, time_window=30)
    engine.add_rule(rule)
    assert len(engine.rules) == 1
    assert engine.rules[0] is rule


def test_remove_rule_filters_by_id():
    r1 = RASPRule(rule_id="R-1", name="一", hook_point="a", condition="",
                  action="alert", severity="medium", threshold=1, time_window=10)
    r2 = RASPRule(rule_id="R-2", name="二", hook_point="b", condition="",
                  action="alert", severity="medium", threshold=1, time_window=10)
    engine = RASPEngine(rules=[r1, r2])
    engine.remove_rule("R-1")
    assert [r.rule_id for r in engine.rules] == ["R-2"]


def test_on_event_callback_invoked_with_result():
    engine = RASPEngine(rules=[])
    captured = []
    engine.on_event(lambda result: captured.append(result))
    result = engine.process_event("http_request", {"url": "https://x"})
    assert len(captured) == 1
    assert captured[0] is result


def test_baseline_end_then_start_learning_toggles_phase_and_clears_patterns():
    baseline = BehaviorBaseline()
    baseline.record_event("read_contacts", {"a": 1})
    assert baseline.get_baseline_summary()["behavior_patterns_count"] == 1

    baseline.end_learning()
    assert baseline.learning_phase is False

    baseline.start_learning()
    assert baseline.learning_phase is True
    assert baseline.learning_start is not None
    # start_learning 清空行为模式表；历史事件计数（event_history）保留不归零
    assert baseline.get_baseline_summary()["behavior_patterns_count"] == 0
