# -*- coding: utf-8 -*-
"""
规则库完整性回归自测（不依赖 APK / androguard）。

目的：在改动规则或引擎后，自动拦截以下问题：
  - YAML 无法解析或规则加载为空
  - 规则 ID 重复
  - 类型 / 风险等级不在合法集合内
  - 规则缺少匹配模式（patterns 为空）
  - SDK 规则缺少类名指纹（class_pattern）
  - 缺少描述 / 整改建议等对外字段

运行：pytest tests/test_rules_integrity.py -v
"""
import glob
import os

import yaml
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

VALID_TYPES = {
    "permission", "permission_absence", "sdk", "api",
    "string", "file", "component",
}
VALID_RISK = {"high", "medium", "low", "info"}


def _load_all_rules():
    rules = []
    files = sorted(glob.glob(os.path.join(RULES_DIR, "*.yaml")) +
                   glob.glob(os.path.join(RULES_DIR, "*.yml")))
    assert files, f"规则目录为空: {RULES_DIR}"
    for rf in files:
        with open(rf, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        rules.extend(data.get("rules", []))
    return rules


@pytest.mark.unit
def test_rules_load_nonempty():
    rules = _load_all_rules()
    assert len(rules) > 0, "未加载到任何规则"


@pytest.mark.unit
def test_rule_ids_unique():
    rules = _load_all_rules()
    ids = [r.get("id") for r in rules]
    dup = {rid for rid in ids if ids.count(rid) > 1}
    assert not dup, f"规则 ID 重复: {sorted(dup)}"


@pytest.mark.unit
def test_rule_fields_valid():
    rules = _load_all_rules()
    errors = []
    for r in rules:
        rid = r.get("id", "<无ID>")
        if r.get("type") not in VALID_TYPES:
            errors.append(f"{rid}: 非法类型 {r.get('type')!r}")
        if r.get("risk") not in VALID_RISK:
            errors.append(f"{rid}: 非法风险等级 {r.get('risk')!r}")
        if not r.get("patterns"):
            errors.append(f"{rid}: patterns 为空")
        if not r.get("name"):
            errors.append(f"{rid}: 缺少名称")
        if not r.get("description"):
            errors.append(f"{rid}: 缺少描述")
        if not r.get("suggestion"):
            errors.append(f"{rid}: 缺少整改建议")
    assert not errors, "\n".join(errors)


@pytest.mark.unit
def test_sdk_rules_have_class_pattern():
    rules = _load_all_rules()
    errors = []
    for r in rules:
        if r.get("type") != "sdk":
            continue
        for idx, pat in enumerate(r.get("patterns", [])):
            if not isinstance(pat, dict) or not pat.get("class_pattern"):
                errors.append(f"{r.get('id')}: 第 {idx + 1} 条 pattern 缺少 class_pattern")
    assert not errors, "\n".join(errors)


@pytest.mark.unit
def test_sdk_rules_never_high():
    """SDK 集成规则不得占高风险位。

    规则只证明"包内存在这个 SDK 的类"，证明不了"应用调用了它的敏感接口"。
    实测 7 个国内商业包里 36 条高风险有 13 条来自这类纯集成规则，
    报告因此找不到重点；高风险位只留给有调用点或行为证据的条目。
    """
    rules = _load_all_rules()
    bad = [f"{r.get('id')} {r.get('name')}" for r in rules
           if r.get("type") == "sdk" and r.get("risk") == "high"]
    assert not bad, "SDK 集成规则被写成高风险：%s" % "；".join(bad)


def test_permission_declaration_rules_never_high():
    """纯权限声明规则不得占高风险位。

    "Manifest 里声明了 READ_CONTACTS"只说明清单写了这个权限，证明不了运行时
    会申请、更证明不了采集了数据。高风险位只留给能落到代码的条目：
    permission_absence（代码调了 API 却未声明）仍可判高，声明型规则一律中风险。
    """
    rules = _load_all_rules()
    bad = [f"{r.get('id')} {r.get('name')}" for r in rules
           if r.get("type") == "permission" and r.get("risk") == "high"]
    assert not bad, "权限声明规则被写成高风险：%s" % "；".join(bad)


@pytest.mark.unit
def test_rule_count_report():
    """仅打印当前规则总数，便于和对外文档口径核对。"""
    rules = _load_all_rules()
    by_type = {}
    for r in rules:
        by_type[r.get("type")] = by_type.get(r.get("type"), 0) + 1
    print(f"\n规则总数: {len(rules)}  分布: {by_type}")
