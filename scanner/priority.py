# -*- coding: utf-8 -*-
"""整改优先级：把「151 条中风险」压成一张「先改这几条」的清单。

为什么需要这层：风险等级回答的是「有多严重」，不回答「我先动哪」。一份 353 项的
报告，客户看完第一个问题永远是后者。这里只按两件已经确定的事实排序，不新增判定：

1. 能不能改——调用点是否落在应用自有代码里（`call_sites` 非空才谈得上"改这个类"）；
2. 要不要紧——规则本身给的风险等级。

于是得到三档：

- P0：高风险 + 自有调用点。改代码就能消除，最该先动。
- P1：高风险但调用方没落到自有代码（要先去确认是谁），或中风险但能指到自有代码。
- P2：中风险归不到自有代码、低风险、SDK 指纹、纯清单声明。

加固包例外：静态结论不完整，P0 一律降为 P1 并写明原因——不然让客户去改一个
根本没解析全的包，比不排序更糟。
"""
from __future__ import annotations

from scanner.permission_view import classes_from_note, clean_class

P0, P1, P2 = "P0", "P1", "P2"
PRIORITY_ORDER = (P0, P1, P2)

# 这几类命中的语义是「某段代码做了某件事」，有调用点就能改；
# COMP（组件存在）/ PRIV（隐私政策）/ SDK（集成指纹）是存在性判断，没有"改这个调用"的说法。
ACTIONABLE_PREFIXES = ("BEH", "NET", "DATA", "PERM")


def _prefix(item):
    return str(item.get("id") or "").split("-")[0].upper()


def _first_class(item):
    for c in item.get("call_sites") or []:
        if c:
            return clean_class(c)
    for c in classes_from_note(str(item.get("evidence_note") or "")):
        return c
    return ""


def _decide(item, packer_limited):
    risk = str(item.get("risk_level") or "")
    has_self = bool([c for c in (item.get("call_sites") or []) if c])
    note = str(item.get("evidence_note") or "")
    cls = _first_class(item)

    if risk == "high" and has_self:
        level, reason = P0, "高风险，且调用点在应用自有代码里，改掉这个调用就能消除"
        action = "改 %s" % cls if cls else "改对应调用点"
    elif risk == "high":
        level, reason = P1, "高风险，但调用方没落到自有代码，得先确认是谁在调"
        action = ("先确认 %s 是不是自家代码（混淆短名查符号表，SDK 则按披露处理）" % cls
                  if cls else "先确认调用方归属")
    elif risk == "medium" and has_self and _prefix(item) in ACTIONABLE_PREFIXES:
        level, reason = P1, "中风险，但能指到自有代码，改起来有明确落点"
        action = "改 %s" % cls if cls else "改对应调用点"
    elif risk == "medium" and has_self:
        level, reason = P2, "组件/配置的存在性判断，不是一段能改的调用"
        action = "按需评估（常见于 WebView、导出组件这类结构性问题）"
    elif "仅 AndroidManifest 声明" in note:
        level, reason = P2, "只有清单声明，应用代码里没有申请调用"
        action = "确认清单里这条权限是否还需要（常见于 SDK 清单合并带入）"
    elif item.get("type") == "sdk":
        level, reason = P2, "只有 SDK 集成指纹，证明不了应用调了它的敏感接口"
        action = "列入第三方 SDK 清单，按披露要求处理"
    elif risk == "medium":
        level, reason = P2, "中风险，但归不到自有代码（SDK 或混淆类名）"
        action = "列入清单，等确认归属后再定"
    else:
        level, reason = P2, "低风险或提示项"
        action = "随版本清理"

    if packer_limited and level == P0:
        level = P1
        reason = "本包已加固，DEX 不完整，这条先脱壳复核再动（原判为 P0）"

    return level, reason, action


def assign(results, packer_limited=False):
    """给每条命中打上 P0/P1/P2，按优先级 + 风险排序。"""
    rows = []
    for r in results or []:
        level, reason, action = _decide(r, packer_limited)
        rows.append({
            "id": r.get("id"),
            "name": r.get("name"),
            "risk": r.get("risk_level"),
            "type": r.get("type"),
            "priority": level,
            "reason": reason,
            "action": action,
            "where": _first_class(r),
        })
    rank = {P0: 0, P1: 1, P2: 2}
    risk_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda x: (rank.get(x["priority"], 9), risk_rank.get(x["risk"], 9), x["id"] or ""))
    return rows


def counts(rows):
    stat = {P0: 0, P1: 0, P2: 0}
    for row in rows:
        stat[row["priority"]] = stat.get(row["priority"], 0) + 1
    return stat
