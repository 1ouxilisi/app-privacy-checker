# -*- coding: utf-8 -*-
"""把当前扫描结果锁成回归基线（expected/<sample>.json）。

用法：
    python tools/cut_baseline.py <sample> <scan_output.json> [--allow-drop BEH-015,COMP-012]

锁定语义：expected 里列出的规则 ID，后续扫描必须全部命中；少一条即视为回退。
规则库本身被裁剪（去重）导致某条不再存在时，必须用 --allow-drop 显式说明，
基线才允许移除该 ID —— 避免"悄悄改基线把回退洗白"。
"""
import argparse
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = r"C:\Users\ASUS\Doubao\chats\2026-11-30\new-chat-23\case\benchmark"


def existing_rule_ids():
    import glob
    import yaml
    ids = set()
    for p in glob.glob(os.path.join(ROOT, "rules", "*.yaml")):
        d = yaml.safe_load(io.open(p, encoding="utf-8")) or {}
        for r in (d.get("rules") or []):
            if r.get("id"):
                ids.add(r["id"])
    return ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("output")
    ap.add_argument("--note", default="")
    ap.add_argument("--allow-drop", default="")
    args = ap.parse_args()

    d = json.load(io.open(args.output, encoding="utf-8"))
    items = d.get("results") or d.get("items") or d.get("findings") or []
    found = {}
    for it in items:
        rid = it.get("rule_id") or it.get("id")
        if rid:
            found[rid] = it.get("risk_level") or it.get("risk", "low")

    exp_path = os.path.join(BENCH, "expected", "%s.json" % args.sample)
    exp = {}
    if os.path.exists(exp_path):
        exp = json.load(io.open(exp_path, encoding="utf-8"))

    have = existing_rule_ids()
    allow = [x.strip() for x in args.allow_drop.split(",") if x.strip()]
    old_ids = set(exp.get("expected_rule_ids") or [])

    dropped = sorted(old_ids - set(found) - set(allow))
    if dropped:
        print("[拒绝] 以下规则在本次结果中缺失，且未在 --allow-drop 中声明：")
        for r in dropped:
            print("   ", r, "(规则仍在库中)" if r in have else "(规则已从库中移除)")
        print("若确认是规则库裁剪所致，请把它们写进 --allow-drop 重跑。")
        return 2

    summary = d.get("summary") or {}
    exp.update({
        "app": args.sample,
        "must_find": sorted(found),
        "must_not_find": exp.get("must_not_find", []),
        "expected_rule_ids": sorted(found),
        "expected_total": summary.get("total", len(found)),
        "expected_risk": {"high": summary.get("high", 0), "medium": summary.get("medium", 0),
                          "low": summary.get("low", 0)},
        "rule_count_at_cut": d.get("rule_count"),
        "scan_mode_at_cut": d.get("scan_mode"),
        "note": args.note or exp.get("note", ""),
    })
    io.open(exp_path, "w", encoding="utf-8", newline="").write(
        json.dumps(exp, ensure_ascii=False, indent=2))
    print("已锁定基线:", exp_path)
    print("  项数 %s | 高%s 中%s 低%s | 规则库 %s 条 | 模式 %s" % (
        exp["expected_total"], exp["expected_risk"]["high"], exp["expected_risk"]["medium"],
        exp["expected_risk"]["low"], exp["rule_count_at_cut"], exp["scan_mode_at_cut"]))
    if allow:
        print("  显式放行移除:", ", ".join(allow))
    return 0


if __name__ == "__main__":
    sys.exit(main())
