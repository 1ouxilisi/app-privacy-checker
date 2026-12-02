# -*- coding: utf-8 -*-
"""基准的两项独立复核：SDK 证据覆盖 + 误报分母。

背景：对外说"17 样本召回 100%"、"权限误报 0/169、SDK 误报 0/647"。
这两个数字如果只由规则引擎自己算，就是自证。本工具绕开规则引擎，用两条独立路径重算：

1. SDK 证据覆盖：把每条 SDK 规则的类路径指纹直接到 17 个 APK 的 DEX 字节流里搜。
   - 有证据且 expected 已标注 → 已覆盖（可复核）
   - 有证据但没标注     → 漏标（补 expected 就能进召回分母）
   - 17 个样本都没证据 → 缺样本（规则在册但没被验证过）

2. 误报分母：对每个样本的 must_not_find（"这些真没有"），同时验证两件事：
   - 样本本身确实没有：PERM 走 AndroidManifest 权限全集，SDK 走 DEX 指纹搜索
   - 引擎确实没报：输出 JSON 里不含这些 rule_id
   两边都过，才叫"0/169、0/647 站得住"。

用法：
    python tools/audit_coverage.py            # 全量，写 docs/覆盖与误报独立复核.md
    python tools/audit_coverage.py --quiet    # 只打印结论
"""

import argparse
import glob
import io
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools.verify_evidence import (  # noqa: E402
    iter_dex_bytes,
    load_sdk_patterns,
    manifest_permissions,
)

BENCH = r"C:\Users\ASUS\Doubao\chats\2026-11-30\new-chat-23\case\benchmark"
DOC = os.path.join(ROOT, "docs", "覆盖与误报独立复核.md")


def load_perm_rules():
    """PERM 规则 id -> android 权限名（从 patterns 里的正则字面量还原）。"""
    p = os.path.join(ROOT, "rules", "permissions.yaml")
    d = yaml.safe_load(io.open(p, encoding="utf-8")) or {}
    out = {}
    for r in (d.get("rules") or []):
        rid = r.get("id")
        pats = r.get("patterns") or []
        if not rid or not pats:
            continue
        raw = pats[0] if isinstance(pats[0], str) else str(pats[0])
        name = raw.replace("\\\\", "").replace("\\", "")
        name = name.strip("^$()[]")
        out[rid] = name
    return out


def load_all_rules():
    """所有 SDK 规则 id -> 元信息，用于报告。"""
    out = {}
    for fn in ("sdk.yaml", "sdk_extended.yaml"):
        p = os.path.join(ROOT, "rules", fn)
        if not os.path.exists(p):
            continue
        d = yaml.safe_load(io.open(p, encoding="utf-8")) or {}
        for r in (d.get("rules") or []):
            if r.get("id"):
                out[r["id"]] = {"name": r.get("name", ""), "risk": r.get("risk", "")}
    return out


def latest_output(sample):
    fs = sorted(glob.glob(os.path.join(BENCH, "output", sample, "*.json")), key=os.path.getmtime)
    if not fs:
        return None
    return json.loads(io.open(fs[-1], encoding="utf-8").read())


def has_any(blobs, needles):
    for n in needles:
        b = n.encode("utf-8", "ignore")
        if len(b) < 5:
            continue
        for blob in blobs:
            if blob.find(b) >= 0:
                return True
    return False


def split_needles(needles):
    """把指纹拆成"类描述符形态"（含 /）和"点号包名形态"。

    只有类描述符能证明"集成了这个 SDK"；点号形态常常只是引用了别的 App 的包名
    （例：organicmaps 里的 com.facebook.katana 是 Facebook 客户端包名，不是 SDK）。
    """
    slash = [n for n in needles if "/" in n]
    dot = [n for n in needles if "/" not in n and "." in n]
    return slash, dot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    # 口径按冻结快照来：快照记了哪 17 个样本，就核这 17 个；
    # samples/ 里多出来的（新加入还没重跑的）单独列出来，避免悄悄把分母改了。
    snap_p = os.path.join(BENCH, "benchmark_snapshot.json")
    snapshot = json.loads(io.open(snap_p, encoding="utf-8").read()) if os.path.exists(snap_p) else {}
    on_disk = sorted(os.path.splitext(os.path.basename(p))[0]
                     for p in glob.glob(os.path.join(BENCH, "samples", "*.apk")))
    samples = [r["sample"] for r in snapshot.get("rows", [])] or on_disk
    extras = sorted(set(on_disk) - set(samples))
    sdk_needles = load_sdk_patterns()
    sdk_meta = load_all_rules()
    perm_rules = load_perm_rules()

    expected = {}
    for s in samples:
        p = os.path.join(BENCH, "expected", s + ".json")
        if os.path.exists(p):
            expected[s] = json.loads(io.open(p, encoding="utf-8").read())

    # ---------- 1. SDK 证据覆盖 ----------
    # evidence[sample] = {rule_id: True}
    evidence = {}
    dot_only = {}
    perms = {}
    outputs = {}
    for s in samples:
        apk = os.path.join(BENCH, "samples", s + ".apk")
        blobs = [data for _, data in iter_dex_bytes(apk)]
        perms[s] = manifest_permissions(apk)
        outputs[s] = latest_output(s) or {}
        evidence[s] = {}
        dot_only[s] = {}
        for rid, needles in sdk_needles.items():
            slash, dot = split_needles(needles)
            evidence[s][rid] = has_any(blobs, slash)
            dot_only[s][rid] = (not evidence[s][rid]) and has_any(blobs, dot)
        if not args.quiet:
            print(f"[证据] {s}: dex {len(blobs)} 个, SDK 命中 {sum(evidence[s].values())} 条", flush=True)

    labeled = set()
    for s, exp in expected.items():
        for key in ("must_find", "optional", "expected_rule_ids"):
            labeled |= set(exp.get(key) or [])

    rows = []
    for rid in sorted(sdk_needles):
        hit_samples = [s for s in samples if evidence[s].get(rid)]
        is_labeled = rid in labeled
        if is_labeled and hit_samples:
            verdict = "已覆盖且可复核"
        elif is_labeled and not hit_samples:
            verdict = f"标注了但 {len(samples)} 样本无证据（需人工确认）"
        elif hit_samples and not is_labeled:
            verdict = "漏标：样本有痕迹但 expected 未列"
        else:
            verdict = "缺样本"
        rows.append({"id": rid, "name": sdk_meta.get(rid, {}).get("name", ""),
                     "samples": hit_samples, "labeled": is_labeled, "verdict": verdict})

    covered = [r for r in rows if r["verdict"] == "已覆盖且可复核"]
    mislabel = [r for r in rows if r["verdict"].startswith("漏标")]
    missing = [r for r in rows if r["verdict"] == "缺样本"]

    # ---------- 2. 误报分母独立复核 ----------
    fp_rows = []
    deny_perm_total = deny_sdk_total = 0
    perm_violation = sdk_violation = engine_violation = 0
    for s in samples:
        exp = expected.get(s)
        if not exp:
            continue
        must_not = set(exp.get("must_not_find") or [])
        dp = sorted(x for x in must_not if x.startswith("PERM"))
        ds = sorted(x for x in must_not if x.startswith("SDK"))
        deny_perm_total += len(dp)
        deny_sdk_total += len(ds)

        found = {r.get("id") for r in (outputs[s].get("results") or [])}
        perm_bad = [rid for rid in dp if perm_rules.get(rid) in perms[s]]
        sdk_bad = [rid for rid in ds if evidence[s].get(rid)]
        eng_bad = sorted(must_not & found)
        perm_violation += len(perm_bad)
        sdk_violation += len(sdk_bad)
        engine_violation += len(eng_bad)
        fp_rows.append({"sample": s, "deny_perm": len(dp), "deny_sdk": len(ds),
                        "perm_present": perm_bad, "sdk_present": sdk_bad,
                        "engine_reported": eng_bad})

    if not args.quiet:
        print(json.dumps({"sdk_covered": len(covered), "sdk_mislabel": len(mislabel),
                          "sdk_missing": len(missing), "deny_perm": deny_perm_total,
                          "deny_sdk": deny_sdk_total, "perm_present": perm_violation,
                          "sdk_present": sdk_violation, "engine_reported": engine_violation},
                         ensure_ascii=False))

    # ---------- 报告 ----------
    L = []
    L.append("# 覆盖与误报的独立复核（绕开规则引擎）\n")
    L.append(f"样本 {len(samples)} 个（取冻结快照口径），SDK 规则 {len(sdk_needles)} 条。"
             "本文件由 `tools/audit_coverage.py` 生成，**不复用规则引擎的匹配结果**："
             "SDK 走 DEX 字节流指纹搜索，权限走 AndroidManifest 直读。\n")
    if extras:
        L.append(f"> 注意：`samples/` 里还有 **{len(extras)}** 个样本没进冻结快照（{', '.join(extras)}）。"
                 "它们出现在这里只说明\"库里多了包\"，不参与下面的分母——要让数字含它们，必须整体重跑基准。\n")

    L.append("## 一、SDK 规则证据覆盖\n")
    L.append("| 结论 | 条数 |\n|---|---|")
    L.append(f"| 已覆盖且可复核 | {len(covered)} |")
    L.append(f"| 漏标（样本有痕迹、expected 未列） | {len(mislabel)} |")
    L.append(f"| 缺样本（{len(samples)} 样本全无证据） | {len(missing)} |")
    L.append("")
    if mislabel:
        L.append("### 漏标清单（补进 expected 就能进召回分母）\n")
        L.append("| 规则 | 名称 | 有痕迹的样本 |\n|---|---|---|")
        for r in mislabel:
            L.append(f"| {r['id']} | {r['name']} | {', '.join(r['samples'][:6])} |")
        L.append("")
    if missing:
        L.append("### 缺样本清单（对外必须按“未验证”表述）\n")
        L.append("| 规则 | 名称 |\n|---|---|")
        for r in missing:
            L.append(f"| {r['id']} | {r['name']} |")
        L.append("")

    dot_risk = [(s, rid, rid in {r.get("id") for r in (outputs[s].get("results") or [])})
                for s in samples for rid in sdk_needles if dot_only.get(s, {}).get(rid)]
    if dot_risk:
        L.append("### 点号指纹命中（只有包名/配置串，没有类描述符）\n")
        L.append("| 样本 | 规则 | 名称 | 引擎是否也报出 |\n|---|---|---|---|")
        for s, rid, reported in dot_risk:
            L.append(f"| {s} | {rid} | {sdk_meta.get(rid, {}).get('name', '')} | "
                     f"{'是' if reported else '否'} |")
        L.append("")
        L.append("这批命中只说明 DEX 里出现了该包名的字符串，没有对应的类描述符。"
                 "引擎也报出的，通常是第三方库把类名写进了配置串、仍有真实集成线索；"
                 "引擎没报的，多半只是引用了别的 App 包名（如 `com.facebook.katana`）。"
                 "对外讲证据时，只认类描述符；这类命中不能单独当作\"集成证据\"。\n")

    L.append("## 二、误报分母的三重验证\n")
    L.append("每个样本的 `must_not_find`（\"这些真没有\"）都要同时满足三条：样本里确实没有、"
             "引擎确实没报、输出可复核。\n")
    L.append(f"- 权限维度：deny 合计 **{deny_perm_total}** 条，Manifest 里实际存在 **{perm_violation}** 条；"
             f"引擎报出 **{sum(1 for r in fp_rows if r['engine_reported'])}** 个样本存在误报。")
    L.append(f"- SDK 维度：deny 合计 **{deny_sdk_total}** 条，DEX 里实际有痕迹 **{sdk_violation}** 条。")
    L.append(f"- 引擎输出与 deny 集合交集：**{engine_violation}** 条。")
    L.append("")
    bad = [r for r in fp_rows if r["perm_present"] or r["sdk_present"] or r["engine_reported"]]
    if bad:
        L.append("### 需要人工看的样本\n")
        for r in bad:
            L.append(f"- {r['sample']}：Manifest 存在 {r['perm_present']}；DEX 有痕迹 {r['sdk_present']}；"
                     f"引擎误报 {r['engine_reported']}")
        L.append("")
    else:
        L.append("**结论：所有样本的 deny 集合三条全部通过**——样本里确实没有、引擎确实没报。\n")

    io.open(DOC, "w", encoding="utf-8", newline="").write("\n".join(L))
    print(f"已写入 {DOC}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
