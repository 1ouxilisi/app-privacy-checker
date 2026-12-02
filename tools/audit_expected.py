# -*- coding: utf-8 -*-
"""expected 真值复核：每条 must_find 到底有没有客观证据。

背景：17/18 个样本的 must_find 里，有些是手写的（openhab 是并发会话手写的）。这里逐条核对：
  - PERM：权限名是否真在 AndroidManifest 里声明
  - SDK：类路径是否真在 DEX 里（只认类描述符，不认点号包名）
  - 其它（BEH/PRIV/NET/…）：结果里给的 matched_items 是否真能在 DEX/Manifest 原始字节里找到

用法：
    python tools/audit_expected.py --sample openhab            # 单样本
    python tools/audit_expected.py --all                       # 快照里全部样本，写 docs/基准真值复核_全样本.md
"""

import argparse
import glob
import io
import json
import os
import re
import zipfile

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = r"C:\Users\ASUS\Doubao\chats\2026-11-30\new-chat-23\case\benchmark"
DOC = os.path.join(ROOT, "docs", "基准真值复核_全样本.md")

try:  # androguard 的 debug 日志太吵，屏蔽
    from loguru import logger as _lg

    _lg.remove()
except Exception:
    pass


def load_rules():
    out = {}
    for fn in sorted(glob.glob(os.path.join(ROOT, "rules", "*.yaml"))):
        d = yaml.safe_load(io.open(fn, encoding="utf-8")) or {}
        for r in (d.get("rules") or []):
            if r.get("id"):
                out[r["id"]] = r
    return out


def manifest_xml(apk):
    from androguard.core.axml import AXMLPrinter
    with zipfile.ZipFile(apk) as z:
        data = z.read("AndroidManifest.xml")
    x = AXMLPrinter(data).get_xml()
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else x


def dex_blobs(apk):
    with zipfile.ZipFile(apk) as z:
        return [z.read(n) for n in z.namelist() if n.endswith(".dex")]


def literal_in(blobs, text):
    """DEX 里类描述符和方法名是两条独立字符串，所以 `Lcls;->method` 要拆开分别找。"""
    text = str(text).strip().strip('"')
    if not text:
        return False
    parts = [p for p in re.split(r"->|;", text) if p.strip()]
    if not parts:
        parts = [text]
    return all(literal_exact(blobs, p.strip().strip('"')) for p in parts)


def literal_exact(blobs, text):
    b = text.encode("utf-8", "ignore")
    return bool(b) and any(blob.find(b) >= 0 for blob in blobs)


def sdk_needles(rule):
    slash, dot = [], []
    for pat in (rule.get("patterns") or []):
        raw = pat.get("class_pattern") if isinstance(pat, dict) else str(pat)
        if not raw:
            continue
        for part in raw.split("|"):
            part = part.strip().replace("\\", "")
            if re.search(r"[\[\]()*+?^$]", part):
                continue
            (slash if "/" in part else dot).append(part)
    return sorted(set(slash)), sorted(set(dot))


def audit_sample(s, rules):
    apk = os.path.join(BENCH, "samples", s + ".apk")
    exp_p = os.path.join(BENCH, "expected", s + ".json")
    if not (os.path.exists(apk) and os.path.exists(exp_p)):
        return None
    exp = json.loads(io.open(exp_p, encoding="utf-8").read())
    xml = manifest_xml(apk)
    blobs = dex_blobs(apk)
    outs = sorted(glob.glob(os.path.join(BENCH, "output", s, "*.json")), key=os.path.getmtime)
    findings = {}
    if outs:
        data = json.loads(io.open(outs[-1], encoding="utf-8").read())
        findings = {r.get("id"): r for r in (data.get("results") or [])}

    rows = []
    for rid in exp.get("must_find") or []:
        rule = rules.get(rid) or {}
        f = findings.get(rid)
        items = (f or {}).get("matched_items") or []
        if rid.startswith("PERM"):
            perm = ""
            for p in (rule.get("patterns") or []):
                raw = (p if isinstance(p, str) else str(p)).replace("\\", "")
                m = re.search(r"android\.permission\.[A-Z_]+", raw)
                if m:
                    perm = m.group(0)
                    break
            ok = bool(perm) and (perm in xml)
            verdict = "Manifest 已声明" if ok else "Manifest 未声明"
            detail = perm
        elif str(rule.get("type")) == "sdk" or rid.startswith("SDK"):
            slash, dot = sdk_needles(rule)
            hit = [n for n in slash if literal_in(blobs, n)]
            ok = bool(hit)
            verdict = "类路径命中" if ok else ("仅点号包名（弱证据）" if dot else "未命中")
            detail = ", ".join(hit[:3]) or ", ".join(dot[:2])
        else:
            locatable = [i for i in items[:3] if literal_in(blobs, i)]
            weak = ((f or {}).get("evidence") == "weak"
                    or "需人工复核" in ((f or {}).get("evidence_note") or ""))
            if locatable and weak:
                verdict = "弱证据（业务封装类）"
            elif locatable:
                verdict = "证据可定位"
            elif items:
                verdict = "证据无法定位"
            else:
                verdict = "无字面证据"
            detail = "; ".join(str(i) for i in locatable[:2])[:90]
        rows.append({"rule": rid, "name": rule.get("name", ""), "reported": bool(f),
                     "verdict": verdict, "detail": detail})
    weak = [r for r in rows if r["verdict"].startswith("弱证据")]
    broken = [r for r in rows if not r["reported"] or r["verdict"] in
              ("Manifest 未声明", "未命中", "证据无法定位", "无字面证据")]
    return {"sample": s, "rows": rows, "weak": weak, "broken": broken,
            "questionable": weak + broken}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    rules = load_rules()
    if args.all:
        snap = json.loads(io.open(os.path.join(BENCH, "benchmark_snapshot.json"),
                                  encoding="utf-8").read())
        samples = [r["sample"] for r in snap["rows"]]
        results = []
        for s in samples:
            r = audit_sample(s, rules)
            if r:
                results.append(r)
                print(f"[{s}] must_find {len(r['rows'])}，疑问 {len(r['questionable'])}", flush=True)
        total = sum(len(r["rows"]) for r in results)
        broken = [(r["sample"], x) for r in results for x in r["broken"]]
        weak = [(r["sample"], x) for r in results for x in r["weak"]]
        L = ["# 基准真值复核（每一条 must_find 是否有客观证据）\n",
             f"样本 {len(results)} 个，must_find 合计 **{total}** 条："
             f"证据成立 **{total - len(broken) - len(weak)}** 条、"
             f"弱证据 **{len(weak)}** 条、证据不成立 **{len(broken)}** 条。"
             "由 `tools/audit_expected.py --all` 生成。\n",
             "判定方式：权限查 `AndroidManifest` 实际声明的权限名；SDK 查 DEX 里的**类描述符**"
             "（只认 `com/x/y/` 形态，不认点号包名）；行为/隐私/网络类查报告给出的命中物"
             "能否在 DEX 原始字节里定位（`Lcls;->method` 按两段分别搜）。\n"]
        if broken:
            L.append("## 一、证据不成立（必须处理）\n")
            L.append("| 样本 | 规则 | 结论 | 详情 |\n|---|---|---|---|")
            for s, x in broken:
                L.append(f"| {s} | {x['rule']} | {x['verdict']} | {x['detail']} |")
            L.append("")
        if weak:
            L.append("## 二、弱证据（命中在，但只是业务封装类同名方法）\n")
            L.append("这些条目进了 `must_find`，等于把\"App 自己写了个同名方法\"算成"
                     "\"调用了系统 API\"，会虚增召回。要么补强证据（锚定系统框架描述符），"
                     "要么降级到 `optional`。\n")
            L.append("| 样本 | 规则 | 名称 | 命中的是 |\n|---|---|---|---|")
            for s, x in weak:
                L.append(f"| {s} | {x['rule']} | {x['name']} | {x['detail'][:70]} |")
            L.append("")
        if not broken and not weak:
            L.append("## 结论\n")
            L.append("全部 must_find 都能在原始字节里找到对应证据：权限在 Manifest、SDK 有类描述符、"
                     "行为类命中物可定位，且没有弱证据条目。\n")
        L.append("## 能力边界\n")
        L.append("这是**类/权限级**核对，不是 jadx 级的语义核对——能证明\"这个类/权限真的在包里\"，"
                 "不能证明\"它真的被业务代码调用了\"。后者需要 jadx + 人工读代码，当前工具链没有。\n")
        L.append("## 分样本\n")
        L.append("| 样本 | must_find | 弱证据 | 不成立 |\n|---|---|---|---|")
        for r in results:
            L.append(f"| {r['sample']} | {len(r['rows'])} | {len(r['weak'])} | {len(r['broken'])} |")
        io.open(DOC, "w", encoding="utf-8", newline="").write("\n".join(L))
        print(f"合计 {total} 条：弱证据 {len(weak)}，不成立 {len(broken)}；已写入 {DOC}")
        return 0 if not broken else 1

    if not args.sample:
        print("[!] 需要 --sample 或 --all")
        return 2
    r = audit_sample(args.sample, rules)
    if not r:
        print("[!] 缺少 apk 或 expected")
        return 2
    print(f"{args.sample}: must_find {len(r['rows'])} 条，有疑问 {len(r['questionable'])} 条")
    for x in r["rows"]:
        flag = "  " if x not in r["questionable"] else "!!"
        print(f" {flag} {x['rule']:9} {x['verdict']:14} {x['name'][:22]:24} {x['detail'][:60]}")
    if args.json:
        io.open(args.json, "w", encoding="utf-8", newline="").write(
            json.dumps(r, ensure_ascii=False, indent=2))
    return 0 if not r["questionable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
