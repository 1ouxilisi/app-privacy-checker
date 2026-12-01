# -*- coding: utf-8 -*-
"""独立证据复核：不经过规则引擎，直接回到 APK 字节里验证每一条命中。

为什么要单独一套：
    规则引擎自己有 bug 史（规则文件被截断、DEX 遍历中途失败静默丢类、缓存不绑规则版本），
    用引擎的输出去证明引擎的结论属于循环论证。这个工具只做两件事：
      1. 用 AXMLPrinter 直接读 AndroidManifest，拿到 uses-permission 全集
      2. 把 DEX 当字节流，逐条 needle 做原始子串搜索（类描述符 / 方法引用 / 权限串）

用法：
    python tools/verify_evidence.py --apk app.apk --report report.json [--out out.json]

输出：
    JSON：每条命中 {rule_id, kind, evidence, independent_hit, note}
    控制台：汇总 + 未通过项清单
"""
import argparse
import glob
import io
import json
import os
import re
import sys
import zipfile

try:  # androguard 用 loguru 打 DEBUG，复核输出里不需要
    from loguru import logger as _lg
    _lg.disable("androguard")
except Exception:
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules")


def load_sdk_patterns():
    """SDK 规则 id -> 需要搜索的字面量列表（把 'a/b/|a.b' 拆成两个变体）"""
    import yaml
    out = {}
    for fn in ("sdk.yaml", "sdk_extended.yaml"):
        p = os.path.join(RULES, fn)
        if not os.path.exists(p):
            continue
        d = yaml.safe_load(io.open(p, encoding="utf-8")) or {}
        for r in (d.get("rules") or []):
            rid = r.get("id")
            if not rid:
                continue
            needles = []
            for pat in (r.get("patterns") or []):
                raw = pat.get("class_pattern") if isinstance(pat, dict) else str(pat)
                if not raw:
                    continue
                for part in raw.split("|"):
                    part = part.strip()
                    # 去掉正则转义，只留字面量；纯正则形态（含 \\d 之类）跳过
                    lit = part.replace("\\", "")
                    if lit and not re.search(r"[\[\]()*+?^$]", lit):
                        needles.append(lit)
            if needles:
                out[rid] = sorted(set(needles))
    return out


def manifest_permissions(apk_path):
    """直接读 AndroidManifest.xml（二进制 AXML），返回 uses-permission 里的权限全集"""
    from androguard.core.axml import AXMLPrinter
    with zipfile.ZipFile(apk_path) as z:
        data = z.read("AndroidManifest.xml")
    xml = AXMLPrinter(data).get_xml()
    if isinstance(xml, bytes):
        xml = xml.decode("utf-8", "replace")
    perms = set()
    # <uses-permission android:name="..."/>
    for m in re.finditer(r"<uses-permission[^>]*?android:name\s*=\s*\"([^\"]+)\"", xml):
        perms.add(m.group(1))
    return perms


def iter_dex_bytes(apk_path):
    with zipfile.ZipFile(apk_path) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".dex"))
        for n in names:
            yield n, z.read(n)


def count_needle(blobs, needle, min_len=5):
    """在若干 DEX 字节块里找字面量，返回命中次数（最多统计 999）。

    min_len：类描述符 / SDK 类路径等长串保留默认 5 字符下限，避免过短子串噪声；
    拆分出来的方法名（如 read / sha1）在 DEX 方法引用表里是独立短字符串，
    单独传 min_len=1 复核，不能套用长串阈值。
    """
    b = needle.encode("utf-8", "ignore")
    if len(b) < min_len:
        return 0
    total = 0
    for blob in blobs:
        start = 0
        while True:
            i = blob.find(b, start)
            if i < 0:
                break
            total += 1
            start = i + len(b)
            if total >= 999:
                return total
    return total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    rep = json.load(io.open(args.report, encoding="utf-8"))
    items = rep.get("results") or []
    sdk_pat = load_sdk_patterns()

    perms = manifest_permissions(args.apk)
    print("[清单] 独立解析 uses-permission %d 条" % len(perms))

    blobs = [b for _n, b in iter_dex_bytes(args.apk)]
    print("[DEX ] 读入 %d 个 DEX，合计 %.1f MB" % (
        len(blobs), sum(len(b) for b in blobs) / 1048576.0))

    rows = []
    for it in items:
        rid = it.get("id")
        kind = it.get("type", "")
        evidence = (it.get("matched_items") or [""])[0]
        rec = {"rule_id": rid, "kind": kind, "evidence": evidence,
               "match_count": it.get("match_count", 0)}

        if rid and rid.startswith("PERM-"):
            hit = evidence in perms
            rec["independent_hit"] = hit
            rec["note"] = "Manifest 中%s该权限" % ("" if hit else "没有")
        elif rid and rid.startswith("SDK-"):
            needles = sdk_pat.get(rid, [])
            counts = {n: count_needle(blobs, n) for n in needles}
            total = sum(c for c in counts.values() if c)
            rec["independent_hit"] = total > 0
            rec["needle_counts"] = {k: v for k, v in counts.items() if v}
            rec["note"] = "DEX 字节里%s到 SDK 类路径（%d 个特征串，累计 %d 处）" % (
                "" if total else "未找", len(needles), total)
        else:
            # api / string 类：matched_items 可能是
            #   a) 方法引用 "Lcls;->method"：DEX 里类描述符与方法名是两条独立字符串，
            #      必须拆开各自搜索，否则永远搜不到
            #   b) 裸字符串（"getPrimaryClip" / "http://" 之类）：直接搜
            if ";->" in evidence:
                cls, meth = evidence.split(";->", 1)
                c_cls = count_needle(blobs, cls)
                c_meth = count_needle(blobs, meth, min_len=1)
                rec["needle_counts"] = {cls: c_cls, meth: c_meth}
                rec["independent_hit"] = c_cls > 0 and c_meth > 0
                rec["note"] = "类描述符 %d 处 / 方法名 %d 处%s" % (
                    c_cls, c_meth, "" if rec["independent_hit"] else "（缺一即不算）")
            else:
                cnt = count_needle(blobs, evidence) if evidence else 0
                rec["independent_hit"] = cnt > 0
                rec["needle_counts"] = {evidence: cnt} if cnt else {}
                rec["note"] = "DEX 字节里%s到该字面量" % ("" if cnt else "未找")
        rows.append(rec)

    ok = [r for r in rows if r["independent_hit"]]
    bad = [r for r in rows if not r["independent_hit"]]
    print("[复核] 命中 %d / %d 条有独立字节证据；未通过 %d 条" % (len(ok), len(rows), len(bad)))
    for r in bad:
        print("   ✗ %s %s | %s" % (r["rule_id"], r["evidence"][:70], r["note"]))

    out = {"apk": os.path.basename(args.apk), "report": os.path.basename(args.report),
           "manifest_permissions": sorted(perms),
           "checked": len(rows), "verified": len(ok), "failed": len(bad),
           "rows": rows}
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        io.open(args.out, "w", encoding="utf-8").write(
            json.dumps(out, ensure_ascii=False, indent=2))
        print("[输出] %s" % args.out)

    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
