#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""把扫描报告里的权限条目整理成「权限 → 申请它的类」对照表。

为什么单独做这个：一条权限风险，客户最先问的是两件事——「哪条权限」和
「谁在申请」。JSON 报告里这两条分别躺在 matched_items 与 call_sites 里，
而 evidence_note 才是判级依据（同一方法体传入 / 类内引用 / 混淆或 SDK 申请点 /
仅清单声明）。人工翻 50 多条不现实，这个脚本按级归并，直接出可贴进交付物的表。

只读报告文件，不重新扫包，所以复现成本为零：
    python tools/permission_map.py --report out/xxx.json
    python tools/permission_map.py --report a.json b.json --format markdown
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys

# 四级证据：按报告措辞归类，不改扫描结果本身
LEVEL_ORDER = ("方法级精确", "类内引用", "混淆或 SDK 申请点", "仅清单声明", "未分级")
LEVEL_RANK = {name: i for i, name in enumerate(LEVEL_ORDER)}


def classify(item):
    """按 evidence + evidence_note 判定证据级别。"""
    note = str(item.get("evidence_note") or "")
    if "时传入了" in note:
        return "方法级精确"
    if "类里引用了" in note:
        return "类内引用"
    if "混淆类名或第三方 SDK" in note:
        return "混淆或 SDK 申请点"
    if "仅 AndroidManifest 声明" in note:
        return "仅清单声明"
    return "未分级"


def _cls(raw):
    return str(raw or "").strip().lstrip("L").rstrip(";").replace("/", ".")


def _classes_from_note(note):
    """第三档（混淆/SDK 申请点）的类名只写在措辞里：『已定位到 X 的运行时申请点（a.b.C, d.E）』。

    引擎没把这类调用方放进 call_sites（那是有意为之：call_sites 只放应用自有代码），
    所以这里从措辞里取，避免对照表出现一行「—」却看不到任何定位。
    """
    marker = "运行时申请点（"
    idx = note.find(marker)
    if idx < 0:
        return []
    tail = note[idx + len(marker):]
    end = tail.find("）")
    if end < 0:
        return []
    return [c.strip() for c in tail[:end].split(",") if c.strip()]


_SDK_HINTS = (
    "alibaba", "taobao", "bytedance", "hpplay", "tencent", "umeng", "facebook", "google",
    "alipay", "baidu", "meituan", "xiaomi", "huawei", "sina", "qzone", "okhttp",
    "squareup", "androidx", "kotlinx", "firebase",
)


def origin(cls, pkg=""):
    """判断这个类名归谁：自有代码 / R8 混淆短名 / 第三方 SDK / 未识别。

    第三档「混淆或 SDK 申请点」把两类完全不同的东西合在一起，客户看完会问
    「那我到底要不要改」。包名命中的直接判自有；`c91.d` 这种两三段的短名是
    R8 压过之后丢了包名的自家代码；其余按首段有没有 SDK 厂商关键词分。
    """
    c = cls or ""
    root = ".".join([s for s in pkg.split(".") if s][:2])
    if pkg and (c == pkg or c.startswith(pkg + ".")):
        return "本包命名空间"
    # 厂商常把业务放在同级命名空间下：包 com.netease.cloudmusic 的代码在 com.netease.* 里
    if root.count(".") == 1 and c.startswith(root + "."):
        return "本包命名空间"
    segs = [s for s in c.split(".") if s]
    if segs and len(segs) <= 3 and all(len(s) <= 3 for s in segs) and all(s.islower() for s in segs):
        return "R8 混淆短名"
    for s in segs[:3]:
        if s.lower() in _SDK_HINTS:
            return "第三方 SDK"
    return "非本包命名空间"


def permission_rows(report):
    """从一个报告字典里取出权限条目，返回按级别排序的行。"""
    pkg = str((report.get("app_info") or {}).get("package_name") or "")
    rows = []
    for r in report.get("results") or []:
        if r.get("type") != "permission":
            continue
        level = classify(r)
        note = str(r.get("evidence_note") or "")
        perms = [p for p in (r.get("matched_items") or []) if str(p).startswith("android.permission.")]
        classes = [_cls(c) for c in (r.get("call_sites") or []) if c]
        if not classes:
            classes = _classes_from_note(note)
        rows.append({
            "id": r.get("id"),
            "risk": r.get("risk_level"),
            "level": level,
            "perms": perms or ["（未解析到权限名）"],
            "classes": classes,
            "origins": sorted({origin(c, pkg) for c in classes}),
            "note": note,
        })
    rows.sort(key=lambda x: (LEVEL_RANK.get(x["level"], 9), x["id"] or ""))
    return rows


def _app_name(report, path):
    info = report.get("app_info") or {}
    name = info.get("app_name") or info.get("label") or ""
    pkg = info.get("package_name") or ""
    if name and pkg:
        return "%s（%s）" % (name, pkg)
    return name or pkg or os.path.splitext(os.path.basename(path))[0]


def render_markdown(items):
    out = []
    for path, report in items:
        rows = permission_rows(report)
        out.append("### %s" % _app_name(report, path))
        out.append("")
        if not rows:
            out.append("无权限类命中。")
            out.append("")
            continue
        out.append("| 权限 | 风险 | 证据级别 | 申请 / 引用的类 | 归属 |")
        out.append("|---|---|---|---|---|")
        for row in rows:
            classes = "、".join("`%s`" % c for c in row["classes"][:2]) or "—"
            out.append("| %s | %s | %s | %s | %s |" % (
                " / ".join(row["perms"]), row["risk"], row["level"], classes,
                "、".join(row["origins"]) or "—"))
        out.append("")
        stat = {}
        for row in rows:
            stat[row["level"]] = stat.get(row["level"], 0) + 1
        brief = "、".join("%s %d" % (k, stat[k]) for k in LEVEL_ORDER if k in stat)
        out.append("小计：%d 条（%s）。" % (len(rows), brief))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_text(items):
    out = []
    for path, report in items:
        rows = permission_rows(report)
        out.append("== %s  (%d 条权限)" % (_app_name(report, path), len(rows)))
        for row in rows:
            classes = ", ".join(row["classes"][:2]) or "-"
            out.append("  %-8s %-6s %-12s %s | %s" % (
                row["id"], row["risk"], row["level"], " / ".join(row["perms"]), classes))
    return "\n".join(out) + "\n"


def load(paths):
    items = []
    for p in paths:
        with io.open(p, encoding="utf-8") as f:
            items.append((p, json.load(f)))
    return items


def main(argv=None):
    ap = argparse.ArgumentParser(description="权限条目 → 申请类对照表")
    ap.add_argument("--report", nargs="+", required=True, help="扫描输出的 JSON 报告，可多个")
    ap.add_argument("--format", choices=("markdown", "text"), default="markdown")
    ap.add_argument("--output", help="写入文件；省略则打到标准输出")
    args = ap.parse_args(argv)

    items = load(args.report)
    text = render_markdown(items) if args.format == "markdown" else render_text(items)
    if args.output:
        with io.open(args.output, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print("已写入 %s" % args.output)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
