#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""把扫描报告里的权限条目整理成「权限 → 申请它的类」对照表。

为什么单独做这个：一条权限风险，客户最先问的是两件事——「哪条权限」和
「谁在申请」。JSON 报告里这两条分别躺在 matched_items 与 call_sites 里，
而 evidence_note 才是判级依据（同一方法体传入 / 类内引用 / 混淆或 SDK 申请点 /
仅清单声明）。人工翻 50 多条不现实，这个脚本按级归并，直接出可贴进交付物的表。

判级与归属口径统一放在 scanner/permission_view.py，HTML 报告也用同一套。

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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import permission_view  # noqa: E402
from scanner.permission_view import (  # noqa: E402
    LEVEL_ORDER, LEVEL_RANK, classify, classes_from_note, clean_class, level_counts, origin,
)

_classes_from_note = classes_from_note
_cls = clean_class


def permission_rows(report):
    """从一个报告字典里取出权限条目，返回按级别排序的行。"""
    from scanner import permission_view
    pkg = str((report.get("app_info") or {}).get("package_name") or "")
    return permission_view.permission_rows(report.get("results") or [], pkg)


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
                "、".join(permission_view.displayed_origins(row)) or "—"))
        out.append("")
        stat = level_counts(rows)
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
