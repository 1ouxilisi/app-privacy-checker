# -*- coding: utf-8 -*-
"""权限条目的证据视图：一条权限、谁在申请、证据到哪一级、那个类是谁的。

规则引擎判级写进 `evidence_note`，但那是一句话；客户要的是一张能贴进整改单的表。
这里只做整理，不改任何判定结果——同一份报告，命令行（tools/permission_map.py）
和 HTML 报告都用这套口径，避免两处各写一份、慢慢漂移。
"""
from __future__ import annotations

import re

# 只看像类名的片段：字母数字下划线美元点和斜杠，不含空格与中文
_CLASSY = re.compile(r"^[A-Za-z0-9_.$/;]+$")

# 五级证据，按"能说多硬"从强到弱排
LEVEL_ORDER = ("方法级精确", "类内引用", "混淆或 SDK 申请点", "仅清单声明", "未分级")
LEVEL_RANK = {name: i for i, name in enumerate(LEVEL_ORDER)}

ORIGIN_OWN = "本包命名空间"
ORIGIN_SHORT = "R8 混淆短名"
ORIGIN_SDK = "第三方 SDK"
ORIGIN_FOREIGN = "非本包命名空间"

# 常见 SDK 厂商命名空间第二段；只影响"归属"展示，不参与判级
_SDK_HINTS = (
    "alibaba", "taobao", "bytedance", "hpplay", "tencent", "umeng", "facebook", "google",
    "alipay", "baidu", "meituan", "xiaomi", "huawei", "sina", "qzone", "okhttp",
    "squareup", "androidx", "kotlinx", "firebase",
)


def classify(item):
    """按 evidence_note 的措辞判定证据级别（判级本身在 rule_engine 里）。"""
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


def clean_class(raw):
    """`Lcom/a/B;` → `com.a.B`"""
    return str(raw or "").strip().lstrip("L").rstrip(";").replace("/", ".")


def classes_from_note(note):
    """从证据说明的措辞里抠出类名。

    引擎把"归不到自有代码"的调用方写在句子里而不是 call_sites（有意为之：
    call_sites 只放应用自有代码），三种措辞都要认：

        …的运行时申请点（a.b.C, d.E）        # 权限类
        调用方为混淆后的类名（n2e, es3）      # 行为类，R8 短名
        调用方为应用打包的第三方 SDK（com.x.Y，含同厂商随包 SDK）

    最后一种括号里还会跟一句中文说明，所以只留看起来像类名的片段。
    """
    for marker in ("运行时申请点（", "调用点（", "混淆后的类名（", "第三方 SDK（"):
        idx = note.find(marker)
        if idx < 0:
            continue
        tail = note[idx + len(marker):]
        end = tail.find("）")
        if end < 0:
            continue
        parts = re.split(r"[,，]", tail[:end])
        return [p.strip() for p in parts if _CLASSY.match(p.strip() or "")]
    return []


def origin(cls, pkg=""):
    """判断这个类名归谁，回答客户那句「那我到底要不要改」。"""
    c = cls or ""
    root = ".".join([s for s in pkg.split(".") if s][:2])
    if pkg and (c == pkg or c.startswith(pkg + ".")):
        return ORIGIN_OWN
    # 厂商常把业务放在同级命名空间下：包 com.netease.cloudmusic 的代码在 com.netease.* 里
    if root.count(".") == 1 and c.startswith(root + "."):
        return ORIGIN_OWN
    segs = [s for s in c.split(".") if s]
    if segs and len(segs) <= 3 and all(len(s) <= 3 for s in segs) and all(s.islower() for s in segs):
        return ORIGIN_SHORT
    for s in segs[:3]:
        if s.lower() in _SDK_HINTS:
            return ORIGIN_SDK
    return ORIGIN_FOREIGN


def permission_rows(results, pkg=""):
    """从结果列表里挑出权限条目，按证据级别排序。"""
    rows = []
    for r in results or []:
        if r.get("type") != "permission":
            continue
        note = str(r.get("evidence_note") or "")
        perms = [p for p in (r.get("matched_items") or [])
                 if str(p).startswith("android.permission.")]
        classes = [clean_class(c) for c in (r.get("call_sites") or []) if c]
        if not classes:
            classes = classes_from_note(note)
        level = classify(r)
        rows.append({
            "id": r.get("id"),
            "name": r.get("name"),
            "risk": r.get("risk_level"),
            "level": level,
            "perms": perms or ["（未解析到权限名）"],
            "classes": classes,
            "pkg": pkg,
            "origins": sorted({origin(c, pkg) for c in classes}),
            "note": note,
        })
    rows.sort(key=lambda x: (LEVEL_RANK.get(x["level"], 9), x["id"] or ""))
    return rows


def level_counts(rows):
    stat = {}
    for row in rows:
        stat[row["level"]] = stat.get(row["level"], 0) + 1
    return stat


def displayed_origins(row, limit=2):
    """只按实际显示出来的前 limit 个类算归属，避免「列里 2 个类、归属却有第三种」。"""
    return sorted({origin(c, row.get("pkg", "")) for c in row["classes"][:limit]})
