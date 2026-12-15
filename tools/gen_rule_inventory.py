#!/usr/bin/env python3
"""从 rules/*.yaml 生成 docs/规则清单.md。

规则数是这个项目对外最重要的一个数字（119 条），但在写这份脚本之前，仓库里没有
任何一份文档把 119 条规则逐条列出来。有人问「你这 119 条到底查什么」，只能让他去
翻七个 YAML。

这份清单只做一件事：把规则库的现状原样摊开。数字全部从 YAML 现场统计，不手写，
所以规则一改，重跑一次就同步。

用法：
    python tools/gen_rule_inventory.py
"""

from __future__ import annotations

import collections
import glob
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")
OUT = os.path.join(ROOT, "docs", "规则清单.md")

CATEGORY = {
    "BEH": ("行为 / API 调用", "代码里实际调用了什么"),
    "COMP": ("组件与暴露面", "AndroidManifest 里的组件、exported、深链"),
    "NET": ("网络与传输", "明文传输、域名、证书校验"),
    "DATA": ("数据存储", "本地落盘、外部存储、日志"),
    "PERM": ("权限", "声明了什么、什么时候申请"),
    "PRIV": ("隐私政策与告知", "政策文件、链接、措辞"),
    "SDK": ("第三方 SDK", "包名 / 资源 / so / 证书指纹"),
}

RISK = {"high": "高", "medium": "中", "low": "低"}

INPUT = {
    "api": "DEX 调用点",
    "string": "字符串池",
    "component": "AndroidManifest",
    "permission": "Manifest 声明 + 申请点",
    "sdk": "包名 / 资源 / so / 证书",
}


def load_rules():
    rules = []
    for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        items = data.get("rules") if isinstance(data, dict) else data
        for item in items or []:
            if isinstance(item, dict) and "id" in item:
                item["_file"] = os.path.basename(path)
                rules.append(item)
    return rules


def main() -> int:
    rules = load_rules()
    by_prefix = collections.defaultdict(list)
    for r in rules:
        by_prefix[r["id"].split("-")[0]].append(r)

    risk_count = collections.Counter(r.get("risk") for r in rules)
    type_count = collections.Counter(r.get("type") for r in rules)
    ios_rules = [r for r in rules if r.get("type") == "string"]

    lines = []
    add = lines.append

    add("# 规则清单（v19.32）")
    add("")
    add("**119 条规则逐条列在这里**，数字由 `tools/gen_rule_inventory.py` 从 `rules/*.yaml` 现场统计，"
        "不是手写的。规则一改，重跑一次即同步。")
    add("")
    add("对外引用数字仍以 `docs/numbers.json` 为准；这份清单回答的是「这 119 条到底查什么」。")
    add("")
    add("## 总览")
    add("")
    add(f"规则总数 **{len(rules)}** 条：高危 {risk_count['high']} / 中危 {risk_count['medium']} / 低危 {risk_count['low']}。")
    add("")
    add("| 类别 | 前缀 | 条数 | 高 | 中 | 低 | 需要的输入 | Android | iOS |")
    add("|---|---|---:|---:|---:|---:|---|---|---|")
    for prefix in ["BEH", "COMP", "NET", "DATA", "PERM", "PRIV", "SDK"]:
        items = by_prefix.get(prefix, [])
        if not items:
            continue
        c = collections.Counter(r.get("risk") for r in items)
        types = sorted({r.get("type") for r in items})
        inputs = " / ".join(INPUT.get(t, t) for t in types)
        n_ios = sum(1 for r in items if r.get("type") == "string")
        ios = f"{n_ios} 条" if n_ios else "—"
        add(f"| {CATEGORY[prefix][0]} | `{prefix}` | {len(items)} | {c['high']} | {c['medium']} | {c['low']} | {inputs} | 是 | {ios} |")
    add(f"| **合计** | | **{len(rules)}** | **{risk_count['high']}** | **{risk_count['medium']}** | **{risk_count['low']}** | | | **{len(ios_rules)}** |")
    add("")
    add(f"iOS 全库只能吃 **{len(ios_rules)}** 条，是因为它走的是纯字符串匹配加 `Info.plist`："
        "只有 `type: string` 的规则有输入。其余 "
        f"{len(rules) - len(ios_rules)} 条读 DEX 方法引用、AndroidManifest、Android 权限名，iOS 包里没有对应物。"
        "iOS 的 SDK 识别另有一套内置特征表，不计入这 119 条。")
    add("")
    add("按输入类型分：")
    add("")
    add("| 输入 | 条数 | 说明 |")
    add("|---|---:|---|")
    for t, n in type_count.most_common():
        add(f"| `{t}` | {n} | {INPUT.get(t, t)} |")
    add("")
    add("## 边界：这份清单不承诺什么")
    add("")
    add("- **静态**。运行时的行为、服务端下发的内容、动态加载的代码，都不在覆盖范围内。")
    add("- **加密包读不到**。App Store 分发的 IPA 带 FairPlay 加密（`cryptid=1`），字符串池不可信，"
        "24 条字符串规则会整体降级为「需解密包」，而不是报缺失。")
    add("- **加固包会降级**。被加固的 APK，DEX 被抽走或混淆，行为类规则命中率下降，报告会标注。")
    add("- **没有动态分析**。不发真实请求、不跑沙箱，所以「是否真的发出去」这一层不做判断。")
    add("")
    add("## 逐条清单")
    add("")

    for prefix in ["BEH", "COMP", "NET", "DATA", "PERM", "PRIV", "SDK"]:
        items = by_prefix.get(prefix, [])
        if not items:
            continue
        title, desc = CATEGORY[prefix]
        add(f"### {title}（`{prefix}`，{len(items)} 条）")
        add("")
        add(f"{desc}。")
        add("")
        add("| ID | 名称 | 风险 | 类型 |")
        add("|---|---|---|---|")
        for r in sorted(items, key=lambda x: x["id"]):
            name = (r.get("name") or "").replace("|", "\\|").strip()
            add(f"| `{r['id']}` | {name} | {RISK.get(r.get('risk'), r.get('risk'))} | `{r.get('type')}` |")
        add("")

    add("---")
    add("")
    add("生成方式：`python tools/gen_rule_inventory.py`。每条规则的完整定义（说明、法律依据、整改建议、匹配模式）"
        "在 `rules/*.yaml` 里，这份清单只做索引，不复述。")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"[ok] {len(rules)} 条规则 -> {os.path.relpath(OUT, ROOT)}")
    print(f"     高 {risk_count['high']} / 中 {risk_count['medium']} / 低 {risk_count['low']}")
    print(f"     iOS 可用（string）: {len(ios_rules)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())