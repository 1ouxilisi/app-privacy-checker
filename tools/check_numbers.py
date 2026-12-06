# -*- coding: utf-8 -*-
"""对外数字一致性检查。

documents 里的数字是手写进去的，规则 / 样本一变就会失真。这个脚本拿
`docs/numbers.json`（由 tools/sync_numbers.py 生成，基准部分读 benchmark_snapshot.json）
作为唯一口径，扫一遍对外材料里出现的样本数、合计发现数、误报分母、代码规模，
把不一致的地方列出来。退出码非 0 表示有冲突，发布前必须清掉。

用法：
    python tools/check_numbers.py            # 只检查，列出冲突
    python tools/check_numbers.py --quiet    # 只输出冲突

刻意跳过的文件（历史记录，本来就该保留旧数字）：
    docs/检测能力对照表.md      开头就标了历史快照
    docs/性能基线报告.md        历史快照
    案例包/04_口径修订记录.md   逐轮变更记录
"""

import argparse
import io
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 基准快照目录：可选，放在仓内 samples/benchmark；不存在时相关检查自动跳过
BENCH_DIR = os.path.join(ROOT, "samples", "benchmark")

# 当前口径文件：这些必须与 numbers.json 一致
CURRENT = [
    os.path.join(ROOT, "README.md"),
    os.path.join(ROOT, "README.en.md"),
    os.path.join(ROOT, "docs", "用户手册.md"),
    # v19.25：工程体检清单是"这份包能交付"的自检表，定价文是全部对外价格的唯一口径。
    # 之前这两份不在检查范围，于是体检表还写着"扫描引擎 59 个 / 149 个 Python 文件 / 810 项测试"，
    # 定价文还写着"报告格式 6 种"——自检表自己失真，却一路绿灯。
    os.path.join(ROOT, "docs", "工程体检清单.md"),
    os.path.join(ROOT, "docs", "定价策略与商业模式.md"),
    # v19.25：PRODUCT_INFO 声称「报告格式 6 种；扫描引擎 59 个」，两个数都是旧的，
    # 因为这份文件不在检查范围。报告格式数量现在由代码常量算，纳入口令校验。
    os.path.join(ROOT, "docs", "PRODUCT_INFO.md"),
]

SKIP = ("04_口径修订记录.md", "检测能力对照表.md", "性能基线报告.md")

# 商业定价文档与产品介绍：在本机校验（价格与口径的唯一来源），但不随交付包分发
# （make_release 的 EXCLUDE_RELPATHS 显式排除）。包里没有它们时不能报 MISSING，
# 否则每次解包复验都会假红。
OPTIONAL = {
    os.path.join(ROOT, "docs", "定价策略与商业模式.md"),
    os.path.join(ROOT, "docs", "PRODUCT_INFO.md"),
}

# (正则, numbers.json 里的键, 说明)
RULES = [
    (re.compile(r"(\d+)\s*个样本"), "bench_samples", "样本数"),
    (re.compile(r"样本数：(\d+)"), "bench_samples", "样本数"),
    (re.compile(r"合计\s*(\d+)\s*项"), "bench_findings", "合计发现数"),
    (re.compile(r"权限\s*(?:维度)?\s*(?:误报\s*)?0/(\d+)"), "fp_perm", "权限误报分母"),
    (re.compile(r"SDK\s*(?:维度)?\s*(?:误报\s*)?0/(\d+)"), "fp_sdk", "SDK 误报分母"),
    (re.compile(r"扫描引擎\s*\*{0,2}(\d+)\s*个"), "scanner_modules", "扫描引擎模块数"),
    (re.compile(r"代码\s*\*{0,2}([\d,]+)\s*行"), "code_lines", "代码行数"),
    (re.compile(r"(\d+)\s*Python files"), "py_files", "Python 文件数"),
    (re.compile(r"(\d+)\s*个代码文件"), "py_files", "Python 文件数"),
    (re.compile(r"(\d+)\s*tests?\s+passing"), "tests", "测试数"),
    (re.compile(r"(\d+)\s*test\s+cases?\s+pass"), "tests", "测试数"),
    (re.compile(r"(\d+)\s*项测试"), "tests", "测试数"),
    (re.compile(r"(\d+)\s*种报告格式"), "report_formats", "报告格式数"),
    (re.compile(r"报告格式\s*\*{0,2}(\d+)\s*种"), "report_formats", "报告格式数"),
]

# 这些短语是允许的（历史表述、区间说明），命中则忽略
ALLOW = (
    "15 个样本于 22:05",      # 产品页交代数字来源
    "该轮 15 个样本",          # 交付样张 README 交代同源轮次
    "已有 17 个样本基准",      # 正常表述
)


def load_numbers():
    p = os.path.join(ROOT, "docs", "numbers.json")
    d = json.load(io.open(p, encoding="utf-8"))
    snap_p = os.path.join(BENCH_DIR, "benchmark_snapshot.json")
    if os.path.exists(snap_p):
        snap = json.load(io.open(snap_p, encoding="utf-8"))
        d.setdefault("bench_samples", snap.get("samples"))
        d.setdefault("bench_findings", snap.get("findings_total"))
        perm, sdk = str(snap.get("fp_perm", "")).split("/")[-1], str(snap.get("fp_sdk", "")).split("/")[-1]
        d["fp_perm"], d["fp_sdk"] = perm, sdk
    return d


def norm(v):
    if isinstance(v, str):
        return v.replace(",", "")
    return v


def check_rule_version():
    """基准快照对应哪版规则？当前冻结的又是哪版？对不上说明数字已经过期。

    文档里的数字本身自洽不代表它们还成立——规则被解冻改过一次，17 个样本的检出
    就会变。这道检查把"数字 ↔ 规则版本"钉在一起。
    """
    snap_p = os.path.join(BENCH_DIR, "benchmark_snapshot.json")
    if not os.path.exists(snap_p):
        return []
    snap = json.load(io.open(snap_p, encoding="utf-8"))
    want = str(snap.get("rule_lock_combined") or "")[:16]
    if not want:
        return []
    lock_p = os.path.join(ROOT, "rules", ".rule_lock.json")
    if not os.path.exists(lock_p):
        return [("<rules>", 0, "规则版本",
                 "规则当前未冻结（没有 .rule_lock.json），基准快照对应 %s…" % want)]
    cur = str(json.load(io.open(lock_p, encoding="utf-8")).get("combined") or "")[:16]
    if cur != want:
        return [("<rules>", 0, "规则版本",
                 "基准快照对应 %s…，当前冻结 %s…：规则已变，17 样本要重跑，数字才能继续用" % (want, cur))]
    return []


def check_sample_set():
    """样本目录里的包，和基准快照里的样本，必须是同一批。

    只加一个 APK 不改任何文档，所有文档的数字仍然"自洽"，但 17 样本的口径已经过期。
    """
    snap_p = os.path.join(BENCH_DIR, "benchmark_snapshot.json")
    if not os.path.exists(snap_p):
        return []
    snap = json.load(io.open(snap_p, encoding="utf-8"))
    frozen = {r["sample"] for r in snap.get("rows", [])}
    disk = {os.path.splitext(f)[0] for f in os.listdir(os.path.join(BENCH_DIR, "samples"))
            if f.endswith(".apk")}
    out = []
    for name in sorted(disk - frozen):
        out.append(("<samples>", 0, "样本集合",
                    f"samples/ 里有 {name}.apk，但冻结快照只有 {len(frozen)} 个样本：基准口径已过期，要整体重跑"))
    for name in sorted(frozen - disk):
        out.append(("<samples>", 0, "样本集合", f"快照里的 {name} 在 samples/ 里找不到，基准不可复现"))
    return out


def check_snapshot_vs_numbers():
    """numbers.json 和基准快照必须是同一批数字。

    numbers.json 由 sync_numbers 写；如果快照已经换了（样本数/合计变了）而没人重跑 sync，
    文档就会继续对外说旧数字，而且内部完全自洽——这道检查就是防止那种"自洽的过期"。
    """
    snap_p = os.path.join(BENCH_DIR, "benchmark_snapshot.json")
    nums_p = os.path.join(ROOT, "docs", "numbers.json")
    if not (os.path.exists(snap_p) and os.path.exists(nums_p)):
        return []
    snap = json.load(io.open(snap_p, encoding="utf-8"))
    nums = json.load(io.open(nums_p, encoding="utf-8"))
    out = []
    for key, snap_key in (("bench_samples", "samples"), ("bench_findings", "findings_total")):
        want = snap.get(snap_key)
        got = nums.get(key)
        if want is not None and got is not None and str(want) != str(got):
            out.append(("<numbers.json>", 0, "口径同步",
                        f"{key}={got}，但基准快照是 {want}：跑 python tools/sync_numbers.py --write"))
    return out


def check(path, nums):
    if not os.path.exists(path):
        if path in OPTIONAL:
            return []
        return [("MISSING", path, "-", "-")]
    if any(s in path for s in SKIP):
        return []
    text = io.open(path, encoding="utf-8", errors="ignore").read()
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if any(a in line for a in ALLOW):
            continue
        for rx, key, label in RULES:
            for m in rx.finditer(line):
                got = norm(m.group(1))
                want = norm(nums.get(key))
                if want is None:
                    # 口径里没有这个字段（如基准快照不在本机时的误报分母），不判错；
                    # 但字段一旦有了值就必须一致。
                    continue
                if str(got) != str(want):
                    out.append((path, lineno, label, "文中 %s ≠ numbers.json %s" % (got, want)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    nums = load_numbers()
    if not args.quiet:
        print("口径：", json.dumps({k: nums.get(k) for k in
                                   ("bench_samples", "bench_findings", "fp_perm", "fp_sdk",
                                    "scanner_modules", "code_lines")}, ensure_ascii=False))

    problems = []
    problems.extend(check_rule_version())
    problems.extend(check_sample_set())
    problems.extend(check_snapshot_vs_numbers())
    for p in CURRENT:
        problems.extend(check(p, nums))

    if not problems:
        print("[✓] 对外材料的数字与 numbers.json 一致")
        return 0

    print("[!] 发现 %d 处不一致：" % len(problems))
    for path, lineno, label, msg in problems:
        rel = path.replace(ROOT, "<repo>")
        print("  %s:%s  %s  %s" % (rel, lineno, label, msg))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
