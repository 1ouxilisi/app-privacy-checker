# -*- coding: utf-8 -*-
"""对外数字统一同步工具。

一次读取真实状态（规则库统计 / 模块数 / 行数 / 测试数 / 基准结果），
生成 docs/numbers.json 作为唯一口径来源，并把文档里出现的老数字批量改成新数字。

用法：
    python tools/sync_numbers.py            # 只报告差异
    python tools/sync_numbers.py --write    # 实际写入 docs/numbers.json 并替换文档数字

为什么要这个工具：规则库改一次，对外材料里的"119 条 / 50 条 SDK / 23 项基准"
就会全部失真，人工改容易漏、也容易把历史记录改坏。把口径收敛成一条命令。
"""
import argparse
import glob
import io
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

DOC_GLOBS = [
    "README.md", "README.en.md", "QUICKSTART.md", "docs/*.md", "templates/*.html",
    "gui/*.py",
]

# 可选的外部案例包目录：通过环境变量 SYNC_CASE_DIRS 以分号分隔传入；默认为空
CASE_DIRS = [d for d in os.environ.get("SYNC_CASE_DIRS", "").split(";") if d]

# 历史记录 / 历史快照文件：里面的旧数字是当时口径的留档，不随本轮替换
SKIP_NAMES = ("04_口径修订记录.md", "检测能力对照表.md", "性能基线报告.md")


def rule_stats():
    """从 rules/*.yaml 直接统计，不依赖已加载的引擎"""
    import yaml
    total = high = medium = low = info = sdk = 0
    for p in sorted(glob.glob(os.path.join(ROOT, "rules", "*.yaml"))):
        d = yaml.safe_load(io.open(p, encoding="utf-8")) or {}
        for r in (d.get("rules") or []):
            total += 1
            risk = r.get("risk")
            if risk == "high":
                high += 1
            elif risk == "medium":
                medium += 1
            elif risk == "low":
                low += 1
            else:
                info += 1
            if r.get("type") == "sdk":
                sdk += 1
    return {"rules_total": total, "rule_high": high, "rule_medium": medium,
            "rule_low": low, "rule_info": info, "sdk_rules": sdk}


def code_stats():
    def lines(files):
        n = 0
        for f in files:
            try:
                n += sum(1 for _ in io.open(f, encoding="utf-8", errors="ignore"))
            except Exception:
                pass
        return n

    scanner_mods = [f for f in glob.glob(os.path.join(ROOT, "scanner", "*.py"))
                    if os.path.basename(f) != "__init__.py"]
    # 仅本机内部基准审计脚本（见 .gitignore），不随公开仓分发，不计入对外代码规模
    local_only_tools = {"audit_expected.py", "audit_coverage.py", "cut_baseline.py"}
    py_all = [f for f in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True)
              if "_archive" not in f and "__pycache__" not in f
              and not os.path.basename(f).startswith("_tmp")
              and os.path.basename(f) not in local_only_tools]
    return {"scanner_modules": len(scanner_mods), "py_files": len(py_all),
            "code_lines": lines(py_all)}


def test_count():
    try:
        out = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "--collect-only"],
                             cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=120)
        m = re.search(r"(\d+)\s+tests? collected", out.stdout or "")
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def benchmark_stats():
    """读基准样本数与平均召回。

    优先读 benchmark_snapshot.json（固定的整体快照）：benchmark.py 每次运行都会整体覆盖
    benchmark_metrics.json，连 `--sample openhab` 这种单样本复跑也会把它写成 1 行，
    直接拿实时文件取数会把对外口径瞬间写成"1 个样本"。快照不存在时才退回实时报告。
    """
    if not CASE_DIRS:
        return {}
    bench_root = os.path.join(CASE_DIRS[-1], "benchmark")
    snap = os.path.join(bench_root, "benchmark_snapshot.json")
    try:
        d = json.load(io.open(snap, encoding="utf-8"))
        rows = d.get("rows") or []
        return {"bench_samples": d.get("samples") or len(rows),
                "bench_recall": d.get("avg_recall"),
                "bench_findings": d.get("findings_total")}
    except Exception:
        pass

    p = os.path.join(bench_root, "benchmark_metrics.json")
    try:
        d = json.load(io.open(p, encoding="utf-8"))
        rows = d.get("rows") or d.get("samples") or d.get("results") or []
        return {"bench_samples": len(rows),
                "bench_recall": d.get("avg_recall") or d.get("average_recall")}
    except Exception:
        return {}


BENCH_KEYS = ("bench_samples", "bench_recall", "bench_findings")


def merge_bench_fallback(nums, old):
    """基准快照取不到时沿用旧值。

    基准数只在设置了 SYNC_CASE_DIRS 且快照存在时才能实测。若直接拿空值覆盖
    docs/numbers.json，对外材料里的"18 个样本 / 召回 100% / 396 项"会凭空消失，
    而 check_numbers 又只校验拿得到的字段，等于把最重要的证据悄悄丢掉。
    """
    kept = []
    for k in BENCH_KEYS:
        if nums.get(k) is None and old.get(k) is not None:
            nums[k] = old[k]
            kept.append(k)
    return nums, kept


def collect():
    nums = {}
    nums.update(rule_stats())
    nums.update(code_stats())
    nums["tests"] = test_count()
    return nums


def replace_numbers(files, old, new):
    """把 old 里的键值对批量替换成 new（仅替换数字口径短语）"""
    pairs = []
    if old.get("rules_total") and new.get("rules_total"):
        pairs.append(("%d 条检测规则" % old["rules_total"], "%d 条检测规则" % new["rules_total"]))
        pairs.append(("检测规则 **%d 条**" % old["rules_total"], "检测规则 **%d 条**" % new["rules_total"]))
        pairs.append(("规则总数: %d" % old["rules_total"], "规则总数: %d" % new["rules_total"]))
    if old.get("sdk_rules") and new.get("sdk_rules"):
        pairs.append(("SDK规则 %d" % old["sdk_rules"], "SDK规则 %d" % new["sdk_rules"]))
    if old.get("scanner_modules") and new.get("scanner_modules"):
        pairs.append(("%d 个扫描引擎" % old["scanner_modules"], "%d 个扫描引擎" % new["scanner_modules"]))
    if old.get("code_lines") and new.get("code_lines"):
        pairs.append(("%s 行" % format(old["code_lines"], ","), "%s 行" % format(new["code_lines"], ",")))
        pairs.append(("%s lines" % format(old["code_lines"], ","), "%s lines" % format(new["code_lines"], ",")))
    if old.get("py_files") and new.get("py_files"):
        pairs.append(("%d Python files" % old["py_files"], "%d Python files" % new["py_files"]))
        pairs.append(("%d 个代码文件" % old["py_files"], "%d 个代码文件" % new["py_files"]))
    if old.get("tests") and new.get("tests"):
        pairs.append(("%d tests passing" % old["tests"], "%d tests passing" % new["tests"]))
        pairs.append(("%d test cases pass" % old["tests"], "%d test cases pass" % new["tests"]))
        pairs.append(("共 %d 项" % old["tests"], "共 %d 项" % new["tests"]))

    changed = []
    for p in files:
        try:
            t = io.open(p, encoding="utf-8").read()
        except Exception:
            continue
        o = t
        for a, b in pairs:
            t = t.replace(a, b)
        if t != o:
            io.open(p, "w", encoding="utf-8").write(t)
            changed.append(p)
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="写入 docs/numbers.json 并替换文档数字")
    args = ap.parse_args()

    nums = collect()
    nums.update(benchmark_stats())

    out = os.path.join(ROOT, "docs", "numbers.json")
    old = {}
    if os.path.exists(out):
        try:
            old = json.load(io.open(out, encoding="utf-8"))
        except Exception:
            old = {}

    nums, kept = merge_bench_fallback(nums, old)
    print(json.dumps(nums, ensure_ascii=False, indent=2))
    if kept:
        print("\n[警告] 未取到基准快照（SYNC_CASE_DIRS 未设置或快照不存在），"
              "以下字段沿用 numbers.json 中的旧值：%s" % ", ".join(kept))
    lost = [k for k in BENCH_KEYS if nums.get(k) is None]
    if lost:
        print("[警告] 基准字段仍为空，对外引用前务必补齐：%s" % ", ".join(lost))

    if not args.write:
        diff = {k: (old.get(k), v) for k, v in nums.items() if old.get(k) != v}
        print("\n与 docs/numbers.json 的差异（旧 -> 新）:")
        for k, (a, b) in diff.items():
            print("  %-16s %s -> %s" % (k, a, b))
        print("\n加 --write 才会真正写盘并替换文档中的数字。")
        return 0

    io.open(out, "w", encoding="utf-8").write(json.dumps(nums, ensure_ascii=False, indent=2))
    print("\n已写入", out)

    files = []
    for g in DOC_GLOBS:
        files.extend(glob.glob(os.path.join(ROOT, g)))
    for d in CASE_DIRS:
        files.extend(glob.glob(os.path.join(d, "*.md")))
        files.extend(glob.glob(os.path.join(d, "*.html")))
    files = [f for f in files if os.path.basename(f) not in SKIP_NAMES]
    changed = replace_numbers(files, old, nums)
    print("替换文件数:", len(changed))
    for c in changed:
        print("  ", c.replace(ROOT, "<root>"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
