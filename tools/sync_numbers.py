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

# 本机工作目录，不属于交付内容。v19.23 之前只排除了 _archive，结果一次
# relcheck 解压复验就让 py_files 从 158 翻到 318、code_lines 从 38,917 翻到 78,052——
# 口径被本地临时目录污染，且 check_numbers 还会照着这个假数字去"对齐"文档。
LOCAL_ONLY_DIR_NAMES = {"_archive", "__pycache__", "dist", "node_modules", ".git"}
LOCAL_ONLY_DIR_PREFIXES = ("relcheck", "build", "output")
# 仅本机内部基准审计脚本（见 .gitignore），不随公开仓分发，不计入对外代码规模
LOCAL_ONLY_TOOLS = {"audit_expected.py", "audit_coverage.py", "cut_baseline.py"}


def python_files():
    """参与对外口径统计的 .py 文件（排除本机临时目录与内部脚本）。"""
    out = []
    for f in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True):
        rel = os.path.relpath(f, ROOT)
        parts = rel.split(os.sep)
        if any(p in LOCAL_ONLY_DIR_NAMES or p.startswith(LOCAL_ONLY_DIR_PREFIXES) for p in parts[:-1]):
            continue
        base = parts[-1]
        if base.startswith("_tmp") or base in LOCAL_ONLY_TOOLS:
            continue
        out.append(f)
    return out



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
    py_all = python_files()
    return {"scanner_modules": len(scanner_mods), "py_files": len(py_all),
            "code_lines": lines(py_all)}


def test_count():
    """收集测试条数。

    `pytest --collect-only` 在这台机器上要 ~115 s（几个测试模块在 import 期加载 androguard 等），
    原来的 120 s 超时偶发触发 → 异常分支返回 0 → 0 被写进 numbers.json →
    sync 把对外材料里的"892 项测试"改成"0 项测试"。一次静默失真，还带着"已同步"的绿灯。

    超时/解析失败一律返回 None，由调用方沿用旧值；宁可不动，也不写一个假数字。
    """
    try:
        out = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "--collect-only"],
                             cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=420)
        m = re.search(r"(\d+)\s+tests? collected", out.stdout or "")
        return int(m.group(1)) if m else None
    except Exception:
        return None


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
                "bench_findings": d.get("findings_total"),
                "fp_perm": _fp_denominator(d.get("fp_perm")),
                "fp_sdk": _fp_denominator(d.get("fp_sdk"))}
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


def _fp_denominator(v):
    """快照里误报分母写作 "0/236"，numbers.json 只存分母 "236"。"""
    if v is None or v == "":
        return None
    return str(v).split("/")[-1]


BENCH_KEYS = ("bench_samples", "bench_recall", "bench_findings", "fp_perm", "fp_sdk")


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
    # 报告格式数由代码常量算，不手填；与 main.SCAN_FORMATS 的一致性有测试守卫
    from scanner.report_sections import REPORT_FORMATS, DOC_FORMATS
    nums["report_formats"] = len(REPORT_FORMATS)
    nums["doc_formats"] = len(DOC_FORMATS)
    n = test_count()
    if n is not None:
        nums["tests"] = n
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
    if old.get("fp_perm") and new.get("fp_perm"):
        pairs.append(("0/%s" % old["fp_perm"], "0/%s" % new["fp_perm"]))
    if old.get("fp_sdk") and new.get("fp_sdk"):
        pairs.append(("0/%s" % old["fp_sdk"], "0/%s" % new["fp_sdk"]))
    if old.get("tests") and new.get("tests"):
        pairs.append(("%d tests passing" % old["tests"], "%d tests passing" % new["tests"]))
        pairs.append(("%d test cases pass" % old["tests"], "%d test cases pass" % new["tests"]))
        pairs.append(("共 %d 项" % old["tests"], "共 %d 项" % new["tests"]))
    if old.get("report_formats") and new.get("report_formats"):
        for pat in ("%d 种报告格式", "%d种报告格式", "%d 种格式", "%d种格式"):
            pairs.append((pat % old["report_formats"], pat % new["report_formats"]))
        pairs.append(("报告格式 %d 种" % old["report_formats"],
                      "报告格式 %d 种" % new["report_formats"]))
        pairs.append(("报告格式 **%d 种**" % old["report_formats"],
                      "报告格式 **%d 种**" % new["report_formats"]))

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
    # 测试数取不到（collect 超时/解析失败）时沿用旧值：绝不能把 0 写进对外口径
    if not nums.get("tests") and old.get("tests"):
        nums["tests"] = old["tests"]
        kept.append("tests")
    print(json.dumps(nums, ensure_ascii=False, indent=2))
    if kept:
        print("\n[警告] 以下字段本轮没能实测，沿用 numbers.json 中的旧值：%s" % ", ".join(kept))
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
