# -*- coding: utf-8 -*-
"""商业包稳定性检查：同一个 APK 连扫 N 次，比对规则 ID 集合、耗时、内存与解析模式。

为什么单独有这个工具：开源样本有"期望结果"可以算召回，商业包没有 ground truth，
能证明的只有两件事——**每次结果一样**（可复现）、**包再大也能跑完**（可承载）。
这两件事恰恰是客户最容易质疑的。

用法：
    python tools/stability_check.py <apk> [--runs 2] [--out reports/stability]

输出：reports/stability/<app>_stability.json + 控制台摘要；有任何一次不一致直接非零退出。
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def scan_once(apk, outdir):
    """跑一次扫描，返回 (rule_id 集合, summary, scan_mode, fast_index, 耗时秒, 子进程峰值RSS)"""
    cache = os.path.join(ROOT, "scan_cache.json")
    if os.path.exists(cache):
        try:
            os.remove(cache)
        except Exception:
            pass

    before = sorted(
        f for f in os.listdir(outdir) if f.endswith(".json")
    ) if os.path.isdir(outdir) else []

    t0 = time.time()
    proc = subprocess.Popen(
        [sys.executable, "main.py", "scan", "-f", apk, "-o", outdir, "--format", "json", "--quiet"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace",
    )

    # 子进程峰值内存：每 0.4 秒采一次进程树 RSS，取最大值
    peak = {"rss": 0}

    def poll():
        try:
            import psutil
            p = psutil.Process(proc.pid)
            while proc.poll() is None:
                try:
                    total = p.memory_info().rss + sum(
                        c.memory_info().rss for c in p.children(recursive=True))
                    peak["rss"] = max(peak["rss"], total)
                except Exception:
                    pass
                time.sleep(0.4)
        except Exception:
            pass

    th = threading.Thread(target=poll, daemon=True)
    th.start()
    out, err = proc.communicate()
    th.join(timeout=2)
    elapsed = time.time() - t0
    if proc.returncode != 0:
        raise RuntimeError("扫描失败: %s" % ((err or out or "")[-800:]))

    files = sorted(f for f in os.listdir(outdir) if f.endswith(".json"))
    new = [f for f in files if f not in before] or files
    path = os.path.join(outdir, new[-1])
    with open(path, encoding="utf-8") as f:
        d = json.load(f)

    ids = frozenset(r.get("id", "") for r in d.get("results") or [])
    return {
        "ids": ids,
        "total": (d.get("summary") or {}).get("total", 0),
        "scan_mode": d.get("scan_mode"),
        "fast_index": d.get("fast_index") or {},
        "parse_errors": (d.get("parse_diagnostics") or {}).get("parse_errors"),
        "elapsed_sec": round(elapsed, 1),
        "peak_rss_mb": round(peak["rss"] / 1024 / 1024, 1) if peak["rss"] else None,
        "report": path,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--out", default=os.path.join(ROOT, "reports", "stability"))
    args = ap.parse_args()

    apk = os.path.abspath(args.apk)
    if not os.path.exists(apk):
        print("[错误] 找不到文件:", apk)
        return 2
    name = os.path.splitext(os.path.basename(apk))[0]
    outdir = os.path.join(args.out, name)
    os.makedirs(outdir, exist_ok=True)

    runs = []
    for i in range(args.runs):
        print("[%d/%d] 扫描 %s ..." % (i + 1, args.runs, os.path.basename(apk)))
        r = scan_once(apk, outdir)
        runs.append(r)
        print("      %s 项 | %s | %.1fs | 峰值约 %s MB | rule_id %d 条"
              % (r["total"], r["scan_mode"], r["elapsed_sec"], r["peak_rss_mb"], len(r["ids"])))

    base = runs[0]["ids"]
    consistent = all(r["ids"] == base for r in runs[1:])
    diffs = []
    for i, r in enumerate(runs[1:], start=2):
        only_a = sorted(base - r["ids"])
        only_b = sorted(r["ids"] - base)
        if only_a or only_b:
            diffs.append({"run": i, "missing": only_a, "extra": only_b})

    result = {
        "app": name,
        "apk": apk,
        "apk_mb": round(os.path.getsize(apk) / 1024 / 1024, 1),
        "runs": args.runs,
        "consistent": consistent,
        "diffs": diffs,
        "detail": [{k: v for k, v in r.items() if k != "ids"} | {"rule_id_count": len(r["ids"])}
                   for r in runs],
    }
    os.makedirs(args.out, exist_ok=True)
    out_json = os.path.join(args.out, "%s_stability.json" % name)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print("")
    print("结论：%s" % ("稳定，%d 次结果逐条一致" % args.runs if consistent else "不一致，详见 " + out_json))
    if not consistent:
        for d in diffs:
            print("  第 %d 次：缺 %s / 多 %s" % (d["run"], d["missing"][:5], d["extra"][:5]))
    print("明细：", out_json)
    return 0 if consistent else 1


if __name__ == "__main__":
    sys.exit(main())
