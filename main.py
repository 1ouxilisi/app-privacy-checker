#!/usr/bin/env python3
"""
App 隐私合规检测平台 - 命令行入口
支持 Android APK / iOS IPA，目录批量扫描，CI/CD 集成，全格式导出
用法:
    python main.py scan --file <apk/ipa> [--format word/pdf/html/json/csv/excel/markdown/all]
    python main.py scan --dir <目录> [--recursive]
    python main.py scan --file app.apk --quiet --fail-on-high
    python main.py info --file <apk/ipa>
    python main.py rules --list [--risk high]
    python main.py dashboard --output <html文件>
"""
import os
import sys
import argparse
import glob
import logging
from datetime import datetime

# androguard 解析畸形 AXML 时会刷 WARNING（不影响结果），对外输出里不展示
logging.getLogger("androguard").setLevel(logging.ERROR)
try:  # androguard 用 loguru 输出，需单独关掉
    from loguru import logger as _lg
    _lg.disable("androguard")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.apk_scanner import APKScanner
from scanner.ipa_scanner import IPAScanner
from scanner.rule_engine import RuleEngine
from scanner.report_gen import ReportGenerator
from scanner.html_report import HTMLReportGenerator
from scanner.export_manager import ExportManager
from scanner.history_manager import HistoryManager
from scanner.dashboard import DashboardGenerator
from scanner.scan_cache import ScanCache
from scanner.version import __version__


def get_scanner(file_path, filters=None):
    """根据文件扩展名返回对应的扫描器（filters 用于大包快速索引）"""
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".ipa":
        return IPAScanner(file_path)
    return APKScanner(file_path, filters=filters)


def scan_single_file(file_path, rules_dir, output_dir, formats, quiet=False, use_cache=True):
    """扫描单个文件，返回 (success, summary, results, scan_data)"""
    if not os.path.exists(file_path):
        if not quiet:
            print(f"[错误] 文件不存在: {file_path}")
        return False, None, None, None

    ext = os.path.splitext(file_path)[1].lower()
    platform = "iOS" if ext == ".ipa" else "Android"
    filename = os.path.basename(file_path)

    engine = None
    engine_filters = None
    try:
        engine = RuleEngine(rules_dir)
        engine_filters = engine.match_filters()
    except Exception:
        engine = None

    cache = ScanCache()
    cache_rules_sig = ScanCache.rules_signature(rules_dir)
    cached = cache.get_cache(file_path, cache_rules_sig) if use_cache else None

    if cached:
        # 命中历史缓存：跳过解析与规则匹配，直接复用上次结果
        scan_data = cached.get("scan_data")
        # 老缓存里没有包指纹（artifact 是后加的），报告要能自证扫的是哪个文件，这里补算
        if isinstance(scan_data, dict) and not (scan_data.get("artifact") or {}).get("sha256"):
            try:
                from scanner.apk_scanner import file_artifact
                scan_data["artifact"] = file_artifact(file_path)
            except Exception:
                pass
        # 同理，老缓存里也没有规则集指纹；缓存键本身带规则签名，补算出来就是本次实际用的规则集
        if isinstance(scan_data, dict) and not (scan_data.get("ruleset") or {}).get("sha256"):
            try:
                from scanner.ruleset import ruleset_info
                scan_data["ruleset"] = ruleset_info()
            except Exception:
                pass
        results = cached.get("results")
        summary = cached.get("summary") or {}
        if not summary.get("total"):
            # 兜底：缓存里没有统计时，按 results 现算，避免报告出现"共 0 项"
            summary = {
                "high": sum(1 for r in results if r.get("risk_level") == "high"),
                "medium": sum(1 for r in results if r.get("risk_level") == "medium"),
                "low": sum(1 for r in results if r.get("risk_level") == "low"),
                "info": sum(1 for r in results if r.get("risk_level") in ("info", "提示")),
            }
            summary["total"] = len(results)
        if not quiet:
            print("  [缓存] 命中历史扫描结果，跳过解析与规则匹配")
    else:
        if not quiet:
            print(f"[扫描] {filename} ({platform})")
            _sz_mb = os.path.getsize(file_path) / 1024.0 / 1024.0
            if platform == "Android" and _sz_mb >= 40:
                print(f"  大包模式（{_sz_mb:.1f} MB）：快速索引类/方法/字符串，不解析字节码")

        try:
            scanner = get_scanner(file_path, engine_filters)
        except Exception as e:
            if not quiet:
                print(f"[错误] 解析失败: {e}")
            return False, None, None, None

        scan_data = scanner.get_full_report_data()
        scan_data["file_path"] = file_path

        diag = scan_data.get("parse_diagnostics") or {}
        if diag.get("parse_errors"):
            print(f"  [警告] 解析过程中有 {diag['parse_errors']} 处异常，已逐条跳过"
                  f"（类 {diag.get('classes', 0)} / 方法 {diag.get('methods', 0)}），"
                  f"结果可能不完整，请看报告 parse_diagnostics")

        try:
            if engine is None:
                engine = RuleEngine(rules_dir)
            results = engine.run(scan_data)
            summary = engine.summarize(results)
        except Exception as e:
            if not quiet:
                print(f"[错误] 规则检测失败: {e}")
            return False, None, None, None

        try:
            if use_cache:
                cache.set_cache(file_path, {"scan_data": scan_data, "results": results}, summary, cache_rules_sig)
        except Exception:
            pass

    # 规则集指纹与检测时刻：都以"本次扫描实际发生了什么"为准。
    # 早先 scan_data 里的 ruleset 是 scanner 内部无参算的默认目录指纹，
    # 用 `--rules 自定义目录` 扫描时报告会自证成另一套规则的结果；时间也是导出时刻。
    if isinstance(scan_data, dict):
        try:
            from scanner.ruleset import ruleset_info
            scan_data["ruleset"] = ruleset_info(rules_dir)
        except Exception:
            pass
        if not scan_data.get("scanned_at"):
            scan_data["scanned_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not quiet:
        print(f"  结果: 高{summary['high']} 中{summary['medium']} 低{summary['low']} 提示{summary['info']} (共{summary['total']}项)")

    # 组件与硬编码密钥：证据链与规则命中不同，单独成块，不进 summary 的风险统计
    try:
        from scanner.security_section import run_security_section
        scan_data["security"] = run_security_section(scan_data, results=results)
        if not quiet:
            _sec = scan_data["security"]
            _vul = _sec.get("vulnerabilities") or {}
            print(f"  组件: {_sec.get('components_count', 0)} 个"
                  f"（库内 CVE 待版本确认 {_vul.get('count', 0)} 条）"
                  f"　规则侧 SDK 指纹 {( _sec.get('sdk_fingerprints') or {}).get('count', 0)} 个（无 CVE 关联）"
                  f"　密钥模式命中: {( _sec.get('hardcoded_secrets') or {}).get('count', 0)} 条")
    except Exception as e:
        scan_data["security"] = {
            "components": [], "components_count": 0,
            "vulnerabilities": {}, "hardcoded_secrets": {"count": 0, "findings": []},
            "error": str(e),
            "notes": ["组件与密钥维度执行失败，本块为空（不影响规则检测结果）。"],
            "limits": [],
        }

    # 导出报告
    base_name = os.path.splitext(filename)[0]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(output_dir, exist_ok=True)

    for fmt in formats:
        try:
            if fmt == "word":
                op = os.path.join(output_dir, f"{base_name}_报告_{timestamp}.docx")
                ReportGenerator().generate(scan_data, results, summary, op)
            elif fmt == "html":
                op = os.path.join(output_dir, f"{base_name}_报告_{timestamp}.html")
                HTMLReportGenerator().generate(scan_data, results, summary, op)
            elif fmt == "json":
                op = os.path.join(output_dir, f"{base_name}_{timestamp}.json")
                ExportManager.to_json(scan_data, results, summary, op)
            elif fmt == "csv":
                op = os.path.join(output_dir, f"{base_name}_{timestamp}.csv")
                ExportManager.to_csv(results, op, scan_data)
            elif fmt == "excel":
                op = os.path.join(output_dir, f"{base_name}_{timestamp}.xlsx")
                ExportManager.to_excel(scan_data, results, summary, op)
            elif fmt == "pdf":
                op = os.path.join(output_dir, f"{base_name}_报告_{timestamp}.pdf")
                ExportManager.to_pdf(scan_data, results, summary, op)
            elif fmt == "markdown":
                op = os.path.join(output_dir, f"{base_name}_报告_{timestamp}.md")
                ExportManager.to_markdown(scan_data, results, summary, op)
            if not quiet:
                print(f"  导出: {fmt.upper()} -> {os.path.basename(op)}")
        except Exception as e:
            if not quiet:
                print(f"  [警告] {fmt.upper()}导出失败: {e}")

    return True, summary, results, scan_data


SCAN_FORMATS = ("word", "pdf", "html", "json", "csv", "excel", "markdown")


def expand_scan_formats(raw):
    """把 --format 字符串展开成最终要导出的格式列表（保持顺序、去重）。

    `all` 表示七种格式全出。2026-12-05 前 `all` 被硬写成六种（漏 markdown），
    且 `all,markdown` 这类显式追加会被整体覆盖 —— 与帮助文本和 README 不符。
    """
    formats = [f.strip().lower() for f in (raw or "word").split(",") if f.strip()]
    if "all" in formats:
        formats = list(SCAN_FORMATS) + [f for f in formats
                                        if f != "all" and f not in SCAN_FORMATS]
    out = []
    for f in formats:
        if f not in out:
            out.append(f)
    return out


def cmd_scan(args):
    """执行扫描命令"""
    rules_dir = args.rules or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    output_dir = args.output or os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    formats = [f.strip().lower() for f in (args.format or "word").split(",") if f.strip()]
    valid = {"word", "pdf", "html", "json", "csv", "excel", "markdown", "all"}
    bad = [f for f in formats if f not in valid]
    if bad:
        print(f"[错误] 不支持的导出格式: {', '.join(bad)}（可选 word/pdf/html/json/csv/excel/markdown/all）")
        sys.exit(1)
    formats = expand_scan_formats(args.format)

    # 收集待扫描文件
    files = []
    if args.file:
        files.append(args.file)
    if args.dir:
        if not os.path.isdir(args.dir):
            print(f"[错误] 目录不存在: {args.dir}")
            sys.exit(1)
        pattern = os.path.join(args.dir, "**" if args.recursive else "*", "*.apk")
        files.extend(glob.glob(pattern, recursive=args.recursive))
        pattern = os.path.join(args.dir, "**" if args.recursive else "*", "*.ipa")
        files.extend(glob.glob(pattern, recursive=args.recursive))
        files = list(set(files))

    if not files:
        print("[错误] 没有指定扫描文件，请使用 --file 或 --dir")
        sys.exit(1)

    if not args.quiet:
        print("=" * 60)
        print(f"  App 隐私合规检测平台 v{__version__}")
        print(f"  待扫描: {len(files)} 个文件")
        print(f"  导出格式: {', '.join(formats).upper()}")
        print("=" * 60)

    history = HistoryManager()
    total_high = 0
    success_count = 0
    failed_files = []

    for i, f in enumerate(files, 1):
        if not args.quiet:
            print(f"\n[{i}/{len(files)}]", end=" ")
        success, summary, results, scan_data = scan_single_file(
            f, rules_dir, output_dir, formats, args.quiet, use_cache=not getattr(args, "no_cache", False)
        )
        if success:
            success_count += 1
            total_high += summary.get("high", 0)
            try:
                history.add_record(scan_data, results, summary)
            except Exception:
                pass
        else:
            failed_files.append(f)

    # 汇总
    if not args.quiet:
        print("\n" + "=" * 60)
        print(f"  扫描完成: 成功 {success_count}/{len(files)}")
        print(f"  累计高风险: {total_high} 项")
        if failed_files:
            print(f"  失败文件: {len(failed_files)} 个")
        print(f"  报告输出目录: {output_dir}")
        print("=" * 60)

    # CI/CD 退出码
    if args.fail_on_high and total_high > 0:
        if not args.quiet:
            print(f"[CI] 检测到 {total_high} 项高风险问题，返回非零退出码")
        sys.exit(1)

    if args.fail_on_any and (total_high > 0 or any(
        s.get("medium", 0) > 0 for s in [history.get_all_records(1)[0]] if history.get_all_records(1)
    )):
        sys.exit(1)


def cmd_info(args):
    """显示应用基本信息"""
    file_path = args.file
    if not os.path.exists(file_path):
        print(f"[错误] 文件不存在: {file_path}")
        sys.exit(1)

    ext = os.path.splitext(file_path)[1].lower()
    platform = "iOS" if ext == ".ipa" else "Android"

    print(f"[信息] 正在解析 {platform} 文件...")
    try:
        scanner = get_scanner(file_path)
    except Exception as e:
        print(f"[错误] 解析失败: {e}")
        sys.exit(1)

    basic = scanner.get_basic_info()
    print()
    print("=" * 50)
    print(f"  应用基本信息 ({platform})")
    print("=" * 50)
    for k, v in basic.items():
        print(f"  {k}: {v}")

    permissions = scanner.get_permissions() if hasattr(scanner, 'get_permissions') else scanner.get_permission_list()
    print()
    print(f"  声明权限 ({len(permissions)}):")
    for p in sorted(permissions):
        print(f"    - {p}")


def cmd_rules(args):
    """规则管理命令"""
    rules_dir = args.rules or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    engine = RuleEngine(rules_dir)

    if args.list:
        rules = engine.rules
        if args.risk:
            rules = [r for r in rules if r.get("risk") == args.risk]
        print(f"规则总数: {len(rules)} 条")
        print("-" * 70)
        for r in rules:
            print(f"  [{r.get('risk','?').upper():6}] {r.get('id',''):12} {r.get('name','')}")
        return

    if args.stats:
        stats = engine.summarize(engine.rules)
        print(f"规则总数: {len(engine.rules)}")
        print(f"  高风险: {sum(1 for r in engine.rules if r.get('risk')=='high')}")
        print(f"  中风险: {sum(1 for r in engine.rules if r.get('risk')=='medium')}")
        print(f"  低风险: {sum(1 for r in engine.rules if r.get('risk')=='low')}")
        print(f"  提示: {sum(1 for r in engine.rules if r.get('risk')=='info')}")
        return

    print("使用 --list 列出规则，--stats 查看统计")


def cmd_dashboard(args):
    """生成数据仪表盘"""
    output_path = args.output or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "output", "合规仪表盘.html"
    )
    history = HistoryManager()
    try:
        DashboardGenerator().generate(history, output_path)
        print(f"[成功] 数据仪表盘已生成: {output_path}")
    except Exception as e:
        print(f"[错误] 仪表盘生成失败: {e}")
        sys.exit(1)


def cmd_diff(args):
    """对比两次扫描结果，用于整改验证"""
    from scanner.result_comparator import ResultComparator, load_result_json

    for path in (args.old, args.new):
        if not os.path.exists(path):
            print(f"[错误] 文件不存在: {path}")
            sys.exit(2)

    try:
        old_results, old_summary, old_info = load_result_json(args.old)
        new_results, new_summary, new_info = load_result_json(args.new)
    except Exception as e:
        print(f"[错误] 读取结果文件失败: {e}")
        sys.exit(2)

    if not old_results and not new_results:
        print("[错误] 两份结果都没有命中项，无可对比内容")
        sys.exit(2)

    comparator = ResultComparator()
    comparator.set_old(old_results, old_summary, old_info)
    comparator.set_new(new_results, new_summary, new_info)
    diff = comparator.compare()

    if args.format == "json":
        import json as _json
        payload = {
            "old_version": old_info.get("version_name") or "",
            "new_version": new_info.get("version_name") or "",
            "summary_diff": diff["summary_diff"],
            "stats": diff["stats"],
            "verdict": diff["verdict"],
            "verdict_label": diff["verdict_label"],
            "added": [{"id": r.get("id", ""), "name": r.get("name", ""),
                       "risk_level": r.get("risk_level", "")} for r in diff["added"]],
            "fixed": [{"id": r.get("id", ""), "name": r.get("name", ""),
                       "risk_level": r.get("risk_level", "")} for r in diff["fixed"]],
            "persisted_ids": [p.get("id", "") for p in diff["persisted"]],
        }
        text = _json.dumps(payload, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        text = comparator.generate_markdown(diff)
    else:
        text = comparator.generate_report(diff)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        print(f"[成功] 差异报告已生成: {args.output}")
        sd = diff["summary_diff"]
        print("[结论] %s：命中规则 %d → %d（%+d），高风险 %d → %d（%+d），新增 %d / 修复 %d / 持续 %d" % (
            diff["verdict_label"], sd["old_total"], sd["new_total"], sd["total_change"],
            sd["old_high"], sd["new_high"], sd["high_change"],
            diff["stats"]["added_count"], diff["stats"]["fixed_count"],
            diff["stats"]["persisted_count"]))
    else:
        print(text)

    # CI/CD 门禁
    sd = diff["summary_diff"]
    if args.fail_on_regress and (sd["high_change"] > 0 or sd["total_change"] > 0):
        print("[CI] 整改后问题数或高风险增加，返回非零退出码")
        sys.exit(1)
    if args.fail_on_added and diff["stats"]["added_count"] > 0:
        print("[CI] 检测到新增问题，返回非零退出码")
        sys.exit(1)


def cmd_package(args):
    """扫描一次，出三套场景化报告包（监管版/开发版/管理版）。

    三包都是真实产物：监管版=主报告 PDF + 原始数据 + 逐条 CSV；开发版=findings.json +
    fix_list.md + sbom.json；管理版=看板 + 汇总 xlsx + 一页纸。不再有"只写清单不写文件"。
    """
    file_path = args.file
    if not os.path.exists(file_path):
        print(f"[错误] 文件不存在: {file_path}")
        sys.exit(1)
    rules_dir = args.rules or os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
    out_dir = args.output or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "output", "packages")
    if not args.quiet:
        print("=" * 60)
        print(f"  App 隐私合规检测平台 v{__version__} — 场景化报告包")
        print(f"  文件: {os.path.basename(file_path)}")
        print("=" * 60)

    # 只扫描、不导出七种格式：包里本来就要放 PDF/JSON/CSV，这里再出一遍是浪费
    success, summary, results, scan_data = scan_single_file(
        file_path, rules_dir, os.path.join(out_dir, "_scan"), [],
        args.quiet, use_cache=not getattr(args, "no_cache", False))
    if not success or scan_data is None:
        print("[错误] 扫描失败，未生成报告包")
        sys.exit(1)

    from scanner.report_packager import get_report_packager
    built = get_report_packager(out_dir).build_all(scan_data, results, summary)
    print(f"\n[完成] 输出目录: {os.path.join(out_dir, built['base'])}")
    for key, label in (("regulatory", "监管版"), ("developer", "开发版"), ("manager", "管理版")):
        print(f"  {label}: {built['zips'][key]}")


def main():
    parser = argparse.ArgumentParser(
        description="App 隐私合规检测平台 v%s - 支持 Android APK / iOS IPA" % __version__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 扫描单个APK，导出Word
  python main.py scan --file app.apk

  # 扫描IPA，导出HTML和JSON
  python main.py scan --file app.ipa --format html,json

  # 批量扫描目录下所有APK/IPA，导出全部格式
  python main.py scan --dir ./apps --recursive --format all

  # CI/CD模式：静默扫描，有高风险返回非零退出码
  python main.py scan --file app.apk --quiet --fail-on-high

  # 查看应用信息
  python main.py info --file app.apk

  # 列出所有高风险规则
  python main.py rules --list --risk high

  # 生成数据仪表盘
  python main.py dashboard --output dashboard.html

  # 整改验证：对比整改前后两次扫描结果
  python main.py diff --old before.json --new after.json --format markdown -o 整改验证.md
        """
    )
    subparsers = parser.add_subparsers(dest="command", help="可用命令")

    # scan 命令
    sp = subparsers.add_parser("scan", help="扫描应用并生成报告")
    sp.add_argument("--file", "-f", help="APK 或 IPA 文件路径")
    sp.add_argument("--dir", "-d", help="扫描目录（自动查找APK/IPA）")
    sp.add_argument("--recursive", "-r", action="store_true", help="递归扫描子目录")
    sp.add_argument("--output", "-o", help="报告输出目录")
    sp.add_argument("--format",
                    default="word",
                    help="导出格式，可逗号分隔：word/pdf/html/json/csv/excel/markdown/all（默认 word）")
    sp.add_argument("--rules", help="自定义规则目录")
    sp.add_argument("--quiet", "-q", action="store_true", help="静默模式（仅输出结果）")
    sp.add_argument("--no-cache", action="store_true",
                    help="禁用扫描缓存：强制重新解析（测耗时、出证据时必用）")
    sp.add_argument("--fail-on-high", action="store_true", help="CI/CD：有高风险返回非零退出码")
    sp.add_argument("--fail-on-any", action="store_true", help="CI/CD：有任何风险返回非零退出码")

    # info 命令
    ip = subparsers.add_parser("info", help="显示应用基本信息")
    ip.add_argument("--file", "-f", required=True, help="APK 或 IPA 文件路径")

    # rules 命令
    rp = subparsers.add_parser("rules", help="规则管理")
    rp.add_argument("--list", action="store_true", help="列出所有规则")
    rp.add_argument("--stats", action="store_true", help="显示规则统计")
    rp.add_argument("--risk", choices=["high", "medium", "low", "info"], help="按风险等级筛选")
    rp.add_argument("--rules", help="自定义规则目录")

    # dashboard 命令
    dp = subparsers.add_parser("dashboard", help="生成数据仪表盘")
    dp.add_argument("--output", "-o", help="输出HTML文件路径")

    # diff 命令
    dfp = subparsers.add_parser("diff", help="对比两次扫描结果（整改验证）")
    dfp.add_argument("--old", required=True, help="基线结果 JSON（整改前）")
    dfp.add_argument("--new", required=True, help="本次结果 JSON（整改后）")
    dfp.add_argument("--format", default="text", choices=["text", "markdown", "json"],
                     help="输出格式：text/markdown/json（默认 text）")
    dfp.add_argument("--output", "-o", help="将差异报告写入文件")
    dfp.add_argument("--fail-on-regress", action="store_true",
                     help="CI/CD：问题数或高风险高于基线时返回非零退出码")
    dfp.add_argument("--fail-on-added", action="store_true",
                     help="CI/CD：出现新增问题时返回非零退出码")

    # package 命令：一次扫描，出三套场景化报告包（监管版/开发版/管理版）
    pp = subparsers.add_parser("package", help="生成场景化报告包（监管版/开发版/管理版）")
    pp.add_argument("--file", "-f", required=True, help="APK 或 IPA 文件路径")
    pp.add_argument("--output", "-o", help="包输出目录（默认 output/packages）")
    pp.add_argument("--rules", help="自定义规则目录")
    pp.add_argument("--quiet", "-q", action="store_true", help="静默模式")
    pp.add_argument("--no-cache", action="store_true", help="禁用扫描缓存：强制重新解析")

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "info":
        cmd_info(args)
    elif args.command == "rules":
        cmd_rules(args)
    elif args.command == "dashboard":
        cmd_dashboard(args)
    elif args.command == "diff":
        cmd_diff(args)
    elif args.command == "package":
        cmd_package(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
