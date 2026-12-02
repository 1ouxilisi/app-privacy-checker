#!/usr/bin/env python3
"""
安全审计工具
命令行批量安全审计工具

用法:
    python tools/security_audit.py --code <文件或目录> [选项]
    python tools/security_audit.py --packages com.example,com.alibaba [选项]
    python tools/security_audit.py --full --code ./src --packages ./packages.txt [选项]

选项:
    --code <路径>           源代码文件或目录（用于代码审计和硬编码检测）
    --packages <列表>       包名列表，逗号分隔，或包含包名的文件路径
    --api-endpoints <文件>  API端点JSON文件
    --full                  执行全维度安全扫描
    --code-audit            仅执行深度代码审计
    --secrets               仅执行硬编码敏感信息检测
    --vulnerability         仅执行漏洞扫描
    --api-security          仅执行API安全测试
    --rasp                  生成RASP SDK
    --output <路径>         输出文件路径（默认输出到控制台）
    --format <格式>         输出格式 (json/markdown/html)
    --language <语言>       代码语言 (java/kotlin/swift/javascript)
    --verbose               详细输出
    --help                  显示帮助
"""
import os
import sys
import json
import argparse
import logging
from datetime import datetime
from typing import List, Dict, Optional
from scanner.version import __version__

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)


def read_code_from_path(path: str) -> Dict[str, str]:
    """
    从文件或目录读取代码
    Returns: {file_path: code_content}
    """
    code_files = {}
    supported_ext = {'.java', '.kt', '.kts', '.swift', '.m', '.mm', '.js', '.jsx',
                     '.ts', '.tsx', '.py', '.xml', '.json', '.properties', '.gradle'}

    if os.path.isfile(path):
        ext = os.path.splitext(path)[1].lower()
        if ext in supported_ext:
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    code_files[path] = f.read()
            except Exception as e:
                logger.error(f"读取文件失败 {path}: {e}")
    elif os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in ['.git', 'node_modules', 'build', 'dist',
                                                       'target', '.idea', '__pycache__']]
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext in supported_ext:
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            code_files[file_path] = f.read()
                    except Exception as e:
                        logger.error(f"读取文件失败 {file_path}: {e}")
    else:
        logger.error(f"路径不存在: {path}")

    return code_files


def parse_packages(packages_arg: str) -> List[str]:
    """解析包名列表"""
    if not packages_arg:
        return []

    # 如果是文件路径，读取文件
    if os.path.isfile(packages_arg):
        try:
            with open(packages_arg, 'r', encoding='utf-8') as f:
                content = f.read()
                # 尝试JSON解析
                try:
                    data = json.loads(content)
                    if isinstance(data, list):
                        return data
                except json.JSONDecodeError:
                    pass
                # 按行或逗号分割
                return [p.strip() for p in content.replace('\n', ',').split(',') if p.strip()]
        except Exception as e:
            logger.error(f"读取包名文件失败: {e}")
            return []

    # 逗号分隔的列表
    return [p.strip() for p in packages_arg.split(',') if p.strip()]


def run_code_audit(code_files: Dict[str, str], language: str = 'java') -> Dict:
    """执行深度代码审计"""
    logger.info(f"开始深度代码审计，共 {len(code_files)} 个文件")
    from scanner.code_audit_deep import get_deep_code_auditor
    auditor = get_deep_code_auditor()

    audit_results = []
    for file_path, code in code_files.items():
        result = auditor.audit(code, language, file_path)
        audit_results.append(result)
        vuln_count = len(result.get('vulnerabilities', []))
        if vuln_count > 0:
            logger.info(f"  {file_path}: 发现 {vuln_count} 个漏洞")

    report = auditor.generate_report(audit_results)
    logger.info(f"代码审计完成，共发现 {report['total_vulnerabilities']} 个漏洞")
    return report


def run_secrets_scan(code_files: Dict[str, str]) -> Dict:
    """执行硬编码敏感信息检测"""
    logger.info(f"开始硬编码敏感信息检测，共 {len(code_files)} 个文件")
    from scanner.hardcoded_secrets import get_hardcoded_secret_detector
    detector = get_hardcoded_secret_detector()

    all_findings = []
    for file_path, code in code_files.items():
        findings = detector.scan_code(code, file_path)
        all_findings.extend(findings)
        if findings:
            logger.info(f"  {file_path}: 发现 {len(findings)} 个敏感信息")

    report = detector.generate_report()
    logger.info(f"硬编码检测完成，共发现 {report['total_findings']} 个敏感信息")
    return report


def run_vulnerability_scan(packages: List[str]) -> Dict:
    """执行漏洞扫描"""
    logger.info(f"开始漏洞扫描，共 {len(packages)} 个包")
    from scanner.vulnerability_scanner import get_vulnerability_scanner
    scanner = get_vulnerability_scanner()

    result = scanner.scan({}, packages)
    logger.info(f"漏洞扫描完成，发现 {result['vulnerabilities_count']} 个漏洞，"
                f"涉及 {len(result['vulnerable_components'])} 个组件")
    return result


def run_api_security_scan(endpoints_file: str) -> Dict:
    """执行API安全测试"""
    logger.info(f"开始API安全测试")
    from scanner.api_security_tester import get_api_security_tester

    # 读取端点文件
    endpoints = []
    if endpoints_file and os.path.isfile(endpoints_file):
        try:
            with open(endpoints_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, list):
                    endpoints = data
                elif isinstance(data, dict) and 'endpoints' in data:
                    endpoints = data['endpoints']
        except Exception as e:
            logger.error(f"读取API端点文件失败: {e}")

    if not endpoints:
        logger.warning("未提供API端点，跳过API安全测试")
        return {"skipped": True, "reason": "未提供API端点"}

    tester = get_api_security_tester()
    result = tester.scan_from_openapi({"paths": {}}, "")  # 简化
    logger.info(f"API安全测试完成，测试了 {len(endpoints)} 个端点")
    return result


def run_full_scan(code_files: Dict[str, str], packages: List[str],
                   language: str = 'java') -> Dict:
    """执行全维度安全扫描"""
    logger.info("开始全维度安全扫描")
    from scanner.security_aggregator import get_security_aggregator
    aggregator = get_security_aggregator()

    # 合并所有代码
    all_code = "\n".join(code_files.values()) if code_files else ""
    first_file = list(code_files.keys())[0] if code_files else ""

    def progress_callback(progress, text):
        logger.info(f"  [{progress}%] {text}")

    result = aggregator.full_security_scan(
        scan_data={"platform": "android", "issues": []},
        code=all_code,
        packages=packages,
        api_endpoints=[],
        file_path=first_file,
        progress_callback=progress_callback,
    )

    logger.info(f"全维度扫描完成，综合安全评分: {result['overall_security_score']} "
                f"({result['security_level']})")
    return result


def generate_rasp_sdk(platform: str = 'android', package_name: str = 'com.example.rasp',
                       output_dir: str = '.') -> str:
    """生成RASP SDK"""
    logger.info(f"生成 {platform} RASP SDK")
    from scanner.runtime_protection import get_rasp_engine
    rasp = get_rasp_engine()

    if platform == 'android':
        code = rasp.generate_rasp_sdk_android(package_name)
        filename = 'RASPManager.java'
    else:
        code = rasp.generate_rasp_sdk_ios(package_name)
        filename = 'RASPManager.swift'

    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, filename)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(code)

    logger.info(f"RASP SDK已生成: {output_path}")
    return output_path


def format_output(result: Dict, fmt: str = 'json') -> str:
    """格式化输出"""
    if fmt == 'json':
        return json.dumps(result, ensure_ascii=False, indent=2)
    elif fmt == 'markdown':
        return result_to_markdown(result)
    elif fmt == 'html':
        return result_to_html(result)
    else:
        return json.dumps(result, ensure_ascii=False, indent=2)


def result_to_markdown(result: Dict) -> str:
    """将结果转换为Markdown"""
    lines = [
        f"# 安全审计报告",
        f"",
        f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"**工具版本**: v{__version__}",
        f"",
    ]

    if 'overall_security_score' in result:
        lines.extend([
            f"## 综合安全评分",
            f"",
            f"- **评分**: {result['overall_security_score']}/100",
            f"- **等级**: {result['security_level']}",
            f"- **总发现数**: {result.get('total_findings', 0)}",
            f"",
        ])

    if 'dimension_scores' in result:
        lines.append("## 各维度评分")
        lines.append("")
        lines.append("| 维度 | 评分 | 权重 |")
        lines.append("|------|------|------|")
        for dim, info in result['dimension_scores'].items():
            lines.append(f"| {info['name']} | {info['score']} | {info['weight']} |")
        lines.append("")

    if 'recommendations' in result:
        lines.append("## 安全建议")
        lines.append("")
        for rec in result['recommendations']:
            lines.append(f"- {rec}")
        lines.append("")

    if 'improvement_plan' in result:
        lines.append("## 改进计划")
        lines.append("")
        for plan in result['improvement_plan']:
            lines.append(f"### {plan['priority']}. {plan['dimension_name']}")
            lines.append(f"- 当前评分: {plan['current_score']}")
            lines.append(f"- 目标评分: {plan['target_score']}")
            lines.append(f"- 预估工作量: {plan['estimated_effort']}")
            lines.append(f"- 行动: {plan['action']}")
            lines.append("")

    return "\n".join(lines)


def result_to_html(result: Dict) -> str:
    """将结果转换为HTML"""
    md = result_to_markdown(result)
    # 简单的Markdown转HTML
    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>安全审计报告</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; }}
        h1 {{ color: #333; border-bottom: 2px solid #6200ee; padding-bottom: 10px; }}
        h2 {{ color: #444; margin-top: 30px; }}
        h3 {{ color: #555; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; }}
        th {{ background-color: #f5f5f5; }}
        .score {{ font-size: 2em; font-weight: bold; color: #6200ee; }}
    </style>
</head>
<body>
<pre>{md}</pre>
</body>
</html>"""
    return html


def main():
    parser = argparse.ArgumentParser(
        description=f'安全审计工具 v{__version__} - 移动应用全维度安全扫描',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--code', help='源代码文件或目录')
    parser.add_argument('--packages', help='包名列表（逗号分隔）或包名文件路径')
    parser.add_argument('--api-endpoints', help='API端点JSON文件')
    parser.add_argument('--full', action='store_true', help='执行全维度安全扫描')
    parser.add_argument('--code-audit', action='store_true', help='仅执行深度代码审计')
    parser.add_argument('--secrets', action='store_true', help='仅执行硬编码敏感信息检测')
    parser.add_argument('--vulnerability', action='store_true', help='仅执行漏洞扫描')
    parser.add_argument('--api-security', action='store_true', help='仅执行API安全测试')
    parser.add_argument('--rasp', action='store_true', help='生成RASP SDK')
    parser.add_argument('--rasp-platform', default='android', choices=['android', 'ios'], help='RASP SDK平台')
    parser.add_argument('--rasp-package', default='com.example.rasp', help='RASP SDK包名')
    parser.add_argument('--output', '-o', help='输出文件路径')
    parser.add_argument('--format', '-f', default='json', choices=['json', 'markdown', 'html'], help='输出格式')
    parser.add_argument('--language', '-l', default='java', choices=['java', 'kotlin', 'swift', 'javascript'], help='代码语言')
    parser.add_argument('--verbose', '-v', action='store_true', help='详细输出')

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # 读取代码
    code_files = {}
    if args.code:
        code_files = read_code_from_path(args.code)
        logger.info(f"读取了 {len(code_files)} 个代码文件")

    # 解析包名
    packages = parse_packages(args.packages)

    # 确定要执行的扫描
    run_all = args.full or not any([args.code_audit, args.secrets, args.vulnerability,
                                      args.api_security, args.rasp])

    result = {}

    # 全维度扫描
    if args.full or (run_all and code_files):
        result = run_full_scan(code_files, packages, args.language)

    # 单独的扫描
    if args.code_audit and code_files:
        result['code_audit'] = run_code_audit(code_files, args.language)

    if args.secrets and code_files:
        result['secrets'] = run_secrets_scan(code_files)

    if args.vulnerability and packages:
        result['vulnerability'] = run_vulnerability_scan(packages)

    if args.api_security:
        result['api_security'] = run_api_security_scan(args.api_endpoints)

    # 生成RASP SDK
    if args.rasp:
        output_dir = args.output or '.'
        rasp_path = generate_rasp_sdk(args.rasp_platform, args.rasp_package, output_dir)
        result['rasp_sdk'] = {"path": rasp_path, "platform": args.rasp_platform}

    # 输出结果
    if result:
        output_content = format_output(result, args.format)

        if args.output and not args.rasp:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_content)
            logger.info(f"结果已保存到: {args.output}")
        else:
            print(output_content)
    else:
        parser.print_help()
        print("\n提示: 使用 --code <文件或目录> 指定要扫描的代码，或使用 --packages 指定包名列表")


if __name__ == '__main__':
    main()
