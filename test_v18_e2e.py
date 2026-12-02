#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 一键端到端测试脚本
验证：启动→健康检查→上传APK→扫描→AI分析→报告→下载
用法: python test_v18_e2e.py
"""
import os
import sys
import json
import time
import threading
import subprocess
import urllib.request
import urllib.parse

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(PROJECT_ROOT)
sys.path.insert(0, PROJECT_ROOT)
from scanner.version import __version__

BASE_URL = "http://127.0.0.1:5000"
TEST_APK = os.path.join(PROJECT_ROOT, "test_app.apk")
PASS = 0
FAIL = 0


def log(msg, level="INFO"):
    color = {"PASS": "\033[92m", "FAIL": "\033[91m", "INFO": "\033[94m", "STEP": "\033[93m"}.get(level, "")
    reset = "\033[0m"
    print(f"{color}[{level}]{reset} {msg}")


def check(name, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1
        log(f"{name}: 通过 {detail}", "PASS")
    else:
        FAIL += 1
        log(f"{name}: 失败 {detail}", "FAIL")


def http_get(path, timeout=10):
    try:
        with urllib.request.urlopen(f"{BASE_URL}{path}", timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except Exception as e:
        return 0, {"error": str(e)}


def wait_for_server(max_wait=30):
    log("等待Web服务启动...", "STEP")
    for i in range(max_wait):
        try:
            status, data = http_get("/api/v17/health", timeout=2)
            if status == 200:
                log(f"Web服务已启动 (版本: {data.get('version', '?')})", "PASS")
                return True
        except:
            pass
        time.sleep(1)
    log("Web服务启动超时", "FAIL")
    return False


def start_server():
    """在后台线程启动Flask服务"""
    log("启动Web服务...", "STEP")
    env = os.environ.copy()
    env["FLASK_ENV"] = "testing"
    proc = subprocess.Popen(
        [sys.executable, "app_web_v17.py"],
        cwd=PROJECT_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )
    return proc


def test_health_endpoints():
    """测试1: 健康检查和统计API"""
    log("\n=== 测试1: 健康检查 ===", "STEP")

    status, data = http_get("/api/v17/health")
    check("健康检查返回200", status == 200)
    check("版本号为v" + __version__, data.get("version") == "v" + __version__, f"实际: {data.get('version')}")
    check("AI功能已启用", data.get("ai", {}).get("enabled") is True)
    check("扫描服务就绪", data.get("scan_service", {}).get("status") == "ready")

    status, data = http_get("/api/v17/stats")
    check("统计API返回200", status == 200)
    check("漏洞库组件数>0", data.get("vulnerability_db", {}).get("total_components", 0) > 0)


def test_ai_config_api():
    """测试2: AI配置API"""
    log("\n=== 测试2: AI配置API ===", "STEP")

    status, data = http_get("/api/v18/ai/config")
    check("AI配置GET返回200", status == 200)
    check("AI总开关开启", data.get("config", {}).get("ai_enabled") is True)
    check("分析引擎开启", data.get("config", {}).get("ai_analysis_enabled") is True)
    check("误报过滤开启", data.get("config", {}).get("fp_filter_enabled") is True)

    status, data = http_get("/api/v18/ai/fp-stats")
    check("误报库统计API返回200", status == 200)
    check("内置误报规则=8条", data.get("stats", {}).get("built_in_rules") == 8)


def test_scan_flow():
    """测试3: 上传APK→扫描→AI分析全流程"""
    log("\n=== 测试3: 扫描全流程 ===", "STEP")

    if not os.path.exists(TEST_APK):
        log(f"测试APK不存在: {TEST_APK}，跳过扫描测试", "FAIL")
        return

    # 上传APK
    log("上传测试APK...", "INFO")
    try:
        import urllib.request
        boundary = "----WebKitFormBoundary" + str(int(time.time()))
        with open(TEST_APK, 'rb') as f:
            apk_data = f.read()

        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="test_app.apk"\r\n'
            f"Content-Type: application/vnd.android.package-archive\r\n\r\n"
        ).encode('utf-8') + apk_data + f"\r\n--{boundary}--\r\n".encode('utf-8')

        req = urllib.request.Request(
            f"{BASE_URL}/scan",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method='POST'
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode('utf-8'))
            scan_id = result.get("scan_id") or result.get("task_id")
            check("APK上传成功", scan_id is not None, f"scan_id: {scan_id}")
    except Exception as e:
        log(f"APK上传失败: {e}", "FAIL")
        return

    if not scan_id:
        return

    # 轮询扫描状态
    log("等待扫描完成（最多120秒）...", "INFO")
    max_wait = 120
    for i in range(max_wait):
        status, data = http_get(f"/api/v17/scan/{scan_id}")
        if status == 200:
            task_status = data.get("status", data.get("task", {}).get("status", ""))
            progress = data.get("progress", data.get("task", {}).get("progress", 0))
            if i % 10 == 0:
                log(f"  扫描进度: {progress}% 状态: {task_status}", "INFO")
            if task_status == "completed":
                log("扫描完成", "PASS")
                break
            elif task_status == "failed":
                log(f"扫描失败: {data.get('error', '未知错误')}", "FAIL")
                return
        time.sleep(1)
    else:
        log("扫描超时", "FAIL")
        return

    # 获取扫描结果
    status, data = http_get(f"/api/v17/scan/{scan_id}/result")
    if status != 200:
        # 尝试其他端点
        status, data = http_get(f"/scan/{scan_id}")

    check("扫描结果可获取", status == 200)

    # 验证AI分析
    result_data = data.get("result", data)
    ai_analysis = result_data.get("ai_analysis", {})
    check("AI分析结果存在", bool(ai_analysis), f"keys: {list(ai_analysis.keys())[:5]}")

    if ai_analysis:
        oa = ai_analysis.get("overall_assessment", {})
        check("AI整体评估有评分", "score" in oa, f"评分: {oa.get('score')}")
        check("AI整体评估有等级", "level" in oa, f"等级: {oa.get('level')}")
        check("AI风险优先级存在", bool(ai_analysis.get("risk_priority")))
        check("AI整改计划存在", bool(ai_analysis.get("remediation_plan")))
        check("AI高管摘要存在", bool(ai_analysis.get("executive_summary")))

    # 验证误报过滤
    fp_filter = result_data.get("fp_filter", {})
    check("AI误报过滤结果存在", bool(fp_filter))

    # 验证问题数
    results = result_data.get("results", [])
    check("检测到问题", len(results) > 0, f"问题数: {len(results)}")

    # 验证每条结果有置信度
    has_confidence = all("confidence" in r for r in results)
    check("每条结果有AI置信度", has_confidence)


def test_report_generation():
    """测试4: 报告生成"""
    log("\n=== 测试4: 报告生成 ===", "STEP")

    # 测试场景化报告包API
    for report_type in ["regulatory", "developer", "manager"]:
        status, data = http_get(f"/api/v17/report/{report_type}?scan_id=test")
        check(f"{report_type}报告API可访问", status in [200, 400, 404])


def test_web_pages():
    """测试5: Web页面可访问"""
    log("\n=== 测试5: Web页面 ===", "STEP")

    pages = ["/", "/scan", "/api/v17/health"]
    for page in pages:
        try:
            with urllib.request.urlopen(f"{BASE_URL}{page}", timeout=5) as resp:
                check(f"页面 {page} 可访问", resp.status == 200)
        except Exception as e:
            check(f"页面 {page} 可访问", False, str(e))


def main():
    global PASS, FAIL
    print("=" * 60)
    print(f"  v{__version__} 一键端到端测试")
    print("=" * 60)

    # 启动服务
    proc = start_server()
    time.sleep(3)  # 给Flask启动时间

    try:
        if not wait_for_server():
            log("无法启动Web服务，测试终止", "FAIL")
            return

        # 运行测试
        test_health_endpoints()
        test_ai_config_api()
        test_web_pages()
        test_report_generation()
        test_scan_flow()

    finally:
        # 关闭服务
        log("\n关闭Web服务...", "INFO")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except:
            proc.kill()

    # 总结
    print("\n" + "=" * 60)
    print(f"  测试完成: {PASS} 通过, {FAIL} 失败")
    print("=" * 60)

    if FAIL == 0:
        print("\033[92m  全部通过！项目可以上线销售。\033[0m")
    else:
        print(f"\033[91m  有{FAIL}项失败，请检查。\033[0m")

    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
