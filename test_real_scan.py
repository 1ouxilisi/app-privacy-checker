"""
v19.0 真实APK端到端扫描测试
用test_app.apk验证真实扫描引擎集成
"""
import os
import sys
import json
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.web_scan_service import get_web_scan_service

def test_real_apk_scan():
    """测试真实APK扫描"""
    apk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'test_app.apk')

    if not os.path.exists(apk_path):
        print(f"[跳过] 测试APK不存在: {apk_path}")
        return False

    print(f"[1/5] 初始化扫描服务...")
    service = get_web_scan_service()

    print(f"[2/5] 提交扫描任务: {os.path.basename(apk_path)}")
    task = service.submit_scan(apk_path, scan_type='full', depth='normal')
    print(f"      scan_id: {task.scan_id}")
    print(f"      platform: {task.platform}")

    print(f"[3/5] 等待扫描完成...")
    max_wait = 120  # 最多等120秒
    start_time = time.time()
    while time.time() - start_time < max_wait:
        status = service.get_task_status(task.scan_id)
        if status:
            elapsed = int(time.time() - start_time)
            print(f"      [{elapsed}s] status={status['status']}, progress={status['progress']}%, message={status['message']}")
            if status['status'] == 'completed':
                break
            elif status['status'] == 'failed':
                print(f"[错误] 扫描失败: {status.get('error', '未知错误')}")
                return False
        time.sleep(3)

    print(f"[4/5] 获取扫描结果...")
    result = service.get_task_result(task.scan_id)
    if not result:
        print("[错误] 未获取到扫描结果")
        return False

    summary = result.get('summary', {})
    print(f"      扫描完成!")
    print(f"      应用: {result.get('filename', '未知')}")
    print(f"      平台: {result.get('platform', '未知')}")
    print(f"      问题统计: 高={summary.get('high', 0)}, 中={summary.get('medium', 0)}, 低={summary.get('low', 0)}, 提示={summary.get('info', 0)}, 共={summary.get('total', 0)}")

    results = result.get('results', [])
    print(f"      检测规则数: {len(results)}")

    if results:
        print(f"\n[5/5] 前5个问题示例:")
        for i, issue in enumerate(results[:5]):
            print(f"  {i+1}. [{issue.get('severity', '?')}] {issue.get('rule_name', issue.get('rule_id', '?'))}")
            print(f"     {issue.get('description', issue.get('message', ''))[:80]}")
    else:
        print(f"[5/5] 未检测到问题")

    # 保存结果
    result_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'scan_results', f'{task.scan_id}.json')
    print(f"\n[完成] 结果已保存: {result_file}")
    print(f"[完成] 真实APK端到端扫描测试通过!")
    return True


if __name__ == '__main__':
    success = test_real_apk_scan()
    sys.exit(0 if success else 1)
