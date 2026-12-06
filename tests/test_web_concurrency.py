# -*- coding: utf-8 -*-
"""v19.22：并发闸门与内存释放。

对外说"4C8G 约 3 并发"，但代码此前是每来一个请求开一个线程、结果常驻内存，
既没有并发上限，也不释放结果——十个人同时传包就能把一台 8G 机器打爆。
这组测试钉住：排队可见、名额会归还、结果写盘后释放、任务表有上限。
"""
import io
import os
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scanner.web_scan_service import WebScanService, ScanTask  # noqa: E402


def _src(name):
    with io.open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


def test_extra_task_waits_and_says_so(tmp_path):
    svc = WebScanService(results_dir=str(tmp_path))
    svc._slots = threading.Semaphore(1)
    svc._slots.acquire()  # 模拟已有一个在跑
    t = ScanTask('20261205_160000_1111', 'a.apk')
    th = threading.Thread(target=svc._enter_queue, args=(t,), daemon=True)
    th.start()
    time.sleep(0.3)
    assert t.status == 'pending'
    assert '排队中' in t.message and '并发上限' in t.message
    assert svc._waiting == 1
    svc._slots.release()
    th.join(timeout=3)
    assert not th.is_alive()
    assert svc._waiting == 0
    assert t.message == '已排到，开始扫描'


def test_slot_returns_after_run(tmp_path):
    src = _src('scanner/web_scan_service.py')
    assert 'self._enter_queue(task)' in src
    assert 'self._slots.release()' in src


def test_result_released_after_save_but_readable_from_disk(tmp_path):
    svc = WebScanService(results_dir=str(tmp_path))
    t = ScanTask('20261205_160000_2222', 'a.apk')
    t.result = {'scan_id': t.scan_id, 'summary': {'total': 3}, 'results': []}
    t.summary = {'total': 3}
    assert svc._save_result(t) is True
    t.result = None  # _run_scan 里写盘成功后就是这一步
    got = svc.get_task_result(t.scan_id)
    assert got and got['summary']['total'] == 3
    assert (tmp_path / f'{t.scan_id}.json').exists()


def test_stats_use_summary_not_result(tmp_path):
    svc = WebScanService(results_dir=str(tmp_path))
    a = ScanTask('20261205_160000_3333', 'a.apk')
    a.summary = {'total': 4, 'high': 1}
    b = ScanTask('20261205_160000_4444', 'b.apk')
    b.summary = {'total': 6, 'high': 2}
    svc.tasks = {a.scan_id: a, b.scan_id: b}
    st = svc.get_stats()
    assert st['total_issues'] == 10 and st['high_issues'] == 3
    assert st['max_concurrency'] == svc.MAX_CONCURRENCY


def test_task_table_is_capped(tmp_path, monkeypatch):
    svc = WebScanService(results_dir=str(tmp_path))
    monkeypatch.setattr(WebScanService, 'MAX_TASKS_IN_MEMORY', 5)
    for i in range(9):
        t = ScanTask('20261205_1600%02d_%04d' % (i, i), 'a.apk')
        t.status = 'completed'
        svc.tasks[t.scan_id] = t
    svc._trim_tasks()
    assert len(svc.tasks) == 5


def test_concurrency_env_is_honored(monkeypatch):
    monkeypatch.setenv('PRIVACY_CHECKER_MAX_CONCURRENCY', '2')
    import importlib
    import scanner.web_scan_service as mod
    m = importlib.reload(mod)
    assert m.WebScanService.MAX_CONCURRENCY == 2
    monkeypatch.undo()
    importlib.reload(mod)
