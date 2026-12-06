# -*- coding: utf-8 -*-
"""v19.25：服务重启后，磁盘结果要能被状态接口、任务列表、报告下载认出来。"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.web_scan_service import ScanTask, WebScanService

SID = "20261205_120000_9999"


def _make_result(path, total=28, high=3, app_name="F-Droid"):
    payload = {
        "scan_data": {"basic_info": {"app_name": app_name}, "packer": {}},
        "results": [{"id": "PERM-001", "name": "读取通讯录", "risk_level": "high"}],
        "summary": {"total": total, "high": high, "medium": 10, "low": total - high - 10, "info": 0},
        "app_info": {"app_name": app_name, "package_name": "org.fdroid.fdroid", "platform": "android"},
        "scan_mode": "standard",
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)


def _svc(tmp_path, monkeypatch):
    monkeypatch.setattr(WebScanService, "KEEP_UPLOADS", 1, raising=False)
    return WebScanService(results_dir=str(tmp_path))


def test_status_falls_back_to_disk(tmp_path, monkeypatch):
    _make_result(str(tmp_path / f"{SID}.json"))
    svc = _svc(tmp_path, monkeypatch)
    st = svc.get_task_status(SID)
    assert st is not None
    assert st["status"] == "completed" and st["from_disk"] is True
    assert st["has_result"] is True
    assert st["summary"]["total"] == 28
    assert st["filename"] == "F-Droid"


def test_list_includes_disk_results(tmp_path, monkeypatch):
    _make_result(str(tmp_path / f"{SID}.json"))
    svc = _svc(tmp_path, monkeypatch)
    tasks = svc.list_tasks(limit=10)
    assert [t["scan_id"] for t in tasks] == [SID]


def test_unknown_and_traversal_ids_return_none(tmp_path, monkeypatch):
    _make_result(str(tmp_path / f"{SID}.json"))
    svc = _svc(tmp_path, monkeypatch)
    assert svc.get_task_status("20261205_120000_0000") is None
    assert svc.get_task_status("../config/settings") is None
    assert svc.get_task_status("") is None


def test_disk_cache_invalidated_by_mtime(tmp_path, monkeypatch):
    p = str(tmp_path / f"{SID}.json")
    _make_result(p, total=28)
    svc = _svc(tmp_path, monkeypatch)
    assert svc.get_task_status(SID)["summary"]["total"] == 28
    _make_result(p, total=31)
    os.utime(p, (os.path.getmtime(p) + 5, os.path.getmtime(p) + 5))
    assert svc.get_task_status(SID)["summary"]["total"] == 31


def test_report_route_accepts_disk_result(tmp_path, monkeypatch):
    """report 路由不该再用「内存里有没有任务」当第一道门。"""
    import app_web_v17 as web

    _make_result(str(tmp_path / f"{SID}.json"))
    svc = _svc(tmp_path, monkeypatch)
    monkeypatch.setattr(web, "scan_service", svc)
    monkeypatch.setattr(web, "SCAN_SERVICE_ENABLED", True)
    client = web.app.test_client()
    r = client.get(f"/report/{SID}/regulatory")
    assert r.status_code != 404, r.get_data(as_text=True)[:200]


def test_display_name_survives_restart(tmp_path, monkeypatch):
    payload = {
        'scan_data': {'basic_info': {'app_name': 'F-Droid'}},
        'results': [],
        'summary': {'total': 1},
        'app_info': {'app_name': 'F-Droid'},
        'display_name': '客户应用.apk',
    }
    with open(str(tmp_path / (SID + '.json')), 'w', encoding='utf-8') as f:
        import json as _j
        _j.dump(payload, f, ensure_ascii=False)
    svc = _svc(tmp_path, monkeypatch)
    assert svc.get_task_status(SID)['filename'] == '客户应用.apk'


def test_save_result_keeps_display_name(tmp_path, monkeypatch):
    """v19.25 回归：_save_result 里取错属性会整份结果都存不下（重启后结果直接消失）。"""
    svc = _svc(tmp_path, monkeypatch)
    task = ScanTask("20261205_120000_7777", "C:/tmp/客户应用.apk", display_name="客户应用.apk")
    task.result = {"scan_data": {"basic_info": {}}, "results": [], "summary": {"total": 1}}
    assert svc._save_result(task) is True
    saved = json.load(open(str(tmp_path / (task.scan_id + ".json")), encoding="utf-8"))
    assert saved["display_name"] == "客户应用.apk"
