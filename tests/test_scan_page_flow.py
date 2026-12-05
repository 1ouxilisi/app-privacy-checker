# -*- coding: utf-8 -*-
"""v19.18：扫描页提交后要真的落到结果页，且不再摆不生效的下拉。"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app_web_v17 as web

TPL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "templates", "v17_unified_scan.html")


def test_page_redirects_to_result():
    html = io.open(TPL, encoding="utf-8").read()
    assert "location.href = '/scan/' + res.data.scan_id" in html
    assert "fetch('/scan'" in html


def test_no_dead_options():
    html = io.open(TPL, encoding="utf-8").read()
    assert 'name="scan_type"' not in html
    assert 'name="depth"' not in html
    assert "拖拽" not in html
    assert "不设" in html


def test_post_still_returns_scan_id(tmp_path, monkeypatch):
    class FakeTask:
        scan_id = "20261205_120000_1234"
        platform = "Android"
        status = "pending"
        progress = 0
        message = "排队中"

    seen = {}

    class FakeSvc:
        def submit_scan(self, path, scan_type, depth, display_name=""):
            seen.update(scan_type=scan_type, depth=depth, display_name=display_name, exists=os.path.exists(path))
            return FakeTask()

    monkeypatch.setattr(web, "SCAN_SERVICE_ENABLED", True)
    monkeypatch.setattr(web, "scan_service", FakeSvc())
    monkeypatch.setitem(web.app.config, "UPLOAD_FOLDER", str(tmp_path))
    client = web.app.test_client()
    r = client.post("/scan", data={
        "file": (io.BytesIO(b"PK\x03\x04demo"), "客户 包.apk"),
        "scan_type": "full",
        "depth": "normal",
    }, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    body = r.get_json()
    assert body["scan_id"] == "20261205_120000_1234"
    assert body["real_scan"] is True
    assert seen["exists"] is True
    assert seen["display_name"] and "包" in seen["display_name"]
