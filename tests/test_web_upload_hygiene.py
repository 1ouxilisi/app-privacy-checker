# -*- coding: utf-8 -*-
"""v19.18：上传包的卫生问题。

隐私检测工具自己把客户的 APK 长期留在 uploads/ 里，比"报告写得漂亮"更伤信任；
两个人同时传同名包时，后一个覆盖前一个，A 的任务会扫到 B 的文件。这组测试钉住两条。
"""
import io
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scanner.web_scan_service import WebScanService, ScanTask  # noqa: E402


def _src(name):
    with io.open(os.path.join(ROOT, name), encoding='utf-8') as f:
        return f.read()


def test_release_upload_deletes_after_scan(tmp_path):
    up = tmp_path / 'uploads'
    up.mkdir()
    apk = up / 'app.apk'
    apk.write_bytes(b'PK\x03\x04fake')
    svc = WebScanService(results_dir=str(tmp_path / 'res'))
    svc.upload_dir = str(up)
    t = ScanTask('20261205_150000_1111', str(apk))
    assert svc._release_upload(t) is True
    assert not apk.exists()


def test_release_upload_keeps_when_switch_on(tmp_path, monkeypatch):
    up = tmp_path / 'uploads'
    up.mkdir()
    apk = up / 'app.apk'
    apk.write_bytes(b'x')
    svc = WebScanService(results_dir=str(tmp_path / 'res'))
    svc.upload_dir = str(up)
    monkeypatch.setattr(WebScanService, 'KEEP_UPLOADS', True)
    assert svc._release_upload(ScanTask('s', str(apk))) is False
    assert apk.exists()


def test_prune_uploads_clears_files_only(tmp_path):
    up = tmp_path / 'uploads'
    (up / 'sub').mkdir(parents=True)
    (up / 'a.apk').write_bytes(b'x')
    (up / 'b.apk').write_bytes(b'y')
    svc = WebScanService(results_dir=str(tmp_path / 'res'))
    svc.upload_dir = str(up)
    removed = svc._prune_uploads()
    assert sorted(removed) == ['a.apk', 'b.apk']
    assert (up / 'sub').is_dir()


def test_failed_scan_still_removes_upload(tmp_path):
    """扫描失败也要删包——最容易被漏掉的就是异常分支。"""
    up = tmp_path / 'uploads'
    up.mkdir()
    bad = up / 'broken.apk'
    bad.write_bytes(b'not an apk at all')
    svc = WebScanService(results_dir=str(tmp_path / 'res'))
    svc.upload_dir = str(up)
    svc.submit_scan(str(bad), 'full', 'normal', display_name='broken.apk')
    for _ in range(100):
        if not bad.exists():
            break
        time.sleep(0.1)
    assert not bad.exists()


def test_display_name_kept_while_disk_name_differs(tmp_path):
    up = tmp_path / 'uploads'
    up.mkdir()
    p = up / '150102_ab12cd_我的应用.apk'
    p.write_bytes(b'x')
    svc = WebScanService(results_dir=str(tmp_path / 'res'))
    svc.upload_dir = str(up)
    t = svc.submit_scan(str(p), display_name='我的应用.apk')
    assert t.filename == '我的应用.apk'
    assert t.file_path.endswith('150102_ab12cd_我的应用.apk')


def test_upload_route_prefixes_stored_name():
    src = _src('app_web_v17.py')
    assert "secrets.token_hex(3)" in src
    assert 'display_name=raw_name' in src
    # 中文包名不能被 secure_filename 吃掉（v19.18）
    assert 'raw_name = os.path.basename' in src
