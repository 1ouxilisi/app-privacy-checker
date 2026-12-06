# -*- coding: utf-8 -*-
"""v19.22：Web 版对外交付的部署默认值。

网页版此前是"能跑"的状态，但默认值对外交付是危险的：
  - 绑 0.0.0.0，同网段任何人都能传包、看别人的报告；
  - 上传上限 500 MB，和"200 MB 以内 4 分钟出报告"的对外口径不一致；
  - scan_results/ 每份 1–2 MB 只增不减。

这组测试钉住修好后的默认值，防止后续改动悄悄退回去。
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


def test_default_listens_on_loopback_only():
    src = _src('app_web_v17.py')
    assert "os.environ.get('HOST', '127.0.0.1')" in src
    # 不允许再把 0.0.0.0 写死在 app.run 里
    assert "app.run(host='0.0.0.0'" not in src
    assert "app.run(host=host, port=port" in src
    # 对外监听必须有告警文案，而不是静默放开
    assert "同网段任何人都能上传包" in src


def test_upload_limit_matches_200mb_claim():
    src = _src('app_web_v17.py')
    assert "400 * 1024 * 1024" not in src.split('MAX_UPLOAD_MB')[0][-200:]
    assert "MAX_UPLOAD_MB', '200'" in src
    assert "500 * 1024 * 1024" not in src


def test_413_handler_returns_json_for_api(monkeypatch):
    import app_web_v17 as web

    old = web.app.config['MAX_CONTENT_LENGTH']
    web.app.config['MAX_CONTENT_LENGTH'] = 2048
    try:
        client = web.app.test_client()
        resp = client.post('/scan', data=b'x' * 4096,
                           content_type='multipart/form-data')
        assert resp.status_code == 413
        payload = resp.get_json()
        assert payload and payload['success'] is False
        assert '2 MB' in payload['error'] or 'MB' in payload['error']
    finally:
        web.app.config['MAX_CONTENT_LENGTH'] = old


def test_prune_keeps_latest_and_never_touches_foreign_files(tmp_path):
    svc = WebScanService(results_dir=str(tmp_path))
    ids = ['20261205_100000_1111', '20261205_110000_2222',
           '20261205_120000_3333', '20261205_130000_4444']
    for i, sid in enumerate(ids):
        p = tmp_path / f'{sid}.json'
        p.write_text('{"a":1}', encoding='utf-8')
        os.utime(p, (time.time() - 1000 + i * 10,) * 2)
    (tmp_path / 'benchmark.json').write_text('{}', encoding='utf-8')
    (tmp_path / 'notes.txt').write_text('x', encoding='utf-8')

    removed = svc._prune_results(keep=2)

    left = sorted(p.name for p in tmp_path.iterdir())
    assert sorted(removed) == ['20261205_100000_1111.json', '20261205_110000_2222.json']
    assert 'benchmark.json' in left and 'notes.txt' in left
    assert '20261205_130000_4444.json' in left
    assert len([n for n in left if n.endswith('.json') and svc._SCAN_ID_RE.match(n[:-5])]) == 2


def test_save_result_triggers_prune(tmp_path, monkeypatch):
    svc = WebScanService(results_dir=str(tmp_path))
    monkeypatch.setattr(WebScanService, 'KEEP_RESULTS', 1)
    for i, sid in enumerate(['20261205_100000_1111', '20261205_110000_2222']):
        t = ScanTask(scan_id=sid, file_path='x.apk', scan_type='full', depth='normal')
        t.status = 'completed'
        t.result = {'scan_id': sid, 'app_info': {}, 'results': [], 'summary': {}}
        svc._save_result(t)
    left = [p.name for p in tmp_path.iterdir()]
    assert left == ['20261205_110000_2222.json']


def test_prune_disabled_when_keep_is_zero(tmp_path):
    svc = WebScanService(results_dir=str(tmp_path))
    for sid in ['20261205_100000_1111', '20261205_110000_2222']:
        (tmp_path / f'{sid}.json').write_text('{}', encoding='utf-8')
    assert svc._prune_results(keep=0) == []
    assert len(list(tmp_path.iterdir())) == 2
