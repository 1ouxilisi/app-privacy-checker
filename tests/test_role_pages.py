# -*- coding: utf-8 -*-
"""v19.20：四角色仪表板必须给真实数字与小态能力标注，不许再写死 0/可用。"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app_web_v17 as web


def test_role_features_three_states():
    assert set(web.ROLE_FEATURES) == {'analyst', 'compliance', 'developer', 'manager'}
    for role, info in web.ROLE_FEATURES.items():
        feats = info['features']
        assert len(feats) == 6, role
        states = {f['state'] for f in feats}
        assert states <= {'ready', 'partial', 'planned'}, (role, states)
        assert 'ready' in states, role
        for f in feats:
            assert f['name'] and f['note'], (role, f)
    # 全局必须存在未接入项：不许把 24 项全标"可用"
    all_states = {f['state'] for i in web.ROLE_FEATURES.values() for f in i['features']}
    assert 'planned' in all_states and 'partial' in all_states


def test_dashboard_stats_shape():
    d = web._dashboard_stats()
    for k in ('disk_results', 'today_results', 'issues', 'high_issues', 'active', 'max_concurrency'):
        assert k in d and isinstance(d[k], int), k


def test_templates_no_hardcoded_zero():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for role in ('analyst', 'compliance', 'developer', 'manager'):
        p = os.path.join(root, 'templates', f'v17_role_{role}.html')
        html = io.open(p, encoding='utf-8').read()
        assert '{{ dash.disk_results }}' in html, role
        assert 'class="value">0</div>' not in html, role
        assert '>可用<' not in html.replace(">可用<{%", "") or 'badge-partial' in html


def test_role_page_renders_real_numbers():
    client = web.app.test_client()
    bodies = {}
    for role in ('analyst', 'compliance', 'developer', 'manager'):
        r = client.get(f'/role/{role}')
        assert r.status_code == 200, role
        body = r.get_data(as_text=True)
        bodies[role] = body
        assert '累计扫描（落盘）' in body, role
        assert '{{' not in body, role
        assert '部分可用' in body, role
    assert any('未接入' in b for b in bodies.values())


def test_unknown_role_redirects():
    client = web.app.test_client()
    r = client.get('/role/nobody')
    assert r.status_code == 302
