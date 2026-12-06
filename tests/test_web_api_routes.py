#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二十三批：Web 后端 API 路由轻量集成测试。

`test_e2e_web.py` 只覆盖 `app_web_v17` 主应用页面与健康检查，这里补打
`web_security_api`（RASP / 漏洞库 / 趋势 / 维度）蓝图的后端 API。
蓝图只读模块级单例，不发起真实扫描、不写盘。

断言只绑定状态码与返回结构（计数非负、列表/字典存在），不绑定规则库具体条数，
避免随规则版本漂移。

v19.25：原文件里 `web_enhanced`（历史 / 统计 / 安全管理）那 4 条已删——该模块的
`/api/db/stats`、`/api/history`、`/api/security/status`、`/api/security/logs` 从未被
`app_web_v17.py` 挂载，模块本身只有这个测试引用，已随 12 个死模板一并删除。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


# ---------- security 蓝图（RASP / 漏洞库 / 趋势 / 维度） ----------

@pytest.fixture
def security_client():
    import scanner.web_security_api as ws
    from flask import Flask

    app = Flask(__name__)
    ws.register_security_api(app)
    return app.test_client()


@pytest.mark.web
def test_scan_status_echoes_id(security_client):
    resp = security_client.get("/api/v1/security/scan-status/x1")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["data"]["scan_id"] == "x1"
    assert data["data"]["status"] == "completed"
    assert data["data"]["progress"] == 100


@pytest.mark.web
def test_rasp_rules_list(security_client):
    resp = security_client.get("/api/v1/security/rasp/rules")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["data"]["count"] == len(data["data"]["rules"])
    assert isinstance(data["data"]["rules"], list)


@pytest.mark.web
def test_rasp_stats(security_client):
    resp = security_client.get("/api/v1/security/rasp/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert "baseline" in data["data"]


@pytest.mark.web
def test_vuln_db_stats(security_client):
    resp = security_client.get("/api/v1/security/vulnerability/db/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["data"]["total"] >= 0
    assert "by_severity" in data["data"]


@pytest.mark.web
def test_cve_detail_not_found(security_client):
    resp = security_client.get("/api/v1/security/vulnerability/cve/NO-SUCH-CVE")
    assert resp.status_code == 404
    data = resp.get_json()
    assert data["success"] is False
    assert "未找到CVE" in data["error"]


@pytest.mark.web
def test_security_status_modules(security_client):
    resp = security_client.get("/api/v1/security/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["data"]["available_count"] >= 0
    assert isinstance(data["data"]["modules"], dict)


@pytest.mark.web
def test_trend_response(security_client):
    resp = security_client.get("/api/v1/security/trend")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "trend" in data["data"]


@pytest.mark.web
def test_dimensions_config(security_client):
    resp = security_client.get("/api/v1/security/config/dimensions")
    assert resp.status_code == 200
    data = resp.get_json()
    assert isinstance(data["data"], dict)
    assert len(data["data"]) > 0
