#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二十三批：Web 后端 API 路由轻量集成测试。

既有 `test_e2e_web.py` 只覆盖 `app_web_v17` 主应用页面与健康检查，未直接打到
`web_enhanced`（历史/统计/安全管理）与 `web_security_api`（RASP/漏洞库/趋势/维度）
两组蓝图的后端 API。这里用 Flask test_client 起最小应用注册蓝图：
- enhanced 蓝图注入临时数据库与独立安全管理器，避免落仓内默认库；
- security 蓝图只读模块级单例，不发起真实扫描、不写盘。

断言只绑定状态码与返回结构（计数非负、列表/字典存在），不绑定规则库具体条数，
避免随规则版本漂移。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


# ---------- enhanced 蓝图（历史 / 统计 / 安全管理） ----------

@pytest.fixture
def enhanced_client(tmp_path):
    import scanner.web_enhanced as we
    from scanner.database import Database
    from scanner.api_security import APISecurityManager
    from flask import Flask

    we._db_instance = Database(str(tmp_path / "enhanced_test.db"))
    we._security_instance = APISecurityManager()

    app = Flask(__name__)
    app.register_blueprint(we.enhanced_bp)
    return app.test_client()


@pytest.mark.web
def test_db_stats_returns_count_fields(enhanced_client):
    resp = enhanced_client.get("/api/db/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    for key in ("users_count", "history_count", "total_high",
                "total_medium", "total_low", "platforms"):
        assert key in data
    assert data["users_count"] == 0
    assert data["history_count"] == 0
    assert isinstance(data["platforms"], list)


@pytest.mark.web
def test_history_empty_list(enhanced_client):
    resp = enhanced_client.get("/api/history")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total"] == 0
    assert data["records"] == []


@pytest.mark.web
def test_security_status(enhanced_client):
    resp = enhanced_client.get("/api/security/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "rate_limit" in data
    assert "ip_filter" in data
    assert isinstance(data["ip_filter"], dict)


@pytest.mark.web
def test_security_logs(enhanced_client):
    resp = enhanced_client.get("/api/security/logs")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "logs" in data
    assert "stats" in data
    assert isinstance(data["logs"], list)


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
