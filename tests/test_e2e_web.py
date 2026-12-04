"""
v19.0 E2E集成测试
覆盖：Web启动、蓝图注册、路由访问、扫描流程、报告生成、API端点、错误处理、真实扫描服务
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.version import __version__


class TestWebStartup:
    """Web启动测试"""

    def test_app_import(self):
        import app_web_v17
        assert app_web_v17.app is not None

    def test_blueprints_registered(self):
        import app_web_v17
        assert isinstance(app_web_v17.blueprints_registered, list)

    def test_scan_service_enabled(self):
        import app_web_v17
        assert app_web_v17.SCAN_SERVICE_ENABLED is True
        assert app_web_v17.scan_service is not None

    def test_health_endpoint(self):
        import app_web_v17
        client = app_web_v17.app.test_client()
        resp = client.get('/api/v17/health')
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert data['status'] == 'healthy'
        assert data['version'] == 'v' + __version__
        assert data['scan_service']['enabled'] is True


class TestRolePages:
    """角色页面测试"""

    @pytest.fixture
    def client(self):
        import app_web_v17
        return app_web_v17.app.test_client()

    def test_dashboard_page(self, client):
        resp = client.get('/')
        assert resp.status_code == 200

    def test_analyst_role(self, client):
        resp = client.get('/role/analyst')
        assert resp.status_code == 200

    def test_compliance_role(self, client):
        resp = client.get('/role/compliance')
        assert resp.status_code == 200

    def test_developer_role(self, client):
        resp = client.get('/role/developer')
        assert resp.status_code == 200

    def test_manager_role(self, client):
        resp = client.get('/role/manager')
        assert resp.status_code == 200

    def test_invalid_role_redirect(self, client):
        resp = client.get('/role/invalid')
        assert resp.status_code in [301, 302]


class TestScanFlow:
    """扫描流程测试"""

    @pytest.fixture
    def client(self):
        import app_web_v17
        return app_web_v17.app.test_client()

    def test_scan_page(self, client):
        resp = client.get('/scan')
        assert resp.status_code == 200

    def test_scan_no_file(self, client):
        resp = client.post('/scan', data={})
        assert resp.status_code == 400

    def test_scan_result_page(self, client):
        resp = client.get('/scan/test_123')
        assert resp.status_code == 200

    def test_scan_status_api_not_found(self, client):
        resp = client.get('/api/v17/scan/nonexistent_id/status')
        assert resp.status_code == 404

    def test_scan_result_api_not_found(self, client):
        resp = client.get('/api/v17/scan/nonexistent_id/result')
        assert resp.status_code == 404

    def test_scan_list_api(self, client):
        resp = client.get('/api/v17/scan/list')
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert 'tasks' in data
        assert 'stats' in data


class TestScanService:
    """扫描服务单元测试"""

    def test_scan_service_creation(self):
        from scanner.web_scan_service import get_web_scan_service
        service = get_web_scan_service()
        assert service is not None

    def test_scan_service_stats(self):
        from scanner.web_scan_service import get_web_scan_service
        service = get_web_scan_service()
        stats = service.get_stats()
        assert 'total_tasks' in stats
        assert 'completed' in stats


class TestReportGeneration:
    """场景化报告包：三包都要真出文件（旧版只写 package.json 列不存在的 PDF）。"""

    def test_all_packages_write_real_files(self, tmp_path):
        from scanner.report_packager import get_report_packager
        scan_data = {
            "platform": "android",
            "basic_info": {"app_name": "E2E App", "package_name": "com.e2e.demo", "version_name": "1.0"},
            "artifact": {"sha256": "d" * 64, "size_bytes": 1024, "file_name": "e2e.apk"},
            "ruleset": {"rules": 119, "rule_files": 7, "sha256": "e" * 64},
            "permissions": [], "packer": {"static_complete": True},
        }
        results = [{"id": "BEH-001", "name": "示例命中", "type": "api", "risk_level": "medium",
                    "evidence": "partial", "call_sites": [], "match_count": 1}]
        summary = {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
        built = get_report_packager(str(tmp_path)).build_all(scan_data, results, summary,
                                                            base_name="e2e")
        assert set(built["dirs"]) == {"regulatory", "developer", "manager"}
        for key, path in built["zips"].items():
            assert os.path.exists(path) and os.path.getsize(path) > 500


class TestAPIEndpoints:
    """API端点测试"""

    @pytest.fixture
    def client(self):
        import app_web_v17
        return app_web_v17.app.test_client()

    def test_stats_endpoint(self, client):
        resp = client.get('/api/v17/stats')
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert data['version'] == 'v' + __version__

    def test_report_endpoint_regulatory(self, client):
        # 不存在的 scan_id 不许再假装"正在生成"：要么没有这个任务，要么服务没开
        resp = client.get('/report/test123/regulatory')
        assert resp.status_code in (404, 409, 503)
        assert 'error' in json.loads(resp.data)

    def test_report_endpoint_developer(self, client):
        resp = client.get('/report/test123/developer')
        assert resp.status_code in (404, 409, 503)

    def test_report_endpoint_manager(self, client):
        resp = client.get('/report/test123/manager')
        assert resp.status_code in (404, 409, 503)

    def test_report_endpoint_invalid(self, client):
        resp = client.get('/report/test123/invalid')
        assert resp.status_code == 400


class TestErrorHandling:
    """错误处理测试"""

    @pytest.fixture
    def client(self):
        import app_web_v17
        return app_web_v17.app.test_client()

    def test_404_page(self, client):
        resp = client.get('/nonexistent_page_12345')
        assert resp.status_code == 404
