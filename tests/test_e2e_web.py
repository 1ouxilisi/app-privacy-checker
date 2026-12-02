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
    """报告生成测试"""

    def test_regulatory_package(self):
        from scanner.report_packager import get_report_packager
        packager = get_report_packager()
        result = packager.generate_regulatory_package({"scan_id": "test_e2e_v171", "issues": []})
        assert result['package_type'] == 'regulatory'
        assert 'compliance_summary' in result['contents']

    def test_developer_package(self):
        from scanner.report_packager import get_report_packager
        packager = get_report_packager()
        result = packager.generate_developer_package({"scan_id": "test_e2e_v171", "issues": []})
        assert result['package_type'] == 'developer'
        assert 'vulnerabilities' in result['contents']

    def test_manager_package(self):
        from scanner.report_packager import get_report_packager
        packager = get_report_packager()
        result = packager.generate_manager_package({"scan_id": "test_e2e_v171", "issues": []})
        assert result['package_type'] == 'manager'
        assert 'risk_overview' in result['contents']

    def test_all_packages(self):
        from scanner.report_packager import get_report_packager
        packager = get_report_packager()
        result = packager.generate_all_packages({"scan_id": "test_e2e_v171_all", "issues": []})
        assert 'regulatory' in result
        assert 'developer' in result
        assert 'manager' in result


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
        resp = client.get('/report/test123/regulatory')
        assert resp.status_code == 200

    def test_report_endpoint_developer(self, client):
        resp = client.get('/report/test123/developer')
        assert resp.status_code == 200

    def test_report_endpoint_manager(self, client):
        resp = client.get('/report/test123/manager')
        assert resp.status_code == 200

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
