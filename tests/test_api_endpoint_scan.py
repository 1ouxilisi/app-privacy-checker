# -*- coding: utf-8 -*-
"""
APISecurityTester 端点判定 / 发现 / 聚合 纯内存隔离单元测试。

覆盖不读文件、不联网、不访问数据库的部分：
- APIEndpoint 字典化与 URL 解析；
- 认证 / 授权越权 / 注入 / 敏感数据 / 安全头 / CORS / 限流 七类判定；
- 从代码字符串发现端点、OpenAPI 规范解析、单端点与报告聚合；
- 全局单例身份。
"""
import pytest

from scanner.api_security_tester import (
    APIEndpoint, APISecurityTester, get_api_security_tester,
)


def _endpoint(url, **kwargs):
    return APIEndpoint(url, **kwargs)


# ---------------------------------------------------------------------------
# APIEndpoint
# ---------------------------------------------------------------------------

def test_endpoint_to_dict_parses_host_path_and_upper_method():
    ep = _endpoint("https://api.example.com/v1/users", method="get")
    d = ep.to_dict()
    assert d["host"] == "api.example.com"
    assert d["path"] == "/v1/users"
    assert d["method"] == "GET"
    assert d["url"] == "https://api.example.com/v1/users"


# ---------------------------------------------------------------------------
# 单端点判定
# ---------------------------------------------------------------------------

def test_auth_missing_without_auth_or_auth_header():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/login")
    res = tester.test_authentication(ep)
    assert any(f["type"] == "authentication_missing" and f["severity"] == "high"
               for f in res["findings"])


def test_auth_present_header_skips_missing():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/me",
                   headers={"Authorization": "Bearer xyz"})
    res = tester.test_authentication(ep)
    assert not any(f["type"] == "authentication_missing" for f in res["findings"])


def test_basic_auth_flagged_weak():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/me",
                   headers={"authorization": "Basic abc123"})
    res = tester.test_authentication(ep)
    assert any(f["type"] == "authentication_weak" and f["severity"] == "medium"
               for f in res["findings"])


def test_idor_detected_from_numeric_id_in_url():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/users/123")
    res = tester.test_authorization(ep)
    assert any(f["type"] == "idor" and f["severity"] == "high"
               for f in res["findings"])


def test_admin_path_flagged_broken_authorization():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/admin/delete")
    res = tester.test_authorization(ep)
    assert any(f["type"] == "authorization_broken" and f["severity"] == "critical"
               for f in res["findings"])


def test_sqli_detected_from_param_sql_keyword():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/search",
                   body={"q": "' OR 1=1 --"})
    res = tester.test_injection(ep)
    assert any(f["type"] == "sql_injection" and f["severity"] == "critical"
               for f in res["findings"])


def test_xss_detected_from_param_script_tag():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/comment",
                   params={"text": "<script>alert(1)</script>"})
    res = tester.test_injection(ep)
    assert any(f["type"] == "xss" and f["severity"] == "high"
               for f in res["findings"])


def test_sensitive_email_in_url_flagged():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/notify?email=admin@example.com")
    res = tester.test_sensitive_data(ep)
    assert any(f["type"] == "sensitive_data_exposure" for f in res["findings"])


def test_missing_hsts_on_https_endpoint():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/me")
    res = tester.test_security_headers(ep)
    assert any(f["type"] == "security_header_missing" and f["severity"] == "low"
               for f in res["findings"])


def test_hsts_present_skips_header_finding():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/me",
                   headers={"Strict-Transport-Security": "max-age=31536000"})
    res = tester.test_security_headers(ep)
    assert res["findings"] == []


def test_cors_wildcard_origin_flagged():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/data", headers={"origin": "*"})
    res = tester.test_cors(ep)
    assert any(f["type"] == "cors_misconfiguration" and f["severity"] == "high"
               for f in res["findings"])


def test_rate_limit_missing_without_limit_header():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/data")
    res = tester.test_rate_limit(ep)
    assert any(f["type"] == "rate_limit_missing" and f["severity"] == "medium"
               for f in res["findings"])


def test_rate_limit_present_skips_finding():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/data",
                   headers={"X-RateLimit-Limit": "100"})
    res = tester.test_rate_limit(ep)
    assert res["findings"] == []


# ---------------------------------------------------------------------------
# 端点发现 / OpenAPI / 聚合
# ---------------------------------------------------------------------------

def test_discover_endpoints_extracts_urls_paths_and_calls():
    code = '''
        const a = fetch("/api/orders");
        axios.get("/api/users");
        app.post("/v1/login", handler);
        const direct = "https://cdn.example.com/assets";
    '''
    tester = APISecurityTester()
    endpoints = tester.discover_endpoints_from_code(code, base_url="https://base.example.com")
    urls = {e.url for e in endpoints}
    assert "https://cdn.example.com/assets" in urls
    assert "https://base.example.com/api/orders" in urls
    assert "https://base.example.com/api/users" in urls
    assert "https://base.example.com/v1/login" in urls


def test_discover_endpoints_deduplicates():
    code = 'fetch("/api/x"); axios.get("/api/x");'
    tester = APISecurityTester()
    endpoints = tester.discover_endpoints_from_code(code)
    assert len(endpoints) == 1


def test_scan_endpoint_runs_all_checks_and_records():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/users/123")
    result = tester.scan_endpoint(ep)
    assert result["tests_run"] == [
        "authentication", "authorization", "injection", "sensitive_data",
        "security_headers", "cors", "rate_limit",
    ]
    assert result["endpoint"]["host"] == "api.example.com"
    assert "security_score" in result
    assert "risk_level" in result
    # 发现落盘到实例并按 URL 登记
    assert len(tester.findings) == len(result["findings"])
    assert tester.test_results[ep.url] is result


def test_add_endpoint_registers_in_memory():
    tester = APISecurityTester()
    ep = _endpoint("https://api.example.com/v1/items")
    tester.add_endpoint(ep)
    assert len(tester.endpoints) == 1
    assert tester.endpoints[0] is ep


def test_scan_from_openapi_counts_endpoints_and_fields():
    spec = {
        "servers": [{"url": "https://api.example.com"}],
        "paths": {
            "/users": {"get": {"summary": "list"}, "post": {"summary": "create"}},
            "/orders/{id}": {"delete": {"summary": "remove"}},
        },
    }
    tester = APISecurityTester()
    report = tester.scan_from_openapi(spec)
    assert report["scan_type"] == "openapi_security_scan"
    assert report["endpoints_count"] == 3
    assert len(report["endpoints"]) == 3
    assert "by_severity" in report and "by_type" in report
    assert "overall_score" in report and "overall_risk_level" in report
    assert "recommendations" in report


def test_generate_report_empty_structure():
    tester = APISecurityTester()
    report = tester.generate_report()
    assert report["report_type"] == "api_security_test"
    assert report["endpoints_tested"] == 0
    assert report["total_findings"] == 0
    assert report["overall_score"] == 100
    assert report["overall_risk_level"] == "safe"
    assert report["recommendations"]  # 空集兜底建议


def test_global_api_tester_is_singleton():
    a = get_api_security_tester()
    b = get_api_security_tester()
    assert a is b
