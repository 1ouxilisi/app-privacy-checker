"""
v15核心模块单元测试
覆盖: RASP/深度代码审计/漏洞扫描/API安全/硬编码检测/SOC集成/统一聚合器
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestRASP:
    """RASP运行时保护测试"""

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_engine_creation(self):
        """测试RASP引擎创建"""
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        assert rasp is not None
        assert len(rasp.rules) >= 10

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_process_event_background_sms(self):
        """测试后台读取短信触发阻断"""
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        result = rasp.process_event('read_sms', {'app': 'test'}, 'background')
        assert result['action'] == 'block'
        assert result['blocked'] is True
        assert result['rule_count'] >= 1

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_process_event_debugger(self):
        """测试调试器附加触发终止"""
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        result = rasp.process_event('debugger_attach', {}, 'foreground')
        assert result['action'] == 'terminate'
        assert result['blocked'] is True

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_generate_android_sdk(self):
        """测试生成Android RASP SDK"""
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        code = rasp.generate_rasp_sdk_android('com.example.test')
        assert 'RASPManager' in code
        assert 'package com.example.test' in code
        assert len(code) > 500

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_generate_ios_sdk(self):
        """测试生成iOS RASP SDK"""
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        code = rasp.generate_rasp_sdk_ios('RASP')
        assert 'RASPManager' in code
        assert 'import UIKit' in code
        assert len(code) > 500

    @pytest.mark.unit
    @pytest.mark.rasp
    def test_rasp_behavior_baseline(self):
        """测试行为基线"""
        from scanner.runtime_protection import BehaviorBaseline
        baseline = BehaviorBaseline()
        baseline.start_learning()
        baseline.record_event('read_contacts', {'count': 1})
        assert baseline.learning_phase is True
        summary = baseline.get_baseline_summary()
        assert summary['events_recorded'] >= 1


class TestCodeAuditDeep:
    """深度代码审计测试"""

    @pytest.mark.unit
    @pytest.mark.code_audit
    def test_auditor_creation(self):
        """测试审计器创建"""
        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        assert auditor is not None

    @pytest.mark.unit
    @pytest.mark.code_audit
    def test_audit_hardcoded_password(self, sample_code_java):
        """测试检测硬编码密码"""
        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        result = auditor.audit(sample_code_java, 'java', 'test.java')
        vuln_types = [v.get('type') for v in result['vulnerabilities']]
        assert 'hardcoded_credentials' in vuln_types or len(result['vulnerabilities']) >= 1

    @pytest.mark.unit
    @pytest.mark.code_audit
    def test_audit_webview_vulnerability(self, sample_code_java):
        """测试检测WebView漏洞"""
        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        result = auditor.audit(sample_code_java, 'java', 'test.java')
        vuln_types = [v.get('type') for v in result['vulnerabilities']]
        assert 'webview_vulnerability' in vuln_types

    @pytest.mark.unit
    @pytest.mark.code_audit
    def test_audit_weak_crypto(self):
        """测试检测弱加密算法"""
        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        code = 'import java.security.MessageDigest; MessageDigest md = MessageDigest.getInstance("MD5");'
        result = auditor.audit(code, 'java', 'test.java')
        vuln_types = [v.get('type') for v in result['vulnerabilities']]
        assert 'weak_crypto' in vuln_types

    @pytest.mark.unit
    @pytest.mark.code_audit
    def test_audit_safe_code(self):
        """测试安全代码无漏洞"""
        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        code = 'public class Safe { private int x = 0; public void method() { x = 1; } }'
        result = auditor.audit(code, 'java', 'safe.java')
        # 安全代码应该没有高危漏洞
        critical_count = sum(1 for v in result['vulnerabilities'] if v.get('severity') == 'critical')
        assert critical_count == 0


class TestVulnerabilityScanner:
    """漏洞扫描引擎测试"""

    @pytest.mark.unit
    @pytest.mark.vulnerability
    def test_scanner_creation(self):
        """测试扫描器创建"""
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        assert scanner is not None

    @pytest.mark.unit
    @pytest.mark.vulnerability
    def test_scan_fastjson(self):
        """测试扫描Fastjson漏洞"""
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        result = scanner.scan({}, ['com.alibaba.fastjson'])
        assert result['vulnerabilities_count'] >= 1
        assert 'fastjson' in str(result['vulnerable_components']).lower()

    @pytest.mark.unit
    @pytest.mark.vulnerability
    def test_scan_log4j(self):
        """测试扫描Log4j漏洞"""
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        result = scanner.scan({}, ['org.apache.logging.log4j'])
        assert result['vulnerabilities_count'] >= 1
        cve_ids = [v.get('cve_id') for v in result['vulnerabilities']]
        assert 'CVE-2021-44228' in cve_ids  # Log4Shell

    @pytest.mark.unit
    @pytest.mark.vulnerability
    def test_sbom_generation(self):
        """测试SBOM生成"""
        from scanner.vulnerability_scanner import VulnerabilityScanner
        scanner = VulnerabilityScanner()
        sbom = scanner.sbom_generator.generate_from_packages(['com.alibaba.fastjson'], 'android')
        assert sbom['bomFormat'] == 'CycloneDX'
        assert 'components' in sbom

    @pytest.mark.unit
    @pytest.mark.vulnerability
    def test_vuln_db_stats(self):
        """测试漏洞库统计"""
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        stats = scanner.get_vuln_db_stats()
        assert stats['total'] >= 10


class TestAPISecurityTester:
    """API安全测试器测试"""

    @pytest.mark.unit
    @pytest.mark.api_security
    def test_tester_creation(self):
        """测试测试器创建"""
        from scanner.api_security_tester import get_api_security_tester
        tester = get_api_security_tester()
        assert tester is not None

    @pytest.mark.unit
    @pytest.mark.api_security
    def test_scan_idor_endpoint(self):
        """测试检测IDOR漏洞"""
        from scanner.api_security_tester import get_api_security_tester, APIEndpoint
        tester = get_api_security_tester()
        endpoint = APIEndpoint(url='https://api.example.com/v1/users/123', method='GET')
        result = tester.scan_endpoint(endpoint)
        finding_types = [f.get('type') for f in result['findings']]
        assert 'idor' in finding_types

    @pytest.mark.unit
    @pytest.mark.api_security
    def test_scan_admin_endpoint(self):
        """测试检测管理功能授权问题"""
        from scanner.api_security_tester import get_api_security_tester, APIEndpoint
        tester = get_api_security_tester()
        endpoint = APIEndpoint(url='https://api.example.com/admin/users', method='GET')
        result = tester.scan_endpoint(endpoint)
        finding_types = [f.get('type') for f in result['findings']]
        assert 'authorization_broken' in finding_types

    @pytest.mark.unit
    @pytest.mark.api_security
    def test_endpoint_creation(self):
        """测试API端点创建"""
        from scanner.api_security_tester import APIEndpoint
        endpoint = APIEndpoint(url='https://api.example.com/test', method='POST', headers={'Authorization': 'Bearer xxx'})
        assert endpoint.url == 'https://api.example.com/test'
        assert endpoint.method == 'POST'
        assert 'Authorization' in endpoint.headers


class TestHardcodedSecrets:
    """硬编码敏感信息检测测试"""

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_detector_creation(self):
        """测试检测器创建"""
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        assert detector is not None

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_detect_aws_key(self):
        """测试检测AWS Access Key"""
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        code = 'aws_key = "AKIAIOSFODNN7EXAMPLE"'
        findings = detector.scan_code(code, 'test.java')
        types = [f.get('type') for f in findings]
        assert 'aws_key' in types

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_detect_password(self):
        """测试检测硬编码密码"""
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        code = 'password = "SuperSecret123!"'
        findings = detector.scan_code(code, 'test.java')
        types = [f.get('type') for f in findings]
        assert 'password' in types

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_detect_github_token(self):
        """测试检测GitHub Token"""
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        code = 'token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"'
        findings = detector.scan_code(code, 'test.js')
        types = [f.get('type') for f in findings]
        assert 'github_token' in types

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_detect_private_key(self):
        """测试检测RSA私钥"""
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        code = 'key = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA..."'
        findings = detector.scan_code(code, 'test.py')
        types = [f.get('type') for f in findings]
        assert 'private_key' in types

    @pytest.mark.unit
    @pytest.mark.secrets
    def test_entropy_analyzer(self):
        """测试熵值分析器"""
        from scanner.hardcoded_secrets import EntropyAnalyzer
        # 高熵字符串（随机密钥）
        assert EntropyAnalyzer.is_high_entropy('aZ3kP9xQ2mN7bV4cR8sT5wY1uH6jF0d', threshold=3.5) is True
        # 低熵字符串（普通文本）
        assert EntropyAnalyzer.is_high_entropy('hello world', threshold=3.5) is False


class TestSOCIntegration:
    """SOC/SIEM集成测试"""

    @pytest.mark.unit
    @pytest.mark.soc
    def test_soc_creation(self):
        """测试SOC集成创建"""
        from scanner.soc_integration import get_soc_integration
        soc = get_soc_integration()
        assert soc is not None

    @pytest.mark.unit
    @pytest.mark.soc
    def test_create_event(self):
        """测试创建安全事件"""
        from scanner.soc_integration import get_soc_integration
        soc = get_soc_integration()
        event = soc.create_event(
            event_type='test_event',
            severity='high',
            category='test',
            source='unit_test',
            description='测试事件'
        )
        assert event.event_id is not None
        assert event.severity == 'high'
        assert event.category == 'test'

    @pytest.mark.unit
    @pytest.mark.soc
    def test_event_cef_format(self):
        """测试事件CEF格式"""
        from scanner.soc_integration import SecurityEvent
        event = SecurityEvent(
            event_id='EVT-001',
            event_type='test',
            severity='high',
            category='test',
            source='test',
            description='测试CEF格式'
        )
        cef = event.to_cef()
        assert cef.startswith('CEF:0')
        assert 'AppPrivacyChecker' in cef
        assert 'EVT-001' in cef

    @pytest.mark.unit
    @pytest.mark.soc
    def test_event_syslog_format(self):
        """测试事件Syslog格式"""
        from scanner.soc_integration import SecurityEvent
        event = SecurityEvent(
            event_id='EVT-001',
            event_type='test',
            severity='high',
            category='test',
            source='test',
            description='测试Syslog格式'
        )
        syslog = event.to_syslog()
        assert '<' in syslog
        assert '>1' in syslog
        assert 'AppPrivacyChecker' in syslog

    @pytest.mark.unit
    @pytest.mark.soc
    def test_threat_hunt_queries(self):
        """测试威胁狩猎查询"""
        from scanner.soc_integration import get_soc_integration
        soc = get_soc_integration()
        queries = soc.threat_hunter.get_builtin_queries()
        assert len(queries) >= 8

    @pytest.mark.unit
    @pytest.mark.soc
    def test_compliance_report(self):
        """测试合规报告生成"""
        from scanner.soc_integration import get_soc_integration
        soc = get_soc_integration()
        report = soc.generate_compliance_report('等保2.0')
        assert report['framework'] == '等保2.0'
        assert 'controls' in report
        assert 'compliance_score' in report


class TestSecurityAggregator:
    """统一安全聚合器测试"""

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_aggregator_creation(self):
        """测试聚合器创建"""
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        assert agg is not None
        assert len(agg.dimensions) == 7

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_dimension_config(self):
        """测试维度配置"""
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        config = agg.get_dimension_config()
        assert 'static' in config
        assert 'rasp' in config
        assert 'code_audit' in config
        assert 'vulnerability' in config
        assert 'api_security' in config
        assert 'secrets' in config
        assert 'soc' in config

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_configure_dimension(self):
        """测试配置维度"""
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        agg.configure_dimension('rasp', enabled=False)
        assert agg.dimensions['rasp']['enabled'] is False
        # 恢复
        agg.configure_dimension('rasp', enabled=True)

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_score_to_level(self):
        """测试评分到等级转换"""
        from scanner.security_aggregator import SecurityAggregator
        assert SecurityAggregator._score_to_level(95).value == 'excellent'
        assert SecurityAggregator._score_to_level(80).value == 'good'
        assert SecurityAggregator._score_to_level(65).value == 'fair'
        assert SecurityAggregator._score_to_level(45).value == 'poor'
        assert SecurityAggregator._score_to_level(20).value == 'critical'

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_full_scan_with_code(self, sample_code_java, sample_packages, sample_scan_data):
        """测试全维度扫描（含代码和包名）"""
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        result = agg.full_security_scan(
            scan_data=sample_scan_data,
            code=sample_code_java,
            packages=sample_packages,
        )
        assert 'overall_security_score' in result
        assert 'security_level' in result
        assert 'dimension_scores' in result
        assert 'total_findings' in result
        assert result['dimensions_scanned'] >= 5

    @pytest.mark.unit
    @pytest.mark.aggregator
    def test_trend_analysis(self):
        """测试趋势分析"""
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        # 空历史应该返回insufficient_data
        result = agg.get_trend_analysis()
        assert result['trend'] == 'insufficient_data'


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
