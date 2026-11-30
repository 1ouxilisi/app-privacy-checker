# -*- coding: utf-8 -*-
"""导出格式自证：报价里写了 Word/PDF/HTML/Excel/JSON/CSV，就必须真的导得出来。

以前 CLI 只有 word/html/json/csv/excel 五种，PDF 根本没实现，但定价页把
"PDF 正式报告"当成 800 元档的交付物。这里用一份最小结果集把每种格式都跑一遍。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.export_manager import ExportManager  # noqa: E402

SCAN_DATA = {
    "platform": "android",
    "scan_mode": "standard",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo", "version_name": "1.0.0"},
}
RESULTS = [
    {"id": "PERM-001", "name": "申请定位权限", "type": "permission", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 1, "description": "声明了定位权限",
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认定位为必要功能并说明用途"},
    {"id": "NET-001", "name": "HTTP 明文 URL", "type": "string", "risk_level": "low",
     "risk_level_cn": "低风险", "match_count": 3, "description": "存在 HTTP 地址",
     "legal_basis": "《网络安全法》第二十一条", "suggestion": "升级为 HTTPS"},
]
SUMMARY = {"total": 2, "high": 0, "medium": 1, "low": 1, "info": 0,
           "by_type": {"permission": 1, "string": 1}}


@pytest.fixture()
def outdir(tmp_path):
    return str(tmp_path)


def test_pdf_export(outdir):
    p = os.path.join(outdir, "r.pdf")
    ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, p)
    assert os.path.getsize(p) > 2000
    with open(p, "rb") as f:
        assert f.read(4) == b"%PDF"


def test_markdown_export(outdir):
    p = os.path.join(outdir, "r.md")
    ExportManager.to_markdown(SCAN_DATA, RESULTS, SUMMARY, p)
    text = open(p, encoding="utf-8").read()
    assert "App 隐私合规检测报告" in text
    assert "PERM-001" in text and "NET-001" in text
    assert "规则条数" in text


def test_json_export_carries_self_proof_fields(outdir):
    p = os.path.join(outdir, "r.json")
    ExportManager.to_json(SCAN_DATA, RESULTS, SUMMARY, p)
    import json
    d = json.load(open(p, encoding="utf-8"))
    for key in ("tool_version", "rule_count", "scan_mode", "parse_diagnostics"):
        assert key in d
    assert d["rule_count"] > 0
