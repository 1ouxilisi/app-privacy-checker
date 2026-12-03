# -*- coding: utf-8 -*-
"""导出 CSV / Excel / 自动导出与加固纯辅助的隔离单元测试。

覆盖既有 test_export_formats.py 未直接断言的路径：
- ``_packer`` / ``_packer_limited`` 两个纯内存辅助（None、缺键、True/False 透传）
- ``to_csv`` 落盘后读回表头与行
- ``to_excel`` 三个 sheet、汇总计数、风险排序、整改清单
- ``auto_export`` 多格式产物清单
- ``_rule_total`` 读仓内规则库返回非负整数
"""
import csv
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.export_manager import (  # noqa: E402
    ExportManager, _packer, _packer_limited, _rule_total,
)

SCAN_DATA = {
    "platform": "android",
    "scan_mode": "standard",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                   "version_name": "1.0.0"},
}
RESULTS = [
    {"id": "PERM-001", "name": "申请定位权限", "type": "permission", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 1, "description": "声明了定位权限",
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认定位为必要功能并说明用途",
     "matched_items": ["android.permission.ACCESS_FINE_LOCATION"]},
    {"id": "NET-001", "name": "HTTP 明文 URL", "type": "string", "risk_level": "low",
     "risk_level_cn": "低风险", "match_count": 3, "description": "存在 HTTP 地址",
     "legal_basis": "《网络安全法》第二十一条", "suggestion": "升级为 HTTPS",
     "matched_items": ["http://example.com/api"]},
]
SUMMARY = {"total": 2, "high": 0, "medium": 1, "low": 1, "info": 0,
           "by_type": {"permission": 1, "string": 1}}


def test_packer_helper_none_empty_and_passthrough():
    """空来源统一落成空 dict；真实加固 dict 原样透传。"""
    assert _packer(None) == {}
    assert _packer({}) == {}
    assert _packer({"packer": None}) == {}
    assert _packer({"packer": {"detected": True, "name": "壳A"}}) == {
        "detected": True, "name": "壳A"}


def test_packer_limited_tristate():
    """static_complete 三态：未评估为 None，True/False 原样透传，缺键为 None。"""
    assert _packer_limited(None) is None
    assert _packer_limited({}) is None
    assert _packer_limited({"packer": {}}) is None
    assert _packer_limited({"packer": {"static_complete": True}}) is True
    assert _packer_limited({"packer": {"static_complete": False}}) is False


def test_rule_total_is_nonnegative_int():
    total = _rule_total()
    assert isinstance(total, int)
    assert total >= 0


def test_to_csv_roundtrip(tmp_path):
    p = os.path.join(str(tmp_path), "r.csv")
    ExportManager.to_csv(RESULTS, p)
    with open(p, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["编号", "检测项", "类型", "风险等级", "整改优先级", "匹配数",
                        "问题描述", "法规依据", "整改建议"]
    assert len(rows) == 3  # 表头 + 两条结果
    assert rows[1][0] == "PERM-001"
    assert rows[1][3] == "中风险"
    assert rows[1][4] == "P2"          # 纯权限声明、无自有调用点
    assert rows[2][0] == "NET-001"
    assert rows[2][3] == "低风险"


def _label_map(ws):
    return {str(ws.cell(row=i, column=1).value): ws.cell(row=i, column=2).value
            for i in range(1, ws.max_row + 1)}


def test_to_excel_sheets_summary_and_sort(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    p = os.path.join(str(tmp_path), "r.xlsx")
    ExportManager.to_excel(SCAN_DATA, RESULTS, SUMMARY, p)
    wb = openpyxl.load_workbook(p)
    assert set(wb.sheetnames) >= {"检测汇总", "详细结果", "整改清单"}

    summary = _label_map(wb["检测汇总"])
    assert summary["高风险"] == 0
    assert summary["中风险"] == 1
    assert summary["低风险"] == 1
    assert summary["合计"] == 2

    detail = wb["详细结果"]
    # medium 排在 low 之前
    assert detail.cell(row=2, column=1).value == "PERM-001"
    assert detail.cell(row=3, column=1).value == "NET-001"

    fix = wb["整改清单"]
    names = [fix.cell(row=i, column=4).value for i in range(2, fix.max_row + 1)]
    assert "申请定位权限" in names
    assert "HTTP 明文 URL" in names
    assert [fix.cell(row=i, column=2).value for i in range(2, fix.max_row + 1)][0] == "P2"


def test_auto_export_outputs_all_exist(tmp_path):
    outputs = ExportManager.auto_export(SCAN_DATA, RESULTS, SUMMARY, str(tmp_path), "demo")
    assert {"json", "csv"} <= set(outputs)
    for key, path in outputs.items():
        assert os.path.exists(path), key
        assert os.path.getsize(path) > 0
    # JSON 产物可被重新解析并带出自证字段
    data = json.load(open(outputs["json"], encoding="utf-8"))
    assert data["rule_count"] >= 0
    assert len(data["results"]) == 2
