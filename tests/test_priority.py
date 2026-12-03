# -*- coding: utf-8 -*-
"""整改优先级（scanner/priority.py）用例：三档怎么分、加固包怎么降、不新增判定。"""
import pytest

from scanner import priority


def _item(**kw):
    base = {"id": "BEH-001", "name": "检测到某行为", "type": "api",
            "risk_level": "medium", "call_sites": [], "evidence_note": ""}
    base.update(kw)
    return base


@pytest.mark.unit
def test_high_with_self_call_site_is_p0():
    rows = priority.assign([_item(id="BEH-005", risk_level="high",
                                  call_sites=["Lcom/x/A;", "Lcom/x/B;"])])
    assert rows[0]["priority"] == "P0"
    assert rows[0]["where"] == "com.x.A"
    assert "改" in rows[0]["action"]


@pytest.mark.unit
def test_high_without_call_site_is_p1_and_asks_for_confirmation():
    rows = priority.assign([_item(id="NET-003", risk_level="high",
                                  evidence_note="已定位到 x 的调用点（a.b.C），但调用方为混淆类名或第三方 SDK")])
    assert rows[0]["priority"] == "P1"
    assert "先确认" in rows[0]["action"]
    assert rows[0]["where"] == "a.b.C"


@pytest.mark.unit
def test_medium_with_call_site_is_p1_only_for_actionable_families():
    beh = priority.assign([_item(id="BEH-007", call_sites=["Lcom/x/C;"])])[0]
    comp = priority.assign([_item(id="COMP-002", call_sites=["Lcom/x/D;"])])[0]
    assert beh["priority"] == "P1"
    assert comp["priority"] == "P2"          # 组件存在性，没有"改这个调用"的说法
    assert "组件" in comp["reason"]


@pytest.mark.unit
def test_manifest_only_permission_is_p2_with_manifest_reason():
    rows = priority.assign([_item(id="PERM-003", type="permission", risk_level="medium",
                                  evidence_note="权限声明事实：仅 AndroidManifest 声明该权限，未在应用自有代码中找到 requestPermissions 运行时申请调用；")])
    assert rows[0]["priority"] == "P2"
    assert "清单" in rows[0]["action"]


@pytest.mark.unit
def test_sdk_fingerprint_is_p2():
    rows = priority.assign([_item(id="SDK-004", type="sdk")])
    assert rows[0]["priority"] == "P2"
    assert "披露" in rows[0]["action"]


@pytest.mark.unit
def test_low_risk_is_p2():
    assert priority.assign([_item(id="PRIV-001", risk_level="low")])[0]["priority"] == "P2"


@pytest.mark.unit
def test_packer_limited_downgrades_p0_to_p1():
    rows = priority.assign([_item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/A;"])],
                           packer_limited=True)
    assert rows[0]["priority"] == "P1"
    assert "加固" in rows[0]["reason"]


@pytest.mark.unit
def test_sorted_by_priority_then_risk_and_counts():
    rows = priority.assign([
        _item(id="SDK-001", type="sdk"),
        _item(id="BEH-001", risk_level="medium", call_sites=["Lcom/x/M;"]),
        _item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/H;"]),
    ])
    assert [r["priority"] for r in rows] == ["P0", "P1", "P2"]
    assert priority.counts(rows) == {"P0": 1, "P1": 1, "P2": 1}


@pytest.mark.unit
def test_priority_does_not_change_risk_level():
    """这一层只排序，不得回写风险等级——报告前几页的统计要能和这里对上。"""
    item = _item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/A;"])
    rows = priority.assign([item])
    assert item["risk_level"] == "high"
    assert rows[0]["risk"] == "high"


@pytest.mark.unit
def test_packer_limited_flag_means_limited_not_static_complete():
    """packer_limited 的语义是「结论受限」，不是 packer.static_complete 的原值。

    static_complete=True（没加固）曾被原样传进来，把全部 P0 误降成 P1；
    报告里于是出现「P0 0 条」而 Word 同一次扫描写的是「P0 2 条」。
    """
    item = [_item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/A;"])]
    assert priority.assign(item, packer_limited=False)[0]["priority"] == "P0"
    assert priority.assign(item, packer_limited=True)[0]["priority"] == "P1"


@pytest.mark.unit
def test_pdf_report_passes_limited_flag_not_raw_static_complete(tmp_path, monkeypatch):
    """PDF 链路：未加固的包必须传 packer_limited=False，否则 P0 会被静默降级。"""
    import os

    from scanner import export_manager as em

    seen = {}
    real_assign = em.priority.assign

    def spy(results, packer_limited=False):
        seen["flag"] = packer_limited
        return real_assign(results, packer_limited=packer_limited)

    monkeypatch.setattr(em.priority, "assign", spy)
    scan_data = {"platform": "android", "app_name": "示例App",
                 "package_name": "com.example.demo", "version_name": "1.0.0",
                 "packer": {"static_complete": True}}
    results = [_item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/A;"])]
    summary = {"total": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    out = os.path.join(str(tmp_path), "r.pdf")
    em.ExportManager.to_pdf(scan_data, results, summary, out)
    assert seen["flag"] is False
    assert os.path.getsize(out) > 1000


@pytest.mark.unit
def test_machine_formats_carry_priority(tmp_path):
    """JSON / CSV / Excel 也要带优先级：客户把结果丢进自己的表里照样能排序。"""
    import csv
    import json
    import os

    from openpyxl import load_workbook

    from scanner import export_manager as em

    scan_data = {"platform": "android", "app_name": "示例App",
                 "package_name": "com.example.demo", "version_name": "1.0.0",
                 "packer": {"static_complete": True}}
    results = [
        _item(id="BEH-005", risk_level="high", call_sites=["Lcom/x/A;"], suggestion="移除该调用"),
        _item(id="PERM-001", type="permission", risk_level="medium", suggestion="确认必要性"),
    ]
    summary = {"total": 2, "high": 1, "medium": 1, "low": 0, "info": 0}

    jp = os.path.join(str(tmp_path), "r.json")
    em.ExportManager.to_json(scan_data, results, summary, jp)
    d = json.load(open(jp, encoding="utf-8"))
    assert d["priority_counts"]["P0"] == 1
    by_id = {r["id"]: r for r in d["results"]}
    assert by_id["BEH-005"]["priority"] == "P0"
    assert by_id["PERM-001"]["priority"] == "P2"

    cp = os.path.join(str(tmp_path), "r.csv")
    em.ExportManager.to_csv(results, cp)
    rows = list(csv.reader(open(cp, encoding="utf-8-sig")))
    assert "整改优先级" in rows[0]
    assert rows[1][0] == "BEH-005" and rows[1][4] == "P0"   # P0 排第一行

    xp = os.path.join(str(tmp_path), "r.xlsx")
    em.ExportManager.to_excel(scan_data, results, summary, xp)
    wb = load_workbook(xp)
    assert "整改优先级" in [c.value for c in wb["整改清单"][1]]
    assert wb["整改清单"].cell(row=2, column=2).value == "P0"


