# -*- coding: utf-8 -*-
"""场景化报告包：三包必须是真的文件，且只写扫描里真有的东西。

这一组用例专门盯住旧版的两种毛病：
1. 只写 package.json，把 5 个 PDF 的名字列进去，文件一个都不生成；
2. 自造"合规评分 100-10h-5m-2l"、"等保 8 类全部待整改"、"投入预算建议"这类没有依据的数字。
"""
import json
import os
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.report_packager import ReportPackager  # noqa: E402

SCAN_DATA = {
    "platform": "android",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo", "version_name": "1.2.3"},
    "artifact": {"sha256": "b" * 64, "size_bytes": 2048, "file_name": "demo.apk"},
    "ruleset": {"rules": 119, "rule_files": 7, "files": 9, "sha256": "c" * 64, "short": "c" * 12},
    "permissions": ["android.permission.READ_CONTACTS"],
    "packer": {"static_complete": True, "detected": False},
}

RESULTS = [
    {
        "id": "PERM-001", "name": "申请读取联系人", "type": "permission",
        "risk_level": "high", "description": "申请了读取联系人权限",
        "suggestion": "如非核心功能需要，应移除", "legal_basis": "《个人信息保护法》第十三条",
        "evidence": "full", "evidence_note": "自有代码调用",
        "call_sites": ["Lcom/example/demo/MainActivity;->onCreate"], "match_count": 1,
    },
    {
        "id": "SDK-007", "name": "检测到某统计 SDK", "type": "sdk",
        "risk_level": "medium", "description": "包内存在某统计 SDK 特征",
        "evidence": "partial", "evidence_note": "SDK 指纹命中", "call_sites": [], "match_count": 3,
    },
]
SUMMARY = {"total": 2, "high": 1, "medium": 1, "low": 0, "info": 0}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("packages")
    packager = ReportPackager(str(out))
    return packager.build_all(SCAN_DATA, RESULTS, SUMMARY, base_name="demo")


def _names(d):
    return sorted(os.listdir(d))


def test_regulatory_package_has_real_files(built):
    d = built["dirs"]["regulatory"]
    assert _names(d) == sorted(["01_检测报告.pdf", "02_原始数据.json", "03_逐条结果.csv", "README.txt"])
    assert os.path.getsize(os.path.join(d, "01_检测报告.pdf")) > 2000
    data = json.load(open(os.path.join(d, "02_原始数据.json"), encoding="utf-8"))
    assert len(data["results"]) == len(RESULTS)
    assert data["ruleset"]["sha256"] == "c" * 64
    assert data["artifact"]["sha256"] == "b" * 64
    csv_text = open(os.path.join(d, "03_逐条结果.csv"), encoding="utf-8-sig").read()
    assert "PERM-001" in csv_text and "SDK-007" in csv_text


def test_regulatory_readme_states_limits(built):
    """监管版必须自己写清"不能证明什么"，还要注明不含合规评分/等保结论。"""
    text = open(os.path.join(built["dirs"]["regulatory"], "README.txt"), encoding="utf-8").read()
    assert "不能证明什么" in text
    assert "不含合规评分" in text
    assert "b" * 64 in text and "c" * 64 in text


def test_developer_findings_carry_priority_and_callsites(built):
    d = built["dirs"]["developer"]
    assert _names(d) == sorted(["findings.json", "fix_list.md", "sbom.json", "README.txt"])
    payload = json.load(open(os.path.join(d, "findings.json"), encoding="utf-8"))
    assert payload["priority_counts"]["P0"] == 1
    first = payload["findings"][0]
    assert first["rule_id"] == "PERM-001" and first["priority"] == "P0"
    assert first["call_sites"] == ["Lcom/example/demo/MainActivity;->onCreate"]
    assert first["priority_reason"]


def test_developer_fix_list_grouped_by_priority(built):
    text = open(os.path.join(built["dirs"]["developer"], "fix_list.md"), encoding="utf-8").read()
    assert "## P0" in text and "PERM-001" in text
    assert text.index("## P0") < text.index("## P2")


def test_developer_sbom_only_claims_fingerprint(built):
    sbom = json.load(open(os.path.join(built["dirs"]["developer"], "sbom.json"), encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert [c["name"] for c in sbom["components"]] == ["检测到某统计 SDK"]
    assert "不证明应用调用了它的敏感接口" in sbom["note"]


def test_manager_package_has_view_sheet_and_one_pager(built):
    d = built["dirs"]["manager"]
    assert _names(d) == sorted(["dashboard.html", "risk_summary.xlsx", "一页纸.pdf", "README.txt"])
    html = open(os.path.join(d, "dashboard.html"), encoding="utf-8").read()
    assert "com.example.demo" in html
    assert os.path.getsize(os.path.join(d, "一页纸.pdf")) > 1500
    assert os.path.getsize(os.path.join(d, "risk_summary.xlsx")) > 4000


def test_zips_exist_and_contain_readme(built):
    for key, label in (("regulatory", "监管版"), ("developer", "开发版"), ("manager", "管理版")):
        zp = built["zips"][key]
        assert zp.endswith(label + ".zip") and os.path.getsize(zp) > 1000
        with zipfile.ZipFile(zp) as zf:
            names = zf.namelist()
        assert any(n.endswith("README.txt") for n in names)


def test_no_fabricated_scores_anywhere(built):
    """旧版的 合规评分 / 等保映射 / 投入建议 全部不该再出现（免责声明里提到不算）。"""
    banned = ("合规评分为", "风险得分", "等保符合性：", "预算：", "投资建议：", "建议投入")
    for key in ("regulatory", "developer", "manager"):
        d = built["dirs"][key]
        for name in os.listdir(d):
            if not name.endswith((".txt", ".md")):
                continue
            text = open(os.path.join(d, name), encoding="utf-8").read()
            for word in banned:
                assert word not in text, "%s/%s 里还有 %s" % (key, name, word)


def test_hardened_package_downgrades_p0(tmp_path):
    """加固包：P0 一律降 P1，和报告口径一致。"""
    hardened = dict(SCAN_DATA, packer={"static_complete": False, "packer": "某壳", "detected": True})
    packager = ReportPackager(str(tmp_path))
    built = packager.build_all(hardened, RESULTS, SUMMARY, base_name="hard")
    payload = json.load(open(os.path.join(built["dirs"]["developer"], "findings.json"), encoding="utf-8"))
    assert payload["priority_counts"]["P0"] == 0
    top = [f for f in payload["findings"] if f["rule_id"] == "PERM-001"][0]
    assert top["priority"] == "P1"
    assert "加固" in top["priority_reason"]
