# -*- coding: utf-8 -*-
"""v19.21：报告里的组件/CVE 段不能因为 security 放在顶层就整段变空。"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app_web_v17 as web
from scanner.report_packager import ReportPackager

SECURITY = {
    "components": [
        {"name": "Bouncy Castle", "package_prefix": "org.bouncycastle",
         "class_hits": 5031, "evidence": ["Lorg/bouncycastle/"]},
    ],
    "vulnerabilities": {"findings": [
        {"cve_id": "CVE-2020-28052", "component": "org.bouncycastle", "severity": "high",
         "affected_versions": "<1.68", "fixed_version": "1.68", "verdict": "need_version_check"},
    ]},
    "hardcoded_secrets": {"findings": []},
}
SCAN_DATA = {"basic_info": {"app_name": "F-Droid", "package_name": "org.fdroid.fdroid"}, "packer": {}}


def test_merges_top_level_security():
    result = {"scan_data": dict(SCAN_DATA), "security": SECURITY, "results": [], "summary": {}}
    merged = web._scan_data_with_security(result)
    assert merged["security"]["components"][0]["name"] == "Bouncy Castle"


def test_does_not_override_existing_security():
    sd = dict(SCAN_DATA)
    sd["security"] = {"components": [], "note": "cli-path"}
    merged = web._scan_data_with_security({"scan_data": sd, "security": SECURITY})
    assert merged["security"]["note"] == "cli-path"


def test_missing_security_is_harmless():
    merged = web._scan_data_with_security({"scan_data": dict(SCAN_DATA)})
    assert "security" not in merged


def test_packager_emits_components_and_cves(tmp_path):
    data = dict(SCAN_DATA)
    data["security"] = SECURITY
    built = ReportPackager(str(tmp_path)).build_all(data, [], {"total": 0}, base_name="w")
    dev = os.path.join(built["dirs"]["developer"])
    sbom = json.load(open(os.path.join(dev, "sbom.json"), encoding="utf-8"))
    assert len(sbom["components"]) == 1
    assert sbom["components"][0]["name"] == "Bouncy Castle"
    assert sbom["known_cves"][0]["cve"] == "CVE-2020-28052"
