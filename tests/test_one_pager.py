# -*- coding: utf-8 -*-
"""管理版「一页纸」必须和同一包的 JSON/README 说同一件事。

v19.26 修了 Markdown 的整改顺序与 CSV 的加固降级，但一页纸的「检测时间」仍是
`datetime.now()`（导出那一刻）——同一个 zip 里，README.txt 的数字与一页纸的
时间指向两个时刻，客户并排看就露。这里用一个明显的历史时间戳（2020）钉住：
代码若回退到 now()，断言立刻失败。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import report_sections  # noqa: E402
from scanner.report_packager import ReportPackager  # noqa: E402

RESULTS = [
    {"id": "API-001", "name": "读取联系人", "type": "api", "risk_level": "high",
     "description": "调用了联系人接口", "suggestion": "改为运行时申请并按需读取",
     "evidence": "full", "evidence_note": "自有代码调用",
     "call_sites": ["Lcom/demo/MainActivity;->onClick"], "match_count": 1},
    {"id": "SDK-002", "name": "某 SDK 集成", "type": "sdk", "risk_level": "high",
     "description": "包内存在该 SDK", "suggestion": "按披露要求处理",
     "evidence": "sdk", "evidence_note": "SDK 指纹", "call_sites": [], "match_count": 1},
    {"id": "CFG-003", "name": "导出组件", "type": "config", "risk_level": "medium",
     "description": "组件可导出", "suggestion": "确认是否需要导出",
     "evidence": "manifest", "evidence_note": "仅 AndroidManifest 声明",
     "call_sites": [], "match_count": 1},
]
SUMMARY = {"total": 3, "high": 2, "medium": 1, "low": 0, "info": 0}
STAMP = "2020-01-02 03:04:05"


def _data(packer_limited):
    return {
        "platform": "android",
        "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                       "version_name": "1.0.0"},
        "artifact": {"sha256": "a" * 64, "size_bytes": 1024, "file_name": "demo.apk"},
        "scanned_at": STAMP,
        "permissions": [],
        "packer": {"static_complete": not packer_limited, "detected": packer_limited},
        "ruleset": {"rules": 119, "rule_files": 7, "files": 9, "sha256": "f" * 64,
                    "short": "f" * 12, "source": "rules/", "locked": True},
    }


def _pdf_text(path):
    import pymupdf
    return "".join(pg.get_text() for pg in pymupdf.open(path))


@pytest.mark.unit
@pytest.mark.parametrize("limited", [False, True])
def test_one_pager_same_numbers_as_package(tmp_path, limited):
    data = _data(limited)
    stat = report_sections.priority_stat(RESULTS, data)
    built = ReportPackager(str(tmp_path)).build_all(data, RESULTS, SUMMARY,
                                                    base_name="op")
    mgr = built["dirs"]["manager"]
    text = _pdf_text(os.path.join(mgr, "一页纸.pdf"))

    # 检测时间 = 扫描完成时刻（2020 那条），不是导出时刻
    assert ("检测时间 %s" % STAMP[:16]) in text, "一页纸的检测时间不是 scanned_at"
    assert "2026-" not in text.replace("2026-12-06", ""), "一页纸出现了导出当天的日期"

    # P0/P1/P2 与同一包的 JSON/README 一致
    p0 = stat.get("P0", 0)
    assert ("P0（改掉这一处就消除，共 %d 条）" % p0) in text
    readme = io.open(os.path.join(mgr, "README.txt"), encoding="utf-8").read()
    assert ("P0 %d 条 / P1 %d 条 / P2 %d 条" % (
        p0, stat.get("P1", 0), stat.get("P2", 0))) in readme

    # 开发商包的 findings.json 也是同一套数
    dev = built["dirs"]["developer"]
    findings = json.load(io.open(os.path.join(dev, "findings.json"), encoding="utf-8"))
    assert findings["priority_counts"]["P0"] == p0
    if limited:
        assert p0 == 0
