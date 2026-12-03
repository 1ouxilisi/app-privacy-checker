#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十二批：HTML 交互报告渲染 + 安全加固纯方法单元测试。

- HTMLReportGenerator：纯内存构造报告内容，仅在结尾把 HTML 写入 tmp_path 临时文件，
  断言基本信息、三档总体结论、加固受限降级提示与百分比口径。
- security_hardening：超时/重试控制器、文件名清洗、哈希完整性校验、临时文件清理，
  均为内存线程或临时目录操作，不触碰工程根真实上传/结果目录与规则冻结锁。
"""
import os
import time

from scanner.html_report import HTMLReportGenerator
from scanner.security_hardening import (
    TimeoutController,
    InputValidator,
    DataEncryptor,
    FileCleaner,
)


# ---------- HTML 报告 ----------

def _scan_data(packer=None):
    return {
        "basic_info": {"app_name": "DemoApp", "package_name": "com.demo.app",
                       "version_name": "1.2.3"},
        "platform": "android",
        "permissions": ["android.permission.CAMERA", "android.permission.LOCATION"],
        "packer": packer,
    }


def _results():
    return [{
        "id": "P-1", "name": "采集位置信息", "risk_level": "high",
        "risk_level_cn": "高", "description": "读取位置", "legal_basis": "个人信息保护法",
        "suggestion": "最小化采集", "matched_items": ["android.location"],
    }]


def test_html_report_renders_basic_info(tmp_path):
    gen = HTMLReportGenerator()
    out = tmp_path / "report.html"
    gen.generate(_scan_data(), _results(),
                 {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "DemoApp" in html
    assert "com.demo.app" in html
    assert "1.2.3" in html
    assert "CAMERA" in html and "LOCATION" in html
    assert "verdict-high" in html
    assert "立即整改" in html


def test_html_report_verdict_medium_and_good(tmp_path):
    gen = HTMLReportGenerator()

    medium_out = tmp_path / "medium.html"
    gen.generate(_scan_data(), [], {"high": 0, "medium": 2, "low": 0, "info": 0, "total": 2},
                 str(medium_out))
    medium_html = medium_out.read_text(encoding="utf-8")
    assert "verdict-medium" in medium_html
    assert "限期整改" in medium_html

    good_out = tmp_path / "good.html"
    gen.generate(_scan_data(), [], {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
                 str(good_out))
    good_html = good_out.read_text(encoding="utf-8")
    assert "verdict-good" in good_html
    assert "合规状况良好" in good_html


def test_html_report_packer_limited_degrades(tmp_path):
    packer = {"static_complete": False, "packer": "某加固壳", "confidence": "high",
              "evidence": ["classes.dex 已加密"]}
    gen = HTMLReportGenerator()
    out = tmp_path / "packer.html"
    gen.generate(_scan_data(packer=packer), [],
                 {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "结论受限" in html
    assert "已加固" in html
    assert "静态结论不完整" in html


def test_html_report_renders_evidence_note(tmp_path):
    gen = HTMLReportGenerator()
    results = [{
        "id": "P-2", "name": "读取通讯录", "risk_level": "medium",
        "risk_level_cn": "中", "description": "引用通讯录",
        "evidence_note": "调用方为混淆类名，无法确认属于应用自有代码",
        "matched_items": ["android.provider.Contacts"],
    }]
    out = tmp_path / "note.html"
    gen.generate(_scan_data(), results,
                 {"high": 0, "medium": 1, "low": 0, "info": 0, "total": 1}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "证据说明" in html
    assert "混淆类名" in html


def test_html_report_permission_section(tmp_path):
    """权限申请点表：能指到类的要显示类名与归属，纯声明的不编类名。"""
    gen = HTMLReportGenerator()
    results = [
        {"id": "PERM-001", "name": "申请相机权限", "risk_level": "medium",
         "risk_level_cn": "中", "description": "运行时申请", "type": "permission",
         "matched_items": ["android.permission.CAMERA"],
         "call_sites": ["Lcom/demo/app/CameraActivity;"],
         "evidence_note": "应用自有代码（com.demo.app.CameraActivity）在申请运行时权限时传入了 android.permission.CAMERA；"},
        {"id": "PERM-002", "name": "声明定位权限", "risk_level": "medium",
         "risk_level_cn": "中", "description": "仅声明", "type": "permission",
         "matched_items": ["android.permission.ACCESS_FINE_LOCATION"],
         "evidence_note": "权限声明事实：仅 AndroidManifest 声明该权限，未在应用自有代码中找到 requestPermissions 运行时申请调用；"},
        {"id": "API-001", "name": "读取设备号", "risk_level": "high",
         "risk_level_cn": "高", "description": "getImei", "type": "api",
         "matched_items": ["getImei"]},
    ]
    out = tmp_path / "perm.html"
    gen.generate(_scan_data(), results,
                 {"high": 1, "medium": 2, "low": 0, "info": 0, "total": 3}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "权限申请点对照表 (2)" in html          # 只算权限条目，API 条不进表
    assert "com.demo.app.CameraActivity" in html
    assert "方法级精确" in html and "仅清单声明" in html
    assert "本包命名空间" in html


def test_html_report_permission_section_absent_without_permission(tmp_path):
    gen = HTMLReportGenerator()
    out = tmp_path / "noperm.html"
    gen.generate(_scan_data(), _results(),
                 {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1}, str(out))
    assert "<h2>权限申请点对照表" not in out.read_text(encoding="utf-8")


def test_html_report_priority_section_lists_p0(tmp_path):
    """有高风险且指到调用点时，整改顺序卡片要把这条列出来，并带上类名。"""
    gen = HTMLReportGenerator()
    results = [
        {"id": "BEH-005", "name": "检测到通讯录读取", "risk_level": "high",
         "risk_level_cn": "高", "description": "读取通讯录", "type": "api",
         "call_sites": ["Lcom/demo/app/ContactSync;"], "matched_items": ["getContacts"]},
        {"id": "SDK-001", "name": "集成某广告 SDK", "risk_level": "medium",
         "risk_level_cn": "中", "description": "SDK 指纹", "type": "sdk",
         "matched_items": ["com.ad.sdk"]},
    ]
    out = tmp_path / "prio.html"
    gen.generate(_scan_data(), results,
                 {"high": 1, "medium": 1, "low": 0, "info": 0, "total": 2}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "整改顺序（P0 1 / P1 0 / P2 1）" in html
    assert "com.demo.app.ContactSync" in html
    assert '"priority": "P0"' in html          # 逐条徽标用的数据也带上了优先级


def test_html_report_priority_section_without_p0(tmp_path):
    gen = HTMLReportGenerator()
    results = [{"id": "SDK-001", "name": "集成某广告 SDK", "risk_level": "medium",
                "risk_level_cn": "中", "description": "SDK 指纹", "type": "sdk",
                "matched_items": ["com.ad.sdk"]}]
    out = tmp_path / "prio2.html"
    gen.generate(_scan_data(), results,
                 {"high": 0, "medium": 1, "low": 0, "info": 0, "total": 1}, str(out))
    html = out.read_text(encoding="utf-8")
    assert "没有 P0" in html
    assert "P0 0 / P1 0 / P2 1" in html


def test_html_report_percentage_edges():
    gen = HTMLReportGenerator()
    assert gen._pct(1, 0) == 0          # 总数为 0 不计算比例
    assert gen._pct(0, 1) == 0          # 无命中项比例为 0
    assert gen._pct(3, 10) == 30        # 常规比例取整


# ---------- 超时 / 重试控制器 ----------

def test_timeout_controller_success():
    controller = TimeoutController()
    result = controller.run_with_timeout(lambda: 42, timeout=5)
    assert result["success"] is True
    assert result["result"] == 42
    assert result["timeout"] is False


def test_timeout_controller_catches_exception():
    def boom():
        raise ValueError("失败")

    controller = TimeoutController()
    result = controller.run_with_timeout(boom, timeout=5)
    assert result["success"] is False
    assert result["error"] == "失败"


def test_timeout_controller_triggers_timeout():
    controller = TimeoutController()
    result = controller.run_with_timeout(lambda: time.sleep(0.3), timeout=0.1)
    assert result["timeout"] is True
    assert result["success"] is False


def test_retry_success_on_first_try():
    controller = TimeoutController()
    result = controller.run_with_retry(lambda: "ok", retries=1, timeout=5)
    assert result["success"] is True
    assert result["result"] == "ok"


def test_retry_exhausts_after_failure():
    def always_fail():
        raise RuntimeError("持续失败")

    controller = TimeoutController()
    result = controller.run_with_retry(always_fail, retries=1, timeout=5)
    assert result["success"] is False
    assert result["retries"] == 1
    assert "持续失败" in result["error"]


# ---------- 输入验证 / 加密 / 文件清理 ----------

def test_sanitize_filename_strips_path_and_special_chars():
    validator = InputValidator()
    assert validator.sanitize_filename("../a/b c-d.txt") == "b_c-d.txt"
    # 长度超限截断到 200 以内并保留扩展名
    long_name = "x" * 250 + ".apk"
    cleaned = validator.sanitize_filename(long_name)
    assert len(cleaned) <= 200
    assert cleaned.endswith(".apk")


def test_encryptor_hash_and_integrity():
    encryptor = DataEncryptor()
    digest = encryptor.compute_hash("hello privacy")
    assert len(digest) == 64
    assert encryptor.verify_integrity("hello privacy", digest) is True
    assert encryptor.verify_integrity("tampered", digest) is False


def test_cleaner_deletes_existing_file(tmp_path):
    cleaner = FileCleaner()
    target = tmp_path / "uploaded.tmp"
    target.write_text("payload", encoding="utf-8")
    assert cleaner.clean_uploaded_file(str(target)) is True
    assert not target.exists()
    # 已删除/不存在返回 False
    assert cleaner.clean_uploaded_file(str(target)) is False
