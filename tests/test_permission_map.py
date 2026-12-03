# -*- coding: utf-8 -*-
"""tools/permission_map.py 的回归用例：四级证据归类、类名回填、表格渲染。"""
import importlib.util
import io
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load():
    path = os.path.join(ROOT, "tools", "permission_map.py")
    spec = importlib.util.spec_from_file_location("permission_map", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pm = _load()


def _report(results, pkg="com.example.noted"):
    return {"app_info": {"app_name": "测试应用", "package_name": pkg}, "results": results}


@pytest.mark.unit
@pytest.mark.parametrize("note,expected", [
    ("应用自有代码（a.b.C）在申请运行时权限时传入了 android.permission.CAMERA；", "方法级精确"),
    ("应用自有代码（a.b.C）在申请运行时权限的类里引用了 x（以常量数组或字段传入，未直接落在同一方法体内）；", "类内引用"),
    ("权限声明事实：已定位到 android.permission.CAMERA 的运行时申请点（a.b.C），但调用方为混淆类名或第三方 SDK，无法确认属于应用自有代码；", "混淆或 SDK 申请点"),
    ("权限声明事实：仅 AndroidManifest 声明该权限，未在应用自有代码中找到 requestPermissions 运行时申请调用；", "仅清单声明"),
    ("", "未分级"),
])
def test_classify_levels(note, expected):
    assert pm.classify({"evidence_note": note}) == expected


@pytest.mark.unit
def test_classes_fallback_from_note():
    note = ("权限声明事实：已定位到 android.permission.RECORD_AUDIO 的运行时申请点"
            "（com.alibaba.triver.audio.AudioRecorderBridgeExtension, x.Y），"
            "但调用方为混淆类名或第三方 SDK，无法确认属于应用自有代码；")
    assert pm._classes_from_note(note) == [
        "com.alibaba.triver.audio.AudioRecorderBridgeExtension", "x.Y"]


@pytest.mark.unit
def test_rows_sorted_and_classes_preferred_from_call_sites():
    results = [
        {"id": "PERM-010", "type": "permission", "risk_level": "low",
         "matched_items": ["android.permission.READ_EXTERNAL_STORAGE"], "evidence_note": ""},
        {"id": "PERM-005", "type": "permission", "risk_level": "medium",
         "matched_items": ["android.permission.ACCESS_FINE_LOCATION"],
         "call_sites": ["Lcom/example/noted/MainActivity;"],
         "evidence_note": "应用自有代码（com.example.noted.MainActivity）在申请运行时权限时传入了 android.permission.ACCESS_FINE_LOCATION；"},
        {"id": "SDK-001", "type": "sdk", "risk_level": "medium",
         "matched_items": ["com.bytedance.sdk"]},
    ]
    rows = pm.permission_rows(_report(results))
    assert [r["id"] for r in rows] == ["PERM-005", "PERM-010"], rows
    assert rows[0]["classes"] == ["com.example.noted.MainActivity"]
    assert rows[0]["level"] == "方法级精确"


@pytest.mark.unit
def test_render_markdown_contains_table_and_subtotal():
    report = _report([
        {"id": "PERM-001", "type": "permission", "risk_level": "medium",
         "matched_items": ["android.permission.READ_CONTACTS"],
         "call_sites": ["Lcom/example/noted/MainActivity;"],
         "evidence_note": "应用自有代码（com.example.noted.MainActivity）在申请运行时权限时传入了 android.permission.READ_CONTACTS；"},
    ])
    text = pm.render_markdown([("x.json", report)])
    assert "### 测试应用（com.example.noted）" in text
    assert "| 权限 | 风险 | 证据级别 |" in text
    assert "`com.example.noted.MainActivity`" in text
    assert "小计：1 条" in text


@pytest.mark.unit
@pytest.mark.parametrize("cls,pkg,expected", [
    ("com.example.noted.MainActivity", "com.example.noted", "本包命名空间"),
    ("c91.d", "com.gotokeep.keep", "R8 混淆短名"),
    ("com.alibaba.triver.audio.AudioRecorderBridgeExtension", "com.douban.frodo", "第三方 SDK"),
    ("android.taobao.windvane.runtimepermission.PermissionActivity", "com.douban.frodo", "第三方 SDK"),
    ("com.sobot.chat.activity.base.SobotChatBaseActivity", "com.smzdm.client.android", "非本包命名空间"),
    ("ctrip.android.destination.story.video.VideoRecordActivity", "ctrip.android.view", "本包命名空间"),
])
def test_origin(cls, pkg, expected):
    assert pm.origin(cls, pkg) == expected


@pytest.mark.unit
def test_render_has_origin_column():
    report = _report([
        {"id": "PERM-002", "type": "permission", "risk_level": "medium",
         "matched_items": ["android.permission.CAMERA"],
         "evidence_note": ("权限声明事实：已定位到 android.permission.CAMERA 的运行时申请点"
                           "（c91.d），但调用方为混淆类名或第三方 SDK，无法确认属于应用自有代码；")},
    ])
    text = pm.render_markdown([("x.json", report)])
    assert "| 归属 |" in text
    assert "`c91.d`" in text and "R8 混淆短名" in text


@pytest.mark.unit
def test_displayed_origins_ignores_hidden_classes():
    """列里只显示前 2 个类，归属不能冒出第三种的标签。"""
    row = {"pkg": "ctrip.android.view", "classes": [
        "ctrip.android.a.B", "ctrip.android.c.D", "ctrip.base.ui.E"]}
    assert pm.permission_view.displayed_origins(row) == ["本包命名空间"]


@pytest.mark.unit
def test_cli_writes_file(tmp_path):
    src = tmp_path / "r.json"
    out = tmp_path / "map.md"
    with io.open(str(src), "w", encoding="utf-8") as f:
        import json
        json.dump(_report([]), f, ensure_ascii=False)
    assert pm.main(["--report", str(src), "--output", str(out)]) == 0
    assert "无权限类命中" in io.open(str(out), encoding="utf-8").read()
