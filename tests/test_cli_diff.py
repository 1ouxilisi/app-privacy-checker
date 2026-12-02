# -*- coding: utf-8 -*-
"""整改验证（main.py diff / ResultComparator）回归测试。

覆盖：结果文件兼容读取、summary 缺失推算、Markdown 报告结构、
以及 CI 门禁在“改善 / 恶化 / 新增问题”三种情形下的退出码。
"""
import json
import types

import pytest

from scanner.result_comparator import ResultComparator, load_result_json


def _write(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


def _before():
    return {
        "app_info": {"app_name": "演示App", "package_name": "com.demo.app", "version": "1.0.0"},
        "summary": {"total": 3, "high": 1, "medium": 1, "low": 1},
        "results": [
            {"id": "P001", "name": "超范围读取通讯录", "risk_level": "high", "match_count": 3},
            {"id": "P002", "name": "未声明权限读取位置", "risk_level": "medium", "match_count": 2},
            {"id": "P003", "name": "隐私政策缺少注销说明", "risk_level": "low", "match_count": 1},
        ],
    }


def _after():
    return {
        "app_info": {"app_name": "演示App", "package_name": "com.demo.app", "version": "1.0.1"},
        "summary": {"total": 2, "high": 0, "medium": 1, "low": 1},
        "results": [
            {"id": "P002", "name": "未声明权限读取位置", "risk_level": "medium", "match_count": 1},
            {"id": "P003", "name": "隐私政策缺少注销说明", "risk_level": "low", "match_count": 1},
        ],
    }


def _worse():
    return {
        "app_info": {"app_name": "演示App", "package_name": "com.demo.app", "version": "1.0.2"},
        "summary": {"total": 4, "high": 2, "medium": 1, "low": 1},
        "results": [
            {"id": "P002", "name": "未声明权限读取位置", "risk_level": "medium", "match_count": 2},
            {"id": "P003", "name": "隐私政策缺少注销说明", "risk_level": "low", "match_count": 1},
            {"id": "P004", "name": "SDK 静默采集设备标识", "risk_level": "high", "match_count": 5},
            {"id": "P005", "name": "明文传输用户数据", "risk_level": "high", "match_count": 1},
        ],
    }


def test_load_result_json_accepts_bare_list(tmp_path):
    path = _write(tmp_path, "bare.json", _after()["results"])
    results, summary, info = load_result_json(path)
    assert len(results) == 2
    assert summary["total"] == 2
    assert summary["high"] == 0
    assert info["app_name"] == ""


def test_load_result_json_rebuilds_missing_summary(tmp_path):
    payload = _before()
    payload.pop("summary")
    path = _write(tmp_path, "nosummary.json", payload)
    results, summary, info = load_result_json(path)
    assert summary == {"total": 3, "high": 1, "medium": 1, "low": 1}
    assert info["version_name"] == "1.0.0"
    assert info["package_name"] == "com.demo.app"


def test_markdown_report_structure(tmp_path):
    cmp = ResultComparator()
    cmp.set_old(*load_result_json(_write(tmp_path, "b.json", _before())))
    cmp.set_new(*load_result_json(_write(tmp_path, "a.json", _after())))
    md = cmp.generate_markdown()

    assert md.startswith("# 演示App - 整改前后差异对比报告")
    assert "总体判定：**改善**" in md
    assert "| 命中规则数 | 3 | 2 | -1 |" in md
    # 零变化不带 + 号，避免 "+0" 这种看着像增长的口径
    assert "+0" not in md
    assert "| P001 | 超范围读取通讯录 | 高 |" in md
    assert "仅反映规则命中变化" in md


def test_cmd_diff_writes_file(tmp_path):
    from main import cmd_diff

    out = tmp_path / "整改验证.md"
    args = types.SimpleNamespace(
        old=_write(tmp_path, "b.json", _before()),
        new=_write(tmp_path, "a.json", _after()),
        format="markdown",
        output=str(out),
        fail_on_regress=False,
        fail_on_added=False,
    )
    cmd_diff(args)
    assert out.exists()
    assert "整改前后差异对比报告" in out.read_text(encoding="utf-8")


def test_cmd_diff_gate_improved_passes(tmp_path):
    from main import cmd_diff

    args = types.SimpleNamespace(
        old=_write(tmp_path, "b.json", _before()),
        new=_write(tmp_path, "a.json", _after()),
        format="text",
        output=None,
        fail_on_regress=True,
        fail_on_added=True,
    )
    cmd_diff(args)  # 无 SystemExit 即通过


def test_cmd_diff_gate_regress_exits_nonzero(tmp_path):
    from main import cmd_diff

    args = types.SimpleNamespace(
        old=_write(tmp_path, "b.json", _before()),
        new=_write(tmp_path, "w.json", _worse()),
        format="text",
        output=None,
        fail_on_regress=True,
        fail_on_added=False,
    )
    with pytest.raises(SystemExit) as exc:
        cmd_diff(args)
    assert exc.value.code == 1


def test_cmd_diff_gate_added_only(tmp_path):
    from main import cmd_diff

    # 高风险持平但出现新增问题：--fail-on-regress 放过，--fail-on-added 拦住
    base = _after()
    new = _after()
    new["results"] = list(new["results"]) + [
        {"id": "P009", "name": "新增低风险项", "risk_level": "low", "match_count": 1}
    ]
    new["summary"] = {"total": 3, "high": 0, "medium": 1, "low": 2}

    args = types.SimpleNamespace(
        old=_write(tmp_path, "a.json", base),
        new=_write(tmp_path, "n.json", new),
        format="text",
        output=None,
        fail_on_regress=True,
        fail_on_added=True,
    )
    with pytest.raises(SystemExit) as exc:
        cmd_diff(args)
    assert exc.value.code == 1


def test_cmd_diff_missing_file_exits_2(tmp_path):
    from main import cmd_diff

    args = types.SimpleNamespace(
        old=str(tmp_path / "nope.json"),
        new=_write(tmp_path, "a.json", _after()),
        format="text",
        output=None,
        fail_on_regress=False,
        fail_on_added=False,
    )
    with pytest.raises(SystemExit) as exc:
        cmd_diff(args)
    assert exc.value.code == 2
