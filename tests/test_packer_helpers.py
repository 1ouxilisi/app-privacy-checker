# -*- coding: utf-8 -*-
"""加固识别内部纯辅助的隔离单元测试。

既有 test_packer_detect.py 覆盖 analyze 主路径与 report_rows；这里单独断言
``_hit_classes`` / ``_hit_libs`` / ``_fmt_mb`` / ``_zip_meta`` 四个底层辅助：
类命中计数取全集而证据截断前 3、so 名大小写不敏感且去重保序、体积格式化兜底、
zip 中央目录解析与坏路径静默降级。
"""
import os
import zipfile

from scanner.packer_detector import (
    _hit_classes, _hit_libs, _fmt_mb, _zip_meta,
)


def test_hit_classes_empty_inputs():
    assert _hit_classes((), ["Lcom/x/A;"]) == ([], 0)
    assert _hit_classes(("Lcom/x/",), []) == ([], 0)


def test_hit_classes_count_full_but_evidence_capped():
    classes = ["Lcom/stub/Mod%d;" % i for i in range(5)] + ["Lcom/other/A;"]
    hits, count = _hit_classes(("Lcom/stub/",), classes)
    assert count == 5            # 计数是全集
    assert len(hits) == 3        # 证据最多留 3 条
    assert all(h.startswith("Lcom/stub/") for h in hits)


def test_hit_libs_case_insensitive_and_dedup():
    # 前缀小写匹配；命中名保留原始大小写；大写库名也能命中小写前缀
    hits = _hit_libs(("libjiagu",), ["LIBJIAGU.so", "libother.so"])
    assert hits == ["LIBJIAGU.so"]
    # 重复出现只记一次
    assert _hit_libs(("libjiagu",), ["libjiagu.so", "libjiagu.so"]) == ["libjiagu.so"]
    # 前缀必须逐字符匹配：libshellx 不以 libshella 开头
    assert _hit_libs(("libshella",), ["libshella-2.10.6.6.so", "libshellx.so"]) == [
        "libshella-2.10.6.6.so"]


def test_fmt_mb_fallback_and_format():
    assert _fmt_mb(0) == "0 MB"
    assert _fmt_mb(None) == "0 MB"
    assert _fmt_mb(1024 * 1024) == "1.0 MB"
    assert _fmt_mb(1536 * 1024) == "1.5 MB"


def test_zip_meta_parses_synthetic(tmp_path):
    apk = tmp_path / "demo.apk"
    files = [
        ("classes.dex", 400 * 1024),
        ("assets/payload.jar", 1024 * 1024),
        ("lib/arm64-v8a/libfoo.so", 2 * 1024 * 1024),
        ("assets/icon.png", 20 * 1024),
    ]
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, size in files:
            zf.writestr(name, b"\x00" * size)

    meta = _zip_meta(str(apk))
    assert len(meta["file_list"]) == 4
    assert "classes.dex" in meta["dex_sizes"]
    assert any(n == "assets/payload.jar" for n, _ in meta["asset_code"])
    assert "libfoo.so" in meta["lib_names"]
    assert meta["apk_size"] > 0
    # 普通图片不应被归为代码容器
    assert not any(n == "assets/icon.png" for n, _ in meta["asset_code"])


def test_zip_meta_missing_path_swallows():
    meta = _zip_meta(os.path.join("definitely", "missing.apk"))
    assert meta["file_list"] == []
    assert meta["dex_sizes"] == {}
    assert meta["asset_code"] == []
    assert meta["lib_names"] == []
    assert meta["apk_size"] == 0
