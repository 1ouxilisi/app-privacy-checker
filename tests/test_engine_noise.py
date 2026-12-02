# -*- coding: utf-8 -*-
"""
引擎结构噪声回归自测（不依赖 APK / androguard）。

目的：冻结 NET-001 降噪试点的边界——XML/SAX/EXIF/C2PA/IPTC 等规范命名空间
与库文档 URI 属于结构噪声，必须被剔除；真实业务明文 URL 必须保留。
防止后续改动 STRUCT_NOISE 时误压业务线索，或漏放规范 URI 噪声。

运行：pytest tests/test_engine_noise.py -v
"""
import os

import pytest

from scanner.rule_engine import RuleEngine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

# 规范命名空间 / 库文档 URI：标准定义，不是 App 明文网络请求
SPEC_URIS = [
    '"http://apache.org/xml/features/disallow-doctype-decl"',
    "http://xml.org/sax/features/external-general-entities",
    "http://dashif.org/guidelines/last-segment-number",
    "http://cv.iptc.org/newscodes/digitalsourcetype",
    "http://cipa.jp/exif/1.0",
    "http://c2pa.org/digitalsourcetype",
    "http://xmlpull.org/v1/doc/features.html#process-docdecl",
    "http://javax.xml.XMLConstants/feature/secure-processing",
    '"http://purl.org/dc/elements/1.1/"',
]

# 真实业务明文 URL：降噪不得误压
BIZ_URIS = [
    "http://api.alipay.com/gateway.do?method=pay",
    "http://img.jd.com/resource/img/banner.jpg",
    "http://cdn.anjuke.com/static/app.js",
]


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(RULES_DIR)


@pytest.mark.unit
def test_spec_namespace_uris_filtered(engine):
    kept, _, _ = engine._grade_evidence("string", list(SPEC_URIS))
    assert kept == [], f"规范命名空间 URI 应被结构噪声剔除，残留: {kept}"


@pytest.mark.unit
def test_business_urls_kept(engine):
    kept, _, _ = engine._grade_evidence("string", list(BIZ_URIS))
    assert sorted(kept) == sorted(BIZ_URIS), f"业务 URL 不应被误压: {kept}"


@pytest.mark.unit
def test_spec_uri_mixed_with_biz_not_overfiltered(engine):
    items = list(SPEC_URIS) + list(BIZ_URIS)
    kept, _, _ = engine._grade_evidence("string", items)
    assert sorted(kept) == sorted(BIZ_URIS), \
        f"混合场景应只保留业务 URL，实得: {kept}"
