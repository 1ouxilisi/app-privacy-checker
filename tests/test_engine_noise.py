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
def test_sdk_integration_capped_at_medium(engine):
    """SDK 集成命中最高只能是中风险，并写明这是清单事实。"""
    scan_data = {
        "all_classes": ["Lcom/bytedance/sdk/openadsdk/TTAdSdk;"],
        "permissions": [],
        "all_methods": [],
        "call_sites": {},
        "ref_sites": {},
    }
    results = engine.run(scan_data)
    hit = [r for r in results if r["id"] == "SDK-010"]
    assert hit, "穿山甲指纹应命中 SDK-010"
    r = hit[0]
    assert r["risk_level"] == "medium", f"SDK 集成不应占高风险位: {r['risk_level']}"
    assert "SDK 清单" in (r.get("evidence_note") or ""), "缺少清单事实说明"


@pytest.mark.unit
def test_spec_uri_mixed_with_biz_not_overfiltered(engine):
    items = list(SPEC_URIS) + list(BIZ_URIS)
    kept, _, _ = engine._grade_evidence("string", items)
    assert sorted(kept) == sorted(BIZ_URIS), \
        f"混合场景应只保留业务 URL，实得: {kept}"


# ---------------------------------------------------------------------------
# 库来源 / 混淆形态 / 类域 / 弱证据 判定辅助（纯内存，只读引擎常量）
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "item,expected",
    [
        ("Lio/sentry/DeviceInfo;", True),
        ("Landroidx/core/ContextCompat;", True),
        ("Lokhttp3/Request;", True),
        ("Lcom/example/app/Main;", False),
        ("", False),
    ],
)
@pytest.mark.unit
def test_is_lib_prefix_match(engine, item, expected):
    assert engine._is_lib(item) is expected


@pytest.mark.parametrize(
    "caller,expected",
    [
        ("LK6/h;", True),
        ("La/b;", True),
        ("Lf3a;", True),
        # 两字母国家/通用顶级域 + 多段真实包名，不得误判为混淆
        ("Lio/ktor/network/TLSClientHandshake;", False),
        ("Lde/westnordost/StreetComplete;", False),
        ("Lcom/example/MainActivity;", False),
        ("java.lang.String", False),  # 非 L 描述符
        ("Lcom/example/NoSemicolon", False),  # 缺尾分号
    ],
)
@pytest.mark.unit
def test_is_obfuscated_short_path_only(engine, caller, expected):
    assert engine._is_obfuscated(caller) is expected


@pytest.mark.parametrize(
    "item,domain",
    [
        ("Landroid/telephony/TelephonyManager;->getDeviceId", "system"),
        ("Lcom/android/internal/telephony/ServiceManager;->x", "system"),
        ("Lio/sentry/DeviceInfo;->getDeviceId", "lib"),
        ("Lcom/example/Main;->getDeviceId", "app"),
        ("", "app"),
    ],
)
@pytest.mark.unit
def test_api_domain_source(engine, item, domain):
    assert engine._api_domain(item) == domain


@pytest.mark.parametrize(
    "text,expected",
    [
        ("merge", True),                    # 裸纯字母词
        ("get device id", True),            # 含空格句子
        ("CREATE TABLE users (id INTEGER)", True),  # SQL 语句
        ("A" * 50, True),                    # 纯 Base64 长串
        ("x" * 101, True),                   # 超长上下文噪声
        ("getDeviceId", False),              # 驼峰方法名
        ("android/telephony", False),        # 含路径分隔符
        ("", False),
    ],
)
@pytest.mark.unit
def test_is_weak_string(engine, text, expected):
    assert engine._is_weak_string(text) is expected


@pytest.mark.unit
def test_summarize_groups_by_level_and_type(engine):
    results = [
        {"risk_level": "high", "type": "permission"},
        {"risk_level": "high", "type": "sdk"},
        {"risk_level": "medium", "type": "permission"},
        {"risk_level": "low", "type": "behavior"},
        {"type": "network"},  # 缺 risk_level 归 info
    ]
    summary = engine.summarize(results)
    assert summary["total"] == 5
    assert summary["high"] == 2
    assert summary["medium"] == 1
    assert summary["low"] == 1
    assert summary["info"] == 1
    assert summary["by_type"] == {"permission": 2, "sdk": 1, "behavior": 1, "network": 1}

@pytest.mark.unit
def test_permission_declaration_capped_at_medium(engine):
    """只在清单里声明权限、代码里没有运行时申请：最高中风险。"""
    scan_data = {
        "basic_info": {"package_name": "com.example.noted"},
        "permissions": ["android.permission.READ_CONTACTS",
                        "android.permission.RECORD_AUDIO"],
        "all_classes": [],
        "all_methods": [],
        "call_sites": {},
        "ref_sites": {},
    }
    results = engine.run(scan_data)
    hit = [r for r in results if r["id"] in ("PERM-001", "PERM-008")]
    assert len(hit) == 2, "两条声明型权限规则都应命中"
    for r in hit:
        assert r["risk_level"] == "medium", f"{r['id']} 声明型权限不应占高风险位"
        assert "仅 AndroidManifest 声明" in (r.get("evidence_note") or "")


@pytest.mark.unit
def test_runtime_request_sites_only_count_app_owned_code(engine):
    """运行时申请调用点只认应用自有类，SDK 里的申请不算应用行为。"""
    scan_data = {
        "basic_info": {"package_name": "com.example.noted"},
        "permissions": [],
        "all_classes": [],
        "all_methods": [],
        "call_sites": {
            "Landroid/app/Activity;->requestPermissions([Ljava/lang/String;I)V": [
                "Lcom/example/noted/MainActivity;",
                "Lcom/bytedance/sdk/openadsdk/TTAdSdk;",
            ],
        },
        "ref_sites": {},
    }
    sites = engine._runtime_permission_requests(scan_data)
    assert sites == ["Lcom/example/noted/MainActivity;"], sites


# ---------------------------------------------------------------------------
# 权限申请点条级证据：方法体精确命中 / 类级命中 / 进程级未直落 三分支
# ---------------------------------------------------------------------------

def _permission_scan_data(perm, perm_requests=None, perm_class_requests=None,
                          call_sites=None):
    return {
        "basic_info": {"package_name": "com.example.noted"},
        "permissions": [perm],
        "all_classes": [],
        "all_methods": [],
        "call_sites": call_sites or {},
        "ref_sites": {},
        "perm_requests": perm_requests or {},
        "perm_class_requests": perm_class_requests or {},
    }


@pytest.mark.unit
def test_permission_precise_method_body_hit_identified(engine):
    """方法体内既调 requestPermissions 又直落该权限名：精确命中，证据落到自有类。"""
    data = _permission_scan_data(
        "android.permission.READ_CONTACTS",
        perm_requests={"android.permission.READ_CONTACTS":
                       ["Lcom/example/noted/MainActivity;"]})
    hit = [r for r in engine.run(data) if r["id"] == "PERM-001"]
    assert len(hit) == 1, "READ_CONTACTS 应命中 PERM-001"
    r = hit[0]
    assert r["evidence"] == "identified", f"精确命中应为 identified: {r['evidence']}"
    assert "MainActivity" in " ".join(r["call_sites"]), "自有申请类应进证据列"
    assert "传入了" in (r.get("evidence_note") or "")


@pytest.mark.unit
def test_permission_class_level_hit_strong(engine):
    """同类内有申请与权限名、但不在同一方法体：类级线索，证据 strong。"""
    data = _permission_scan_data(
        "android.permission.READ_CONTACTS",
        perm_class_requests={"android.permission.READ_CONTACTS":
                             ["Lcom/example/noted/MainActivity;"]})
    hit = [r for r in engine.run(data) if r["id"] == "PERM-001"]
    assert len(hit) == 1
    r = hit[0]
    assert r["evidence"] == "strong", f"类级命中应为 strong: {r['evidence']}"
    assert "常量数组或字段" in (r.get("evidence_note") or "")


@pytest.mark.unit
def test_permission_process_level_but_named_permission_missing(engine):
    """存在运行时申请调用，但未以该权限名直落：封顶中风险，注明动态传入可能。"""
    data = _permission_scan_data(
        "android.permission.READ_CONTACTS",
        call_sites={"Landroid/app/Activity;->requestPermissions([Ljava/lang/String;I)V":
                    ["Lcom/example/noted/MainActivity;"]})
    hit = [r for r in engine.run(data) if r["id"] == "PERM-001"]
    assert len(hit) == 1
    r = hit[0]
    assert r["risk_level"] == "medium"
    assert "未发现以该权限名" in (r.get("evidence_note") or "")

@pytest.mark.unit
def test_permission_request_point_in_obfuscated_class(engine):
    """申请点存在但落在混淆类名：说清位置、不冒充自有代码，最高中风险。"""
    data = _permission_scan_data(
        "android.permission.READ_CONTACTS",
        perm_requests={"android.permission.READ_CONTACTS": ["La/b/c;"]})
    hit = [r for r in engine.run(data) if r["id"] == "PERM-001"]
    assert len(hit) == 1
    r = hit[0]
    assert r["risk_level"] == "medium"
    assert r["evidence"] == "partial", f"混淆调用方应为 partial: {r['evidence']}"
    note = r.get("evidence_note") or ""
    assert "混淆类名或第三方 SDK" in note, note
    assert "a.b.c" in note, note
