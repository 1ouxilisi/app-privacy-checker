# -*- coding: utf-8 -*-
"""调用点证据回归自测（不依赖 APK）。

冻结「高风险必须有调用点」的边界：
  1. 应用自有类在调 -> 保持原风险等级，证据 strong
  2. 只有框架/依赖库在调 -> 降为低风险、证据 weak，并写明是谁在调
  3. 没有调用点索引（旧数据/索引失败）-> 退回旧口径，不能把已有检出清零
另外覆盖 JSON 导出必须带 call_sites 字段，避免报告里看不到调用点。
"""
import json
import os

import pytest

from scanner.rule_engine import RuleEngine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIR = os.path.join(ROOT, "rules")

RULE = {
    "id": "BEH-TEST",
    "name": "检测到获取 IMEI 设备标识符",
    "type": "api",
    "risk": "high",
    "description": "test",
    "legal_basis": "test",
    "suggestion": "test",
    "patterns": ["android/telephony/TelephonyManager;->getImei"],
}

API = "Landroid/telephony/TelephonyManager;->getImei"


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(RULES_DIR)


def _scan(call_sites):
    data = {"permissions": [], "all_methods": [], "all_strings": [], "all_classes": []}
    if call_sites is not None:
        data["call_sites"] = call_sites
    return data


@pytest.mark.unit
def test_app_caller_keeps_high(engine):
    res = engine._match_rule(RULE, _scan({API: {"Lcom/example/app/DeviceInfo;"}}))
    assert res is not None
    assert res["risk_level"] == "high"
    assert res["evidence"] == "strong"
    assert res["call_sites"] == ["Lcom/example/app/DeviceInfo;"]


@pytest.mark.unit
def test_library_caller_downgraded(engine):
    res = engine._match_rule(
        RULE, _scan({API: {"Landroidx/core/telephony/TelephonyManagerCompat$Api26Impl;"}}))
    assert res is not None
    assert res["risk_level"] == "low", "只有依赖库在调，不应保留高风险"
    assert res["evidence"] == "weak"
    assert res["call_sites"] == []
    assert res["library_call_sites"], "必须留下调用方证据"
    assert "依赖库" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_mixed_callers_keep_high(engine):
    res = engine._match_rule(RULE, _scan({API: {
        "Lokhttp3/internal/platform/Platform;",
        "Lcom/example/app/DeviceInfo;",
    }}))
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/example/app/DeviceInfo;"]
    assert res["library_call_sites"] == ["Lokhttp3/internal/platform/Platform;"]


@pytest.mark.unit
def test_without_call_sites_falls_back(engine):
    """没有调用点索引时按旧口径判定：命中即保留原等级，不能静默清零。"""
    data = _scan(None)
    data["all_methods"] = [API]
    res = engine._match_rule(RULE, data)
    assert res is not None
    assert res["risk_level"] == "high"


@pytest.mark.unit
def test_is_app_caller_domains(engine):
    assert engine._is_app_caller("Lcom/example/app/Foo;") is True
    assert engine._is_app_caller("Landroidx/core/Thing;") is False
    assert engine._is_app_caller("Lokhttp3/OkHttpClient;") is False
    assert engine._is_app_caller("Landroid/telephony/TelephonyManager;") is False


@pytest.mark.unit
def test_two_letter_tld_is_not_obfuscated(engine):
    """io.* / de.* 这类两字母顶级域是真实包名，不能当成 R8 混淆短名。

    实测把 io.ktor.network.tls.TLSClientHandshake 判成"混淆类"，
    会让整个 io.* / de.* 生态的应用自有代码全部掉到"待复核"。
    """
    assert engine._caller_kind("Lio/ktor/network/tls/TLSClientHandshake;") == "lib"
    assert engine._caller_kind("Lde/westnordost/streetcomplete/MainActivity;") == "app"
    assert engine._caller_kind("Lcom/example/app/DeviceInfo;") == "app"


@pytest.mark.unit
def test_obfuscated_caller_is_unknown(engine):
    """整条路径都短 -> 混淆产物，按 unknown 处理（高风险降到中风险）。"""
    for obf in ("Lda;->F", "LK6/h;", "La/b/c;", "Lf3a;"):
        assert engine._caller_kind(obf) == "unknown", obf


@pytest.mark.unit
def test_obfuscated_caller_high_to_medium(engine):
    res = engine._match_rule(RULE, _scan({API: {"Lda;->F"}}))
    assert res is not None
    assert res["risk_level"] == "medium", "混淆调用方不能直接判高风险"
    assert res["evidence"] == "partial"
    assert "混淆" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_markdown_has_call_site_column(tmp_path):
    from scanner.export_manager import ExportManager

    res = {
        "id": "BEH-TEST", "name": "n", "type": "api", "risk_level": "high",
        "risk_level_cn": "高风险", "description": "d", "legal_basis": "l",
        "suggestion": "s", "match_count": 1, "matched_items": [API],
        "evidence": "strong", "evidence_note": "", "evidence_source": "system",
        "call_sites": ["Lcom/example/app/DeviceInfo;"], "library_call_sites": [],
    }
    out = tmp_path / "r.md"
    ExportManager.to_markdown({"basic_info": {}, "platform": "android"}, [res], {"total": 1}, str(out))
    text = out.read_text(encoding="utf-8")
    assert "调用点（应用自有代码）" in text
    assert "com.example.app.DeviceInfo" in text


@pytest.mark.unit
def test_json_export_contains_call_sites(tmp_path):
    from scanner.export_manager import ExportManager

    res = {
        "id": "BEH-TEST", "name": "n", "type": "api", "risk_level": "high",
        "risk_level_cn": "高风险", "description": "d", "legal_basis": "l",
        "suggestion": "s", "match_count": 1, "matched_items": [API],
        "evidence": "strong", "evidence_note": "", "evidence_source": "app",
        "call_sites": ["Lcom/example/app/DeviceInfo;"], "library_call_sites": [],
    }
    out = tmp_path / "r.json"
    ExportManager.to_json({"basic_info": {}, "platform": "android"}, [res], {"total": 1}, str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["results"][0]["call_sites"] == ["Lcom/example/app/DeviceInfo;"]
    assert data["results"][0]["library_call_sites"] == []


# ---- 归属判定：命名空间锚定（不再只靠前缀白名单） -------------------------

def _scan_pkg(package, call_sites, activities=None, services=None):
    return {
        "basic_info": {"package_name": package},
        "activities": activities or [],
        "services": services or [],
        "permissions": [], "all_methods": [], "all_strings": [], "all_classes": [],
        "call_sites": call_sites,
    }


@pytest.mark.unit
def test_app_namespace_anchor_wins_over_lib_ledger(engine):
    """自己包名下的代码一定是自有代码，优先于库白名单。

    Feeder 的包名 com.nononsenseapps.feeder 本身就在 LIB_PREFIXES 里，
    若白名单优先，自己写的代码会被判成"仅依赖库"。
    """
    data = _scan_pkg("com.nononsenseapps.feeder",
                     {API: {"Lcom/nononsenseapps/feeder/DeviceIdCollector;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "strong"
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/nononsenseapps/feeder/DeviceIdCollector;"]


@pytest.mark.unit
def test_domestic_sdk_namespace_is_lib(engine):
    """国内 App 常见的第三方 SDK：不能当成应用自有代码判高风险。"""
    data = _scan_pkg("com.acme.shop", {API: {"Lcom/tencent/imsdk/utils/DeviceUtil;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "weak"
    assert res["risk_level"] == "low"
    assert "依赖库" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_unlisted_foreign_namespace_is_partial(engine):
    """不在应用命名空间、也不在台账里的调用方：按待确认处理，不冒充自有代码。"""
    data = _scan_pkg("com.acme.shop", {API: {"Lcom/somevendar/track/SdkCore;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "partial"
    assert res["risk_level"] == "medium"
    assert "第三方 SDK" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_component_namespace_extends_app_scope(engine):
    """改了 applicationId 的工程（k9mail：包名 com.fsck.k9、代码 app/k9mail/*），
    靠组件类名把真实命名空间补回来，否则自有代码会被判成第三方。"""
    data = _scan_pkg("com.fsck.k9", {API: {"Lapp/k9mail/core/android/common/DeviceInfo;"}},
                     activities=["app.k9mail.ui.MainActivity"])
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "strong"
    assert res["call_sites"] == ["Lapp/k9mail/core/android/common/DeviceInfo;"]


@pytest.mark.unit
def test_mega_root_takes_three_segments(engine):
    """大厂根域取三段：com.google.android.apps.x 用到的 material 组件仍是库。"""
    data = _scan_pkg("com.google.android.apps.foo",
                     {API: {"Lcom/google/android/material/internal/DeviceInfo;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "weak"
    assert res["risk_level"] == "low"


@pytest.mark.unit
def test_sdk_component_does_not_promote_namespace(engine):
    """SDK 在清单里注册组件（极光 service），不能把 SDK 命名空间升成应用自有。"""
    data = _scan_pkg("com.acme.shop", {API: {"Lcn/jpush/android/service/DeviceUtil;"}},
                     services=["cn.jpush.android.service.PushService"])
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "weak"
    assert res["risk_level"] == "low"


@pytest.mark.unit
def test_bundled_lib_inside_app_namespace_is_flagged(engine):
    """随包发布的库（Nextcloud 的 com.owncloud.android.lib）算应用行为，
    但报告要写明"这是打包的库、不是主包代码"。"""
    data = _scan_pkg("com.nextcloud.client", {
        API: {"Lcom/owncloud/android/lib/common/network/AdvancedX509TrustManager;"}},
        activities=["com.owncloud.android.ui.activity.FileDisplayActivity"])
    res = engine._match_rule(RULE, data)
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/owncloud/android/lib/common/network/AdvancedX509TrustManager;"]
    assert "打包的库" in (res.get("evidence_note") or "")


# ---- 混淆类按继承关系定性 ----------------------------------------------

NET_RULE = {
    "id": "NET-003",
    "name": "检测到 SSL 校验绕过",
    "type": "api",
    "risk": "high",
    "description": "test",
    "legal_basis": "test",
    "suggestion": "test",
    "patterns": ["Ljavax/net/ssl/X509TrustManager;->checkServerTrusted"],
}

NET_API = "Ljavax/net/ssl/X509TrustManager;->checkServerTrusted"


def _scan_obf(callers, supers=None):
    data = _scan_pkg("com.acme.shop", {NET_API: set(callers)})
    data["class_supers"] = supers or {}
    return data


@pytest.mark.unit
def test_obfuscated_trust_manager_keeps_high(engine):
    """R8 把类名压成 K6.h，但它实现 X509TrustManager——性质可判定，不该退回"无法确认"。"""
    data = _scan_obf({"LK6/h;"}, {"LK6/h;": ["Ljava/lang/Object;", "Ljavax/net/ssl/X509TrustManager;"]})
    res = engine._match_rule(NET_RULE, data)
    assert res["risk_level"] == "high"
    assert res["evidence"] == "identified"
    assert "TrustManager" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_obfuscated_without_hierarchy_stays_partial(engine):
    """没有继承关系可依据时，仍然按待确认处理（高风险降到中风险）。"""
    data = _scan_obf({"LK6/h;"})
    res = engine._match_rule(NET_RULE, data)
    assert res["risk_level"] == "medium"
    assert res["evidence"] == "partial"


@pytest.mark.unit
def test_hierarchy_only_applies_to_matching_rule(engine):
    """继承关系只用来支撑对应规则，不能拿 WebView 的继承去给证书校验定级。"""
    data = _scan_obf({"Lz/a;"}, {"Lz/a;": ["Landroid/webkit/WebViewClient;"]})
    res = engine._match_rule(NET_RULE, data)
    assert res["evidence"] == "partial"
    assert res["risk_level"] == "medium"


@pytest.mark.unit
def test_empty_trust_manager_is_hard_evidence(engine):
    """空实现的 TrustManager（feeder 的 trustAllCerts）是绕过的实锤：
    即便调用方是混淆类，也要判高风险并指向那个类。"""
    data = _scan_obf({"Lda;"}, {})
    data["empty_trust_managers"] = ["Lcom/acme/trustAll$trustManager$1;"]
    res = engine._match_rule(NET_RULE, data)
    assert res["risk_level"] == "high"
    assert res["evidence"] == "identified"
    assert res["call_sites"] == ["Lcom/acme/trustAll$trustManager$1;"]
    assert "空实现" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_empty_trust_manager_only_affects_tls_rules(engine):
    """有空的 TrustManager 不等于其他规则也能判高：剪贴板规则不受影响。"""
    other = dict(RULE)  # BEH-TEST，telephony
    data = _scan_pkg("com.acme.shop", {API: {"Lda;"}})
    data["empty_trust_managers"] = ["Lcom/acme/trustAll$trustManager$1;"]
    res = engine._match_rule(other, data)
    assert res["risk_level"] == "medium"
    assert res["evidence"] == "partial"


# ---- 国内商业包实测暴露的两个归属问题（2026-12-03）------------------------

@pytest.mark.unit
def test_sdk_registered_components_do_not_promote_namespace(engine):
    """SDK 在清单里成片注册入口组件，不能把它的命名空间升成应用自有。

    实测豆瓣：清单声明 605 个组件，其中 com.douban 436 个、穿山甲 com.byazt 21 个。
    旧判据只看"清单里有声明"，于是 com/byazt 被认成应用命名空间，
    穿山甲读 IMEI 的调用被记成"应用自有代码调用"，豆瓣凭空多出 BEH-001 高危。
    """
    acts = ["com.douban.frodo.ui.A%d" % i for i in range(40)]
    acts += ["com.byazt.x.B%d" % i for i in range(2)]
    data = _scan_pkg("com.douban.frodo",
                     {API: {"Lcom/byazt/ww/xi;"}}, activities=acts)
    res = engine._match_rule(RULE, data)
    assert res["call_sites"] == [], "穿山甲的类不能算应用自有调用点"
    assert res["risk_level"] == "medium", "采集类 SDK 在调，高降中"
    assert res["evidence"] == "partial"


@pytest.mark.unit
def test_majority_component_namespace_still_promotes(engine):
    """随包发布的主代码命名空间仍要认回来。

    实测 Nextcloud：包名 com.nextcloud.client、启动页 com.nmc.android，
    但 36/69 个组件声明在 com.owncloud 下——那是随包发的主代码，不是 SDK。
    """
    acts = ["com.owncloud.android.ui.C%d" % i for i in range(18)]
    acts += ["com.nextcloud.client.ui.D%d" % i for i in range(10)]
    data = _scan_pkg("com.nextcloud.client",
                     {API: {"Lcom/owncloud/android/ui/DeviceInfo;"}}, activities=acts)
    res = engine._match_rule(RULE, data)
    assert res["call_sites"] == ["Lcom/owncloud/android/ui/DeviceInfo;"]
    assert res["evidence"] == "strong"


@pytest.mark.unit
def test_empty_trust_manager_inside_library_downgrades(engine):
    """空实现的证书校验落在随包库上，不能算应用主包主动绕过。

    实测墨迹天气 com.aliyun、Keep com.amap/hpplay、豆瓣 com.tencent.qcloud
    都关掉了证书校验；这些是 SDK 代码，按待确认降中并注明来源库。
    """
    data = _scan_obf({"Lda;"}, {})
    data["empty_trust_managers"] = ["Lcom/tencent/qcloud/core/http/OkHttpClientImpl$3;"]
    res = engine._match_rule(NET_RULE, data)
    assert res["risk_level"] == "medium", "库里的空实现不能直接判高"
    assert res["evidence"] == "partial"
    assert res["call_sites"] == []
    assert "第三方库" in (res.get("evidence_note") or "")


@pytest.mark.unit
def test_vendor_sdk_namespace_is_not_app_code(engine):
    """同厂商随包 SDK：com/netease/cloudmusic 与 com/netease/avsdk 同根，但后者不是 App 代码。

    实测网易云音乐 9.6.40：录音线程在 com.netease.avsdk、空实现证书校验在
    com.netease.cloud.nos，都被两级根域 com/netease 吞成"应用自有"，
    报告因此写成"应用自己关掉了证书校验"——客户一查类名就不认账。
    """
    data = _scan_pkg("com.netease.cloudmusic",
                     {API: {"Lcom/netease/avsdk/audio/NeAVAudioRecord;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "partial"
    assert res["risk_level"] == "medium", "同厂商 SDK 的采集不能保留高风险"
    assert res["call_sites"] == []
    assert res["library_call_sites"] == ["Lcom/netease/avsdk/audio/NeAVAudioRecord;"]


@pytest.mark.unit
def test_vendor_root_still_keeps_sibling_product_code_app(engine):
    """com/netease/cloud 是 SDK，但 com/netease/cloudmusic 自己的代码不能被连带降级。"""
    data = _scan_pkg("com.netease.cloudmusic",
                     {API: {"Lcom/netease/cloudmusic/social/fragment/RelativePeopleFragment;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "strong"
    assert res["risk_level"] == "high"
    assert res["call_sites"] == ["Lcom/netease/cloudmusic/social/fragment/RelativePeopleFragment;"]


@pytest.mark.unit
def test_own_company_domain_outside_package_prefix_stays_app(engine):
    """携程这类自有域包名（ctrip.android.view），代码在 ctrip/business/* 仍是自有代码。"""
    data = _scan_pkg("ctrip.android.view",
                     {API: {"Lctrip/business/imageloader/CtripImageLoader$1;"}})
    res = engine._match_rule(RULE, data)
    assert res["evidence"] == "strong"
    assert res["call_sites"] == ["Lctrip/business/imageloader/CtripImageLoader$1;"]
