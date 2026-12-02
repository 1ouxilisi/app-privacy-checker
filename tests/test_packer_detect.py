# -*- coding: utf-8 -*-
"""加固识别的守卫测试。

这些用例都用合成 APK（zip 中央目录 + 指定 apk 体积）构造，不依赖真实加固包：
一旦判定逻辑或权重被改动，测试会直接红。
真实包上的"不误报"由基准 15 样本的回归检查覆盖（docs/加固包处理与结论降级.md）。
"""
import zipfile

import pytest

from scanner.packer_detector import analyze, report_rows

MB = 1024 * 1024


def _make_apk(path, files):
    """按 (名字, 解压后大小) 造一个 zip，内容全 0 只为撑出 file_size"""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, size in files:
            zf.writestr(name, b"\x00" * size)
    return str(path)


def _plain_apk(tmp_path, extra=()):
    files = [
        ("classes.dex", 400 * 1024),
        ("classes2.dex", 300 * 1024),
        ("lib/arm64-v8a/libfoo.so", 1 * MB),
        ("assets/icon.png", 20 * 1024),
    ]
    files.extend(extra)
    return _make_apk(tmp_path / "plain.apk", files)


NORMAL_CLASSES = ["Lcom/example/app/MainActivity;", "Lokhttp3/OkHttpClient;"] + [
    "Lcom/example/mod%d/C%d;" % (i, i) for i in range(3000)
]


def test_plain_apk_not_flagged(tmp_path):
    """普通包：不能被判成加固，否则所有报告都会挂"结论受限" """
    apk = _plain_apk(tmp_path)
    info = analyze(apk, classes=NORMAL_CLASSES, apk_size=12 * MB)
    assert info["detected"] is False
    assert info["static_complete"] is True
    assert info["packer"] == ""
    assert info["evidence"] == []


def test_asset_heavy_app_not_flagged(tmp_path):
    """资源型应用（dex 占比低但类很多）：结构特征不应单独触发降级"""
    files = [
        ("classes.dex", 400 * 1024),
        ("assets/game.bundle", 25 * MB),
        ("assets/sound.ogg", 5 * MB),
    ]
    apk = _make_apk(tmp_path / "game.apk", files)
    classes = ["Lcom/game/mod%d/C%d;" % (i, i) for i in range(8000)]
    info = analyze(apk, classes=classes, apk_size=32 * MB)
    assert info["detected"] is False
    assert info["static_complete"] is True


def test_360_jiagu_by_lib(tmp_path):
    apk = _plain_apk(tmp_path, extra=[("lib/armeabi-v7a/libjiagu.so", 2 * MB)])
    info = analyze(apk, classes=["Lcom/stub/StubApp;"], apk_size=6 * MB)
    assert info["packer"] == "360 加固保"
    assert info["confidence"] == "high"
    assert info["static_complete"] is False
    assert any("libjiagu" in e for e in info["evidence"])


def test_tencent_legu_by_application_class(tmp_path):
    apk = _plain_apk(tmp_path, extra=[("lib/armeabi/libshella-2.10.6.6.so", 1 * MB)])
    info = analyze(apk, classes=["Lcom/tencent/StubShell/TxAppEntry;"],
                   app_class="com.tencent.StubShell.TxAppEntry", apk_size=6 * MB)
    assert info["packer"] == "腾讯乐固"
    assert info["static_complete"] is False
    assert any("TxAppEntry" in e for e in info["evidence"])


def test_ijiami_by_class_prefix(tmp_path):
    apk = _plain_apk(tmp_path)
    info = analyze(apk, classes=["Ls/h/e/l/l/S;", "Lcom/example/A;"], apk_size=6 * MB)
    assert info["packer"] == "爱加密"
    assert info["confidence"] == "high"


def test_bangcle_shell_by_apkwrapper(tmp_path):
    """真壳：com.secneo.apkwrapper + libSecShell，且 DEX 只剩壳类"""
    apk = _plain_apk(tmp_path, extra=[("lib/x86/libSecShell.so", 900 * 1024)])
    info = analyze(apk, classes=["Lcom/secneo/apkwrapper/ApplicationWrapper;", "Lx/a;"],
                   app_class="com.secneo.apkwrapper.ApplicationWrapper", apk_size=6 * MB)
    assert info["packer"] == "梆梆加固"
    assert info["static_complete"] is False


def test_bangcle_crypto_sdk_not_flagged(tmp_path):
    """知乎的真实形态：梆梆加密 SDK（CryptoTool + libdexhelper），DEX 完全可读，不是加固"""
    apk = _plain_apk(tmp_path, extra=[("lib/arm64-v8a/libdexhelper.so", 300 * 1024)])
    classes = ["Lcom/bangcle/CryptoTool;", "Lcom/bangcle/a$a;"] + [
        "Lcom/zhihu/mod%d/C%d;" % (i, i) for i in range(4000)
    ]
    info = analyze(apk, classes=classes, apk_size=12 * MB)
    assert info["detected"] is False
    assert info["static_complete"] is True
    assert any("梆梆" in n for n in info["sdk_notes"])


def test_baidu_face_sdk_not_flagged(tmp_path):
    """安居客的真实形态：libbaiduprotect_sdk-*.so 是百度人脸 SDK，不是百度加固"""
    apk = _plain_apk(tmp_path, extra=[
        ("lib/arm64-v8a/libbaiduprotect_sdk-e3d645a2fb40ae4f48e531ba709eaccfec3af7fd.so", 2 * MB),
    ])
    classes = ["Lcom/baidu/protect/crypto/lite/face/BuildConfig;"] + [
        "Lcom/anjuke/mod%d/C%d;" % (i, i) for i in range(3000)
    ]
    info = analyze(apk, classes=classes, apk_size=12 * MB)
    assert info["detected"] is False
    assert info["static_complete"] is True
    assert info["packer"] == ""


def test_baidu_shell_by_stub_application(tmp_path):
    """真壳：StubApplication + libbaiduprotect.so"""
    apk = _plain_apk(tmp_path, extra=[("lib/armeabi/libbaiduprotect.so", 800 * 1024)])
    info = analyze(apk, classes=["Lcom/baidu/protect/StubApplication;"], apk_size=6 * MB)
    assert info["packer"] == "百度加固"
    assert info["static_complete"] is False


def test_vmp_hint_does_not_degrade(tmp_path):
    """娜迦 VMP：方法体被虚拟化，但类与方法引用可读，不应把结论判成不完整"""
    apk = _plain_apk(tmp_path, extra=[("lib/armeabi/libchaosvmp.so", 500 * 1024)])
    classes = ["Lcom/example/mod%d/C%d;" % (i, i) for i in range(3000)]
    info = analyze(apk, classes=classes, apk_size=12 * MB)
    assert info["static_complete"] is True
    assert any("VMP" in n for n in info["sdk_notes"])


def test_unknown_shell_by_structure(tmp_path):
    """认不出厂商，但代码明显不在 DEX 里：必须降级，且不能瞎报厂商名"""
    apk = _plain_apk(tmp_path, extra=[
        ("assets/payload.dex", 900 * 1024),
        ("classes3.dex", 80 * 1024),
    ])
    info = analyze(apk, classes=["Ldalvik/system/DexClassLoader;", "Lcom/shell/a;"],
                   apk_size=30 * MB)
    assert info["detected"] is True
    assert info["packer"] == ""          # 未知壳不编造名字
    assert info["static_complete"] is False
    assert info["confidence"] in ("low", "medium", "high")


def test_runtime_jar_reported_as_gap(tmp_path):
    """知乎的真实形态：assets 里有 1.7MB 的广告 SDK jar，DEX 仍可读
    → 不判加固，但必须报"未覆盖"，否则等于假装扫过了"""
    apk = _plain_apk(tmp_path, extra=[("assets/bdxadsdk.jar", 1700 * 1024)])
    classes = ["Ldalvik/system/DexClassLoader;"] + [
        "Lcom/zhihu/mod%d/C%d;" % (i, i) for i in range(3000)
    ]
    info = analyze(apk, classes=classes, apk_size=12 * MB)
    assert info["detected"] is False
    assert info["static_complete"] is True
    assert info["coverage_gaps"] and "bdxadsdk.jar" in info["coverage_gaps"][0]
    assert "未扫描" in report_rows(info)[0][1]


def test_report_rows_text():
    complete = report_rows({"static_complete": True, "confidence": "none"})
    assert complete[0][0] == "代码完整度" and "完整" in complete[0][1]

    limited = report_rows({"static_complete": False, "confidence": "high", "packer": "360 加固保"})
    assert "受限" in limited[0][1] and "360 加固保" in limited[0][1]

    unknown = report_rows({})
    assert "未评估" in unknown[0][1]


def test_note_does_not_overclaim(tmp_path):
    """降级话术必须说清"不能据此判断"，不能写成"该应用未收集" """
    apk = _plain_apk(tmp_path, extra=[("lib/armeabi-v7a/libjiagu.so", 2 * MB)])
    info = analyze(apk, classes=["Lcom/stub/StubApp;"], apk_size=6 * MB)
    assert "不能据此判断" in info["note"]
