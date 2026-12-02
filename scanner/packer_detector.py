# -*- coding: utf-8 -*-
"""加固（壳）识别与静态结论降级。

为什么需要这个模块
------------------
加固（360 加固保 / 腾讯乐固 / 爱加密 / 梆梆 / 阿里聚安全 / 娜迦 …）会把真实业务
DEX 加密后放到 assets 或 native 段，运行时由壳在内存里解密并交给 ClassLoader。
静态扫描器看到的 classes.dex 里只剩壳的几百个类，规则命中的是壳，不是业务代码。

这会产出一个比"漏报"更糟的结果：给一个加固包出了一份"干净"的报告。
本模块只做两件事——
  1. 认出这个包被什么加固（有证据，可复核）；
  2. 把"静态结论是否完整"这个判断显式写进报告，让结论降级而不是假装完整。

刻意不做的事
------------
不做脱壳。脱壳是另一个量级的工作（内存 dump / ART 方法抽取），在没有真机、
没有 Frida 的环境里做只会产出一个不可信的东西。这里承认边界，比假装覆盖更有用。

用法
----
    from scanner.packer_detector import analyze
    info = analyze(apk_path, classes=all_classes, app_class="com.stub.StubApp")
    info["detected"]      # bool
    info["packer"]        # "360 加固保" / "" 
    info["static_complete"]  # False 表示静态结论不完整，报告必须降级

    # 也可独立跑： python scanner/packer_detector.py some.apk
"""
import os
import re
import sys
import zipfile

# 每个特征 = 一次独立的事实观察；weight 只用于汇总置信度，不用来"凑分"
# classes: 类描述符前缀（DEX 里的 Lxxx/yyy; 形式）
# libs:    so 文件名前缀（不含 lib/abi 路径）
# apps:    AndroidManifest 里 application android:name 的值
SIGNATURES = [
    {
        "name": "360 加固保", "vendor": "奇虎 360", "weight": 6,
        "classes": ("Lcom/stub/StubApp;", "Lcom/qihoo/util/", "Lcom/stub/"),
        "libs": ("libjiagu",),
        "apps": ("com.stub.StubApp",),
    },
    {
        "name": "腾讯乐固", "vendor": "腾讯", "weight": 6,
        "classes": ("Lcom/tencent/StubShell/", "Lcom/tencent/Shell/"),
        "libs": ("libshella", "libshellx", "libshell-super", "libtosprotection"),
        "apps": ("com.tencent.StubShell.TxAppEntry",),
    },
    {
        "name": "爱加密", "vendor": "爱加密", "weight": 6,
        # 只用 s.h.e.l.l 与 com.ijiami 这类强特征：Lcom/shell/ 太通用，
        # 会把业务自己写的 com.shell 包误判成加固（测试里踩过）
        "classes": ("Ls/h/e/l/l/", "Lcom/ijiami/"),
        "libs": ("libexec.so", "libexecmain", "libijiami"),
        "apps": ("s.h.e.l.l.S",),
    },
    {
        "name": "梆梆加固", "vendor": "梆梆安全", "weight": 6,
        "classes": ("Lcom/secneo/apkwrapper/",),
        "libs": ("libsecexe", "libsecmain", "libSecShell"),
        # 梆梆的加密 SDK（CryptoTool / libDexHelper）也常出现在未加固的应用里，
        # 例如知乎：只装加密库，DEX 完全可读。这类只作提示，不作加固判定。
        "hint_classes": ("Lcom/bangcle/",),
        "hint_libs": ("libDexHelper",),
        "apps": ("com.secneo.apkwrapper.ApplicationWrapper",),
    },
    {
        "name": "阿里聚安全", "vendor": "阿里云", "weight": 5,
        "classes": ("Lcom/ali/mobisecenhance/",),
        "libs": ("libmobisec", "libzuma"),
        "apps": ("com.ali.mobisecenhance.StubApplication",),
    },
    {
        "name": "娜迦加固", "vendor": "娜迦信息", "weight": 5,
        "classes": (),
        "libs": ("libchaosvmp", "libddog", "libfdog"),
        "apps": (),
        "vmp": True,
    },
    {
        "name": "百度加固", "vendor": "百度", "weight": 5,
        # 加固壳用 StubApplication + libbaiduprotect.so；
        # 百度人脸/安全 SDK 的 libbaiduprotect_sdk-xxx.so、com/baidu/protect/crypto/*
        # 与之同前缀，只能算提示（安居客踩过这个坑）
        "classes": ("Lcom/baidu/protect/StubApplication;",),
        "libs": ("libbaiduprotect.so",),
        "hint_classes": ("Lcom/baidu/protect/",),
        "hint_libs": ("libbaiduprotect",),
        "apps": (),
    },
    {
        "name": "网易易盾加固", "vendor": "网易", "weight": 4,
        "classes": (),
        "libs": ("libnesec", "libnems"),
        "apps": (),
    },
    {
        "name": "几维安全", "vendor": "几维", "weight": 4,
        "classes": (),
        "libs": ("libkwscmm", "libkwsgmain"),
        "apps": (),
    },
]

# 结构特征：不指向具体厂商，但能说明"代码没全在 DEX 里"
_ASSET_CODE_RE = re.compile(r"^assets/.*\.(dex|jar|odex|apk)$", re.I)
_LOADER_HINTS = (
    "Ldalvik/system/DexClassLoader;",
    "Ldalvik/system/InMemoryDexClassLoader;",
    "Ldalvik/system/BaseDexClassLoader;",
)


def _zip_meta(apk_path):
    """只读中央目录与必要的少量字节，不解压整包"""
    meta = {"file_list": [], "dex_sizes": {}, "asset_code": [], "lib_names": [],
            "apk_size": 0}
    try:
        meta["apk_size"] = os.path.getsize(apk_path)
    except Exception:
        pass
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                name = info.filename
                meta["file_list"].append(name)
                low = name.lower()
                if re.match(r"^classes\d*\.dex$", low):
                    meta["dex_sizes"][name] = info.file_size
                elif _ASSET_CODE_RE.match(low):
                    meta["asset_code"].append((name, info.file_size))
                elif low.startswith("lib/") and low.endswith(".so"):
                    meta["lib_names"].append(os.path.basename(low))
    except Exception:
        pass
    return meta


def _hit_classes(prefixes, classes):
    """返回命中的类（最多留 3 条做证据，但计数是全集）"""
    if not prefixes or not classes:
        return [], 0
    hits = []
    count = 0
    for c in classes:
        for p in prefixes:
            if c.startswith(p):
                count += 1
                if len(hits) < 3:
                    hits.append(c)
                break
    return hits, count


def _hit_libs(prefixes, lib_names):
    """so 文件名大小写不固定（libDexHelper.so / libshella-2.10.6.6.so），统一小写比"""
    hits = []
    for lib in lib_names:
        low = lib.lower()
        for p in prefixes:
            if low.startswith(p.lower()):
                if lib not in hits:
                    hits.append(lib)
                break
    return hits


def _fmt_mb(nbytes):
    return "%.1f MB" % (nbytes / 1024.0 / 1024.0) if nbytes else "0 MB"


def analyze(apk_path=None, file_list=None, classes=None, app_class=None, apk_size=None):
    """识别加固并把"静态结论是否完整"算出来。

    所有入参都可注入（apk_path 可省），便于单测用合成数据覆盖各厂商特征，
    不必准备真实加固包。
    """
    classes = list(classes or [])
    app_class = (app_class or "").strip()

    empty_meta = {"file_list": [], "dex_sizes": {}, "asset_code": [], "lib_names": [], "apk_size": 0}
    meta = _zip_meta(apk_path) if apk_path else empty_meta

    if file_list is None:
        file_list = meta.get("file_list") or []
    if apk_size is None:
        apk_size = meta.get("apk_size") or 0
    lib_names = meta.get("lib_names") or [
        os.path.basename(f) for f in file_list
        if f.lower().startswith("lib/") and f.lower().endswith(".so")]
    dex_sizes = meta.get("dex_sizes") or {}
    asset_code = meta.get("asset_code") or []

    evidence = []
    sdk_notes = []
    matched_packer = ""
    matched_vendor = ""
    score = 0

    # ---------- 0. DEX 是否真的可读（决定"加固"成立与否的硬条件） ----------
    # 壳加密后 classes.dex 里只剩几百个壳类，dex 体积占比也会异常低。
    # 反过来，只要能解析出成千上万个类、DEX 占比正常，就说明代码没被加密，
    # 这时再命中厂商特征只能是它家附带的安全/加密 SDK，不算加固。
    dex_total = sum(dex_sizes.values())
    apk_mb = (apk_size or 0) / 1024.0 / 1024.0
    dex_ratio = (dex_total / float(apk_size)) if apk_size else 0.0
    dex_readable = len(classes) >= 1500 and dex_ratio >= 0.05

    # ---------- 1. 厂商特征 ----------
    best = None
    for sig in SIGNATURES:
        sig_score = 0
        sig_ev = []

        cls_hits, cls_count = _hit_classes(sig.get("classes") or (), classes)
        if cls_hits:
            sig_score += sig["weight"]
            sig_ev.append("类路径命中 %s（%d 个类，如 %s）" % (
                sig["name"], cls_count, cls_hits[0]))

        lib_hits = _hit_libs(sig.get("libs") or (), lib_names)
        if lib_hits:
            sig_score += sig["weight"]
            sig_ev.append("原生库命中 %s" % "、".join(lib_hits[:3]))

        if app_class and app_class in (sig.get("apps") or ()):
            sig_score += sig["weight"]
            sig_ev.append("AndroidManifest 的 application 指向壳类 %s" % app_class)

        # 只命中"厂商加密 SDK"（非壳）时，单独记一条提示，不参与降级
        if not sig_score:
            hint_libs = _hit_libs(sig.get("hint_libs") or (), lib_names)
            hint_cls, hint_n = _hit_classes(sig.get("hint_classes") or (), classes)
            if hint_libs or hint_cls:
                sdk_notes.append("%s 的加密/安全类库（%s），非壳" % (
                    sig["name"], "、".join((hint_libs + hint_cls)[:2])))
            continue

        if dex_readable:
            # DEX 可读 → 同样只能解释为 SDK；娜迦这类 VMP 单独提示方法体被保护
            if sig.get("vmp"):
                sdk_notes.append(
                    "检测到 %s 的 VMP 特征，\n部分方法体可能在运行时被虚拟化执行；"
                    "API 引用在 DEX 中仍可读，规则覆盖不受影响，但运行时行为无法从静态确认。" % sig["name"])
            else:
                sdk_notes.append(
                    "%s 特征仅来自库/类前缀，但 DEX 可完整读取（%d 个类，占包体 %.1f%%），"
                    "判为其安全 SDK 而非加固" % (sig["name"], len(classes), dex_ratio * 100))
            continue

        if best is None or sig_score > best[0]:
            best = (sig_score, sig, sig_ev)

    if best:
        score += best[0]
        matched_packer = best[1]["name"]
        matched_vendor = best[1].get("vendor", "")
        evidence.extend(best[2])

    # ---------- 2. 结构特征（代码没全在 DEX 里） ----------
    coverage_gaps = []
    big_assets = [(n, s) for n, s in asset_code if s >= 300 * 1024]
    if big_assets:
        n, s = big_assets[0]
        if dex_readable:
            # DEX 能读全，说明这不是壳，而是"随包携带、运行时加载"的代码容器
            # （典型是广告 SDK 的 jar）。不降级，但必须报未覆盖，否则等于假装扫过了。
            coverage_gaps.append("%s（%s）为运行时加载的代码容器，未纳入本次静态扫描" % (n, _fmt_mb(s)))
        else:
            score += 2
            evidence.append("assets 内有代码容器 %s（%s），业务代码可能延迟解密加载" % (n, _fmt_mb(s)))

    if apk_mb >= 10 and dex_ratio < 0.02 and (len(classes) < 500 or not classes):
        score += 3
        evidence.append("DEX 总体积仅占安装包 %.1f%%（%s / %s），且只解析到 %d 个类" % (
            dex_ratio * 100, _fmt_mb(dex_total), _fmt_mb(apk_size or 0), len(classes)))

    if classes and big_assets and not dex_readable:
        loader_hits = [h for h in _LOADER_HINTS if any(h in c for c in classes)]
        if loader_hits:
            score += 1
            evidence.append("DEX 内出现动态加载入口 %s，与 assets 代码容器同时存在" % loader_hits[0])

    # ---------- 3. 置信度 ----------
    if score >= 6:
        confidence = "high"
    elif score >= 4:
        confidence = "medium"
    elif score >= 2:
        confidence = "low"
    else:
        confidence = "none"

    detected = confidence != "none"
    static_complete = score < 2

    if static_complete:
        note = "未发现加固特征，DEX 中的类与方法可被规则完整遍历。"
        if coverage_gaps:
            note += "另未覆盖：%s。" % "；".join(coverage_gaps[:2])
        if sdk_notes:
            note += "（另：%s，不影响本次静态覆盖。）" % "；".join(sdk_notes[:2])
    elif confidence == "low":
        note = ("发现 %s，但不足以确认加固。静态结论可能不完整，"
                "建议人工确认是否存在壳或动态加载。" % ("、".join(evidence[:2]) or "弱结构特征"))
    else:
        note = ("检测到加固特征（%s，置信度 %s）。业务 DEX 可能被加密或抽取，"
                "本次静态扫描覆盖的是壳层与未被加密的部分，"
                "不能据此判断应用整体“未收集”某类信息。" % (
                    matched_packer or "未知壳", {"high": "高", "medium": "中"}.get(confidence, confidence)))

    metrics = {
        "apk_size": apk_size or 0,
        "dex_total": dex_total,
        "dex_ratio": round(dex_ratio, 4),
        "dex_readable": dex_readable,
        "dex_files": len(dex_sizes) or None,
        "classes": len(classes),
        "asset_code_files": len(asset_code),
        "native_libs": len(lib_names),
    }

    return {
        "detected": detected,
        "packer": matched_packer,
        "vendor": matched_vendor,
        "confidence": confidence,
        "score": score,
        "evidence": evidence[:6],
        "sdk_notes": sdk_notes[:4],
        "coverage_gaps": coverage_gaps[:3],
        "static_complete": static_complete,
        "note": note,
        "metrics": metrics,
    }


def report_rows(info):
    """给 PDF / Excel / Markdown 用的两行结论（键, 值）"""
    if not info:
        return [("代码完整度", "未评估")]
    if info.get("static_complete"):
        gaps = info.get("coverage_gaps") or []
        if gaps:
            return [("代码完整度", "DEX 完整；另有 %d 个运行时代码容器未扫描" % len(gaps))]
        return [("代码完整度", "完整（未发现加固特征）")]
    conf = {"high": "高", "medium": "中", "low": "低"}.get(info.get("confidence"), "-")
    label = info.get("packer") or "未知壳/动态加载"
    return [("代码完整度", "受限 —— 检测到%s（置信度 %s）" % (label, conf))]


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python scanner/packer_detector.py <apk>")
        sys.exit(2)
    path = sys.argv[1]
    res = analyze(path)
    print("包体: %s" % _fmt_mb(res["metrics"]["apk_size"]))
    print("结论: %s" % ("加固：" + (res["packer"] or "未知壳") if res["detected"] else "未发现加固特征"))
    print("置信度: %s（score=%s）" % (res["confidence"], res["score"]))
    print("静态结论: %s" % ("完整" if res["static_complete"] else "不完整，报告需降级"))
    for e in res["evidence"]:
        print("  - %s" % e)
    print("说明: %s" % res["note"])
