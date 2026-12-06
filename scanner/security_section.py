# -*- coding: utf-8 -*-
"""组件与硬编码密钥：把两个"说了很久但报告里从来没有"的维度做成可复核结果。

为什么单独成节而不塞进 results：
- 规则引擎的 119 条规则有冻结锁与基准基线（560 项 / must_find 139），
  往里加条目会让基线漂移；这两类结论也不是"规则命中"。
- 组件与 CVE 的判断依据是「类描述符里存在这个包」+「本地漏洞库有这条 CVE」，
  证据链与规则命中不同，必须分开陈述，否则会被读成"确定存在漏洞"。

三条硬约束（写在这里，报告里也照这个说）：
1. 只证明组件在包内，不证明某个 CVE 影响这个包 —— 版本号取不到时不下结论；
2. 密钥只报模式命中并打码，是否真密钥、是否有效，需人工确认；
3. 取不到的东西（版本、调用是否发生）写进 limits，不靠默认值糊过去。
"""
import bisect
import json
import logging
import os

logger = logging.getLogger(__name__)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB_PATH = os.path.join(_ROOT, "data", "vulnerability_database.json")

MAX_FINDINGS = 40          # 报告里最多列这么多条，超出的只计数
MAX_STRINGS_FOR_SECRETS = 400000

# 只报凭据类模式：邮箱、手机号、内部 URL 这类低信号项在 DEX 字符串里到处都是，
# 混进报告只会让人核对半天最后发现是 UI 文案。宁少报，不制造噪声。
CREDENTIAL_TYPES = {
    "password", "secret_key", "api_key", "access_token", "refresh_token",
    "aws_key", "aws_secret", "gcp_key", "azure_key",
    "github_token", "gitlab_token", "slack_token", "stripe_key",
    "jwt_token", "private_key", "ssh_key",
    "database_url", "connection_string", "smtp_password", "webhook_url",
    "encryption_key", "oauth_secret", "id_card",
}

MIN_SECRET_LEN = 12       # 低于这个长度基本是误配（"password=" 后面没值）
MAX_SECRET_LEN = 256      # 高于这个长度是整段配置/映射表被当成 token

# 同一个库换了包名的少数情况：库里按老 group 记，实际包可能是新 group。
# 只收录"换了包名但确实是同一个库"的情况，并且证据里写明命中的是哪个包路径。
PREFIX_ALIASES = {
    "com.squareup.okhttp": ("com/squareup/okhttp3",),   # OkHttp 3/4 的包名
}


def _load_db(db_path: str = "") -> dict:
    path = db_path or DEFAULT_DB_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:               # 库缺失不该让扫描失败
        logger.warning("漏洞库读取失败 %s: %s", path, e)
        return {}


def _normalize_class(name) -> str:
    c = str(name or "").strip()
    if c.startswith("L"):
        c = c[1:]
    if c.endswith(";"):
        c = c[:-1]
    return c


def _count_prefix(sorted_paths, prefix: str) -> int:
    """统计以 prefix/ 开头的类描述符条数（边界精确，不做子串匹配）。"""
    lo = prefix + "/"
    hi = prefix + "0"                 # '/' 的下一个字符，确保只覆盖 prefix/... 区间
    return bisect.bisect_left(sorted_paths, hi) - bisect.bisect_left(sorted_paths, lo)


def build_component_inventory(scan_data: dict, db: dict = None) -> dict:
    """从类描述符反推"包内有哪些漏洞库覆盖的组件"，每条给可复核证据。"""
    db = db if db is not None else _load_db()
    comps_db = (db or {}).get("components") or {}
    classes = scan_data.get("all_classes") or []
    paths = sorted(_normalize_class(c) for c in classes if c)
    components = []
    for prefix, info in comps_db.items():
        path_form = prefix.replace(".", "/")
        forms = [path_form] + list(PREFIX_ALIASES.get(prefix, ()))
        n = 0
        matched = []
        sample = []
        for form in forms:
            hits = _count_prefix(paths, form)
            if hits:
                matched.append(form.replace("/", "."))
                n += hits
                if not sample:
                    i = bisect.bisect_left(paths, form + "/")
                    sample = paths[i:i + 2]
        if n <= 0:
            continue
        components.append({
            "package_prefix": prefix,
            "name": info.get("name") or prefix,
            "language": info.get("language", ""),
            "class_hits": n,
            "evidence": ["L%s;" % s for s in sample],
            "evidence_basis": "类描述符中存在该包路径（边界匹配，非子串）",
            "matched_prefixes": matched,
            "version": None,
            "version_source": "",
            "version_candidates": 0,
            "cve_count": len(info.get("vulnerabilities") or []),
        })
    # 版本证据：只从 DEX 字符串里的自述格式取，取不到就留 None（component_versions 内不猜）
    try:
        from scanner.component_versions import extract_versions
        found = extract_versions(scan_data, components, db)
    except Exception as e:                 # 版本提取失败不该让整节失败
        logger.warning("组件版本提取失败: %s", e)
        found = {}
    for comp in components:
        v = found.get(comp["package_prefix"]) or {}
        comp["version"] = v.get("version")
        comp["version_source"] = v.get("source") or ""
        comp["version_candidates"] = v.get("candidates", 0)
    components.sort(key=lambda x: (-x["class_hits"], x["package_prefix"]))
    return {
        "db_components": len(comps_db),
        "db_cves": (db or {}).get("total_cves", 0),
        "db_version": (db or {}).get("version", ""),
        "classes_scanned": len(paths),
        "components": components,
        "components_count": len(components),
    }


def match_vulnerabilities(inventory: dict, db: dict = None) -> dict:
    """给每个组件挂上库里的 CVE：取到版本就按影响区间判，取不到只到"需人工确认"。"""
    db = db if db is not None else _load_db()
    comps_db = (db or {}).get("components") or {}
    findings = []
    by_severity = {}
    try:
        from scanner.component_versions import verdict_for, major_lines
    except Exception:                      # 极端情况下退回旧口径
        verdict_for = None
        major_lines = None

    def _judge(version, expr, fixed, majors):
        if verdict_for is None:
            return "need_version_check", "组件在包内已确认；未取到版本号，不能断言受该 CVE 影响"
        try:
            return verdict_for(version, expr, fixed, majors)
        except TypeError:                  # 旧签名（无 major_set）
            return verdict_for(version, expr, fixed)

    for comp in inventory.get("components") or []:
        info = comps_db.get(comp["package_prefix"]) or {}
        version = comp.get("version") or ""
        vulns = info.get("vulnerabilities") or []
        majors = set()
        if major_lines is not None:
            majors = major_lines([v.get("affected_versions", "") for v in vulns])
        for v in vulns:
            sev = str(v.get("severity") or "unknown").lower()
            verdict, note = _judge(version, v.get("affected_versions", ""),
                                   v.get("fixed_version", ""), majors)
            by_severity[sev] = by_severity.get(sev, 0) + 1
            findings.append({
                "cve_id": v.get("cve") or v.get("cve_id") or "",
                "title": v.get("title") or v.get("cve") or "",
                "severity": sev,
                "description": v.get("description", ""),
                "affected_versions": v.get("affected_versions", ""),
                "fixed_version": v.get("fixed_version", ""),
                "component": comp["name"],
                "component_prefix": comp["package_prefix"],
                "component_in_package": True,
                "version": version or None,
                "version_source": comp.get("version_source") or "",
                "verdict": verdict,
                "verdict_note": note,
            })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    vorder = {"affected": 0, "not_affected": 1, "need_version_check": 2}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), vorder.get(x["verdict"], 9),
                                 x["component"], x["cve_id"]))
    affected = [f for f in findings if f["verdict"] == "affected"]
    not_affected = [f for f in findings if f["verdict"] == "not_affected"]
    need = [f for f in findings if f["verdict"] == "need_version_check"]
    return {
        "count": len(findings),
        "by_severity": by_severity,
        "need_version_check": len(need),
        "confirmed_affected": len(affected),
        "confirmed_not_affected": len(not_affected),
        "components_with_cves": sorted({f["component"] for f in findings}),
        "compared_versions": sorted({f["component"] for f in findings if f["version"]}),
        "findings": findings[:MAX_FINDINGS],
        "truncated": max(0, len(findings) - MAX_FINDINGS),
    }


def scan_strings_for_secrets(scan_data: dict) -> dict:
    """在 DEX 字符串里找密钥模式；只输出打码后的值，不输出原始行。"""
    strings = [str(s) for s in (scan_data.get("all_strings") or [])][:MAX_STRINGS_FOR_SECRETS]
    result = {
        "scanned_strings": len(strings),
        "count": 0,
        "findings": [],
        "dropped_weak_patterns": 0,
        "note": "只报凭据类模式并已打码；邮箱/手机号/内部 URL 这类弱信号不计入，"
                "以免制造噪声。是否真实有效凭据仍需人工确认，报告不展示原始字符串。",
    }
    if not strings:
        result["note"] = "本次扫描没有可读的字符串表（大包快速索引模式或解析失败），该维度未执行。"
        return result
    try:
        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        det = get_hardcoded_secret_detector()
        hits = det.scan_code("\n".join(strings), "dex-strings") or []
    except Exception as e:
        logger.warning("硬编码密钥扫描失败: %s", e)
        result["note"] = "密钥扫描模块异常，本维度未执行（不影响其他结果）。"
        return result
    kept = []
    for h in hits:
        if str(h.get("type")) not in CREDENTIAL_TYPES:
            continue
        val = str(h.get("matched_value") or "")
        n = int(h.get("value_length") or 0)
        # 凭据长度有边界：太短是误配、太长是整段配置/映射表被当成 token
        if n < MIN_SECRET_LEN or n > MAX_SECRET_LEN:
            continue
        if "\n" in val or "\r" in val:
            continue
        kept.append(h)
    seen = set()
    for h in kept:
        key = (h.get("type"), h.get("matched_value"))
        if key in seen:
            continue
        seen.add(key)
        if len(result["findings"]) >= MAX_FINDINGS:
            continue
        result["findings"].append({
            "type": h.get("type", ""),
            "name": h.get("name", ""),
            "severity": h.get("severity", ""),
            "masked_value": h.get("matched_value", ""),
            "length": h.get("value_length", 0),
        })
    result["count"] = len(seen)
    result["dropped_weak_patterns"] = len(hits) - len(kept)
    return result


def sdk_fingerprints(results) -> dict:
    """规则库识别到的 SDK 指纹（type=sdk）。

    这类命中和"漏洞库组件"是两套口径：前者只证明**包里有这个 SDK 的类**，
    没有 CVE 关联（不在本地 42 个组件库里），也不能证明调用了它的敏感接口；
    后者才能挂 CVE。两个清单必须分开列，否则读者会把"组件 6 个"读成"包里只有 6 个库"。
    """
    items = []
    seen = set()
    for r in results or []:
        if str(r.get("type") or "").lower() != "sdk":
            continue
        name = str(r.get("name") or "").strip()
        label = name.replace("集成", "").replace("SDK", "").strip() or name
        key = label or r.get("id")
        if not key or key in seen:
            continue
        seen.add(key)
        matched = (r.get("matched_items") or [""])[0]
        items.append({
            "rule_id": r.get("id") or "",
            "label": label,
            "risk": r.get("risk_level") or "",
            "evidence": r.get("evidence") or "",
            "evidence_note": str(matched)[:80],
        })
    return {
        "count": len(items),
        "items": items,
        "scope": "rule-fingerprint",
        "carried_into_risk": bool(items),  # 它们本身是规则命中，已经进过风险统计
        "note": "SDK 指纹只能证明包里有该 SDK 的类：这些不在本地漏洞库覆盖范围内，没有 CVE 关联，"
                "也不能据此断言调用了其敏感接口；要断言调用，看逐条结果里的证据级别与调用点。",
    }


def run_security_section(scan_data: dict, db_path: str = "", results=None) -> dict:
    """入口：组件 / CVE / 密钥三段，带口径与已知取不到的东西。"""
    db = _load_db(db_path)
    # iOS 包没有 DEX 类描述符（ipa_scanner 明确给 all_classes=[]），
    # 这时说"本包没有命中漏洞库覆盖的组件"是错的：不是没命中，是这段对 iOS 不适用。
    # 密钥段仍然成立——iOS 扫的是 Mach-O 里的字符串表，这条通路是通的。
    _plat = str(scan_data.get("platform") or "").lower()
    components_applicable = _plat not in ("ios",)
    components_note = "" if components_applicable else (
        "iOS 包没有 DEX 类描述符，组件与 CVE 两段不适用（iOS 侧看 Info.plist / ATS / URL Scheme 那几节）；"
        "密钥段照常执行，扫的是 Mach-O 字符串表。")
    inventory = build_component_inventory(scan_data, db)
    vulns = match_vulnerabilities(inventory, db)
    secrets = scan_strings_for_secrets(scan_data)
    sdks = sdk_fingerprints(results)
    sdks["note"] = (
        "SDK 指纹只能证明包里有该 SDK 的类：这 %d 个不在本地漏洞库（%d 组件）覆盖范围内，"
        "没有 CVE 关联，也不能据此断言调用了其敏感接口；要断言调用，看逐条结果里的证据级别与调用点。"
        % (sdks["count"], inventory["db_components"])
    )
    return {
        "components": inventory["components"],
        "components_count": inventory["components_count"],
        "components_applicable": components_applicable,
        "components_note": components_note,
        "db": {
            "components": inventory["db_components"],
            "cves": inventory["db_cves"],
            "version": inventory["db_version"],
        },
        "classes_scanned": inventory["classes_scanned"],
        "vulnerabilities": vulns,
        "sdk_fingerprints": sdks,
        "hardcoded_secrets": secrets,
        "carried_into_risk": False,
        "notes": [
            "组件存在性来自类描述符里的包路径（边界匹配），能在 APK 里逐条复核。",
            "SDK 指纹（规则库识别）与组件（漏洞库覆盖）是两套口径：前者 %d 个，没有 CVE 关联。"
            % sdks["count"],
            "CVE 判定：取到版本的组件按影响区间逐条判定（受影响 %d 条 / 不受影响 %d 条），"
            "未取到版本、或库内 CVE 跨多个大版本线的 %d 条仍标「需人工确认」；"
            "三种结论都不计入高/中/低风险统计，也不进整改优先级。"
            % (vulns["confirmed_affected"], vulns["confirmed_not_affected"],
               vulns["need_version_check"]),
            "本地漏洞库是快照（%d 组件 / %d 条 CVE），不是实时 NVD。"
            % (inventory["db_components"], inventory["db_cves"]),
            "密钥只报模式命中并打码，不展示原始字符串，是否有效需人工确认。",
        ] + ([components_note] if components_note else []),
        "limits": [
            "组件版本号：只认字符串里的自述格式（`okhttp/4.10.0`、`Name v1.71`、`artifact-version.jar`），"
            "取不到就写「未取到版本」；不从版本名、资源串等其他数字猜版本。"
            "同一组件下 CVE 若分属多个大版本线（如 Commons Text 1.x 与 Compress 3.x），"
            "版本号无法唯一归属到子库，即使取到也只标「需版本确认」。",
            "运行行为：静态分析不判断这些组件是否被真正调用。",
            "动态加载：插件化/加固包的二次加载代码不在 DEX 内，覆盖不到。",
        ],
    }
