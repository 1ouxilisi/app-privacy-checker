# -*- coding: utf-8 -*-
"""报告章节契约与共享数据构造。

同一份扫描，客户选 word / pdf / html / markdown 任一格式，拿到的章节必须一样。
本模块只做两件事：
1. 定义章节清单与每种格式的覆盖集（CSV/JSON 是数据载体，不套章节）；
2. 把各章节需要的行数据从 scan_data / results 里一次算好，四种导出器共用。

口径原则：章节里出现的每个数字都要能在别处复核。OWASP 映射不是「人工判定结论」，
而是按规则 ID 的显式映射表算出来的命中数，表下注明依据，客户可以对着详细结果数。
"""

from datetime import datetime

SECTION_KEYS = (
    "app_info",
    "summary",
    "details",
    "permissions",
    "perm_map",
    "privacy_policy",
    "remediation",
    "components",
    "owasp",
    "disclaimer",
)

SECTION_TITLES = {
    "app_info": "应用基本信息",
    "summary": "检测结果汇总",
    "details": "详细检测结果",
    "permissions": "声明权限清单",
    "perm_map": "权限申请点对照表",
    "privacy_policy": "隐私政策文件检测",
    "remediation": "整改建议汇总",
    "components": "组件与硬编码密钥",
    "owasp": "OWASP Mobile Top 10 映射",
    "disclaimer": "免责声明",
}

# 文档型格式：必须覆盖全部 10 章
DOC_FORMATS = ("word", "pdf", "html", "markdown")
# 数据型格式：明细表 / 原始结构 / 多 sheet 工作簿，不套章节，但要在用户手册里写明
DATA_FORMATS = ("csv", "json", "excel")
# 全部报告格式（与 main.SCAN_FORMATS 必须一致，tests/test_report_section_parity.py 断言）
REPORT_FORMATS = ("word", "pdf", "html", "json", "csv", "excel", "markdown")

FORMAT_SECTIONS = {fmt: frozenset(SECTION_KEYS) for fmt in DOC_FORMATS}

# 唯一的章节顺序：四种文档型必须按这个顺序、用「一、」到「十、」渲染。
# 「章节都有」不等于「报告一样」——客户并排看两份报告，第 5 章一处是权限对照、
# 另一处是组件，就会认为工具换了个东西。顺序与编号只在这里定义一次。
SECTION_ORDER = SECTION_KEYS
_NUMERALS = ("一", "二", "三", "四", "五", "六", "七", "八", "九", "十")


def numbered_sections():
    """[(key, '一、应用基本信息'), ...]，顺序与编号的唯一来源。"""
    return [(k, "%s、%s" % (_NUMERALS[i], SECTION_TITLES[k]))
            for i, k in enumerate(SECTION_ORDER)]


def heading(key):
    """单章的带编号标题，如 heading('summary') -> '二、检测结果汇总'。"""
    for k, text in numbered_sections():
        if k == key:
            return text
    raise KeyError(key)


def strip_heading(text):
    """把「五、权限申请点对照表（4）」归一成「权限申请点对照表」，供顺序校验比对。"""
    s = str(text or "").strip()
    for i, num in enumerate(_NUMERALS):
        head = num + "、"
        if s.startswith(head):
            s = s[len(head):]
            break
    s = s.split("（")[0].split("(")[0].strip()
    return s


def missing_sections(fmt, seen):
    """返回该格式契约里有、实际产物里没出现的章节 key。"""
    want = FORMAT_SECTIONS.get(fmt)
    if want is None:
        return []
    return [k for k in SECTION_KEYS if k in want and k not in set(seen)]


def disclaimer_text(tool_name, version, scan_data=None):
    """免责声明。授权范围随平台走：iOS 报告不能写「仅限 Android 应用」。"""
    target = "iOS 应用" if str((scan_data or {}).get("platform") or "").lower() == "ios" else "Android 应用"
    return (
        "本报告由 %s v%s 自动生成，仅供参考。检测结果基于静态代码分析，"
        "可能存在误报或漏报。实际合规情况请结合人工审核和动态测试综合判断。"
        "本工具仅限用于检测自己拥有或已获书面授权的 %s。"
        % (tool_name, version, target)
    )


def scan_time(scan_data, fmt="%Y-%m-%d %H:%M:%S"):
    """检测时刻（扫描完成时间），四格式共用。

    报告里的「检测时间」必须指向扫描本身，而不是导出报告那一刻——否则客户
    拿 11:30 的扫描结果在 14:00 导出，报告写 14:00，与日志和样本时间戳对不上，
    整份报告就失去可复核性。扫描端没记录时才回退到当前时刻。
    """
    raw = str((scan_data or {}).get("scanned_at") or "").strip()
    if raw:
        try:
            return datetime.strptime(raw.replace("T", " ")[:19],
                                     "%Y-%m-%d %H:%M:%S").strftime(fmt)
        except Exception:
            return raw.replace("T", " ")[:19]
    return datetime.now().strftime(fmt)


def packer_limited(scan_data):
    """本包是否加固（static_complete=False）——P0 降 P1 的唯一判据。

    七种输出都从这里取：早先 CSV 那条路径没接 scan_data，同一个加固包
    在 JSON 里是 P1、在 CSV 里还是 P0，客户并排看两份会以为改了一次。
    """
    pk = (scan_data or {}).get("packer") or {}
    return pk.get("static_complete") is False


def rule_scope(scan_data):
    """这套规则库在本包上跑不跑得起来——报告里「规则 N 条」必须带这个前提。

    rules/ 的 119 条按类型分：api 26 / string 24 / component 4 / permission 15 /
    sdk 50。iOS 包没有 DEX 方法与调用点、没有 AndroidManifest、没有
    android.permission.*，对应类型的规则拿到的是空输入或另一套命名，恒不命中；
    只有 string 类（24 条）读 all_strings，iOS 的 Mach-O 字符串池正好是它的输入。
    报告若只印「规则 119 条」，读者会以为 119 条都判过一遍。
    """
    rs = (scan_data or {}).get("ruleset") or {}
    total = int(rs.get("rules") or 0)
    platform = str((scan_data or {}).get("platform") or "android").lower()
    types = rs.get("types") or {}
    if not types:
        # 旧报告数据里没有类型分布：只有在"同一套规则"（条数与指纹都对得上）时
        # 才敢用默认目录的分布补齐，否则宁可只说"字符串类可用"不报数字。
        try:
            from scanner import ruleset as _rs_mod
            _info = _rs_mod.ruleset_info()
            if total == int(_info.get("rules") or 0) and (
                    not rs.get("sha256") or rs.get("sha256") == _info.get("sha256")):
                types = _info.get("types") or {}
        except Exception:
            types = {}
    if platform == "ios":
        if types:
            live = int(types.get("string") or 0)
            dead = total - live
            note = ("规则库 %d 条：%d 条字符串规则照常匹配 Mach-O 字符串；"
                    "其余 %d 条读 DEX 方法/调用点、AndroidManifest 组件与 Android 权限名，"
                    "iOS 包没有这些输入，恒不命中。iOS 结论主要来自 Info.plist 权限声明、"
                    "SDK 指纹与 ATS 配置。" % (total, live, dead))
        else:
            live = None
            note = ("规则库按 Android DEX / Manifest 设计；iOS 包只提供 Mach-O 字符串，"
                    "字符串类规则照常匹配，其余类型规则没有输入。")
        # App Store 下发的 IPA 是可执行文件加密的（cryptid=1）：__TEXT 段是密文，
        # 字符串池抽出来的是随机字节。此时「字符串规则照常匹配」这句必须收回，
        # 否则报告会把「读不到明文」当成「包里没有」。
        enc = (scan_data or {}).get("binary_encryption") or {}
        if enc.get("encrypted"):
            note += ("另：包内可执行文件为 FairPlay 加密（cryptid=1），__TEXT 段是密文，"
                     "字符串池内容是随机字节，不能作为结论依据——本次 iOS 结论只覆盖 "
                     "Info.plist 权限声明、ATS 配置与 URL Scheme；要按字符串类规则判，"
                     "需提供已解密的 IPA（自编译 Debug 包或越狱设备 dump）。")
        return {"platform": "ios", "total": total, "applicable": live, "note": note,
                "encrypted": bool(enc.get("encrypted"))}
    return {"platform": platform, "total": total, "applicable": total, "note": ""}


def rule_count_text(scan_data):
    """报告里「规则条数」这一格：数字之外要带平台前提，一行内可读完。"""
    sc = rule_scope(scan_data)
    if sc["platform"] == "ios":
        if sc["applicable"] is None:
            return "%d（iOS 仅字符串类规则可用）" % sc["total"]
        return "%d（iOS 仅 %d 条字符串规则可用）" % (sc["total"], sc["applicable"])
    return str(sc["total"] or "-")


def rule_scope_note(scan_data):
    return rule_scope(scan_data)["note"]


def rule_scope_short(scan_data):
    """一行内的平台提示，塞进「规则集指纹」那一格用；Android 返回空串。"""
    if rule_scope(scan_data)["platform"] != "ios":
        return ""
    line = "仅字符串类规则可用；其余读 DEX / AndroidManifest / Android 权限名，iOS 无输入"
    if rule_scope(scan_data).get("encrypted"):
        line += "；包体加密，字符串池不可信"
    return line


def ruleset_line(scan_data):
    """「规则集指纹」这一格：指纹 + 条数，iOS 上还要带上平台提示。

    指纹回答「拿哪套规则判的」，但 iOS 包只有字符串类规则真跑得到——只印指纹
    会让读者以为 119 条都判过一遍。这一行是四格式与 README 共用的唯一入口。
    """
    from scanner import ruleset
    rs = (scan_data or {}).get("ruleset") or {}
    line = ruleset.describe(rs) if rs.get("sha256") else "未记录"
    short = rule_scope_short(scan_data)
    if short:
        line += "；" + short
    return line


def priority_rows(results, scan_data=None):
    """P0/P1/P2：同一套判据，所有输出格式共用（含 Markdown）。"""
    from scanner import priority
    return priority.assign(results or [], packer_limited=packer_limited(scan_data))


def priority_stat(results, scan_data=None):
    from scanner import priority
    return priority.counts(priority_rows(results, scan_data))


# ---------------------------------------------------------------- 共享数据

def declared_permissions(scan_data):
    """Manifest 里声明的权限（字符串列表）。"""
    out = []
    for p in (scan_data or {}).get("permissions") or []:
        name = p.get("name") if isinstance(p, dict) else p
        if name:
            out.append(str(name))
    return out


def permission_map_rows(scan_data, results):
    """权限申请点对照表：哪条权限、谁在申请、证据到哪一级（与 html/docx 同源）。"""
    from scanner import permission_view

    basic = (scan_data or {}).get("basic_info") or {}
    pkg = str(basic.get("package_name") or (scan_data or {}).get("package_name") or "")
    return permission_view.permission_rows(results or [], pkg)


def _displayed_origins(row):
    from scanner import permission_view

    return permission_view.displayed_origins(row)


def permission_table_rows(scan_data, results):
    """声明权限清单里按条展示的行（一条检测结果一行，权限名合并）。"""
    rows = []
    for row in permission_map_rows(scan_data, results):
        rows.append({
            "perm": " / ".join(row.get("perms") or []),
            "risk": row.get("risk") or "",
            "level": row.get("level") or "",
            "classes": "；".join((row.get("classes") or [])[:2]) or "—",
            "origins": "、".join(_displayed_origins(row)) or "—",
            "id": row.get("id") or "",
        })
    return rows


def privacy_policy_files(scan_data):
    return [str(x) for x in ((scan_data or {}).get("privacy_policy_files") or [])]


def privacy_policy_view(scan_data):
    """隐私政策章的统一视图：包内文件 / 字符串里的政策链接 / 文本提及。

    三路的判据在 scanner/privacy_channels.py，Android 与 iOS 共用一份：
    Android 的文件来自 zip 条目名、字符串来自 DEX；iOS 的文件来自解包目录、
    字符串来自 Mach-O（含 UTF-8 那一路）。早先 iOS 提取了 `privacy_policy_urls`
    但没有任何渲染器读它，报告永远写「未检测到文件」——扫描做了、读者看不见，
    等于没做；Android 则只看文件名，同一个包在两个平台上会得到不同结论。
    """
    sc = scan_data or {}
    platform = str(sc.get("platform") or "android").lower()
    files = [str(x) for x in (sc.get("privacy_policy_files") or [])]
    urls = [str(x) for x in (sc.get("privacy_policy_urls") or [])]
    mentions = [str(x) for x in (sc.get("privacy_policy_mentions") or [])]
    if platform == "ios":
        enc = sc.get("binary_encryption") or {}
        if enc.get("encrypted"):
            empty_note = ("包内可执行文件为 FairPlay 加密（cryptid=1）：__TEXT 段是密文，"
                          "字符串这一路读不到明文，三栏为空**不能**说明包里没有政策。"
                          "请提供已解密的 IPA 复扫，或按 Info.plist 权限声明、ATS 配置与"
                          "App Store 隐私标签核对。")
        else:
            empty_note = ("包内文件名与可执行文件字符串里都没有政策链接或协议文本。"
                          "这不等于应用没有隐私政策——iOS 多在运行时从网络加载，"
                          "或以富文本形式在应用内展示；建议确认应用内入口与 App Store 隐私标签是否一致。")
    else:
        empty_note = ("包内文件名、DEX 字符串里的链接与协议措辞都没有命中。这不等于应用没有隐私政策——"
                      "很多应用是运行时从网络加载，或以 WebView 展示；建议确认应用内与官网入口是否可达、"
                      "内容是否与实际收集行为一致。")
    return {
        "platform": platform,
        "files": files,
        "urls": urls,
        "mentions": mentions,
        "empty": not (files or urls or mentions),
        "empty_note": empty_note,
    }


def remediation_rows(results, scan_data=None):
    """整改建议：按 P0 → P2 排，同级再按风险；每行带 priority 与理由。

    排序与徽标必须和「整改顺序」块同一判据，否则第七章说「先改这条」、
    上面的 P0 清单却是另一条。scan_data 省略时按未加固处理（与旧行为一致）。
    """
    rows = priority_rows(results, scan_data)
    by_id = {r.get("id"): r for r in rows if r.get("id")}
    risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    prio_order = {"P0": 0, "P1": 1, "P2": 2}
    items = [r for r in (results or []) if r.get("suggestion")]
    items.sort(key=lambda x: (
        prio_order.get((by_id.get(x.get("id")) or {}).get("priority"), 9),
        risk_order.get(x.get("risk_level", "info"), 99)))
    out = []
    for r in items:
        p = by_id.get(r.get("id")) or {}
        out.append({
            "id": r.get("id") or "",
            "name": r.get("name") or "",
            "risk": r.get("risk_level_cn") or r.get("risk_level") or "",
            "suggestion": r.get("suggestion") or "",
            "priority": p.get("priority") or "",
            "priority_reason": p.get("reason") or "",
            "priority_action": p.get("action") or "",
        })
    return out


def security_view(scan_data):
    sec = (scan_data or {}).get("security") or {}
    if not sec:
        return None
    db = sec.get("db") or {}
    vul = sec.get("vulnerabilities") or {}
    secrets = sec.get("hardcoded_secrets") or {}
    sdk = sec.get("sdk_fingerprints") or {}
    return {
        "error": sec.get("error") or "",
        "db_components": db.get("components", 0),
        "db_cves": db.get("cves", 0),
        "db_version": db.get("version", "-"),
        "classes_scanned": sec.get("classes_scanned", 0),
        "components": sec.get("components") or [],
        "components_applicable": sec.get("components_applicable"),
        "components_note": sec.get("components_note") or "",
        "vul_count": vul.get("count", 0),
        "vul_findings": vul.get("findings") or [],
        "confirmed_affected": vul.get("confirmed_affected", 0),
        "confirmed_not_affected": vul.get("confirmed_not_affected", 0),
        "need_version_check": vul.get("need_version_check", 0),
        "secrets_scanned": secrets.get("scanned_strings", 0),
        "secrets_count": secrets.get("count", 0),
        "sdk_count": sdk.get("count", 0),
        "sdk_labels": [str((i or {}).get("label") or "") for i in (sdk.get("items") or [])],
    }


def component_version_text(comp):
    """组件版本这一格：取到就写版本 + 原始证据串，取不到写「未取到版本」。

    四种格式共用同一句，避免「docx 写 1.71、PDF 写未取到」这种漂移。
    """
    comp = comp or {}
    version = comp.get("version")
    if not version:
        return "未取到版本"
    src = str(comp.get("version_source") or "").strip()
    if src:
        return "%s（证据：%s）" % (version, src[:80])
    return str(version)


CVE_VERDICT_LABELS = {
    "affected": "受影响",
    "not_affected": "不受影响",
    "need_version_check": "需版本确认",
}


def cve_verdict_text(finding):
    """CVE 判定这一格：受影响 / 不受影响带版本，需确认不带结论。"""
    f = finding or {}
    verdict = str(f.get("verdict") or "need_version_check")
    version = str(f.get("version") or "")
    if verdict == "affected":
        return "受影响（版本 %s）" % version if version else "受影响"
    if verdict == "not_affected":
        return "不受影响（版本 %s）" % version if version else "不受影响"
    return "需版本确认"


def cve_stat_text(vul):
    """一句话讲清三类结论各多少条，四种格式共用。"""
    vul = vul or {}
    return ("受影响 %d 条 / 不受影响 %d 条 / 需版本确认 %d 条"
            % (vul.get("confirmed_affected", 0),
               vul.get("confirmed_not_affected", 0),
               vul.get("need_version_check", 0)))


def components_empty_note(view):
    """组件章为空时的说明，四种格式共用同一句，避免口径漂移。"""
    if not view:
        return "本节未执行。"
    if view.get("components_applicable") is False:
        return view.get("components_note") or "本节对当前平台不适用。"
    return ("本包没有命中漏洞库覆盖的组件（%s 个组件的类路径均未出现）。"
            "这不等于没有第三方组件，只说明这份库不认识它们。"
            % (view.get("db_components", 0) or 0))


# ---------------------------------------------------------------- OWASP 映射

OWASP_2024 = [
    ("M1", "不当凭证使用"),
    ("M2", "供应链安全不足"),
    ("M3", "不安全认证/授权"),
    ("M4", "输入/输出验证不足"),
    ("M5", "不安全通信"),
    ("M6", "不安全数据存储"),
    ("M7", "隐私控制不足"),
    ("M8", "安全配置错误"),
    ("M9", "不安全加密"),
    ("M10", "二进制保护不足"),
]

# 规则 ID 到 OWASP 的显式映射；以 "XXX-" 结尾表示按前缀整类映射。
# 只写能指出具体规则来源的映射，不为了「填满 10 行」硬凑。
OWASP_RULE_MAP = {
    "M1": ["DATA-005"],
    "M3": ["PERM-"],
    "M5": ["NET-001", "NET-003"],
    "M6": ["DATA-001", "DATA-002", "DATA-003"],
    "M7": ["PRIV-"],
    "M8": ["COMP-002"],
    "M9": ["DATA-007"],
}


def _rule_hits(results, patterns):
    hits = []
    for r in results or []:
        rid = str(r.get("id") or "")
        for p in patterns:
            if p.endswith("-"):
                if rid.startswith(p):
                    hits.append(rid)
                    break
            elif rid == p:
                hits.append(rid)
                break
    return hits


def owasp_rows(scan_data, results):
    """10 行，每行带命中数与依据；无法从静态规则判定的行如实写未覆盖。

    状态三态：
    - covered=True, hits>0   -> 命中 N 项
    - covered=True, hits==0  -> 本次未命中
    - covered=False          -> 本次未覆盖（规则集不判定 / 本次未采集该维度数据）
    """
    sec = security_view(scan_data)
    packer = (scan_data or {}).get("packer") or {}
    rows = []
    for code, name in OWASP_2024:
        patterns = OWASP_RULE_MAP.get(code)
        hit_ids = _rule_hits(results, patterns) if patterns else []
        if code == "M2":
            if not sec:
                rows.append({"code": code, "name": name, "covered": False, "hits": 0,
                             "status": "本次未采集", "detail": "本次扫描结果里没有组件数据"})
                continue
            n_comp = len(sec.get("components") or [])
            n_sdk = sec.get("sdk_count", 0)
            hit_ids = ["components:%d" % n_comp] if (n_comp or n_sdk) else []
            rows.append({
                "code": code, "name": name, "covered": True, "hits": len(hit_ids),
                "status": ("命中 %d 个组件 / %d 个 SDK 指纹" % (n_comp, n_sdk))
                if hit_ids else "本次未命中",
                "detail": "见组件与硬编码密钥章" if hit_ids else "本地漏洞库未覆盖本包组件",
            })
            continue
        if code == "M10":
            if packer.get("static_complete") is False:
                rows.append({"code": code, "name": name, "covered": True, "hits": 1,
                             "status": "结论受限",
                             "detail": packer.get("note") or "检测到加固/壳，静态结论受限"})
            else:
                rows.append({"code": code, "name": name, "covered": False, "hits": 0,
                             "status": "本次未覆盖",
                             "detail": "未检测到加固特征；混淆/反调试等需动态测试或人工审计"})
            continue
        if not patterns:
            rows.append({"code": code, "name": name, "covered": False, "hits": 0,
                         "status": "本次未覆盖",
                         "detail": "静态规则不判定此类问题，需动态测试或人工审计"})
            continue
        if hit_ids:
            more = " 等" if len(hit_ids) > 3 else ""
            rows.append({"code": code, "name": name, "covered": True, "hits": len(hit_ids),
                         "status": "命中 %d 项" % len(hit_ids),
                         "detail": "、".join(hit_ids[:3]) + more})
        else:
            rows.append({"code": code, "name": name, "covered": True, "hits": 0,
                         "status": "本次未命中",
                         "detail": "已检测 %d 条相关规则" % len(patterns)})
    return rows


OWASP_BASIS = (
    "映射依据：按规则 ID 的显式对照表统计命中数（scanner/report_sections.py 的 OWASP_RULE_MAP），"
    "不是逐条人工判定；状态为「本次未覆盖」的类别需动态测试或人工审计。"
)
