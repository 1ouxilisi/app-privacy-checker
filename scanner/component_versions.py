# -*- coding: utf-8 -*-
"""组件版本证据：从 DEX 字符串里取「这个库是哪个版本」，取不到就写取不到。

为什么单独成模块：
- 组件存在性由类描述符证明（security_section.build_component_inventory），
  版本号只能来自字符串表里的自述（`okhttp/4.10.0`、`BouncyCastle Security Provider v1.71`）。
- 版本一旦取到，CVE 就能从「全部需版本确认」推进到「受影响 / 不受影响」，
  但这一步必须留原始字符串作证据，否则读者无法复核。

三条硬约束：
1. 只认固定的四种自述格式，不从任意数字猜版本（`android:versionName="1.2.3"` 不是库版本）。
2. 同一组件出现多个版本时取出现次数最多的一个，并在证据里写明原始串。
3. 版本或影响区间任一解析失败，一律退回 `need_version_check`，不硬判。
"""
import re

MAX_STRINGS = 400000
MAX_SOURCE_LEN = 120

# 版本号：1.71 / 4.10.0 / 4.12.0；最多四段
_VER = r"\d+\.\d+(?:\.\d+)?(?:\.\d+)?"

_SLASH = re.compile(r"(?i)\b(%s)\s*[/:]\s*v?(%s)" % ("%s", _VER))
# 版本前必须有 v / version 前缀，中间只允许字母、空格、连字符——否则
# "the consumer because ... 2.0" 这类英文句子会把版本读成 2.0（实测误报过）。
_WORD_V = re.compile(r"(?i)\b(%s)\b[a-z\- ]{0,40}?\b(?:version\s*|v)(%s)" % ("%s", _VER))
# 紧邻写法：RxJava 2.2.21 / okhttp 4.10.0
_WORD_TIGHT = re.compile(r"(?i)\b(%s)\b[ \-]{0,2}v?(%s)" % ("%s", _VER))
_JAR = re.compile(r"(?i)\b(%s)-(%s)\.jar\b" % ("%s", _VER))


def _name_tokens(prefix: str, info: dict):
    """一个组件可用于自述匹配的写法：包名末段 + 库名去分隔符小写。"""
    cands = set()
    last = str(prefix or "").rsplit(".", 1)[-1]
    if last:
        cands.add(last)
    name = str((info or {}).get("name") or "")
    if name:
        cands.add(name)
    out = []
    for c in cands:
        t = re.sub(r"[^A-Za-z0-9]+", "", c).lower()
        # 太短的 token（如 "io"、"ui"）在字符串里到处都是，必然误报
        if 4 <= len(t) <= 24:
            out.append(t)
    return sorted(set(out))


def extract_versions(scan_data: dict, components: list, db: dict = None) -> dict:
    """给每个已识别组件找版本证据。

    返回 {package_prefix: {version, source, evidence_kind, candidates}}。
    """
    strings = [str(s) for s in (scan_data.get("all_strings") or [])][:MAX_STRINGS]
    if not strings or not components:
        return {}

    comps_db = (db or {}).get("components") or {}
    # token -> [prefix, ...]
    index = {}
    for comp in components:
        prefix = comp.get("package_prefix") or ""
        info = comps_db.get(prefix) or {"name": comp.get("name")}
        for tok in _name_tokens(prefix, info):
            index.setdefault(tok, []).append(prefix)

    if not index:
        return {}
    tokens = list(index)
    # 预筛：字符串里至少要出现一个 token 才继续（140k 串 × 50 token 直接全跑太慢）
    hits = {p: {} for p in {p for ps in index.values() for p in ps}}

    for s in strings:
        if len(s) > 400 or "." not in s:
            continue
        low = s.lower()
        matched_tokens = [t for t in tokens if t in low]
        if not matched_tokens:
            continue
        for tok in matched_tokens:
            for prefix in index[tok]:
                got = _match_one(s, tok)
                if not got:
                    continue
                version, kind = got
                bucket = hits[prefix]
                stat = bucket.get(version) or {"count": 0, "source": s[:MAX_SOURCE_LEN],
                                               "kinds": set()}
                stat["count"] += 1
                stat["kinds"].add(kind)
                if not stat["source"]:
                    stat["source"] = s[:MAX_SOURCE_LEN]
                bucket[version] = stat

    out = {}
    for prefix, bucket in hits.items():
        if not bucket:
            continue
        # 取出现次数最多的版本；并列时取版本号更高的那个（同一包内多版本时更高者更可能是真实打包版本）
        ranked = sorted(bucket.items(), key=lambda kv: (-kv[1]["count"], _ver_key(kv[0]) or ()), reverse=False)
        version, stat = ranked[0]
        out[prefix] = {
            "version": version,
            "source": stat["source"],
            "evidence_kind": sorted(stat["kinds"])[0] if stat["kinds"] else "self-report",
            "candidates": len(bucket),
        }
    return out


def _match_one(s: str, token: str):
    """按优先级从高到低尝试三种自述格式。"""
    tok = re.escape(token)
    for kind, pat in (
        ("artifact/version", re.compile(r"(?i)\b%s\s*[/:]\s*v?(%s)" % (tok, _VER))),
        ("artifact-version.jar", re.compile(r"(?i)\b%s-(%s)\.jar\b" % (tok, _VER))),
        ("name-and-version", re.compile(r"(?i)\b%s\b[a-z\- ]{0,40}?\b(?:version\s*|v)(%s)" % (tok, _VER))),
        ("name-and-version", re.compile(r"(?i)\b%s\b[ \-]{0,2}v?(%s)" % (tok, _VER))),
    ):
        m = pat.search(s)
        if m:
            return m.group(1), kind
    return None


def parse_version(v):
    """'1.71' / '4.12.0' / '2.0-beta9' -> (nums(4), stage, stage_num) ；解析失败返回 None。

    stage：release=2 / rc=1 / beta=0 / alpha=-1 / snapshot=-1。
    数字段相同时，带 pre 后缀的版本小于正式版。
    """
    s = str(v or "").strip()
    m = re.match(r"^v?(\d+(?:\.\d+){0,3})(?:[-.](alpha|beta|rc|snapshot)[.-]?(\d*))?$", s, re.I)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 4:
        nums.append(0)
    stage_word = (m.group(2) or "").lower()
    stage = {"release": 2, "rc": 1, "beta": 0, "alpha": -1, "snapshot": -1}.get(stage_word, 2)
    stage_num = int(m.group(3) or 0)
    return (tuple(nums[:4]), stage, stage_num)


def _ver_key(v):
    return parse_version(v)


def compare_versions(a: str, b: str):
    """a<b -> -1 / a==b -> 0 / a>b -> 1 / 无法比较 -> None"""
    ka, kb = parse_version(a), parse_version(b)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


_SPAN = re.compile(r"^(.+?)-(\d[\w.\-]*)$")


def _parse_expr(expr: str):
    """影响区间 -> [(lo, hi)]（含端点，None 表示开）或 {"lt": v} 形式；解析失败返回 None。"""
    s = str(expr or "").strip()
    if not s:
        return None
    spans = []
    for part in [p.strip() for p in s.split(",") if p.strip()]:
        if part.startswith("<="):
            spans.append(("<=", part[2:].strip()))
        elif part.startswith("<"):
            spans.append(("<", part[1:].strip()))
        elif part.startswith(">="):
            spans.append((">=", part[2:].strip()))
        elif part.startswith(">"):
            spans.append((">", part[1:].strip()))
        else:
            m = _SPAN.match(part)
            if m:
                spans.append(("span", m.group(1), m.group(2)))
            else:
                spans.append(("=", part))
    return spans


def is_affected(version: str, affected_expr: str):
    """True / False / None（版本或区间解析失败，不硬判）。"""
    if parse_version(version) is None:
        return None
    spans = _parse_expr(affected_expr)
    if not spans:
        return None
    for item in spans:
        if item[0] in ("<", "<="):
            c = compare_versions(version, item[1])
            if c is None:
                return None
            if c < 0 or (c == 0 and item[0] == "<="):
                return True
        elif item[0] in (">", ">="):
            c = compare_versions(version, item[1])
            if c is None:
                return None
            if c > 0 or (c == 0 and item[0] == ">="):
                return True
        elif item[0] == "span":
            lo, hi = item[1], item[2]
            c1, c2 = compare_versions(version, lo), compare_versions(version, hi)
            if c1 is None or c2 is None:
                return None
            if c1 >= 0 and c2 <= 0:
                return True
        else:
            c = compare_versions(version, item[1])
            if c is None:
                return None
            if c == 0:
                return True
    return False


_VT = re.compile(r"\d+(?:\.\d+){0,3}(?:[-.](?:alpha|beta|rc|snapshot)[.-]?\d*)?", re.I)


def major_lines(exprs):
    """影响区间列表 -> 出现的大版本号集合（{1} / {3,4}）。

    用途：识别「同一组件下 CVE 分属不同大版本线」的库条目（如 Apache Commons 的
    Text 1.x 与 Compress 3.x、OkHttp 的 3.x 与 4.x）。这种条目的版本号无法归属到
    具体子库，即使取到版本也不能硬判。
    """
    lines = set()
    for e in exprs or []:
        for t in _VT.findall(str(e or "")):
            p = parse_version(t)
            if p:
                lines.add(p[0][0])
    return lines


def verdict_for(version: str, affected_expr: str, fixed_version: str = "", major_set=None):
    """返回 (verdict, note)。

    verdict ∈ affected / not_affected / need_version_check
    major_set：该组件库内全部 CVE 的大版本线集合；跨线或与版本大版本不一致时不硬判。
    """
    if not version:
        return "need_version_check", "组件在包内已确认；未取到版本号，不能断言受该 CVE 影响"
    if major_set:
        majors = set(major_set)
        pv = parse_version(version)
        if len(majors) > 1:
            return ("need_version_check",
                    "组件库内 CVE 跨多个大版本线（%s），版本 %s 无法唯一归属到具体子库，"
                    "需人工核对" % ("/".join(str(x) for x in sorted(majors)), version))
        if pv is not None and pv[0][0] not in majors:
            return ("need_version_check",
                    "版本 %s 与库内 CVE 所属大版本线（%s）不同，跨线不硬判"
                    % (version, sorted(majors)[0]))
    res = is_affected(version, affected_expr)
    if res is None:
        return ("need_version_check",
                "版本 %s 已取到，但影响区间「%s」无法解析，仍不下结论" % (version, affected_expr))
    if res:
        note = "版本 %s 落在影响区间 %s" % (version, affected_expr)
        if fixed_version:
            note += "（修复版 %s）" % fixed_version
        return "affected", note
    note = "版本 %s 不在影响区间 %s" % (version, affected_expr)
    if fixed_version:
        note += "（修复版 %s）" % fixed_version
    return "not_affected", note
