# -*- coding: utf-8 -*-
"""规则集指纹：报告自证"用的是哪一版规则"。

包指纹回答"你扫的是哪个文件"，规则集指纹回答"你拿哪套规则判的"。
两者缺一，报告就只能自证一半——同一个包换一套规则，结论会变。

口径与 tools/rule_lock.py 完全一致（同 targets、同 combined 算法）：
先把 rules/*.yaml、rules/rules_manifest.json、scanner/rule_engine.py 逐个 sha256，
再对 "相对路径:哈希" 排序拼接取 sha256。因此报告里印出的值可以直接和
`python tools/rule_lock.py status` 打印的 combined 对齐；对不上，说明这份报告
不是这把锁着的规则跑出来的，结论不适用。
"""

import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CACHE = {}


def _sha256_file(path):
    """规则文件的 sha256，换行统一成 CRLF 再算。

    冻结锁是在 Windows 上冻的，git 又不记录换行策略：同一个 commit 在 Linux
    上 clone 出来是 LF 字节，指纹就和锁里的值对不上，pytest 直接红一片。
    换行不是内容，摘要前先归一，跨平台才拿得到同一个指纹。
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        data = f.read()
    h.update(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    return h.hexdigest()


def _targets(rules_dir=None):
    files = []
    rules_dir = rules_dir or os.path.join(ROOT, "rules")
    if os.path.isdir(rules_dir):
        files.extend(sorted(os.path.join(rules_dir, n)
                            for n in os.listdir(rules_dir) if n.endswith(".yaml")))
    manifest = os.path.join(rules_dir, "rules_manifest.json")
    if os.path.exists(manifest):
        files.append(manifest)
    files.append(os.path.join(ROOT, "scanner", "rule_engine.py"))
    return [p for p in files if os.path.exists(p)]


def _rule_total(rules_dir=None):
    rules_dir = rules_dir or os.path.join(ROOT, "rules")
    try:
        with open(os.path.join(rules_dir, "rules_manifest.json"), encoding="utf-8") as f:
            return int((json.load(f).get("_total") or {}).get("count") or 0)
    except Exception:
        return 0


def _count_types(path, acc):
    """把一个 rules/*.yaml 的规则按 type 累加进 acc。

    报告要说清「119 条里几条对这个平台真能跑」，就得知道类型分布；
    分布跟着 rules 目录走（自定义规则集也算自己的），才和指纹同源。
    读坏一个文件不算错误：指纹照算，分布少这一份。
    """
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        for r in doc.get("rules") or []:
            if isinstance(r, dict):
                t = str(r.get("type") or "unknown")
                acc[t] = acc.get(t, 0) + 1
    except Exception:
        pass
    return acc


def ruleset_info(rules_dir=None):
    """返回 {'rules': 119, 'rule_files': 7, 'files': 9, 'sha256': ..., 'short': ...,
    'source': 'rules/', 'locked': True}。

    传 rules_dir 表示本次扫描用的是自定义规则集（CLI `--rules 目录`），
    指纹按该目录算、缓存也按目录分开——否则报告印的仍是默认规则集的锁值，
    拿自定义规则跑出来的报告就会"自证"成另一套规则的结果。
    自定义目录下的文件按 `custom_rules/文件名` 参与指纹（同内容跨机可比），
    rule_engine.py 始终按仓库相对路径参与。

    读不了任何文件也不抛：报告必须能出，最多是"未记录"。
    """
    default_dir = os.path.join(ROOT, "rules")
    rules_dir = rules_dir or default_dir
    is_default = os.path.abspath(rules_dir) == os.path.abspath(default_dir)
    key = "info" if is_default else "info:" + os.path.abspath(rules_dir)
    if key in _CACHE:
        return dict(_CACHE[key])
    root_prefix = os.path.abspath(rules_dir) + os.sep
    digests = {}
    rule_files = 0
    types = {}
    for p in _targets(rules_dir):
        in_rules = os.path.abspath(p).startswith(root_prefix)
        if in_rules:
            rel = ("rules/" if is_default else "custom_rules/") + os.path.basename(p)
        else:
            rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
        try:
            digests[rel] = _sha256_file(p)
        except Exception:
            continue
        if in_rules and p.endswith(".yaml"):
            rule_files += 1
            types = _count_types(p, types)
    combined = ""
    if digests:
        payload = "\n".join(f"{k}:{v}" for k, v in sorted(digests.items()))
        combined = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    info = {
        "rules": _rule_total(rules_dir),
        "rule_files": rule_files,
        "types": types,
        "files": len(digests),
        "sha256": combined,
        "short": combined[:12],
        "source": "rules/" if is_default else os.path.abspath(rules_dir),
        "locked": is_default,
    }
    _CACHE[key] = info
    return dict(info)


def describe(info=None):
    """一行人类可读：sha256 f680aacee5c2（119 条规则 / 7 个规则文件）。"""
    info = info if info is not None else ruleset_info()
    if not info.get("sha256"):
        return "未记录"
    text = "sha256 %s（%d 条规则 / %d 个规则文件）" % (
        info["sha256"], info.get("rules") or 0, info.get("rule_files") or 0)
    if info.get("locked") is False:
        text += "，自定义规则集 %s（非冻结锁，结论不可与 rule_lock 对齐）" % (
            info.get("source") or "未知目录")
    return text
