# -*- coding: utf-8 -*-
"""隐私政策三路判据（Android / iOS 共用一套）。

v19.29 之前两端各写一套：iOS 从 Mach-O 字符串里抽 URL 与措辞、Android 只翻
zip 里的文件名。同一个问题（"这个包到底提没提隐私政策"）在两个平台上用不同
判据回答，报告口径自然对不齐——所以把判据收到这里，两端的 scanner 只负责
提供"文件名列表"和"字符串列表"。

三路刻意分开，谁也不冒充谁：

- 文件：包内有没有叫 privacy / agreement / terms / xcprivacy / 隐私 / 协议 的文件；
- 链接：字符串里有没有 http(s) 的隐私政策 / 协议地址（裸 `user` 不算，
  `http://api.demo.com/user/profile` 是接口，不是政策）；
- 措辞：字符串里有没有「隐私政策 / 用户协议 / 个人信息保护」这类文本。

三路都只回答"提没提过"，不评价政策内容是否合规。
"""
import re

# 早先把 `user` 当 URL 关键词，`http://api.demo.com/user/profile` 会被当成隐私政策
# 链接印进报告——那不是政策，是接口。所以只认 privacy / agreement / terms，
# 以及 `user_agreement` / `user-privacy` 这类明确组合。
URL_PATTERNS = [
    r"https?://[^\s\"'<>]+privacy[^\s\"'<>]*",
    r"https?://[^\s\"'<>]+agreement[^\s\"'<>]*",
    r"https?://[^\s\"'<>]+terms[^\s\"'<>]*",
    r"https?://[^\s\"'<>]+user[_-](?:agreement|privacy|terms)[^\s\"'<>]*",
]

MENTION_PATTERNS = [
    r"隐私政策", r"用户协议", r"个人信息保护",
    # 英文短语必须带空白：`getSafeBrowsingPrivacyPolicyUrl` 这类方法名/类名不是
    # "文本提及"，用 \s+ 把它挡掉（jellyfin 实测就命中过这一条）。
    r"privacy\s+policy",
]

FILE_HINTS = ("privacy", "agreement", "terms", "xcprivacy")
FILE_HINTS_CN = ("隐私", "协议")

# 预筛：DEX 字符串动辄几十万条，先用最便宜的判断把绝大多数串挡掉，
# 再跑逐条正则。预筛只放行可能命中的串，不会漏（http 大小写两种都放）。
_MENTION_ANY = re.compile("|".join(MENTION_PATTERNS), re.IGNORECASE)


def urls_from(strings, per_pattern=5, limit=20):
    """从字符串列表里取隐私政策 / 协议链接，按正则有上限地取，返回排序去重结果。"""
    found = set()
    for pat in URL_PATTERNS:
        rx = re.compile(pat, re.IGNORECASE)
        got = 0
        for s in strings or []:
            if not s or ("http" not in s and "HTTP" not in s):
                continue
            if rx.search(s):
                found.add(s.strip())
                got += 1
                if got >= per_pattern:
                    break
    return sorted(found)[:limit]


def mentions_from(strings, per_pattern=5, limit=10, max_len=80):
    """从字符串列表里取出现「隐私政策 / 用户协议 / 个人信息保护」的文本，截断后返回。"""
    found = []
    for pat in MENTION_PATTERNS:
        rx = re.compile(pat, re.IGNORECASE)
        got = 0
        for s in strings or []:
            if not s or not _MENTION_ANY.search(s):
                continue
            if rx.search(s):
                text = s.strip()[:max_len]
                if text and text not in found:
                    found.append(text)
                got += 1
                if got >= per_pattern:
                    break
    return found[:limit]


def files_from_names(names, limit=20):
    """从包内文件名 / 相对路径列表里取政策类文件，返回排序结果。"""
    out = []
    for n in names or []:
        path = str(n).replace("\\", "/")
        base = path.rsplit("/", 1)[-1]
        low = base.lower()
        if any(k in low for k in FILE_HINTS) or any(k in base for k in FILE_HINTS_CN):
            out.append(path)
    return sorted(set(out))[:limit]
