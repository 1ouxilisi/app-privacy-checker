"""
隐私政策智能分析模块 v4.0
从应用中提取隐私政策URL，抓取内容，进行合规性分析和评分
"""
import os
import re
import json
import urllib.request
import urllib.error
from html.parser import HTMLParser


class HTMLTextExtractor(HTMLParser):
    """从HTML中提取纯文本"""
    def __init__(self):
        super().__init__()
        self.text = []
        self.skip = False
    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "nav", "footer", "header"):
            self.skip = True
    def handle_endtag(self, tag):
        if tag in ("script", "style", "nav", "footer", "header"):
            self.skip = False
        if tag in ("p", "div", "br", "h1", "h2", "h3", "h4", "li"):
            self.text.append("\n")
    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
    def get_text(self):
        return "".join(self.text)


class PrivacyPolicyAnalyzer:
    """隐私政策智能分析器"""

    # 合规必备条款关键词
    REQUIRED_CLAUSES = {
        "信息收集范围": ["收集", "个人信息", "信息类型", "收集范围", "收集哪些"],
        "信息使用目的": ["使用", "用途", "目的", "使用范围", "如何使用"],
        "信息存储与保护": ["存储", "保存", "保护", "安全", "加密", "存储期限"],
        "信息共享与披露": ["共享", "披露", "提供", "第三方", "转让", "委托处理"],
        "用户权利": ["权利", "查询", "更正", "删除", "撤回", "注销", "访问", "复制"],
        "Cookie与同类技术": ["Cookie", "cookie", "追踪", "标识符", "同类技术"],
        "未成年人保护": ["未成年", "儿童", "未满", "14岁", "监护人"],
        "政策更新": ["更新", "变更", "修改", "修订", "版本"],
        "联系方式": ["联系", "客服", "邮箱", "电话", "联系方式", "投诉"],
        "生效日期": ["生效", "实施", "发布日期", "更新日期", "自"],
    }

    # 高风险表述关键词
    HIGH_RISK_PHRASES = [
        "可能收集", "可能使用", "可能共享", "包括但不限于",
        "随时变更", "无需通知", "视为同意", "默认同意",
        "永久保存", "无限期", "保留所有权利",
    ]

    def __init__(self, timeout=10):
        self.timeout = timeout

    def extract_urls(self, all_strings):
        """从字符串列表中提取隐私政策相关URL"""
        urls = set()
        patterns = [
            r"https?://[^\s\"'<>]+privacy[^\s\"'<>]*",
            r"https?://[^\s\"'<>]+agreement[^\s\"'<>]*",
            r"https?://[^\s\"'<>]+policy[^\s\"'<>]*",
            r"https?://[^\s\"'<>]+user[^\s\"'<>]*",
            r"https?://[^\s\"'<>]+legal[^\s\"'<>]*",
        ]
        for s in all_strings:
            for pat in patterns:
                matches = re.findall(pat, s, re.IGNORECASE)
                for m in matches:
                    urls.add(m.rstrip(".,;:!?'\")"))
        return list(urls)

    def fetch_content(self, url):
        """抓取隐私政策网页内容"""
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                content_type = resp.headers.get("Content-Type", "")
                raw = resp.read()
                if "charset=gbk" in content_type.lower():
                    html = raw.decode("gbk", errors="ignore")
                else:
                    html = raw.decode("utf-8", errors="ignore")
                extractor = HTMLTextExtractor()
                extractor.feed(html)
                text = extractor.get_text()
                text = re.sub(r"\n{3,}", "\n\n", text).strip()
                return text
        except Exception as e:
            return None

    def analyze_text(self, text):
        """分析隐私政策文本的合规性"""
        if not text:
            return {"error": "无内容", "score": 0}

        result = {
            "total_length": len(text),
            "clauses_found": {},
            "clauses_missing": [],
            "high_risk_phrases": [],
            "score": 0,
            "grade": "F",
        }

        # 条款检测
        found_count = 0
        for clause_name, keywords in self.REQUIRED_CLAUSES.items():
            found = False
            for kw in keywords:
                if kw in text:
                    found = True
                    break
            result["clauses_found"][clause_name] = found
            if found:
                found_count += 1
            else:
                result["clauses_missing"].append(clause_name)

        # 高风险表述检测
        for phrase in self.HIGH_RISK_PHRASES:
            if phrase in text:
                result["high_risk_phrases"].append(phrase)

        # 评分（百分制）
        clause_score = (found_count / len(self.REQUIRED_CLAUSES)) * 70
        length_score = min(len(text) / 5000 * 15, 15)  # 篇幅分
        risk_penalty = len(result["high_risk_phrases"]) * 3
        result["score"] = max(0, round(clause_score + length_score - risk_penalty))

        # 等级
        s = result["score"]
        if s >= 90:
            result["grade"] = "A"
        elif s >= 80:
            result["grade"] = "B"
        elif s >= 70:
            result["grade"] = "C"
        elif s >= 60:
            result["grade"] = "D"
        else:
            result["grade"] = "F"

        return result

    def analyze(self, all_strings):
        """完整分析流程：提取URL → 抓取 → 分析"""
        urls = self.extract_urls(all_strings)
        result = {
            "urls_found": urls,
            "url_count": len(urls),
            "content_fetched": False,
            "analysis": None,
        }

        for url in urls[:3]:  # 最多尝试3个URL
            text = self.fetch_content(url)
            if text and len(text) > 100:
                result["content_fetched"] = True
                result["fetched_url"] = url
                result["analysis"] = self.analyze_text(text)
                break

        return result
