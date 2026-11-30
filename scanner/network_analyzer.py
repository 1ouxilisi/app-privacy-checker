"""
网络请求深度分析器 v6.0
从代码中提取所有网络相关信息，进行合规和安全分析：
- URL/域名/IP 提取与分类
- 明文 HTTP 传输检测
- 境外服务器识别
- 可疑域名检测（动态域名、短链接、已知风险模式）
- WebSocket 连接检测
- 硬编码 IP 检测
- 按域名分类统计
"""
import re
import ipaddress
from typing import List, Dict, Set, Tuple, Optional
from collections import Counter


class NetworkAnalyzer:
    """网络请求深度分析器"""

    # URL 正则
    URL_PATTERN = re.compile(
        r'https?://'
        r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+'
        r'[a-zA-Z]{2,}'
        r'(?::\d+)?'
        r'(?:/[^\s"\'<>]*)?'
    )

    # 域名正则（不含协议）
    DOMAIN_PATTERN = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    )

    # IP 地址正则
    IP_PATTERN = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    )

    # WebSocket URL
    WS_PATTERN = re.compile(r'wss?://[a-zA-Z0-9\-\.]+(?::\d+)?(?:/[^\s"\'<>]*)?')

    # 已知境外服务域名后缀/关键词
    OVERSEAS_KEYWORDS = [
        'googleapis.com', 'google.com', 'gstatic.com', 'ggpht.com',
        'firebaseio.com', 'firebase.google.com', 'crashlytics.com',
        'facebook.com', 'fbcdn.net', 'fbsbx.com', 'graph.facebook.com',
        'twitter.com', 'twimg.com', 't.co',
        'amazonaws.com', 'cloudfront.net', 'amazon.com', 'awsstatic.com',
        'azure.com', 'microsoft.com', 'windows.net',
        'apple.com', 'icloud.com', 'appsto.re',
        'appsflyer.com', 'adjust.com', 'branch.io',
        'mixpanel.com', 'segment.com', 'sentry.io', 'sentry-cdn.com',
        'intercom.com', 'zendesk.com', 'helpshift.com',
        'stripe.com', 'paypal.com', 'braintreepayments.com',
        'github.com', 'githubusercontent.com', 'github.io',
        'cloudflare.com', 'cdnjs.cloudflare.com',
        'jsdelivr.net', 'unpkg.com',
        'youtube.com', 'ytimg.com', 'googlevideo.com',
        'instagram.com', 'cdninstagram.com',
        'tiktok.com', 'tiktokv.com',
        'snapchat.com', 'sc-cdn.net',
        'pinterest.com', 'pinimg.com',
        'reddit.com', 'redd.it',
        'tumblr.com', 'tumblr.co',
        'medium.com', 'miro.medium.com',
        'dropbox.com', 'dropboxusercontent.com',
        'box.com', 'boxcdn.net',
        'slack.com', 'slack-edge.com',
        'discord.com', 'discordapp.com', 'discord.gg',
        'telegram.org', 't.me',
        'whatsapp.com', 'whatsapp.net',
        'signal.org', 'whispersystems.org',
    ]

    # 可疑域名模式
    SUSPICIOUS_PATTERNS = [
        (r'\b(?:ddns|no-ip|dynu|duckdns|freedns|changeip|mooo)\.', '动态域名服务'),
        (r'\b(?:t\.cn|bit\.ly|goo\.gl|tinyurl|ow\.ly|is\.gd|buff\.ly|rebrandly)\b', '短链接服务'),
        (r'\b(?:xyz|top|club|site|online|work|link|click|trade|loan|date|men|cf|ga|ml|tk)\b', '高风险顶级域名'),
        (r'\b(?:proxy|vpn|tunnel|ngrok|serveo|localtunnel)\.', '隧道/代理服务'),
        (r'\b(?:mining|pool|crypto|bitcoin|ethereum|monero)\.', '加密货币相关'),
        (r'\b(?:hack|crack|warez|phish|malware|botnet|trojan)\.', '恶意关键词'),
        (r'\b(?:ad|ads|advert|track|tracking|stat|analytics|beacon|pixel)\.', '广告/追踪域名'),
    ]

    # 常见网络库类名
    NETWORK_CLASSES = [
        'OkHttpClient', 'Retrofit', 'Volley', 'HttpURLConnection', 'HttpClient',
        'AsyncHttpClient', 'Glide', 'Picasso', 'Fresco', 'Coil',
        'WebSocket', 'Socket', 'SSLSocket', 'URLConnection',
        'Alamofire', 'URLSession', 'AFNetworking', 'ASIHTTPRequest',
        'Moya', 'RxAlamofire',
    ]

    def __init__(self, strings: List[str] = None, classes: List[str] = None):
        self.strings = set(strings or [])
        self.classes = set(classes or [])
        self.urls: List[str] = []
        self.domains: List[str] = []
        self.ips: List[str] = []
        self.ws_urls: List[str] = []
        self.http_urls: List[str] = []
        self.https_urls: List[str] = []
        self.overseas_urls: List[str] = []
        self.suspicious_urls: List[Tuple[str, str]] = []
        self.domain_counter: Counter = Counter()
        self._analyze()

    def _analyze(self):
        """执行分析"""
        all_text = "\n".join(self.strings)

        # 提取 URL
        self.urls = list(set(self.URL_PATTERN.findall(all_text)))

        # 提取 WebSocket
        self.ws_urls = list(set(self.WS_PATTERN.findall(all_text)))

        # 提取域名
        self.domains = list(set(self.DOMAIN_PATTERN.findall(all_text)))
        # 过滤掉非域名字符串（如版本号、文件名）
        self.domains = [d for d in self.domains if not re.match(r'^\d+\.\d+\.\d+\.\d+$', d)
                        and not d.endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.xml', '.json', '.html', '.css', '.js', '.so', '.dex', '.jar', '.class'))
                        and len(d) > 5]

        # 提取 IP
        self.ips = list(set(self.IP_PATTERN.findall(all_text)))
        # 过滤掉内网IP和保留地址
        self.public_ips = []
        self.private_ips = []
        for ip in self.ips:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                    self.private_ips.append(ip)
                else:
                    self.public_ips.append(ip)
            except ValueError:
                pass

        # 分类 URL
        for url in self.urls:
            if url.startswith('http://'):
                self.http_urls.append(url)
            elif url.startswith('https://'):
                self.https_urls.append(url)

            # 提取域名并统计
            domain_match = re.match(r'https?://([^/:]+)', url)
            if domain_match:
                domain = domain_match.group(1).lower()
                self.domain_counter[domain] += 1

        # 境外服务器识别
        for url in self.urls:
            url_lower = url.lower()
            for kw in self.OVERSEAS_KEYWORDS:
                if kw in url_lower:
                    self.overseas_urls.append(url)
                    break
        self.overseas_urls = list(set(self.overseas_urls))

        # 可疑域名检测
        for url in self.urls:
            url_lower = url.lower()
            for pattern, desc in self.SUSPICIOUS_PATTERNS:
                if re.search(pattern, url_lower):
                    self.suspicious_urls.append((url, desc))
                    break
        for domain in self.domains:
            domain_lower = domain.lower()
            for pattern, desc in self.SUSPICIOUS_PATTERNS:
                if re.search(pattern, domain_lower):
                    if not any(domain in u for u, _ in self.suspicious_urls):
                        self.suspicious_urls.append((domain, desc))
                    break

    def get_summary(self) -> Dict:
        """获取分析摘要"""
        return {
            "urls_count": len(self.urls),
            "domains_count": len(self.domains),
            "ips_count": len(self.ips),
            "public_ips_count": len(self.public_ips),
            "private_ips_count": len(self.private_ips),
            "websocket_count": len(self.ws_urls),
            "http_plain_count": len(self.http_urls),
            "https_count": len(self.https_urls),
            "overseas_count": len(self.overseas_urls),
            "suspicious_count": len(self.suspicious_urls),
            "top_domains": self.domain_counter.most_common(20),
        }

    def get_risk_assessment(self) -> Dict:
        """获取风险评估"""
        risks = []
        risk_score = 0

        # 明文 HTTP 传输
        if self.http_urls:
            risks.append({
                "level": "high",
                "type": "明文HTTP传输",
                "description": f"检测到 {len(self.http_urls)} 个 HTTP 明文请求，数据可能被窃听或篡改",
                "evidence": self.http_urls[:10],
                "suggestion": "应全部使用 HTTPS 加密传输；对不支持 HTTPS 的接口应评估是否必要；在 Android 9+ 和 iOS 中默认禁止明文传输"
            })
            risk_score += min(len(self.http_urls) * 5, 30)

        # 境外服务器
        if self.overseas_urls:
            risks.append({
                "level": "high",
                "type": "境外服务器/数据出境",
                "description": f"检测到 {len(self.overseas_urls)} 个境外服务请求，可能涉及个人信息出境",
                "evidence": self.overseas_urls[:10],
                "suggestion": "如向境外提供个人信息，应完成个人信息出境安全评估或签订标准合同；在隐私政策中明确告知数据出境情况；考虑将数据存储在境内服务器"
            })
            risk_score += min(len(self.overseas_urls) * 3, 25)

        # 硬编码公网 IP
        if self.public_ips:
            risks.append({
                "level": "medium",
                "type": "硬编码公网IP",
                "description": f"检测到 {len(self.public_ips)} 个硬编码公网 IP 地址，不利于服务迁移和负载均衡",
                "evidence": self.public_ips[:10],
                "suggestion": "应使用域名而非硬编码 IP；如必须使用 IP，应通过配置中心动态下发"
            })
            risk_score += len(self.public_ips) * 2

        # 可疑域名
        if self.suspicious_urls:
            risks.append({
                "level": "medium",
                "type": "可疑域名",
                "description": f"检测到 {len(self.suspicious_urls)} 个可疑域名（动态域名/短链接/高风险TLD等）",
                "evidence": [f"{url} ({desc})" for url, desc in self.suspicious_urls[:10]],
                "suggestion": "应核实这些域名的用途；动态域名和短链接常用于隐藏真实服务器地址；高风险TLD域名需特别关注"
            })
            risk_score += len(self.suspicious_urls) * 2

        # WebSocket
        if self.ws_urls:
            risks.append({
                "level": "low",
                "type": "WebSocket连接",
                "description": f"检测到 {len(self.ws_urls)} 个 WebSocket 连接，应确认是否使用 wss 加密",
                "evidence": self.ws_urls[:10],
                "suggestion": "WebSocket 应使用 wss:// 加密协议；不应通过 WebSocket 传输敏感个人信息"
            })
            risk_score += 2

        risk_score = min(risk_score, 100)
        risk_level = "high" if risk_score >= 60 else ("medium" if risk_score >= 30 else "low")

        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risks": risks,
        }

    def generate_report(self) -> str:
        """生成文本报告"""
        summary = self.get_summary()
        risk = self.get_risk_assessment()

        lines = []
        lines.append("=" * 60)
        lines.append("  网络请求深度分析报告")
        lines.append("=" * 60)
        lines.append(f"  URL 总数: {summary['urls_count']}")
        lines.append(f"  域名总数: {summary['domains_count']}")
        lines.append(f"  IP 地址: {summary['ips_count']} (公网{summary['public_ips_count']}/内网{summary['private_ips_count']})")
        lines.append(f"  WebSocket: {summary['websocket_count']}")
        lines.append(f"  HTTP明文: {summary['http_plain_count']}  HTTPS: {summary['https_count']}")
        lines.append(f"  境外服务: {summary['overseas_count']}")
        lines.append(f"  可疑域名: {summary['suspicious_count']}")
        lines.append(f"  网络风险评分: {risk['risk_score']}/100 ({risk['risk_level']})")
        lines.append("")

        if summary['top_domains']:
            lines.append("【高频域名 TOP10】")
            for domain, count in summary['top_domains'][:10]:
                lines.append(f"  {count:3d}x  {domain}")
            lines.append("")

        if risk['risks']:
            lines.append("【风险详情】")
            for r in risk['risks']:
                level_label = {"high": "高风险", "medium": "中风险", "low": "低风险"}[r['level']]
                lines.append(f"  [{level_label}] {r['type']}")
                lines.append(f"    {r['description']}")
                if r.get('evidence'):
                    lines.append(f"    证据: {', '.join(r['evidence'][:5])}")
                lines.append(f"    建议: {r['suggestion']}")
                lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)
