"""
规则引擎
加载 YAML 检测规则，对扫描数据进行匹配，输出合规检测结果
"""
import os
import re
import glob
import yaml


class RuleEngine:
    """合规检测规则引擎"""

    RISK_LEVELS = {
        "high": "高风险",
        "medium": "中风险",
        "low": "低风险",
        "info": "提示",
    }

    # 证据强度分级（v18.1 降噪）
    # ------------------------------------------------------------------
    # 背景：纯子串匹配会在真实 App 上产生大量噪声。实测 FitAI-Coach 20 项检出中
    # 16 项为误报，例如把 Sentry 的 DeviceInfoUtil.getDeviceId 判成读取 IMEI、
    # 把 Android 的 XML 命名空间 http://schemas.android.com/apk/res/android 判成
    # HTTP 明文传输、把 Compose 的 getChildren 判成处理未成年人信息。
    # 对策不是删规则，而是给每条命中标注证据强度：只有落在应用自有代码/清单上的
    # 命中才算强证据（保持原风险等级），来自第三方库或裸英文单词的命中降为低风险。
    # ------------------------------------------------------------------

    # 第三方库/框架类名前缀：命中这些路径说明是依赖库在调用，不是 App 自己在收集
    LIB_PREFIXES = (        "io/sentry/", "androidx/", "android/support/", "kotlin/", "kotlinx/",
        "com/google/android/", "com/google/common/", "com/google/protobuf/",
        "org/apache/", "org/json/", "org/jetbrains/", "org/chromium/",
        "com/bumptech/", "okhttp3/", "okio/", "org/bouncycastle/",
        "com/fasterxml/", "org/xmlpull/", "com/getcapacitor/",
        "io/grpc/", "com/squareup/", "com/google/gson/", "io/reactivex/",
        "org/conscrypt/", "com/airbnb/", "org/slf4j/", "com/google/firebase/",
        # 第三方安全/支付/地图 SDK 内部实现：其内部 TrustManager、文件工具等
        # 属于依赖库代码，不代表 App 自身行为（SDK 召回规则不受此前缀影响）。
        "com/facebook/common/", "com/huawei/secure/", "com/unionpay/",
        "com/baidu/location/", "com/baidu/mshield/",
    )

    # Android 框架系统类前缀（androidx / support 属兼容库，归入第三方库侧，不在此列）
    SYSTEM_PREFIXES = ("Landroid/", "Lcom/android/")

    # 结构性字符串：不可能是合规证据，直接丢弃
    STRUCT_NOISE = (
        r"^http://schemas\.android\.com/",
        r"^https?://schemas\.",
        r"^https?://\*/\*$",
        r"^https?://$",
        r"^L[A-Za-z0-9_/$]+;$",          # 类描述符
        r"^[A-Za-z0-9]+_[a-z][A-Za-z0-9_]*$",  # 资源键，如 AppCompatTheme_xxx
        r"^android[/.](?:app|content|os|view)\.",
        # XML/XMP/RDF 等命名空间 URL，属于元数据结构，不是网络请求
        r"^https?://ns\.adobe\.com/",
        r"^https?://(?:www\.)?w3\.org/",
        r"https?://purl\.org",
        # XML/SAX/EXIF/XMP/C2PA/IPTC 等规范命名空间与库文档 URI：
        # 是标准定义或开源库文档链接，不代表 App 发起明文网络请求。
        # 用域前缀子串匹配（不带 ^ 锚点），兼容前导引号/括号包裹的字符串。
        r"https?://apache\.org/xml/",
        r"https?://xml\.org/sax/",
        r"https?://dashif\.org/",
        r"https?://(?:cv\.)?iptc\.org/",
        r"https?://cipa\.jp/",
        r"https?://c2pa\.org/",
        r"https?://xmlpull\.org/",
        r"javax\.xml\.",
        # Kotlin 编译器合成成员：$delegate、$default$xxx 等，不是业务代码
        r"\$delegate$",
        r"\$default\$",
        # protobuf 类型描述符（type.googleapis.com/...tink.AesEaxKey 等），非境外服务器地址
        r"^type\.googleapis\.com/",
        # WebView 安全浏览系统 API 方法名，非本应用隐私政策入口
        r"SafeBrowsingPrivacyPolicyUrl",
        # 布局/尺寸参数（如 privacyPolicyIconSize=），非隐私政策入口
        r"privacyPolicyIcon",
        # 资源键：大写单词_数字（如 COOKIE_7），非业务字符串
        r"^[A-Z]+_[0-9]+$",
    )

    # 弱证据判定：去掉库来源、只剩裸英文单词时，不足以支撑高风险结论
    _CAMEL = re.compile(r"[a-z][A-Z]")
    _UPPER_RUN = re.compile(r"[A-Z]{2,}")
    _IDENT = re.compile(r"[/:_.$>@-]")
    # 纯 Base64 长串（无路径/方法分隔符）：编码产物，不是可解读的合规证据
    _B64 = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")

    def __init__(self, rules_dir):
        self.rules_dir = rules_dir
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        """加载所有 YAML 规则文件（带完整性校验，防止规则文件被截断读取）"""
        rule_files = glob.glob(os.path.join(self.rules_dir, "*.yaml"))
        rule_files += glob.glob(os.path.join(self.rules_dir, "*.yml"))

        manifest = self._load_manifest()
        broken = []

        for rf in rule_files:
            name = os.path.basename(rf)
            data = self._read_yaml(rf)
            expect = (manifest.get(name) or {}).get("count")
            if data is None:
                print(f"[警告] 规则文件加载失败 {rf}")
                broken.append(name)
                continue
            got = len(data.get("rules") or [])
            if expect is not None and got != expect:
                # 读到的条数少于清单记录：极可能是文件未完整同步/被截断，重试一次
                data = self._read_yaml(rf)
                got = len(data.get("rules") or []) if data else 0
                if got != expect:
                    print(f"[警告] 规则文件条数异常 {name}: 期望 {expect} 实得 {got}"
                          f"（可能文件未完整同步，请检查磁盘同步状态）")
                    broken.append(name)
            if data and "rules" in data:
                self.rules.extend(data["rules"])

        total_expect = (manifest.get("_total") or {}).get("count")
        if total_expect and len(self.rules) != total_expect:
            print(f"[警告] 规则库总数异常: 期望 {total_expect} 实得 {len(self.rules)}"
                  f"{'（异常文件: ' + ', '.join(broken) + '）' if broken else ''}")

        print(f"[信息] 已加载 {len(self.rules)} 条检测规则")

    def _load_manifest(self):
        """读取规则清单 rules/rules_manifest.json（不存在时跳过校验）"""
        path = os.path.join(self.rules_dir, "rules_manifest.json")
        if not os.path.exists(path):
            return {}
        try:
            import json
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    @staticmethod
    def _read_yaml(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"[警告] 规则文件解析失败 {path}: {e}")
            return None

    def run(self, scan_data):
        """
        执行所有规则检测
        返回: list of detection results
        """
        results = []
        for rule in self.rules:
            try:
                result = self._match_rule(rule, scan_data)
                if result:
                    results.append(result)
            except Exception as e:
                print(f"[警告] 规则执行失败 {rule.get('id', 'unknown')}: {e}")
        return results

    def _match_rule(self, rule, scan_data):
        """匹配单条规则"""
        rule_id = rule.get("id", "UNKNOWN")
        rule_name = rule.get("name", "未命名规则")
        rule_type = rule.get("type", "")
        risk_level = rule.get("risk", "info")
        description = rule.get("description", "")
        legal_basis = rule.get("legal_basis", "")
        suggestion = rule.get("suggestion", "")
        patterns = rule.get("patterns", [])

        matched_items = []

        if rule_type == "permission":
            # 权限检测：检查是否声明了某些权限
            permissions = scan_data.get("permissions", [])
            for pat in patterns:
                for perm in permissions:
                    if re.search(pat, perm, re.IGNORECASE):
                        matched_items.append(perm)

        elif rule_type == "permission_absence":
            # 权限缺失检测：检查是否缺少必要权限声明（用于检测未声明就使用）
            permissions = scan_data.get("permissions", [])
            all_methods = scan_data.get("all_methods", [])
            for pat in patterns:
                # 检查代码中是否有调用，但权限未声明
                api_calls = [m for m in all_methods if re.search(pat.get("api", ""), m, re.IGNORECASE)]
                if api_calls:
                    required_perm = pat.get("required_permission", "")
                    if required_perm and required_perm not in permissions:
                        matched_items.append(f"代码调用 {pat.get('api','')} 但未声明权限 {required_perm}")

        elif rule_type == "sdk":
            # SDK 检测
            all_classes = scan_data.get("all_classes", [])
            for pat in patterns:
                sdk_name = pat.get("name", "")
                class_pattern = pat.get("class_pattern", "")
                risk_note = pat.get("risk_note", "")
                matches = [c for c in all_classes if re.search(class_pattern, c, re.IGNORECASE)]
                if matches:
                    matched_items.append(f"{sdk_name}: 发现 {len(matches)} 个相关类。{risk_note}")

        elif rule_type == "api":
            # 敏感 API 调用检测
            all_methods = scan_data.get("all_methods", [])
            for pat in patterns:
                matches = [m for m in all_methods if re.search(pat, m, re.IGNORECASE)]
                # 不在此阶段截断：方法表遍历顺序随解析路径不同而变，
                # 若第三方库方法占满前 5，唯一的应用自有证据会被挤掉。
                # 全量收集后由 _grade_evidence 先剔库/弱证据，再对展示条目截前 5。
                if matches:
                    matched_items.extend(matches)

        elif rule_type == "string":
            # 字符串检测
            all_strings = scan_data.get("all_strings", [])
            for pat in patterns:
                matches = [s for s in all_strings if re.search(pat, s, re.IGNORECASE)]
                if matches:
                    matched_items.extend(matches)

        elif rule_type == "file":
            # 文件存在性检测
            # 检查 assets 或 res 中的文件
            all_strings = scan_data.get("all_strings", [])
            for pat in patterns:
                matches = [s for s in all_strings if re.search(pat, s, re.IGNORECASE)]
                if matches:
                    matched_items.extend(matches)

        elif rule_type == "component":
            # 组件检测
            components = []
            components.extend(scan_data.get("activities", []))
            components.extend(scan_data.get("services", []))
            components.extend(scan_data.get("receivers", []))
            for pat in patterns:
                for comp in components:
                    if re.search(pat, comp, re.IGNORECASE):
                        matched_items.append(comp)

        if matched_items:
            # 排序后再去重：set 的迭代顺序受 PYTHONHASHSEED 影响，
            # 不排序会导致同一 APK + 同一规则集两次扫描的 matched_items 顺序不同，
            # 报告“证据（前 3 条）”随之漂移，无法复现。排序保证证据可复现。
            matched_items = sorted(set(matched_items))
            kept, evidence, note = self._grade_evidence(rule_type, matched_items)
            if not kept:
                return None
            # api 规则类域分级：命中若全部来自业务/封装类（无系统框架类锚定），
            # 同名方法不能等同于调用了系统敏感 API，降为弱线索。规则仍命中，不影响召回。
            api_domain = None
            if rule_type == "api":
                api_domain = "system" if any(self._api_domain(i) == "system" for i in kept) else "app"
                if api_domain == "app":
                    evidence = "weak"
                    if not note:
                        note = "命中来自业务/封装类同名方法，未锚定系统框架 API，需人工复核"
            if evidence == "weak" and risk_level in ("high", "medium"):
                risk_level = "low"
            # 字符串规则只能是线索：代码里出现过某个词，不等于发生了该行为。
            # 实测在真实 App 上文本命中误报率约 85%，因此字符串命中
            # 不参与高/中风险定级，统一压到低风险并在报告里注明"线索"。
            if rule_type == "string" and risk_level in ("high", "medium"):
                risk_level = "low"
                if not note:
                    note = "关键词线索，需结合其他证据判断，不作为违规结论"
            return {
                "id": rule_id,
                "name": rule_name,
                "type": rule_type,
                "risk_level": risk_level,
                "risk_level_cn": self.RISK_LEVELS.get(risk_level, "未知"),
                "description": description,
                "legal_basis": legal_basis,
                "suggestion": suggestion,
                "matched_items": kept[:5],
                "match_count": len(kept),
                "evidence": evidence,
                "evidence_note": note,
                "evidence_source": api_domain,
                "dropped_items": len(matched_items) - len(kept),
            }
        return None

    # ---- v18.1 证据分级 -------------------------------------------------
    def _is_lib(self, item):
        """命中是否来自第三方库/框架代码"""
        if not item:
            return False
        head = item[1:] if item.startswith("L") else item
        return head.startswith(self.LIB_PREFIXES)

    def _api_domain(self, item):
        """api 命中条目的类域来源：system / lib / app。

        条目形态为 ``Lcls/Name;->method``，取 ``->`` 前的类描述符判定：
          - system：Android 框架系统类（Landroid/、Lcom/android/）
          - lib：   命中第三方库/框架前缀（见 LIB_PREFIXES）
          - app：   其余业务类、混淆类或未列入白名单的第三方封装类

        method_ids 表只带"被引用方法签名"，不含调用者；因此 app 域同名方法
        不能等同于 App 直接调用了系统敏感 API，只能作为线索。
        """
        if not item:
            return "app"
        if self._is_lib(item):
            return "lib"
        cls = item.split("->", 1)[0]
        if cls.startswith(self.SYSTEM_PREFIXES):
            return "system"
        return "app"

    def _is_weak_string(self, s):
        """
        弱证据判定：字符串规则本质是"代码里出现过这个词"，不是"发生了这个行为"。
        以下情况视为弱证据：
          - 单个纯字母词（无路径/下划线/驼峰/分隔符），如 merge、CHILDREN、PORTRAIT
          - 含空格的句子，如日志与异常文案
          - 长 SQL 语句 / 报错日志 / 多句文案，属于上下文噪声
        """
        if not s:
            return False
        t = str(s).strip()
        # 纯 Base64 编码长串，属编码产物，排除出合规证据
        if self._B64.match(t):
            return True
        # 长 SQL 语句、建表字段、报错日志等，缺乏直接行为上下文，不足为据
        if len(t) > 100:
            return True
        sql_markers = ("CREATE TABLE", "PRIMARY KEY", "FOREIGN KEY",
                       "AUTOINCREMENT", "INSERT INTO", "REFERENCES")
        if any(m in t for m in sql_markers):
            return True
        if " " in t:
            return True
        if self._IDENT.search(t) or self._CAMEL.search(t):
            return False
        return t.isalpha()

    def _grade_evidence(self, rule_type, items):
        """
        返回 (保留的命中, 证据强度, 说明)
        证据强度：strong / weak
        """
        struct = re.compile("|".join(self.STRUCT_NOISE), re.IGNORECASE)
        kept = [i for i in items if not struct.search(str(i))]
        if not kept:
            return [], "strong", ""

        # SDK/权限/组件类规则本身就落在清单或类名前缀上，直接视为强证据
        if rule_type in ("sdk", "permission", "permission_absence", "component"):
            return kept, "strong", ""

        # 逐条剔除第三方库/框架内部命中：库内调用不代表 App 自身行为；
        # 若剔除后为空，整规则不计为 App 行为。
        non_lib = [i for i in kept if not self._is_lib(str(i))]
        if not non_lib:
            return [], "weak", "命中全部来自第三方库/框架接口，不计为 App 自身行为"
        kept = non_lib

        weak = [i for i in kept if self._is_weak_string(str(i))]
        strong = [i for i in kept if i not in weak]
        # 弱证据不展示，但若全为弱证据则保留原样（规则整体降级）
        kept = strong if strong else kept

        if not strong:
            return kept, "weak", "命中为通用单词/日志文案，缺乏调用上下文，证据不足"
        return kept, "strong", ""

    def match_filters(self):
        """把规则里的匹配模式合并成两个大正则，供大包快速索引预筛。

        api 侧：type=api / code 的 patterns，以及 permission_absence 的 pat["api"]；
        string 侧：type=string 的 patterns。
        只为"少扫无用数据"，不改变任何规则语义——命中的条目仍由 run() 逐条判定。
        """
        api_pats = []
        str_pats = []
        for r in self.rules:
            rtype = r.get("type")
            pats = r.get("patterns") or []
            if rtype in ("api", "code"):
                api_pats.extend([x for x in pats if isinstance(x, str) and x])
            elif rtype == "permission_absence":
                for x in pats:
                    if isinstance(x, dict) and x.get("api"):
                        api_pats.append(x["api"])
            elif rtype == "string":
                str_pats.extend([x for x in pats if isinstance(x, str) and x])

        def _combine(pats):
            if not pats:
                return None
            try:
                return re.compile("|".join("(?:%s)" % x for x in pats), re.IGNORECASE)
            except re.error:
                return None

        return _combine(api_pats), _combine(str_pats)

    def summarize(self, results):
        """生成检测结果汇总统计"""
        summary = {
            "total": len(results),
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "by_type": {},
        }
        for r in results:
            level = r.get("risk_level", "info")
            if level in summary:
                summary[level] += 1
            rtype = r.get("type", "unknown")
            summary["by_type"][rtype] = summary["by_type"].get(rtype, 0) + 1
        return summary
