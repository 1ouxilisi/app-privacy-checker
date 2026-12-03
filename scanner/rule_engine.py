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
        # 图片/媒体/文件选择等基础库：其中大量 io、数据库、权限调用并非 App 自身行为
        "coil3/", "coil/", "io/coil-kt/", "com/nononsenseapps/", "us/shandian/",
        "com/google/android/exoplayer2/", "org/schabi/newpipe/giga/", "org/rustls/",
        "org/maplibre/", "com/owncloud/android/lib/",
        # Ktor：网络栈自带的 TLS 握手/证书链校验实现，命中其内部方法不代表 App 行为
        "io/ktor/",
        # 国内商业 App 最常见的第三方组件：这些命名空间里的实现属于 SDK，
        # 不代表 App 自己在采集（App 自身代码在包名命名空间内，优先判定为应用自有）。
        "com/tencent/bugly/", "com/tencent/imsdk/", "com/tencent/tauth/",
        "com/tencent/mm/opensdk/", "com/tencent/mm/sdk/", "com/tencent/connect/",
        "com/tencent/beacon/", "com/tencent/matrix/", "com/tencent/smtt/",
        "com/tencent/qimei", "com/tencent/mars/", "com/tencent/tinker/",
        "com/taobao/", "com/alibaba/", "com/alipay/", "com/uc/", "com/aliyun/",
        "anet/channel/", "anetwork/", "com/taobao/accs/",
        "com/bytedance/", "com/ss/android/", "cn/jpush/", "cn/jiguang/",
        "com/igexin/", "com/getui/", "com/bun/miitmdid/",
        "com/huawei/hms/", "com/huawei/agconnect/", "com/huawei/secure/",
        "com/xiaomi/", "com/meizu/", "com/heytap/", "com/vivo/", "com/oppo/",
        "com/amap/", "com/autonavi/", "com/baidu/", "com/sina/weibo/sdk/",
        "com/google/android/gms/", "com/google/ads/", "com/applovin/",
        "com/unity3d/", "com/facebook/react/", "io/flutter/", "org/flutter/",
        "com/microsoft/appcenter/", "io/branch/",
        # 国内商业包实测补录（2026-12-03，11 个真实商业 App 复扫时发现的未登记命名空间）：
        # 这些都是第三方 SDK 的真实包名，之前不在台账里，导致 SDK 内部调用被当应用自有代码判高。
        "com/byazt/",        # 穿山甲 / GroMore 广告 SDK 的运行时混淆包名
        "com/jd/ad/",        # 京东广告 SDK
        "com/geetest/",      # 极验验证
        "com/sobot/",        # 智齿科技客服
        "com/ubix/",         # UBiX 广告聚合
        "com/anythink/",     # TopOn 广告聚合
        "com/alimm/",        # 阿里妈妈 Tanx 广告
        "com/hpplay/",       # 乐播投屏 SDK
        "com/google/ar/",    # ARCore
        "com/tencent/qcloud/",  # 腾讯云 COS / 万象
    )

    # 大厂根域：这些根域下第三方组件与自有代码混在一起，应用自身的命名空间
    # 需要取到第三段（如 com.google.android.apps.xxx 的 app 根是 com/google/android/apps），
    # 否则会把 com.google.android.material 这类库当成自有代码。
    MEGA_ROOTS = (
        "com/google/android", "com/google", "com/android", "com/tencent",
        "com/alibaba", "com/bytedance", "com/huawei", "com/xiaomi",
        "com/facebook", "com/microsoft", "com/amazon", "org/chromium",
    )

    # 应用打包的"采集型" SDK：它们自己就会读设备信息/崩溃现场，
    # 既不是 App 自有代码，也不能当基础设施库放过 —— 一律降为中风险待确认。
    COLLECTOR_PREFIXES = (
        "org/acra/", "com/tencent/bugly/", "com/umeng/", "com/google/firebase/crashlytics/",
        "com/bytedance/applog/", "com/appsflyer/", "com/adjust/sdk/",
        # 广告 SDK 自己就会取设备标识做归因与反作弊：属 SDK 行为，按"高降中"处理，
        # 不能算成应用主包代码在采集（2026-12-03 商业包实测补充）。
        "com/byazt/", "com/jd/ad/",
    )

    # 同厂商随包 SDK：包名和 App 落在同一个厂商根域下（如 com/netease/cloudmusic
    # 与 com/netease/avsdk），命名空间前缀判定会把 SDK 代码当成"应用自有"。
    # 这些前缀命中后按"随包 SDK"处理：高降中，报告写明来源，不写成 App 自己干的。
    # 实测依据：网易云音乐 9.6.40 的录音线程与空实现证书校验都落在这里。
    VENDOR_SDK_PREFIXES = (
        "com/netease/avsdk/",    # 网易云信音视频
        "com/netease/nim/",      # 网易云信 IM
        "com/netease/cloud/",    # 网易数帆 NOS / 易盾
        "com/netease/lynx/",     # 跨端渲染引擎
        "com/netease/art/",      # 美术资源库
    )

    # Android/JDK 框架系统类前缀（androidx / support 属兼容库，归入第三方库侧，不在此列）
    # javax/net/ssl/ 是平台自带的 TLS 证书校验接口，命中它同样是"调用系统 API"
    SYSTEM_PREFIXES = ("Landroid/", "Lcom/android/", "Ljavax/net/ssl/")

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
    # 运行时权限申请入口：Activity.requestPermissions、ActivityCompat.requestPermissions、
    # Fragment.requestPermissions 都命中，避免逐个签名列举漏掉变体。
    _REQUEST_PERM = re.compile(r"requestPermissions", re.IGNORECASE)

    def __init__(self, rules_dir):
        self.rules_dir = rules_dir
        self.rules = []
        # 本次扫描的应用自身命名空间（由清单 package 与组件类推导）。
        # 为空表示拿不到包名：退化为旧的前缀白名单判定。
        self._app_roots = set()
        self._app_pkg = ""
        self._scope_key = None
        self._supers = {}
        self._empty_tms = []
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
        self._app_pkg, self._app_roots = self._derive_app_scope(scan_data)
        self._supers = (scan_data or {}).get("class_supers") or {}
        self._empty_tms = (scan_data or {}).get("empty_trust_managers") or []
        self._scope_key = id(scan_data)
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
        # 直接调用 _match_rule（未走 run）时也保证应用命名空间可用；
        # 按 scan_data 对象缓存，避免逐条规则重复推导，也避免跨包复用旧命名空间。
        if id(scan_data) != self._scope_key:
            self._scope_key = id(scan_data)
            self._app_pkg, self._app_roots = self._derive_app_scope(scan_data)
            self._supers = (scan_data or {}).get("class_supers") or {}
            self._empty_tms = (scan_data or {}).get("empty_trust_managers") or []
        rule_id = rule.get("id", "UNKNOWN")
        rule_name = rule.get("name", "未命名规则")
        rule_type = rule.get("type", "")
        risk_level = rule.get("risk", "info")
        description = rule.get("description", "")
        legal_basis = rule.get("legal_basis", "")
        suggestion = rule.get("suggestion", "")
        patterns = rule.get("patterns", [])

        matched_items = []
        api_callers = {}   # 被调用 API -> 调用方类（来自字节码 invoke 索引）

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
            call_sites = scan_data.get("call_sites") or {}
            ref_sites = scan_data.get("ref_sites") or {}
            if call_sites or ref_sites:
                # 有字节码调用点索引时以它为准：只有"确实被 invoke 了"才算命中，
                # 并记下调用方类，供后面判定是应用自有代码还是依赖库。
                for pat in patterns:
                    for target, callers in call_sites.items():
                        if not callers:
                            continue
                        if re.search(pat, target, re.IGNORECASE):
                            matched_items.append(target)
                            api_callers.setdefault(target, set()).update(callers)
                    # 类前缀型规则（如 Landroid/provider/ContactsContract）：
                    # 读通讯录的代码多半只把这个类当常量用（CONTENT_URI），
                    # 没有 invoke，必须查类型/字段引用点，否则真命中会被漏掉。
                    if "->" not in pat and pat.startswith("L"):
                        for owner, callers in ref_sites.items():
                            if not callers:
                                continue
                            if re.search(pat, owner, re.IGNORECASE):
                                matched_items.append(owner)
                                api_callers.setdefault(owner, set()).update(callers)
            else:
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
            kept, evidence, note = self._grade_evidence(
                rule_type, matched_items,
                allow_descriptor=(rule_type == "api" and bool(call_sites or ref_sites)))
            if not kept:
                return None

            # 有调用点索引时，证据强度按"谁在调"重新定级：
            #   应用自有类调用 -> strong，保持原风险等级
            #   只有框架/依赖库调用 -> weak，高/中风险统一降为线索（下方统一降级）
            app_callers, lib_callers, sdk_callers, unknown_callers, foreign_callers = [], [], [], [], []
            if rule_type == "api" and api_callers:
                for callers in api_callers.values():
                    for c in callers:
                        kind = self._caller_kind(c)
                        if kind == "app":
                            app_callers.append(c)
                        elif kind == "sdk":
                            # 采集型 / 同厂商随包 SDK：单独一路，报告里必须写清是谁在调
                            sdk_callers.append(c)
                        elif kind == "unknown":
                            unknown_callers.append(c)
                        elif kind == "foreign":
                            foreign_callers.append(c)
                        else:
                            lib_callers.append(c)
                app_callers = sorted(set(app_callers))
                lib_callers = sorted(set(lib_callers))
                sdk_callers = sorted(set(sdk_callers))
                unknown_callers = sorted(set(unknown_callers))
                foreign_callers = sorted(set(foreign_callers))
                tls_related = (rule_id == "NET-003"
                               or any("javax/net/ssl" in str(i) for i in kept))
                if tls_related and self._empty_tms:
                    # 空实现的 TrustManager 是"绕过的实锤"，但实锤要落在应用自己的代码上。
                    # 它也可能来自随包带入的第三方库（实测 com.tencent.qcloud、com.amap、
                    # com.aliyun 都关掉了证书校验）；落在库里的空实现按"待确认"降中，
                    # 不能算成应用主包代码主动绕过。
                    tm_app, tm_lib = [], []
                    for _c in sorted(set(self._empty_tms)):
                        (tm_app if self._caller_kind(_c) == "app" else tm_lib).append(_c)
                    label = "、".join(c.strip("L;").replace("/", ".")
                                     for c in (tm_app or tm_lib)[:2])
                    if tm_app:
                        evidence = "identified"
                        app_callers = tm_app
                        note = ("发现空实现的证书校验（%s）：checkServerTrusted / "
                                "checkClientTrusted 方法体没有任何校验逻辑（无 invoke、仅返回），"
                                "属真实的证书校验绕过" % label)
                    else:
                        evidence = "partial"
                        lib_callers = sorted(set(lib_callers + tm_lib))
                        note = ("发现空实现的证书校验（%s），但该类位于应用打包的第三方库，"
                                "非应用自有代码，按待确认处理；该库随应用生效，仍建议核查"
                                % label)
                elif app_callers:
                    evidence = "strong"
                    note = ""
                    bundles = sorted({b for b in (self._bundled_lib(c) for c in app_callers) if b})
                    if bundles:
                        # 随包发布的库属于 App 行为，但要说清不是主包代码
                        note = ("调用点位于应用打包的库（%s），随包发布，按应用行为定级"
                                % "、".join(bundles[:2]))
                elif unknown_callers:
                    # 混淆后的类名（LK6/h;）无法判断归属：不冒充"应用自有"，
                    # 也不当作依赖库。但若继承关系能定性（实现 X509TrustManager、
                    # WebViewClient 等），就不再是"无法确认"——保留风险等级并写明依据。
                    evidence = "partial"
                    top = ", ".join(c.strip("L;").replace("/", ".") for c in unknown_callers[:3])
                    identified = self._identified_callers(unknown_callers, rule_id)
                    if identified and len(identified[0]) == len(unknown_callers):
                        evidence = "identified"
                        note = ("调用方为混淆后的类名（%s），但继承关系可判定：%s。"
                                "类名被压缩不影响行为定性，保留原风险等级"
                                % (top, identified[1]))
                    elif all(self._caller_kind(c) == "sdk" for c in unknown_callers):
                        note = ("调用方为应用打包的第三方 SDK（%s，含同厂商随包 SDK），"
                                "需确认是否启用及采集范围" % top)
                    else:
                        note = ("调用方为混淆后的类名（%s），无法确认是应用自有代码，"
                                "建议结合反混淆或运行时验证" % top)
                elif sdk_callers:
                    # 采集型 / 同厂商随包 SDK 在调：问题真实存在，但责任不在 App 主包。
                    # 高降中，并把 SDK 类名留在库里，客户能自己核对。
                    evidence = "partial"
                    top = ", ".join(c.strip("L;").replace("/", ".") for c in sdk_callers[:3])
                    note = ("调用方为应用打包的第三方 SDK（%s，含同厂商随包 SDK），"
                            "需确认是否启用及采集范围" % top)
                elif foreign_callers:
                    # 调用方在应用命名空间之外、又不在已知库台账里：
                    # 多半是未登记的第三方 SDK，按"待确认"处理而不是直接降为线索。
                    evidence = "partial"
                    top = ", ".join(c.strip("L;").replace("/", ".") for c in foreign_callers[:3])
                    note = ("调用方位于应用自身包名（%s）之外的命名空间（%s），"
                            "需确认是否为打包的第三方 SDK" % (self._app_pkg or "未知", top))
                else:
                    evidence = "weak"
                    top = ", ".join(c.strip("L;") for c in lib_callers[:3]) or "框架/依赖库"
                    note = "未找到应用自有代码的调用点，命中仅来自依赖库：%s" % top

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
            elif evidence == "partial" and risk_level == "high":
                risk_level = "medium"
            # 字符串规则只能是线索：代码里出现过某个词，不等于发生了该行为。
            # 实测在真实 App 上文本命中误报率约 85%，因此字符串命中
            # 不参与高/中风险定级，统一压到低风险并在报告里注明"线索"。
            if rule_type == "string" and risk_level in ("high", "medium"):
                risk_level = "low"
                if not note:
                    note = "关键词线索，需结合其他证据判断，不作为违规结论"
            # SDK 集成只说"包内存在这个 SDK"，不等于应用调用了它的敏感接口。
            # 高风险位留给有调用点/行为证据的条目，SDK 一律封顶中风险：
            # 7 条广告/归因 SDK 规则已在 rules/ 里改成 medium，这里再兜一层，
            # 防止以后新增规则又把纯集成事实写回 high（实测 7 个国内包里
            # 36 条高风险有 13 条来自这类规则，客户看完找不到重点）。
            if rule_type == "sdk":
                if risk_level == "high":
                    risk_level = "medium"
                if not note:
                    note = ("第三方 SDK 集成事实：包内存在该类，未定位到应用自有代码"
                            "调用其敏感接口；按 SDK 清单处理，需在隐私政策披露并核对采集范围")
            # 权限声明只说"清单里写了这个权限"，不证明运行时会申请，更不证明采集了数据。
            # 高风险位留给能落到代码的条目：应用自有代码在申请权限时**把这一条权限
            # 传进了 requestPermissions**（同一方法体内的 const-string），才保留高风险；
            # 否则封顶中风险并写明"仅清单声明"或"申请了权限但不是这一条"。
            if rule_type == "permission" and risk_level in ("high", "medium"):
                req_perms = (scan_data or {}).get("perm_requests") or {}
                cls_perms = (scan_data or {}).get("perm_class_requests") or {}
                perms = [str(p) for p in dict.fromkeys(matched_items)
                         if "android.permission." in str(p)]

                def _app_only(callers):
                    return [c for c in (callers or []) if self._caller_kind(c) == "app"]

                hit = {}
                cls_hit = {}
                other_hit = {}
                for p in perms:
                    callers = _app_only(req_perms.get(p))
                    if callers:
                        hit[p] = callers
                        continue
                    callers = _app_only(cls_perms.get(p))
                    if callers:
                        cls_hit[p] = callers
                        continue
                    # 申请点确实存在，但落在混淆类名 / 第三方 SDK 里：
                    # 说清"在哪、但归不到应用自有代码"，比笼统说"仅声明"更有用。
                    rest = list(req_perms.get(p) or []) + list(cls_perms.get(p) or [])
                    if rest:
                        other_hit[p] = rest
                process_level = bool(hit or cls_hit or other_hit) or bool(
                    self._runtime_permission_requests(scan_data))
                if hit:
                    evidence = "identified"
                    perm_names = "、".join(sorted(hit)[:2])
                    top = ", ".join(c.strip("L;").replace("/", ".") for c in
                                    sorted(hit[sorted(hit)[0]])[:2])
                    if not note:
                        note = ("应用自有代码（%s）在申请运行时权限时传入了 %s；"
                                "权限申请属应用自身行为，需核对实际采集范围是否与声明一致"
                                % (top, perm_names))
                    # 精确命中的调用类进证据列，报告里能直接指到类
                    app_callers = sorted({c for v in hit.values() for c in v})
                elif cls_hit:
                    evidence = "strong"
                    perm_names = "、".join(sorted(cls_hit)[:2])
                    top = ", ".join(c.strip("L;").replace("/", ".") for c in
                                    sorted(cls_hit[sorted(cls_hit)[0]])[:2])
                    if not note:
                        note = ("应用自有代码（%s）在申请运行时权限的类里引用了 %s"
                                "（以常量数组或字段传入，未直接落在同一方法体内）；"
                                "权限申请属应用自身行为，需核对是否随该次申请提交"
                                % (top, perm_names))
                    app_callers = sorted({c for v in cls_hit.values() for c in v})
                else:
                    risk_level = "medium" if risk_level == "high" else risk_level
                    if not note:
                        if other_hit:
                            evidence = "partial"
                            perm_names = "、".join(sorted(other_hit)[:2])
                            top = ", ".join(
                                c.strip("L;").replace("/", ".") for c in
                                sorted(set(other_hit[sorted(other_hit)[0]]))[:2])
                            note = ("权限声明事实：已定位到 %s 的运行时申请点（%s），"
                                    "但调用方为混淆类名或第三方 SDK，无法确认属于应用自有代码；"
                                    "按清单事实处理，需结合反混淆或运行时验证核对"
                                    % (perm_names, top))
                        elif process_level:
                            note = ("权限声明事实：应用存在运行时权限申请，但未发现以该权限名"
                                    "（%s）调用 requestPermissions——权限名可能由常量数组或"
                                    "动态字符串传入；按清单事实处理，需核对实际申请与采集"
                                    % (perms[0] if perms else "该权限"))
                        else:
                            note = ("权限声明事实：仅 AndroidManifest 声明该权限，"
                                    "未在应用自有代码中找到 requestPermissions 运行时申请调用；"
                                    "按清单事实处理，需核对是否实际申请、采集")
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
                "call_sites": app_callers[:5],
                # 依赖库与随包 SDK 都放进证据列：报告要能指名道姓，
                # 只写"仅依赖库"而不写是哪个 SDK，客户无从核对。
                "library_call_sites": (lib_callers + sdk_callers)[:5],
                "dropped_items": len(matched_items) - len(kept),
            }
        return None

    # ---- 运行时权限申请证据 ---------------------------------------------
    def _runtime_permission_requests(self, scan_data):
        """应用自有代码里调用过 requestPermissions 的类（去重排序）。

        只认应用自有类：SDK / 依赖库里的申请由其清单合并带入，说明不了应用
        自己的行为。返回空表示"没找到运行时申请"，据此把纯声明型权限规则
        封顶中风险。
        """
        call_sites = (scan_data or {}).get("call_sites") or {}
        if not call_sites:
            return []
        found = set()
        for target, callers in call_sites.items():
            if not callers or not self._REQUEST_PERM.search(str(target)):
                continue
            for c in callers:
                if self._caller_kind(c) == "app":
                    found.add(c)
        return sorted(found)

    # ---- v18.1 证据分级 -------------------------------------------------
    def _is_lib(self, item):
        """命中是否来自第三方库/框架代码"""
        if not item:
            return False
        head = item[1:] if item.startswith("L") else item
        return head.startswith(self.LIB_PREFIXES)

    # 混淆形态：R8/ProGuard 重打包后的短名，如 LK6/h;、La/b;、Lf3a;、Lem;。
    # 判据必须看**整条路径**都很短：只看首段会把 io.ktor / de.westnordost
    # 这类两字母国家与通用顶级域全部误判成混淆包（实测 io.* 与 de.* 最高频）。
    def _is_obfuscated(self, caller):
        """类名是否为混淆产物：首段 ≤2 字符，且整条路径每一段都很短。

        单段短名（Lf3a;、Lem;）按无包名类处理，同样视为混淆。
        只看首段会把 io.ktor / de.westnordost 这类两字母顶级域误判成混淆包。
        """
        c = str(caller or "")
        if not c.startswith("L"):
            return False
        body = c[1:].split("->", 1)[0]
        if not body.endswith(";"):
            return False
        parts = [p for p in body[:-1].split("/") if p]
        if not parts:
            return False
        if len(parts) == 1:
            return len(parts[0]) <= 4
        if len(parts[0]) > 2:
            return False
        # 包路径段 ≤3 字符、类名 ≤4 字符，才认定为混淆；
        # io/ktor/network/tls/TLSClientHandshake 这类真实包名会被排除。
        return all(len(p) <= 3 for p in parts[:-1]) and len(parts[-1]) <= 4

    def _is_app_caller(self, caller):
        """调用方类是否属于"应用自有代码"：在应用自身命名空间内，且不是已知依赖库。"""
        return self._caller_kind(caller) == "app"

    @classmethod
    def _namespace_root(cls, dotted):
        """把包名/类名归到"应用命名空间根"。

        普通包取前两段（com.acme.app → com/acme）；
        大厂根域下再往下取一段（com.google.android.apps.x → com/google/android/apps），
        否则会把 com.google.android.material、com.tencent.bugly 这类同根组件算进自有代码。
        """
        parts = [p for p in str(dotted or "").replace(".", "/").split("/") if p]
        if not parts:
            return ""
        for vendor in cls.MEGA_ROOTS:
            vparts = vendor.split("/")
            if parts[:len(vparts)] == vparts:
                # 厂商根域本身作为应用包名时不再加深；否则多取一段区分自家模块
                return vendor if len(parts) == len(vparts) else "/".join(parts[:len(vparts) + 1])
        return "/".join(parts[:2]) if len(parts) >= 2 else parts[0]

    # 顶级域。包名首段不在其中，说明首段本身就是公司域（ctrip.android.view）。
    TLD_LIKE = frozenset((
        "com", "org", "net", "io", "cn", "co", "cc", "me", "tv", "info", "biz",
        "xyz", "gov", "edu", "app", "dev", "ai", "top", "vip", "shop", "site",
        "club", "online", "store", "tech", "link", "work", "live", "fun", "pro",
        "hk", "tw", "jp", "us", "uk", "de", "ru", "in", "sg", "au", "kr",
    ))

    @classmethod
    def _app_package_root(cls, pkg):
        """应用自身命名空间根：按包名形态取，而不是一律取前两段。

        两种形态：
          - 标准域包名 com.netease.cloudmusic / com.douban.frodo → 前两段（com/netease）
          - 自有域包名 ctrip.android.view / meituan.android.movie → 首段（ctrip），
            这类工程把代码散在 ctrip/business、ctrip/android 下，取前两段会把
            自有代码判成第三方（实测携程 CtripImageLoader）。
        同厂商随包 SDK 不靠"收窄根域"处理，而是走 VENDOR_SDK_PREFIXES 台账，
        否则会连带把自家兄弟模块误降。
        """
        parts = [p for p in str(pkg or "").replace(".", "/").split("/") if p]
        if not parts:
            return ""
        if parts[0].lower() not in cls.TLD_LIKE:
            return parts[0]
        return cls._namespace_root(pkg)

    def _derive_app_scope(self, scan_data):
        """从清单推导应用自身命名空间：包名 + 主 Activity + 四大组件。

        模块化工程与改了 applicationId 的工程（如 k9mail 包名 com.fsck.k9、
        代码在 app/k9mail/*）靠自己包名会漏判，组件类名能把真实命名空间补回来。
        """
        basic = (scan_data or {}).get("basic_info") or {}
        pkg = str(basic.get("package_name") or "").strip()
        pkg_root = self._app_package_root(pkg) if pkg else ""
        roots = {pkg_root} if pkg_root else set()

        # 统计各命名空间在清单里声明了多少组件：应用自己的界面/服务通常成片出现，
        # 第三方 SDK 往往只注册几个入口 Activity / Provider。
        # 实测：Nextcloud 的 com.owncloud 占 36/69（52%，是打包进包的主代码），
        # 而穿山甲 com.byazt 只占 21/605（3.5%）、智齿 com.sobot 占 44/444（10%）。
        comps = []
        for key in ("activities", "services", "receivers", "providers"):
            comps.extend(str(n or "") for n in ((scan_data or {}).get(key) or []))
        per_root = {}
        for n in comps:
            if "." not in n:
                continue
            r = self._namespace_root(n)
            if r:
                per_root[r] = per_root.get(r, 0) + 1
        total = sum(per_root.values()) or 1

        def _accept(name, trusted):
            n = str(name or "").strip()
            if not n or "." not in n:
                return
            r = self._namespace_root(n)
            # 组件类名可能落在 android.* / androidx.* 等框架命名空间，忽略；
            # 也不能让 SDK 注册的组件（极光 service、Bugly receiver、giga 下载器 service）
            # 把 SDK 自己的命名空间提升成"应用自有"。
            if not r or r.startswith(("android/", "androidx/")):
                return
            if r.startswith(self.COLLECTOR_PREFIXES) or self._is_lib("L" + r + "/"):
                return
            if not trusted:
                # 主 Activity 是开发者自己写的启动页，可以直接采信；
                # 其余组件必须是"成片声明"的命名空间（与包名同族，或占清单组件
                # 15% 以上且至少 3 个），否则视为第三方 SDK 注册的入口。
                # 只凭"清单里有声明"就认成应用自有，等于把 SDK 的采集算到 App 头上。
                same_family = bool(pkg_root) and self._same_family(r, pkg_root)
                share = per_root.get(r, 0) / total
                dominant = share >= 0.5 and per_root.get(r, 0) >= 1
                if not same_family and not ((share >= 0.15 and per_root.get(r, 0) >= 3) or dominant):
                    return
            roots.add(r)

        _accept(basic.get("main_activity"), trusted=True)
        for n in comps:
            _accept(n, trusted=False)
        roots.discard("")
        return pkg, roots

    @staticmethod
    def _same_family(a, b):
        """两个命名空间根是否同族（前两段相同，如 com/douban 与 com/douban/xx）。"""
        pa = [p for p in str(a or "").split("/") if p]
        pb = [p for p in str(b or "").split("/") if p]
        return len(pa) >= 2 and len(pb) >= 2 and pa[:2] == pb[:2]

    def _in_app_namespace(self, caller):
        """调用方是否落在应用自身命名空间（含子包）。"""
        return bool(self._matched_app_root(caller))

    def _matched_app_root(self, caller):
        """返回调用方命中的应用命名空间根；不在其中返回空串。"""
        if not self._app_roots:
            return ""
        body = str(caller or "")
        if body.startswith("L"):
            body = body[1:]
        body = body.split("->", 1)[0].rstrip(";")
        for r in self._app_roots:
            if body == r or body.startswith(r + "/"):
                return r
        return ""

    def _bundled_lib(self, caller):
        """调用方在应用命名空间内、但同时命中更深的库路径时，返回该库前缀。

        例：Nextcloud（包名 com.nextcloud.*，命名空间含 com.owncloud.*）
        随包发布的 com/owncloud/android/lib/ 属于打包库，代码是 App 发的，
        但不能说成"应用主包代码"，报告里要标清楚。
        """
        root = self._matched_app_root(caller)
        if not root:
            return ""
        body = str(caller or "").lstrip("L").split("->", 1)[0].rstrip(";")
        for p in self.LIB_PREFIXES:
            if body.startswith(p) and len(p.rstrip("/")) > len(root):
                return p.rstrip("/")
        return ""

    # 敏感基类 -> (可判定的性质, 适用规则)：类名被混淆也不影响行为定性
    ROLE_BASES = (
        ("Ljavax/net/ssl/", "自定义 TLS 证书校验实现（TrustManager）", ("NET-003",)),
        ("Landroid/webkit/", "WebView 客户端实现", ("COMP-002",)),
    )

    def _identified_callers(self, callers, rule_id):
        """用继承关系给混淆类名定性，返回 (可定性的调用方, 性质描述)。

        R8 把类名压成 K6.h，但继承关系保留：实现 X509TrustManager 的类
        就是自定义证书校验，不该因为名字被压缩就退成"无法确认"。
        """
        if not self._supers:
            return [], ""
        hits, roles = [], []
        for c in callers:
            parents = self._supers.get(c) or []
            label = ""
            for p in parents:
                for prefix, name, rules in self.ROLE_BASES:
                    if p.startswith(prefix) and (not rules or rule_id in rules):
                        label = name
                        break
                if label:
                    break
            if label:
                hits.append(c)
                if label not in roles:
                    roles.append(label)
        return hits, "、".join(roles)

    def _caller_kind(self, caller):
        """调用方归属：app / lib / sdk / unknown（混淆）/ foreign（第三方命名空间）。"""
        if not caller:
            return "lib"
        c = str(caller)
        body = c[1:] if c.startswith("L") else c
        # 采集型 SDK 优先：它们自己就会读设备信息，不能算应用自有代码
        if c.startswith(self.COLLECTOR_PREFIXES) or c.lstrip("L").startswith(self.COLLECTOR_PREFIXES):
            return "sdk"
        # 同厂商随包 SDK：与 App 同根域，但不是 App 写的代码。
        # 必须先于"应用命名空间"判定，否则 com/netease/avsdk 会被 com/netease 吞掉。
        if body.startswith(self.VENDOR_SDK_PREFIXES):
            return "sdk"
        # 应用自身命名空间内的代码一定是自己的，优先于任何库白名单
        if self._in_app_namespace(c):
            return "app"
        if self._is_lib(c) or c.startswith(self.SYSTEM_PREFIXES):
            return "lib"
        # R8/ProGuard 把代码/依赖压缩成 La/a;、LK6/h; 这类短名：
        # 整条路径都很短时无法判定归属，单独归为 unknown（降为中风险待复核）。
        if self._is_obfuscated(c):
            return "unknown"
        # 已知应用命名空间，但调用方在别的命名空间：多半是未登记台账的第三方 SDK，
        # 既不能认作自有代码，也不该直接当基础设施库放过 —— 交给 partial 待复核。
        if self._app_roots:
            return "foreign"
        return "app"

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

    def _grade_evidence(self, rule_type, items, allow_descriptor=False):
        """
        返回 (保留的命中, 证据强度, 说明)
        证据强度：strong / weak
        """
        struct = re.compile("|".join(self.STRUCT_NOISE), re.IGNORECASE)
        desc_re = re.compile(r"^L[A-Za-z0-9_/$]+;$")
        if allow_descriptor:
            # 调用点/引用点证据本身就是类描述符，不能按“类描述符是噪声”处理
            kept = [i for i in items
                    if desc_re.match(str(i)) or not struct.search(str(i))]
        else:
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

        prefixes = set()
        for pat in api_pats:
            if pat.startswith("L") and "->" not in pat and re.fullmatch(r"[A-Za-z0-9_/$]+", pat):
                prefixes.add(pat)
        # 第四项给调用点索引做"字面量 gate"，避免把 100 多条模式合成一个
        # 大正则去扫几十万条方法名（实测回溯把 103 MB 包拖到 300 秒以上）。
        return (_combine(api_pats), _combine(str_pats),
                tuple(sorted(prefixes)), tuple(api_pats))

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
