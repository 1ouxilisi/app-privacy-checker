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

    def __init__(self, rules_dir):
        self.rules_dir = rules_dir
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        """加载所有 YAML 规则文件"""
        rule_files = glob.glob(os.path.join(self.rules_dir, "*.yaml"))
        rule_files += glob.glob(os.path.join(self.rules_dir, "*.yml"))

        for rf in rule_files:
            try:
                with open(rf, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if data and "rules" in data:
                        self.rules.extend(data["rules"])
            except Exception as e:
                print(f"[警告] 规则文件加载失败 {rf}: {e}")

        print(f"[信息] 已加载 {len(self.rules)} 条检测规则")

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
                if matches:
                    matched_items.extend(matches[:5])

        elif rule_type == "string":
            # 字符串检测
            all_strings = scan_data.get("all_strings", [])
            for pat in patterns:
                matches = [s for s in all_strings if re.search(pat, s, re.IGNORECASE)]
                if matches:
                    matched_items.extend(matches[:5])

        elif rule_type == "file":
            # 文件存在性检测
            # 检查 assets 或 res 中的文件
            all_strings = scan_data.get("all_strings", [])
            for pat in patterns:
                matches = [s for s in all_strings if re.search(pat, s, re.IGNORECASE)]
                if matches:
                    matched_items.extend(matches[:5])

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
            return {
                "id": rule_id,
                "name": rule_name,
                "type": rule_type,
                "risk_level": risk_level,
                "risk_level_cn": self.RISK_LEVELS.get(risk_level, "未知"),
                "description": description,
                "legal_basis": legal_basis,
                "suggestion": suggestion,
                "matched_items": list(set(matched_items)),
                "match_count": len(set(matched_items)),
            }
        return None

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
