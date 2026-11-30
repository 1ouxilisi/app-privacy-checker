#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 AI误报过滤器
功能：基于规则+启发式+可选大模型，识别检测结果中的误报，给出置信度评分
设计原则：不删除结果，只标记"可能误报"和置信度，用户可确认/取消
"""
import os
import sys
import json
import re
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from collections import defaultdict

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = logging.getLogger(__name__)


class AIFalsePositiveFilter:
    """AI误报过滤器"""

    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.false_positive_db = self._load_false_positive_db()
        self.llm_enabled = self.config.get("llm_enabled", False)
        self.llm_api_key = self.config.get("llm_api_key", "")

        # 常见误报模式规则
        self.fp_rules = self._build_fp_rules()

    def _load_false_positive_db(self) -> Dict:
        """加载误报数据库（用户历史标记的误报）"""
        db_path = os.path.join(PROJECT_ROOT, "data", "false_positive_db.json")
        if os.path.exists(db_path):
            try:
                with open(db_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"[误报过滤] 加载误报库失败: {e}")
        return {"rules": [], "patterns": [], "stats": {"total_marked": 0, "by_rule_id": {}}}

    def _save_false_positive_db(self):
        """保存误报数据库"""
        db_path = os.path.join(PROJECT_ROOT, "data", "false_positive_db.json")
        try:
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
            with open(db_path, 'w', encoding='utf-8') as f:
                json.dump(self.false_positive_db, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"[误报过滤] 保存误报库失败: {e}")

    def _build_fp_rules(self) -> List[Dict]:
        """构建误报规则库"""
        return [
            {
                "id": "FP-001",
                "name": "测试代码中的隐私API调用",
                "description": "检测到的API调用位于测试类或调试代码中，非生产代码",
                "match_type": "class_name",
                "patterns": [r"Test", r"test", r"Debug", r"debug", r"Mock", r"mock", r"Demo", r"demo"],
                "confidence_reduction": 30,
                "fp_probability": 0.6
            },
            {
                "id": "FP-002",
                "name": "第三方SDK中的字符串匹配",
                "description": "匹配到的字符串来自第三方SDK，非应用自身代码",
                "match_type": "package_name",
                "patterns": [r"^android\.", r"^androidx\.", r"^com\.google\.", r"^com\.android\.",
                             r"^kotlin\.", r"^java\.", r"^javax\.", r"^org\.jetbrains\.", r"^io\.ktor\."],
                "confidence_reduction": 25,
                "fp_probability": 0.5
            },
            {
                "id": "FP-003",
                "name": "资源文件中的字符串误匹配",
                "description": "匹配到的字符串来自资源文件（strings.xml等），非代码逻辑",
                "match_type": "source",
                "patterns": [r"res/values", r"strings\.xml", r"arrays\.xml", r"public\.xml"],
                "confidence_reduction": 20,
                "fp_probability": 0.4
            },
            {
                "id": "FP-004",
                "name": "权限声明但未实际调用",
                "description": "AndroidManifest中声明了权限，但代码中未检测到对应的API调用",
                "match_type": "permission_no_api",
                "confidence_reduction": 15,
                "fp_probability": 0.3
            },
            {
                "id": "FP-005",
                "name": "常见英文单词误匹配",
                "description": "匹配到的关键词是常见英文单词，非隐私相关代码",
                "match_type": "string_content",
                "patterns": [r"^address$", r"^location$", r"^phone$", r"^email$", r"^name$",
                             r"^password$", r"^token$", r"^key$", r"^secret$", r"^id$"],
                "confidence_reduction": 10,
                "fp_probability": 0.2
            },
            {
                "id": "FP-006",
                "name": "开源库中的标准实现",
                "description": "检测到的代码模式是开源库的标准实现，非恶意行为",
                "match_type": "known_library",
                "patterns": [r"okhttp", r"retrofit", r"glide", r"picasso", r"gson", r"jackson",
                             r"firebase", r"react-native", r"flutter", r"cordova"],
                "confidence_reduction": 15,
                "fp_probability": 0.35
            },
            {
                "id": "FP-007",
                "name": "系统API正常调用",
                "description": "调用的是系统标准API，使用方式符合规范，非异常行为",
                "match_type": "standard_api",
                "patterns": [r"getSharedPreferences", r"getExternalStorageDirectory", r"getDeviceId",
                             r"getImei", r"getMacAddress", r"getLine1Number"],
                "confidence_reduction": 5,
                "fp_probability": 0.1
            },
            {
                "id": "FP-008",
                "name": "ProGuard混淆后的类名误匹配",
                "description": "混淆后的短类名（a/b/c等）匹配到规则，实际是混淆产物",
                "match_type": "obfuscated_name",
                "patterns": [r"^[a-z]{1,3}$", r"^[A-Z]{1,2}$"],
                "confidence_reduction": 20,
                "fp_probability": 0.4
            }
        ]

    # ==================== 核心过滤入口 ====================

    def filter_results(self, scan_result: Dict) -> Dict:
        """
        对扫描结果进行误报过滤和置信度评分
        :param scan_result: 完整扫描结果
        :return: 过滤后的结果（增加confidence和fp标记）
        """
        results = scan_result.get("results", [])
        scan_data = scan_result.get("scan_data", {})
        all_classes = scan_data.get("all_classes", [])
        all_methods = scan_data.get("all_methods", [])
        permissions = scan_data.get("permissions", [])

        filtered_results = []
        fp_stats = {"total": len(results), "likely_fp": 0, "possible_fp": 0,
                    "high_confidence": 0, "medium_confidence": 0, "low_confidence": 0}

        for issue in results:
            filtered_issue = dict(issue)
            confidence, fp_probability, matched_rules = self._calculate_confidence(
                issue, all_classes, all_methods, permissions
            )

            filtered_issue["confidence"] = confidence
            filtered_issue["fp_probability"] = round(fp_probability, 2)
            filtered_issue["matched_fp_rules"] = matched_rules

            # 统计
            if confidence >= 80:
                fp_stats["high_confidence"] += 1
            elif confidence >= 50:
                fp_stats["medium_confidence"] += 1
            else:
                fp_stats["low_confidence"] += 1

            if fp_probability >= 0.6:
                filtered_issue["likely_false_positive"] = True
                fp_stats["likely_fp"] += 1
            elif fp_probability >= 0.3:
                filtered_issue["possible_false_positive"] = True
                fp_stats["possible_fp"] += 1

            filtered_results.append(filtered_issue)

        # 如果启用了大模型，进行增强过滤
        if self.llm_enabled and self.llm_api_key:
            try:
                llm_filtered = self._llm_enhanced_filter(filtered_results, scan_data)
                if llm_filtered:
                    filtered_results = llm_filtered
            except Exception as e:
                logger.warning(f"[误报过滤] 大模型增强过滤失败: {e}")

        return {
            "filtered_results": filtered_results,
            "fp_stats": fp_stats,
            "filter_summary": self._generate_filter_summary(fp_stats),
            "filtered_at": datetime.now().isoformat()
        }

    def _calculate_confidence(self, issue: Dict, all_classes: List,
                               all_methods: List, permissions: List) -> Tuple[int, float, List]:
        """
        计算单条检测结果的置信度和误报概率
        :return: (confidence 0-100, fp_probability 0-1, matched_rules)
        """
        confidence = 70  # 基础置信度
        fp_probability = 0.1  # 基础误报概率
        matched_rules = []

        issue_type = issue.get("type", "")
        issue_id = issue.get("id", "")
        matched_items = issue.get("matched_items", [])
        risk_level = issue.get("risk_level", "low")

        # 高危问题置信度天然更高
        if risk_level == "critical":
            confidence += 15
            fp_probability -= 0.05
        elif risk_level == "high":
            confidence += 10
            fp_probability -= 0.03

        # 检查用户历史误报库
        for fp_rule in self.false_positive_db.get("rules", []):
            if fp_rule.get("rule_id") == issue_id:
                confidence -= fp_rule.get("confidence_reduction", 20)
                fp_probability += fp_rule.get("fp_probability", 0.3)
                matched_rules.append(f"历史误报-{fp_rule.get('name', issue_id)}")

        # 应用误报规则
        for rule in self.fp_rules:
            if self._match_rule(rule, issue, all_classes, all_methods, matched_items):
                confidence -= rule["confidence_reduction"]
                fp_probability += rule["fp_probability"]
                matched_rules.append(rule["id"])

        # 匹配项数量越多，置信度越高（多个证据支撑）
        match_count = issue.get("match_count", len(matched_items))
        if match_count >= 5:
            confidence += 10
        elif match_count >= 3:
            confidence += 5
        elif match_count == 1:
            confidence -= 5
            fp_probability += 0.1

        # 权限类型特殊处理：声明了权限但没有对应API调用，可能是误报
        if issue_type == "permission":
            permission_name = ""
            for item in matched_items:
                if isinstance(item, str) and "permission" in item.lower():
                    permission_name = item
                    break
            if permission_name and not self._permission_has_api_call(permission_name, all_methods):
                confidence -= 15
                fp_probability += 0.2
                matched_rules.append("FP-004")

        # 限制范围
        confidence = max(5, min(100, confidence))
        fp_probability = max(0, min(0.95, fp_probability))

        return confidence, fp_probability, matched_rules

    def _match_rule(self, rule: Dict, issue: Dict, all_classes: List,
                    all_methods: List, matched_items: List) -> bool:
        """检查单条误报规则是否匹配"""
        match_type = rule.get("match_type", "")
        patterns = rule.get("patterns", [])

        if match_type == "class_name":
            # 检查匹配项中的类名是否包含测试/调试关键词
            for item in matched_items:
                if isinstance(item, str):
                    for pattern in patterns:
                        if re.search(pattern, item):
                            return True
            # 检查all_classes中是否有匹配的类
            for cls in all_classes:
                cls_name = cls if isinstance(cls, str) else cls.get("name", "")
                for pattern in patterns:
                    if re.search(pattern, cls_name):
                        return True

        elif match_type == "package_name":
            # 检查匹配项是否来自系统/第三方包
            for item in matched_items:
                if isinstance(item, str):
                    for pattern in patterns:
                        if re.match(pattern, item):
                            return True

        elif match_type == "string_content":
            # 检查匹配的字符串是否是常见单词
            for item in matched_items:
                if isinstance(item, str):
                    item_lower = item.lower().strip()
                    for pattern in patterns:
                        if re.match(pattern, item_lower):
                            return True

        elif match_type == "known_library":
            # 检查是否是已知开源库
            issue_text = json.dumps(issue, ensure_ascii=False).lower()
            for pattern in patterns:
                if pattern in issue_text:
                    return True

        elif match_type == "obfuscated_name":
            # 检查类名是否是混淆后的短名称
            for item in matched_items:
                if isinstance(item, str) and len(item) <= 3:
                    for pattern in patterns:
                        if re.match(pattern, item):
                            return True

        return False

    def _permission_has_api_call(self, permission_name: str, all_methods: List) -> bool:
        """检查权限是否有对应的API调用"""
        # 权限到API的映射（常见的）
        permission_api_map = {
            "CAMERA": ["Camera", "camera", "takePicture", "openCamera"],
            "RECORD_AUDIO": ["MediaRecorder", "AudioRecord", "recordAudio"],
            "ACCESS_FINE_LOCATION": ["getLastKnownLocation", "requestLocationUpdates", "LocationManager", "GPS"],
            "ACCESS_COARSE_LOCATION": ["getLastKnownLocation", "requestLocationUpdates", "LocationManager", "NETWORK_PROVIDER"],
            "READ_CONTACTS": ["ContactsContract", "getContentResolver", "query"],
            "WRITE_CONTACTS": ["ContactsContract", "insert", "update"],
            "READ_SMS": ["SmsManager", "getContentResolver", "query"],
            "SEND_SMS": ["SmsManager", "sendTextMessage"],
            "READ_PHONE_STATE": ["getDeviceId", "getImei", "getLine1Number", "TelephonyManager"],
            "CALL_PHONE": ["Intent.ACTION_CALL", "startActivity"],
            "READ_EXTERNAL_STORAGE": ["getExternalStorageDirectory", "Environment.getExternalStorage"],
            "WRITE_EXTERNAL_STORAGE": ["getExternalStorageDirectory", "Environment.getExternalStorage"],
            "INTERNET": ["HttpURLConnection", "OkHttpClient", "Retrofit", "Volley"],
            "BLUETOOTH": ["BluetoothAdapter", "BluetoothDevice"],
            "NFC": ["NfcAdapter", "Ndef"],
        }

        perm_upper = permission_name.upper()
        for key, api_patterns in permission_api_map.items():
            if key in perm_upper:
                for method in all_methods:
                    method_name = method if isinstance(method, str) else method.get("name", "")
                    for pattern in api_patterns:
                        if pattern.lower() in method_name.lower():
                            return True
                break

        # 如果不在映射表中，默认认为有调用（避免误判）
        return True

    def _generate_filter_summary(self, stats: Dict) -> str:
        """生成过滤摘要"""
        total = stats["total"]
        likely_fp = stats["likely_fp"]
        possible_fp = stats["possible_fp"]
        high_conf = stats["high_confidence"]

        if total == 0:
            return "无检测结果。"

        summary_parts = [f"共检测到{total}项问题。"]

        if likely_fp > 0:
            summary_parts.append(f"其中{likely_fp}项（{likely_fp/total*100:.0f}%）可能为误报，建议人工复核。")
        if possible_fp > 0:
            summary_parts.append(f"{possible_fp}项（{possible_fp/total*100:.0f}%）存在误报可能。")
        if high_conf > 0:
            summary_parts.append(f"{high_conf}项（{high_conf/total*100:.0f}%）为高置信度检测结果。")

        if likely_fp == 0 and possible_fp == 0:
            summary_parts.append("所有检测结果置信度较高，未发现明显误报。")

        return "".join(summary_parts)

    # ==================== 用户反馈学习 ====================

    def mark_false_positive(self, rule_id: str, issue_name: str, reason: str = "") -> bool:
        """
        用户标记某条规则为误报，加入误报库
        """
        try:
            fp_entry = {
                "rule_id": rule_id,
                "name": issue_name,
                "reason": reason,
                "marked_at": datetime.now().isoformat(),
                "confidence_reduction": 25,
                "fp_probability": 0.5
            }

            # 检查是否已存在
            existing = [r for r in self.false_positive_db.get("rules", []) if r.get("rule_id") == rule_id]
            if existing:
                existing[0].update(fp_entry)
            else:
                self.false_positive_db.setdefault("rules", []).append(fp_entry)

            # 更新统计
            self.false_positive_db.setdefault("stats", {})["total_marked"] = \
                self.false_positive_db.get("stats", {}).get("total_marked", 0) + 1
            self.false_positive_db["stats"].setdefault("by_rule_id", {})[rule_id] = \
                self.false_positive_db["stats"].get("by_rule_id", {}).get(rule_id, 0) + 1

            self._save_false_positive_db()
            logger.info(f"[误报过滤] 已标记误报: {rule_id} - {issue_name}")
            return True
        except Exception as e:
            logger.error(f"[误报过滤] 标记误报失败: {e}")
            return False

    def unmark_false_positive(self, rule_id: str) -> bool:
        """取消误报标记"""
        try:
            rules = self.false_positive_db.get("rules", [])
            self.false_positive_db["rules"] = [r for r in rules if r.get("rule_id") != rule_id]
            self._save_false_positive_db()
            logger.info(f"[误报过滤] 已取消误报标记: {rule_id}")
            return True
        except Exception as e:
            logger.error(f"[误报过滤] 取消误报标记失败: {e}")
            return False

    def get_fp_stats(self) -> Dict:
        """获取误报库统计"""
        return {
            "total_rules": len(self.false_positive_db.get("rules", [])),
            "total_marked": self.false_positive_db.get("stats", {}).get("total_marked", 0),
            "by_rule_id": self.false_positive_db.get("stats", {}).get("by_rule_id", {}),
            "built_in_rules": len(self.fp_rules)
        }

    # ==================== 大模型增强过滤（可选） ====================

    def _llm_enhanced_filter(self, results: List, scan_data: Dict) -> Optional[List]:
        """使用大模型进行增强误报判断"""
        if not self.llm_api_key:
            return None

        # 只对低置信度的结果进行大模型判断（节省token）
        low_confidence = [r for r in results if r.get("confidence", 70) < 60]
        if not low_confidence:
            return results

        basic_info = scan_data.get("basic_info", {})

        # 构建提示词
        issues_text = []
        for r in low_confidence[:15]:  # 最多15条
            issues_text.append({
                "id": r.get("id"),
                "name": r.get("name"),
                "type": r.get("type"),
                "risk_level": r.get("risk_level"),
                "description": r.get("description", "")[:200],
                "matched_items": [str(i)[:100] for i in r.get("matched_items", [])[:5]],
                "current_confidence": r.get("confidence")
            })

        prompt = f"""
你是一位移动应用隐私合规专家，请判断以下检测结果是否为误报。

应用信息：{basic_info.get('app_name', '未知')} ({basic_info.get('package_name', '未知')})

待判断的检测结果：
{json.dumps(issues_text, ensure_ascii=False, indent=2)}

请对每条结果判断是否为误报，输出JSON格式：
{{
  "judgments": [
    {{
      "id": "规则ID",
      "is_false_positive": true/false,
      "confidence_adjustment": -30到+20的整数（误报则减分，真实则加分）,
      "reason": "判断理由（50字以内）"
    }}
  ]
}}

请只输出JSON。
"""

        try:
            import urllib.request
            url = "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.llm_api_key}"
            }
            data = json.dumps({
                "model": "doubao-pro",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
                "max_tokens": 2000
            }).encode('utf-8')

            req = urllib.request.Request(url, data=data, headers=headers, method='POST')
            with urllib.request.urlopen(req, timeout=30) as resp:
                result = json.loads(resp.read().decode('utf-8'))
                response_text = result.get("choices", [{}])[0].get("message", {}).get("content", "")

            # 解析判断结果
            json_match = re.search(r'\{[\s\S]*\}', response_text)
            if json_match:
                judgments = json.loads(json_match.group()).get("judgments", [])
                judgment_map = {j["id"]: j for j in judgments}

                for r in results:
                    rid = r.get("id")
                    if rid in judgment_map:
                        j = judgment_map[rid]
                        adjustment = j.get("confidence_adjustment", 0)
                        r["confidence"] = max(5, min(100, r.get("confidence", 70) + adjustment))
                        r["llm_judgment"] = j.get("reason", "")
                        if j.get("is_false_positive"):
                            r["llm_fp_flag"] = True

                return results
        except Exception as e:
            logger.warning(f"[误报过滤] 大模型增强失败: {e}")

        return None


# 单例
_fp_filter = None


def get_fp_filter(config: Dict = None) -> AIFalsePositiveFilter:
    """获取误报过滤器单例"""
    global _fp_filter
    if _fp_filter is None:
        _fp_filter = AIFalsePositiveFilter(config)
    return _fp_filter
