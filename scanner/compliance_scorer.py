"""
风险指数体系 v6.0（内部加权口径，不是合规评级）
加权算法、档位划分、雷达图数据、整改优先级排序

为什么改这个名字：这套分数是把命中项按维度加权扣出来的相对值，
没有对照任何监管标准、也没有行业基线，叫「合规评分」等于替监管下结论。
现在只叫风险指数：用于同一批应用之间排序、看整改前后有没有变好；
对外报告不出这个数，需要"能不能过审"的判断请做人工审计。
评分维度：权限合规、SDK合规、行为合规、组件安全、网络安全、隐私政策、数据出境
"""
from typing import List, Dict, Tuple, Optional
from collections import defaultdict


class ComplianceScorer:
    """风险指数计算器（内部加权口径）"""

    # 评分维度定义
    DIMENSIONS = {
        "permission": {"name": "权限合规", "weight": 0.20, "description": "权限申请与使用是否合规"},
        "sdk": {"name": "SDK合规", "weight": 0.15, "description": "第三方SDK使用是否合规"},
        "behavior": {"name": "行为合规", "weight": 0.20, "description": "敏感行为是否合规"},
        "component": {"name": "组件安全", "weight": 0.10, "description": "四大组件配置是否安全"},
        "network": {"name": "网络安全", "weight": 0.15, "description": "网络传输是否安全加密"},
        "privacy": {"name": "隐私政策", "weight": 0.10, "description": "隐私政策是否完整合规"},
        "data_transfer": {"name": "数据出境", "weight": 0.10, "description": "数据出境是否合规"},
    }

    # 风险等级权重
    RISK_WEIGHTS = {
        "high": 10,
        "medium": 5,
        "low": 2,
        "info": 0,
    }

    # 等级划分
    GRADE_THRESHOLDS = [
        (90, "A", "优", "#27AE60"),
        (80, "B", "良", "#2ECC71"),
        (70, "C", "中", "#F1C40F"),
        (60, "D", "差", "#E67E22"),
        (0, "F", "极差", "#C0392B"),
    ]

    def __init__(self):
        self.results: List[Dict] = []
        self.scan_data: Dict = {}
        self.dimension_scores: Dict[str, float] = {}
        self.total_score: float = 0.0
        self.grade: str = ""
        self.grade_label: str = ""
        self.grade_color: str = ""

    def set_data(self, results: List[Dict], scan_data: Dict = None):
        """设置检测数据"""
        self.results = results or []
        self.scan_data = scan_data or {}
        self._calculate()

    def _get_rule_dimension(self, rule_id: str) -> str:
        """根据规则ID判断所属维度"""
        rule_id = rule_id.upper()
        if rule_id.startswith("PERM") or "PERMISSION" in rule_id:
            return "permission"
        elif rule_id.startswith("SDK"):
            return "sdk"
        elif rule_id.startswith("BEH") or "BEHAVIOR" in rule_id:
            return "behavior"
        elif rule_id.startswith("COMP") or "COMPONENT" in rule_id:
            return "component"
        elif rule_id.startswith("NET") or "NETWORK" in rule_id or "DATA" in rule_id:
            return "network"
        elif rule_id.startswith("PRIV"):
            return "privacy"
        else:
            # 根据规则名称判断
            return "behavior"

    def _calculate(self):
        """计算综合评分"""
        # 按维度分组
        dimension_issues = defaultdict(list)
        for result in self.results:
            dim = self._get_rule_dimension(result.get("id", ""))
            dimension_issues[dim].append(result)

        # 计算每个维度的得分
        self.dimension_scores = {}
        for dim, info in self.DIMENSIONS.items():
            issues = dimension_issues.get(dim, [])
            # 计算该维度的扣分
            deduction = 0
            for issue in issues:
                risk = issue.get("risk_level", "info")
                weight = self.RISK_WEIGHTS.get(risk, 0)
                match_count = issue.get("match_count", 1)
                # 每个问题扣分 = 风险权重 * min(匹配数, 3) （最多扣3倍）
                deduction += weight * min(match_count, 3)

            # 维度得分 = 100 - 扣分，最低0分
            score = max(0, 100 - deduction)
            self.dimension_scores[dim] = score

        # 计算综合加权得分
        self.total_score = 0
        for dim, info in self.DIMENSIONS.items():
            self.total_score += self.dimension_scores.get(dim, 100) * info["weight"]
        self.total_score = round(self.total_score, 1)

        # 确定等级
        for threshold, grade, label, color in self.GRADE_THRESHOLDS:
            if self.total_score >= threshold:
                self.grade = grade
                self.grade_label = label
                self.grade_color = color
                break

    def get_score_report(self) -> Dict:
        """获取评分报告"""
        return {
            "total_score": self.total_score,
            "grade": self.grade,
            "grade_label": self.grade_label,
            "grade_color": self.grade_color,
            "dimension_scores": {
                dim: {
                    "name": info["name"],
                    "score": self.dimension_scores.get(dim, 100),
                    "weight": info["weight"],
                    "description": info["description"],
                }
                for dim, info in self.DIMENSIONS.items()
            },
            "issue_count": {
                "high": sum(1 for r in self.results if r.get("risk_level") == "high"),
                "medium": sum(1 for r in self.results if r.get("risk_level") == "medium"),
                "low": sum(1 for r in self.results if r.get("risk_level") == "low"),
                "info": sum(1 for r in self.results if r.get("risk_level") == "info"),
                "total": len(self.results),
            },
        }

    def get_radar_data(self) -> Dict:
        """获取雷达图数据"""
        labels = []
        scores = []
        for dim, info in self.DIMENSIONS.items():
            labels.append(info["name"])
            scores.append(self.dimension_scores.get(dim, 100))
        return {
            "labels": labels,
            "scores": scores,
            "total_score": self.total_score,
            "grade": self.grade,
        }

    def get_prioritized_fixes(self) -> List[Dict]:
        """获取按优先级排序的整改清单"""
        prioritized = []
        for result in self.results:
            risk = result.get("risk_level", "info")
            if risk == "info":
                continue

            # 计算优先级分数
            risk_weight = self.RISK_WEIGHTS.get(risk, 0)
            match_count = result.get("match_count", 1)
            priority_score = risk_weight * match_count

            # 维度权重加成
            dim = self._get_rule_dimension(result.get("id", ""))
            dim_weight = self.DIMENSIONS.get(dim, {}).get("weight", 0.1)
            priority_score *= (1 + dim_weight)

            prioritized.append({
                "id": result.get("id", ""),
                "name": result.get("name", ""),
                "risk_level": risk,
                "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(risk, risk),
                "match_count": match_count,
                "description": result.get("description", ""),
                "suggestion": result.get("suggestion", ""),
                "legal_basis": result.get("legal_basis", ""),
                "dimension": dim,
                "dimension_name": self.DIMENSIONS.get(dim, {}).get("name", "其他"),
                "priority_score": round(priority_score, 1),
                "matched_items": result.get("matched_items", [])[:5],
            })

        # 按优先级分数降序排序
        prioritized.sort(key=lambda x: x["priority_score"], reverse=True)
        return prioritized

    def generate_score_text(self) -> str:
        """生成分数文本报告"""
        report = self.get_score_report()
        lines = []
        lines.append("=" * 60)
        lines.append("  风险指数报告（内部加权口径）")
        lines.append("=" * 60)
        lines.append(f"  风险指数: {report['total_score']}/100")
        lines.append(f"  档位: {report['grade']} - {report['grade_label']}")
        lines.append(f"  问题统计: 高{report['issue_count']['high']} "
                     f"中{report['issue_count']['medium']} "
                     f"低{report['issue_count']['low']} "
                     f"提示{report['issue_count']['info']}")
        lines.append("")
        lines.append("【各维度得分】")
        for dim, info in report["dimension_scores"].items():
            bar_len = int(info["score"] / 5)
            bar = "█" * bar_len + "░" * (20 - bar_len)
            lines.append(f"  {info['name']:8s}: {bar} {info['score']:5.1f}/100 (权重{int(info['weight']*100)}%)")
        lines.append("")

        fixes = self.get_prioritized_fixes()
        if fixes:
            lines.append("【整改优先级 TOP10】")
            for i, fix in enumerate(fixes[:10], 1):
                lines.append(f"  {i:2d}. [{fix['risk_label']}] {fix['name']} "
                             f"(优先级:{fix['priority_score']})")
                lines.append(f"      建议: {fix['suggestion'][:60]}...")
            lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)

    def get_grade_advice(self) -> str:
        """根据等级给出建议"""
        if self.grade == "A":
            return "合规表现优秀，建议持续保持，定期复查。"
        elif self.grade == "B":
            return "合规表现良好，建议优先整改中风险问题，争取达到A级。"
        elif self.grade == "C":
            return "合规表现一般，存在较多中风险问题，建议尽快整改并复查。"
        elif self.grade == "D":
            return "合规表现较差，存在高风险问题，建议立即整改，否则可能面临监管风险。"
        else:
            return "合规不合格，存在严重高风险问题，必须立即停止相关功能并全面整改。"
