"""
检测结果版本差异对比模块 v8.0
功能：
- 对比同一应用不同版本的检测结果
- 识别新增问题、修复问题、持续存在的问题
- 按风险等级统计差异
- 生成差异报告
"""
from typing import List, Dict, Tuple, Optional
from collections import defaultdict


class ResultComparator:
    """检测结果对比器"""

    def __init__(self):
        self.old_results = []
        self.new_results = []
        self.old_summary = {}
        self.new_summary = {}
        self.old_scan_data = {}
        self.new_scan_data = {}

    def set_old(self, results: List[Dict], summary: Dict = None, scan_data: Dict = None):
        """设置旧版本结果"""
        self.old_results = results or []
        self.old_summary = summary or {}
        self.old_scan_data = scan_data or {}

    def set_new(self, results: List[Dict], summary: Dict = None, scan_data: Dict = None):
        """设置新版本结果"""
        self.new_results = results or []
        self.new_summary = summary or {}
        self.new_scan_data = scan_data or {}

    def _get_result_key(self, result: Dict) -> str:
        """获取结果的唯一标识（规则ID + 匹配项哈希）"""
        rid = result.get("id", "")
        # 使用规则ID作为主要标识
        return rid

    def compare(self) -> Dict:
        """
        执行对比
        返回: {
            "added": [...],        # 新增问题
            "fixed": [...],        # 已修复问题
            "persisted": [...],    # 持续存在的问题
            "summary_diff": {...}, # 摘要差异
            "stats": {...},        # 统计
            "verdict": "...",      # 总体判定
        }
        """
        old_keys = {self._get_result_key(r): r for r in self.old_results}
        new_keys = {self._get_result_key(r): r for r in self.new_results}

        added = []  # 新增：新版本有，旧版本没有
        fixed = []  # 修复：旧版本有，新版本没有
        persisted = []  # 持续：两个版本都有

        for key, result in new_keys.items():
            if key not in old_keys:
                added.append(result)
            else:
                # 持续存在，记录变化
                old_result = old_keys[key]
                persisted.append({
                    "id": key,
                    "name": result.get("name", ""),
                    "risk_level": result.get("risk_level", ""),
                    "old_match_count": old_result.get("match_count", 0),
                    "new_match_count": result.get("match_count", 0),
                    "match_count_change": result.get("match_count", 0) - old_result.get("match_count", 0),
                    "old_result": old_result,
                    "new_result": result,
                })

        for key, result in old_keys.items():
            if key not in new_keys:
                fixed.append(result)

        # 摘要差异
        summary_diff = {
            "old_total": self.old_summary.get("total", 0),
            "new_total": self.new_summary.get("total", 0),
            "total_change": self.new_summary.get("total", 0) - self.old_summary.get("total", 0),
            "old_high": self.old_summary.get("high", 0),
            "new_high": self.new_summary.get("high", 0),
            "high_change": self.new_summary.get("high", 0) - self.old_summary.get("high", 0),
            "old_medium": self.old_summary.get("medium", 0),
            "new_medium": self.new_summary.get("medium", 0),
            "medium_change": self.new_summary.get("medium", 0) - self.old_summary.get("medium", 0),
            "old_low": self.old_summary.get("low", 0),
            "new_low": self.new_summary.get("low", 0),
            "low_change": self.new_summary.get("low", 0) - self.old_summary.get("low", 0),
        }

        # 统计
        added_high = sum(1 for r in added if r.get("risk_level") == "high")
        added_medium = sum(1 for r in added if r.get("risk_level") == "medium")
        added_low = sum(1 for r in added if r.get("risk_level") == "low")
        fixed_high = sum(1 for r in fixed if r.get("risk_level") == "high")
        fixed_medium = sum(1 for r in fixed if r.get("risk_level") == "medium")
        fixed_low = sum(1 for r in fixed if r.get("risk_level") == "low")

        stats = {
            "added_count": len(added),
            "fixed_count": len(fixed),
            "persisted_count": len(persisted),
            "added_high": added_high,
            "added_medium": added_medium,
            "added_low": added_low,
            "fixed_high": fixed_high,
            "fixed_medium": fixed_medium,
            "fixed_low": fixed_low,
        }

        # 总体判定
        high_change = summary_diff["high_change"]
        if high_change < 0:
            verdict = "improved"  # 高风险减少，改善
            verdict_label = "改善"
        elif high_change > 0:
            verdict = "regressed"  # 高风险增加，恶化
            verdict_label = "恶化"
        else:
            if summary_diff["total_change"] < 0:
                verdict = "slightly_improved"
                verdict_label = "略有改善"
            elif summary_diff["total_change"] > 0:
                verdict = "slightly_regressed"
                verdict_label = "略有恶化"
            else:
                verdict = "unchanged"
                verdict_label = "无变化"

        return {
            "added": added,
            "fixed": fixed,
            "persisted": persisted,
            "summary_diff": summary_diff,
            "stats": stats,
            "verdict": verdict,
            "verdict_label": verdict_label,
        }

    def generate_report(self, diff: Dict = None) -> str:
        """生成差异报告文本"""
        if diff is None:
            diff = self.compare()

        lines = []
        lines.append("=" * 60)
        lines.append("  检测结果版本差异对比报告")
        lines.append("=" * 60)

        # 版本信息
        old_ver = self.old_scan_data.get("version_name", self.old_scan_data.get("version", "未知"))
        new_ver = self.new_scan_data.get("version_name", self.new_scan_data.get("version", "未知"))
        lines.append(f"  旧版本: {old_ver}")
        lines.append(f"  新版本: {new_ver}")
        lines.append(f"  总体判定: {diff['verdict_label']}")
        lines.append("")

        # 摘要差异
        sd = diff["summary_diff"]
        lines.append("【问题数量变化】")
        lines.append(f"  总计: {sd['old_total']} → {sd['new_total']} (变化: {sd['total_change']:+d})")
        lines.append(f"  高风险: {sd['old_high']} → {sd['new_high']} (变化: {sd['high_change']:+d})")
        lines.append(f"  中风险: {sd['old_medium']} → {sd['new_medium']} (变化: {sd['medium_change']:+d})")
        lines.append(f"  低风险: {sd['old_low']} → {sd['new_low']} (变化: {sd['low_change']:+d})")
        lines.append("")

        # 统计
        st = diff["stats"]
        lines.append("【差异统计】")
        lines.append(f"  新增问题: {st['added_count']} (高{st['added_high']}/中{st['added_medium']}/低{st['added_low']})")
        lines.append(f"  已修复: {st['fixed_count']} (高{st['fixed_high']}/中{st['fixed_medium']}/低{st['fixed_low']})")
        lines.append(f"  持续存在: {st['persisted_count']}")
        lines.append("")

        # 新增问题
        if diff["added"]:
            lines.append("【新增问题】")
            for r in sorted(diff["added"], key=lambda x: {"high":0,"medium":1,"low":2}.get(x.get("risk_level",""),3)):
                risk_label = {"high":"高","medium":"中","low":"低"}.get(r.get("risk_level",""),"?")
                lines.append(f"  [{risk_label}] {r.get('name','')} ({r.get('id','')}) - 匹配{r.get('match_count',0)}项")
            lines.append("")

        # 已修复
        if diff["fixed"]:
            lines.append("【已修复问题】")
            for r in sorted(diff["fixed"], key=lambda x: {"high":0,"medium":1,"low":2}.get(x.get("risk_level",""),3)):
                risk_label = {"high":"高","medium":"中","low":"低"}.get(r.get("risk_level",""),"?")
                lines.append(f"  [{risk_label}] {r.get('name','')} ({r.get('id','')}) ✓ 已修复")
            lines.append("")

        # 持续存在
        if diff["persisted"]:
            lines.append("【持续存在问题】")
            for p in sorted(diff["persisted"], key=lambda x: {"high":0,"medium":1,"low":2}.get(x.get("risk_level",""),3)):
                risk_label = {"high":"高","medium":"中","low":"低"}.get(p.get("risk_level",""),"?")
                change = p["match_count_change"]
                change_str = f" (匹配数变化: {change:+d})" if change != 0 else ""
                lines.append(f"  [{risk_label}] {p['name']} ({p['id']}){change_str}")
            lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)

    @staticmethod
    def compare_from_files(old_file: str, new_file: str) -> Dict:
        """
        从两个JSON结果文件对比
        """
        import json
        with open(old_file, "r", encoding="utf-8") as f:
            old_data = json.load(f)
        with open(new_file, "r", encoding="utf-8") as f:
            new_data = json.load(f)

        comparator = ResultComparator()
        comparator.set_old(
            old_data.get("results", []),
            old_data.get("summary", {}),
            old_data.get("scan_data", {})
        )
        comparator.set_new(
            new_data.get("results", []),
            new_data.get("summary", {}),
            new_data.get("scan_data", {})
        )
        return comparator.compare()
