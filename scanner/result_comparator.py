"""
检测结果版本差异对比模块
功能：
- 对比同一应用不同版本的检测结果
- 识别新增问题、修复问题、持续存在的问题
- 按风险等级统计差异
- 生成差异报告
"""
from typing import List, Dict, Tuple, Optional
from collections import defaultdict


def _signed(n: int) -> str:
    """变化量展示：0 不带符号，避免出现 "+0"。"""
    return "0" if n == 0 else "%+d" % n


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
        lines.append(f"  总计: {sd['old_total']} → {sd['new_total']} (变化: {_signed(sd['total_change'])})")
        lines.append(f"  高风险: {sd['old_high']} → {sd['new_high']} (变化: {_signed(sd['high_change'])})")
        lines.append(f"  中风险: {sd['old_medium']} → {sd['new_medium']} (变化: {_signed(sd['medium_change'])})")
        lines.append(f"  低风险: {sd['old_low']} → {sd['new_low']} (变化: {_signed(sd['low_change'])})")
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
        old_results, old_summary, old_scan = load_result_json(old_file)
        new_results, new_summary, new_scan = load_result_json(new_file)

        comparator = ResultComparator()
        comparator.set_old(old_results, old_summary, old_scan)
        comparator.set_new(new_results, new_summary, new_scan)
        return comparator.compare()

    def generate_markdown(self, diff: Dict = None) -> str:
        """生成整改验证用的 Markdown 差异报告"""
        if diff is None:
            diff = self.compare()

        old_ver = self.old_scan_data.get("version_name") or self.old_scan_data.get("version") or "未知"
        new_ver = self.new_scan_data.get("version_name") or self.new_scan_data.get("version") or "未知"
        app_name = self.new_scan_data.get("app_name") or self.old_scan_data.get("app_name") or ""
        package_name = self.new_scan_data.get("package_name") or self.old_scan_data.get("package_name") or ""

        sd = diff["summary_diff"]
        st = diff["stats"]
        risk_cn = {"high": "高", "medium": "中", "low": "低"}

        lines = []
        title = "整改前后差异对比报告"
        if app_name:
            title = "%s - %s" % (app_name, title)
        lines.append("# %s" % title)
        lines.append("")
        if package_name:
            lines.append("- 应用包名：`%s`" % package_name)
        lines.append("- 对比基线：%s" % old_ver)
        lines.append("- 对比对象：%s" % new_ver)
        lines.append("- 总体判定：**%s**" % diff["verdict_label"])
        lines.append("")

        lines.append("## 一、问题数量变化")
        lines.append("")
        lines.append("| 指标 | 基线 | 本次 | 变化 |")
        lines.append("|---|---|---|---|")
        lines.append("| 命中规则数 | %d | %d | %s |" % (sd["old_total"], sd["new_total"], _signed(sd["total_change"])))
        lines.append("| 高风险 | %d | %d | %s |" % (sd["old_high"], sd["new_high"], _signed(sd["high_change"])))
        lines.append("| 中风险 | %d | %d | %s |" % (sd["old_medium"], sd["new_medium"], _signed(sd["medium_change"])))
        lines.append("| 低风险 | %d | %d | %s |" % (sd["old_low"], sd["new_low"], _signed(sd["low_change"])))
        lines.append("")
        lines.append("> 口径：以上按“命中规则条数”统计，同一规则命中多处只计一条。")
        lines.append("")

        lines.append("## 二、差异统计")
        lines.append("")
        lines.append("| 分类 | 合计 | 高 | 中 | 低 |")
        lines.append("|---|---|---|---|---|")
        lines.append("| 新增问题 | %d | %d | %d | %d |" % (
            st["added_count"], st["added_high"], st["added_medium"], st["added_low"]))
        lines.append("| 已修复 | %d | %d | %d | %d |" % (
            st["fixed_count"], st["fixed_high"], st["fixed_medium"], st["fixed_low"]))
        lines.append("| 持续存在 | %d | - | - | - |" % st["persisted_count"])
        lines.append("")

        def _table(title_text, rows, extra_header=None, extra_value=None):
            lines.append("## %s" % title_text)
            lines.append("")
            if not rows:
                lines.append("（无）")
                lines.append("")
                return
            if extra_header:
                lines.append("| 规则ID | 规则名称 | 风险 | %s |" % extra_header)
                lines.append("|---|---|---|---|")
            else:
                lines.append("| 规则ID | 规则名称 | 风险 |")
                lines.append("|---|---|---|")
            order = {"high": 0, "medium": 1, "low": 2, "info": 3}
            for r in sorted(rows, key=lambda x: order.get(x.get("risk_level", ""), 4)):
                base = "| %s | %s | %s |" % (
                    r.get("id", ""), r.get("name", ""), risk_cn.get(r.get("risk_level", ""), r.get("risk_level", "")))
                if extra_header:
                    base += " %s |" % (extra_value(r) if extra_value else "")
                lines.append(base)
            lines.append("")

        _table("三、新增问题（本次新出现，需评估）", diff["added"])
        _table("四、已修复（基线有、本次未命中）", diff["fixed"])
        _table(
            "五、持续存在（两版均命中）",
            diff["persisted"],
            extra_header="命中数变化",
            extra_value=lambda p: p.get("match_count_change", 0),
        )

        lines.append("---")
        lines.append("")
        lines.append("说明：本报告由检测平台按同一规则集对比两次扫描结果生成，"
                     "仅反映规则命中变化，不等同于整改已完成或应用合规。")
        return "\n".join(lines)


def load_result_json(path: str) -> Tuple[List[Dict], Dict, Dict]:
    """读取扫描结果 JSON，兼容导出格式与裸结果数组。

    返回 (results, summary, scan_info)；summary 缺失时按 results 现场推算，
    避免因上游未写 summary 导致对比结果全为 0。
    """
    import json
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        results = data
        summary = {}
        scan_info = {"app_name": "", "package_name": "", "version_name": ""}
    else:
        results = data.get("results") or data.get("issues") or []
        summary = dict(data.get("summary") or {})
        app_info = data.get("app_info") or {}
        basic = data.get("basic_info") or {}
        scan_info = {
            "app_name": app_info.get("app_name") or basic.get("app_name") or "",
            "package_name": app_info.get("package_name") or basic.get("package_name")
            or basic.get("bundle_id") or "",
            "version_name": app_info.get("version") or basic.get("version_name")
            or basic.get("version") or "",
        }
        if not scan_info["version_name"]:
            scan_info["version_name"] = data.get("tool_version") and ("工具 " + str(data["tool_version"])) or ""

    if not summary or "total" not in summary:
        summary = {
            "total": len(results),
            "high": sum(1 for r in results if r.get("risk_level") == "high"),
            "medium": sum(1 for r in results if r.get("risk_level") == "medium"),
            "low": sum(1 for r in results if r.get("risk_level") == "low"),
        }

    return results, summary, scan_info
