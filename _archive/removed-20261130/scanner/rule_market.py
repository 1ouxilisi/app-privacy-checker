"""
规则市场与版本管理 v8.0
功能：
- 规则版本号管理
- 规则包导入导出（打包成单个 .rulepkg 文件）
- 规则更新检查
- 规则元数据管理
"""
import os
import json
import yaml
import zipfile
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Tuple


class RuleMarket:
    """规则市场管理器"""

    def __init__(self, rules_dir: str = ""):
        self.rules_dir = rules_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules"
        )
        self.metadata_file = os.path.join(self.rules_dir, "rules_metadata.json")
        self.metadata = self._load_metadata()

    def _load_metadata(self) -> Dict:
        """加载规则元数据"""
        if os.path.exists(self.metadata_file):
            try:
                with open(self.metadata_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        # 默认元数据
        return {
            "package_name": "App Privacy Checker - Default Rules",
            "version": "1.0.0",
            "author": "System",
            "description": "默认检测规则包",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "rules": {},
        }

    def _save_metadata(self):
        """保存规则元数据"""
        self.metadata["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(self.metadata_file, "w", encoding="utf-8") as f:
                json.dump(self.metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def scan_rules(self) -> List[Dict]:
        """扫描规则目录，获取所有规则文件信息"""
        rule_files = []
        if not os.path.exists(self.rules_dir):
            return rule_files

        for filename in sorted(os.listdir(self.rules_dir)):
            if not filename.endswith(".yaml") and not filename.endswith(".yml"):
                continue
            filepath = os.path.join(self.rules_dir, filename)
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                rules = data.get("rules", [])
                file_hash = self._calculate_file_hash(filepath)
                rule_info = {
                    "filename": filename,
                    "path": filepath,
                    "rule_count": len(rules),
                    "file_hash": file_hash,
                    "file_size": os.path.getsize(filepath),
                    "modified_at": datetime.fromtimestamp(os.path.getmtime(filepath)).strftime("%Y-%m-%d %H:%M:%S"),
                    "version": self.metadata.get("rules", {}).get(filename, {}).get("version", "1.0.0"),
                }
                rule_files.append(rule_info)
                # 更新元数据
                if filename not in self.metadata["rules"]:
                    self.metadata["rules"][filename] = {
                        "version": "1.0.0",
                        "added_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }
            except Exception as e:
                rule_files.append({
                    "filename": filename,
                    "path": filepath,
                    "error": str(e),
                    "rule_count": 0,
                })

        self._save_metadata()
        return rule_files

    def get_rule_stats(self) -> Dict:
        """获取规则统计信息"""
        rule_files = self.scan_rules()
        total_rules = sum(r.get("rule_count", 0) for r in rule_files)
        return {
            "package_name": self.metadata.get("package_name", ""),
            "version": self.metadata.get("version", "1.0.0"),
            "author": self.metadata.get("author", ""),
            "description": self.metadata.get("description", ""),
            "updated_at": self.metadata.get("updated_at", ""),
            "rule_files_count": len(rule_files),
            "total_rules": total_rules,
            "rule_files": rule_files,
        }

    def export_package(self, output_path: str, include_metadata: bool = True) -> str:
        """
        导出规则包（.rulepkg 文件，本质是 ZIP）
        """
        if not output_path.endswith(".rulepkg"):
            output_path += ".rulepkg"

        # 确保元数据是最新的
        self.scan_rules()

        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # 添加所有规则文件
            for filename in os.listdir(self.rules_dir):
                if filename.endswith(".yaml") or filename.endswith(".yml"):
                    filepath = os.path.join(self.rules_dir, filename)
                    zf.write(filepath, filename)

            # 添加元数据
            if include_metadata:
                metadata_json = json.dumps(self.metadata, ensure_ascii=False, indent=2)
                zf.writestr("rules_metadata.json", metadata_json)

        return output_path

    def import_package(self, package_path: str, overwrite: bool = False, backup: bool = True) -> Dict:
        """
        导入规则包
        返回: {"success": bool, "imported": [...], "skipped": [...], "errors": [...]}
        """
        result = {"success": False, "imported": [], "skipped": [], "errors": []}

        if not os.path.exists(package_path):
            result["errors"].append(f"规则包不存在: {package_path}")
            return result

        try:
            with zipfile.ZipFile(package_path, "r") as zf:
                # 读取元数据
                package_metadata = {}
                if "rules_metadata.json" in zf.namelist():
                    try:
                        package_metadata = json.loads(zf.read("rules_metadata.json").decode("utf-8"))
                    except Exception:
                        pass

                # 备份现有规则
                if backup:
                    backup_dir = os.path.join(self.rules_dir, f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
                    os.makedirs(backup_dir, exist_ok=True)
                    for filename in os.listdir(self.rules_dir):
                        if filename.endswith(".yaml") or filename.endswith(".yml"):
                            src = os.path.join(self.rules_dir, filename)
                            dst = os.path.join(backup_dir, filename)
                            with open(src, "rb") as f_src, open(dst, "wb") as f_dst:
                                f_dst.write(f_src.read())

                # 导入规则文件
                for name in zf.namelist():
                    if name.endswith(".yaml") or name.endswith(".yml"):
                        dest_path = os.path.join(self.rules_dir, name)
                        if os.path.exists(dest_path) and not overwrite:
                            result["skipped"].append(name)
                            continue
                        try:
                            content = zf.read(name)
                            with open(dest_path, "wb") as f:
                                f.write(content)
                            result["imported"].append(name)
                        except Exception as e:
                            result["errors"].append(f"{name}: {str(e)}")

                # 更新元数据
                if package_metadata:
                    self.metadata.update({
                        "package_name": package_metadata.get("package_name", self.metadata.get("package_name")),
                        "version": package_metadata.get("version", self.metadata.get("version")),
                        "author": package_metadata.get("author", self.metadata.get("author")),
                        "description": package_metadata.get("description", self.metadata.get("description")),
                    })
                    self._save_metadata()

            result["success"] = len(result["errors"]) == 0
        except Exception as e:
            result["errors"].append(f"导入失败: {str(e)}")

        return result

    def check_update(self, remote_metadata: Dict) -> Dict:
        """
        检查规则更新
        remote_metadata: 远程规则包的元数据
        返回: {"has_update": bool, "current_version": str, "remote_version": str, "details": {...}}
        """
        current_version = self.metadata.get("version", "1.0.0")
        remote_version = remote_metadata.get("version", "1.0.0")

        has_update = self._compare_versions(remote_version, current_version) > 0

        return {
            "has_update": has_update,
            "current_version": current_version,
            "remote_version": remote_version,
            "current_rules_count": self.get_rule_stats().get("total_rules", 0),
            "remote_rules_count": remote_metadata.get("total_rules", 0),
            "remote_description": remote_metadata.get("description", ""),
            "remote_updated_at": remote_metadata.get("updated_at", ""),
        }

    @staticmethod
    def _compare_versions(v1: str, v2: str) -> int:
        """比较版本号，v1 > v2 返回1，v1 < v2 返回-1，相等返回0"""
        try:
            parts1 = [int(x) for x in v1.split(".")]
            parts2 = [int(x) for x in v2.split(".")]
            for i in range(max(len(parts1), len(parts2))):
                p1 = parts1[i] if i < len(parts1) else 0
                p2 = parts2[i] if i < len(parts2) else 0
                if p1 > p2:
                    return 1
                elif p1 < p2:
                    return -1
            return 0
        except Exception:
            return 0

    @staticmethod
    def _calculate_file_hash(filepath: str) -> str:
        """计算文件哈希"""
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()[:16]
        except Exception:
            return ""

    def get_package_info_text(self) -> str:
        """获取规则包信息文本"""
        stats = self.get_rule_stats()
        lines = []
        lines.append("=" * 50)
        lines.append("  规则包信息")
        lines.append("=" * 50)
        lines.append(f"  名称: {stats['package_name']}")
        lines.append(f"  版本: {stats['version']}")
        lines.append(f"  作者: {stats['author']}")
        lines.append(f"  描述: {stats['description']}")
        lines.append(f"  更新时间: {stats['updated_at']}")
        lines.append(f"  规则文件: {stats['rule_files_count']} 个")
        lines.append(f"  规则总数: {stats['total_rules']} 条")
        lines.append("")
        lines.append("  规则文件列表:")
        for rf in stats["rule_files"]:
            lines.append(f"    - {rf['filename']}: {rf['rule_count']}条 (v{rf['version']})")
        lines.append("=" * 50)
        return "\n".join(lines)
