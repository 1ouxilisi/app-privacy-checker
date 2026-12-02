"""
数据库迁移脚本
将现有的 JSON 格式历史数据迁移到 SQLite 数据库。
"""
import os
import sys
import json
import argparse
from datetime import datetime
from typing import List, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.database import Database
from scanner.version import __version__


class DataMigrator:
    """数据迁移器"""

    def __init__(self, db_path: str = "", json_dir: str = ""):
        self.db = Database(db_path)
        self.json_dir = json_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.stats = {
            "users_total": 0, "users_migrated": 0, "users_skipped": 0,
            "history_total": 0, "history_migrated": 0, "history_skipped": 0,
            "results_total": 0, "results_migrated": 0, "errors": [],
        }

    def migrate_users(self, users_file: str = None) -> Dict:
        """迁移用户数据"""
        if users_file is None:
            users_file = os.path.join(self.json_dir, "users.json")
        if not os.path.exists(users_file):
            return {"success": False, "message": "用户文件不存在"}
        try:
            with open(users_file, "r", encoding="utf-8") as f:
                users = json.load(f)
        except Exception as e:
            return {"success": False, "message": f"读取失败: {e}"}

        self.stats["users_total"] = len(users) if isinstance(users, dict) else 0
        if isinstance(users, dict):
            for user_id, user_data in users.items():
                try:
                    if self.db.get_user(user_id):
                        self.stats["users_skipped"] += 1
                        continue
                    self.db.create_user(
                        user_id=user_id,
                        username=user_data.get("username", ""),
                        password_hash=user_data.get("password_hash", ""),
                        email=user_data.get("email", ""),
                        is_admin=user_data.get("is_admin", False),
                    )
                    self.stats["users_migrated"] += 1
                except Exception as e:
                    self.stats["errors"].append(f"用户 {user_id}: {e}")
        return {"success": True, "total": self.stats["users_total"],
                "migrated": self.stats["users_migrated"], "skipped": self.stats["users_skipped"]}

    def migrate_scan_history(self, history_file: str = None) -> Dict:
        """迁移扫描历史数据"""
        if history_file is None:
            history_file = os.path.join(self.json_dir, "scan_history.json")
        if not os.path.exists(history_file):
            return {"success": False, "message": "历史文件不存在"}
        try:
            with open(history_file, "r", encoding="utf-8") as f:
                history = json.load(f)
        except Exception as e:
            return {"success": False, "message": f"读取失败: {e}"}

        if isinstance(history, dict):
            records = history.get("records", history.get("history", []))
        elif isinstance(history, list):
            records = history
        else:
            records = []

        self.stats["history_total"] = len(records)
        for record in records:
            try:
                scan_id = record.get("scan_id") or record.get("id")
                if not scan_id:
                    continue
                if self.db.get_scan_history(scan_id):
                    self.stats["history_skipped"] += 1
                    continue
                app_info = {
                    "app_name": record.get("app_name", ""),
                    "package_name": record.get("package_name", ""),
                    "version_name": record.get("version", record.get("version_name", "")),
                    "platform": record.get("platform", "android"),
                    "file_size": record.get("file_size", 0),
                }
                self.db.create_scan_history(scan_id, app_info, record.get("user_id"))
                results = record.get("results", [])
                summary = record.get("summary", {})
                if results or summary:
                    self.db.update_scan_result(scan_id, summary, results,
                        record.get("compliance_score"), record.get("duration"))
                    self.stats["results_migrated"] += len(results)
                self.stats["history_migrated"] += 1
            except Exception as e:
                self.stats["errors"].append(f"记录: {e}")
        return {"success": True, "total": self.stats["history_total"],
                "migrated": self.stats["history_migrated"], "skipped": self.stats["history_skipped"]}

    def verify_migration(self) -> Dict:
        """验证迁移结果"""
        users = self.db.list_users(limit=10000)
        history = self.db.list_scan_history(limit=10000)
        return {
            "users_in_db": len(users), "history_in_db": len(history),
            "users_migrated": self.stats["users_migrated"],
            "history_migrated": self.stats["history_migrated"],
            "results_migrated": self.stats["results_migrated"],
            "errors": self.stats["errors"], "error_count": len(self.stats["errors"]),
        }

    def run_full_migration(self) -> Dict:
        """执行完整迁移"""
        print("=" * 60)
        print(f"  数据库迁移 v{__version__}")
        print("=" * 60)
        print("\n[1/3] 迁移用户数据...")
        print(f"  {self.migrate_users()}")
        print("\n[2/3] 迁移扫描历史...")
        print(f"  {self.migrate_scan_history()}")
        print("\n[3/3] 验证迁移结果...")
        result = self.verify_migration()
        print(f"  数据库用户数: {result['users_in_db']}")
        print(f"  数据库历史数: {result['history_in_db']}")
        print(f"  错误数: {result['error_count']}")
        print("\n" + "=" * 60)
        print("  迁移完成")
        print("=" * 60)
        return result


def main():
    parser = argparse.ArgumentParser(description="数据库迁移脚本")
    parser.add_argument("--db", default="", help="SQLite 数据库路径")
    parser.add_argument("--verify", action="store_true", help="仅验证迁移结果")
    args = parser.parse_args()
    migrator = DataMigrator(args.db)
    if args.verify:
        print(json.dumps(migrator.verify_migration(), ensure_ascii=False, indent=2))
    else:
        migrator.run_full_migration()


if __name__ == "__main__":
    main()
