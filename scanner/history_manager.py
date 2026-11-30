"""
扫描历史管理模块
使用 SQLite 存储扫描记录，支持历史查询、版本对比
"""
import os
import json
import sqlite3
from datetime import datetime


class HistoryManager:
    """扫描历史管理器"""

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "scan_history.db"
            )
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """初始化数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                app_name TEXT,
                package_name TEXT,
                version TEXT,
                platform TEXT DEFAULT 'android',
                file_path TEXT,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                total_count INTEGER DEFAULT 0,
                results_json TEXT,
                summary_json TEXT
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_package ON scan_history(package_name)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_time ON scan_history(scan_time)")
        conn.commit()
        conn.close()

    def add_record(self, scan_data, results, summary):
        """添加一条扫描记录"""
        basic = scan_data.get("basic_info", {})
        platform = scan_data.get("platform", "android")

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO scan_history
            (scan_time, app_name, package_name, version, platform, file_path,
             high_count, medium_count, low_count, info_count, total_count,
             results_json, summary_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            basic.get("app_name", basic.get("app_name", "未知")),
            basic.get("package_name", basic.get("bundle_id", "未知")),
            basic.get("version_name", basic.get("version", "未知")),
            platform,
            scan_data.get("file_path", ""),
            summary.get("high", 0),
            summary.get("medium", 0),
            summary.get("low", 0),
            summary.get("info", 0),
            summary.get("total", 0),
            json.dumps(results, ensure_ascii=False),
            json.dumps(summary, ensure_ascii=False),
        ))
        record_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return record_id

    def get_all_records(self, limit=100):
        """获取所有扫描记录"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, scan_time, app_name, package_name, version, platform,
                   high_count, medium_count, low_count, info_count, total_count
            FROM scan_history
            ORDER BY scan_time DESC
            LIMIT ?
        """, (limit,))
        records = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return records

    def get_record(self, record_id):
        """获取单条记录详情"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scan_history WHERE id = ?", (record_id,))
        row = cursor.fetchone()
        conn.close()
        if row:
            data = dict(row)
            data["results"] = json.loads(data.get("results_json", "[]"))
            data["summary"] = json.loads(data.get("summary_json", "{}"))
            return data
        return None

    def get_app_history(self, package_name, limit=20):
        """获取某个应用的扫描历史（用于版本对比）"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, scan_time, app_name, version,
                   high_count, medium_count, low_count, info_count, total_count
            FROM scan_history
            WHERE package_name = ?
            ORDER BY scan_time DESC
            LIMIT ?
        """, (package_name, limit))
        records = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return records

    def delete_record(self, record_id):
        """删除一条记录"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scan_history WHERE id = ?", (record_id,))
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected > 0

    def clear_all(self):
        """清空所有历史"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scan_history")
        conn.commit()
        conn.close()

    def get_statistics(self):
        """获取历史统计"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM scan_history")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(DISTINCT package_name) FROM scan_history")
        unique_apps = cursor.fetchone()[0]
        cursor.execute("SELECT SUM(high_count), SUM(medium_count), SUM(low_count) FROM scan_history")
        row = cursor.fetchone()
        conn.close()
        return {
            "total_scans": total,
            "unique_apps": unique_apps,
            "total_high": row[0] or 0,
            "total_medium": row[1] or 0,
            "total_low": row[2] or 0,
        }

    def compare_versions(self, package_name):
        """
        对比同一应用不同版本的扫描结果
        返回风险趋势
        """
        records = self.get_app_history(package_name, limit=10)
        if len(records) < 2:
            return {"trend": "数据不足", "records": records}

        # 按时间正序
        records.reverse()
        latest = records[-1]
        previous = records[-2]

        trend = {
            "high_change": latest["high_count"] - previous["high_count"],
            "medium_change": latest["medium_count"] - previous["medium_count"],
            "low_change": latest["low_count"] - previous["low_count"],
            "total_change": latest["total_count"] - previous["total_count"],
            "latest_version": latest["version"],
            "previous_version": previous["version"],
            "records": records,
        }

        if trend["total_change"] < 0:
            trend["trend"] = "改善"
        elif trend["total_change"] > 0:
            trend["trend"] = "恶化"
        else:
            trend["trend"] = "持平"

        return trend
