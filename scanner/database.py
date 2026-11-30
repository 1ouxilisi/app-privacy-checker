"""
SQLite 数据库持久化模块 v11.0
替换 JSON 文件存储，支持高效查询、索引、事务。
表结构：
- users: 用户表
- scan_history: 扫描历史表
- scan_results: 扫描结果明细表
- api_keys: API Key 表
- system_config: 系统配置表
"""
import os
import sqlite3
import json
import hashlib
import secrets
from datetime import datetime
from typing import List, Dict, Optional, Any, Tuple
from contextlib import contextmanager


class Database:
    """SQLite 数据库管理器"""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app_privacy.db"
        )
        self._init_db()

    @contextmanager
    def _get_conn(self):
        """获取数据库连接（上下文管理器，自动提交/回滚/关闭）"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        """初始化数据库表结构"""
        with self._get_conn() as conn:
            # 用户表
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT,
                    password_hash TEXT NOT NULL,
                    is_admin INTEGER DEFAULT 0,
                    scan_count INTEGER DEFAULT 0,
                    created_at TEXT,
                    last_login TEXT
                )
            """)

            # 扫描历史表
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    scan_id TEXT PRIMARY KEY,
                    user_id TEXT,
                    app_name TEXT,
                    package_name TEXT,
                    version_name TEXT,
                    version_code TEXT,
                    platform TEXT,
                    file_size INTEGER,
                    file_hash TEXT,
                    status TEXT DEFAULT 'pending',
                    high_count INTEGER DEFAULT 0,
                    medium_count INTEGER DEFAULT 0,
                    low_count INTEGER DEFAULT 0,
                    info_count INTEGER DEFAULT 0,
                    total_count INTEGER DEFAULT 0,
                    compliance_score REAL,
                    scan_duration REAL,
                    started_at TEXT,
                    completed_at TEXT,
                    created_at TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)

            # 扫描结果明细表
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT,
                    rule_name TEXT,
                    risk_level TEXT,
                    category TEXT,
                    description TEXT,
                    legal_basis TEXT,
                    suggestion TEXT,
                    match_count INTEGER DEFAULT 0,
                    matched_items TEXT,
                    created_at TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scan_history(scan_id) ON DELETE CASCADE
                )
            """)

            # API Key 表
            conn.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    key_name TEXT,
                    api_key_hash TEXT UNIQUE NOT NULL,
                    is_active INTEGER DEFAULT 1,
                    rate_limit INTEGER DEFAULT 100,
                    request_count INTEGER DEFAULT 0,
                    last_used TEXT,
                    expires_at TEXT,
                    created_at TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)

            # 系统配置表
            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_config (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    description TEXT,
                    updated_at TEXT
                )
            """)

            # 创建索引
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_history_user ON scan_history(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_history_package ON scan_history(package_name)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scan_results_risk ON scan_results(risk_level)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(api_key_hash)")

    # ========== 用户操作 ==========

    def create_user(self, user_id: str, username: str, password_hash: str,
                    email: str = "", is_admin: bool = False) -> bool:
        """创建用户"""
        try:
            with self._get_conn() as conn:
                conn.execute(
                    "INSERT INTO users (id, username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, username, email, password_hash, 1 if is_admin else 0, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def get_user(self, user_id: str) -> Optional[Dict]:
        """获取用户"""
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """根据用户名获取用户"""
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def update_user_login(self, user_id: str):
        """更新用户最后登录时间"""
        with self._get_conn() as conn:
            conn.execute("UPDATE users SET last_login = ? WHERE id = ?",
                         (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user_id))

    def increment_user_scan_count(self, user_id: str):
        """增加用户扫描次数"""
        with self._get_conn() as conn:
            conn.execute("UPDATE users SET scan_count = scan_count + 1 WHERE id = ?", (user_id,))

    def list_users(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """列出用户"""
        with self._get_conn() as conn:
            rows = conn.execute("SELECT id, username, email, is_admin, scan_count, created_at, last_login FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?",
                                (limit, offset)).fetchall()
            return [dict(r) for r in rows]

    # ========== 扫描历史操作 ==========

    def create_scan_history(self, scan_id: str, app_info: Dict, user_id: str = None) -> bool:
        """创建扫描历史记录"""
        try:
            with self._get_conn() as conn:
                conn.execute("""
                    INSERT INTO scan_history (scan_id, user_id, app_name, package_name, version_name,
                        version_code, platform, file_size, file_hash, status, started_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?)
                """, (
                    scan_id, user_id,
                    app_info.get("app_name", ""),
                    app_info.get("package_name", ""),
                    app_info.get("version_name", ""),
                    app_info.get("version_code", ""),
                    app_info.get("platform", "android"),
                    app_info.get("file_size", 0),
                    app_info.get("file_hash", ""),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ))
            return True
        except Exception:
            return False

    def update_scan_result(self, scan_id: str, summary: Dict, results: List[Dict],
                            compliance_score: float = None, duration: float = None):
        """更新扫描结果"""
        with self._get_conn() as conn:
            # 更新历史记录
            conn.execute("""
                UPDATE scan_history SET status = 'completed', high_count = ?, medium_count = ?,
                    low_count = ?, info_count = ?, total_count = ?, compliance_score = ?,
                    scan_duration = ?, completed_at = ? WHERE scan_id = ?
            """, (
                summary.get("high", 0), summary.get("medium", 0),
                summary.get("low", 0), summary.get("info", 0),
                summary.get("total", 0), compliance_score, duration,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"), scan_id
            ))

            # 删除旧的结果明细
            conn.execute("DELETE FROM scan_results WHERE scan_id = ?", (scan_id,))

            # 插入新的结果明细
            for r in results:
                conn.execute("""
                    INSERT INTO scan_results (scan_id, rule_id, rule_name, risk_level, category,
                        description, legal_basis, suggestion, match_count, matched_items, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    scan_id, r.get("id", ""), r.get("name", ""),
                    r.get("risk_level", ""), r.get("category", ""),
                    r.get("description", ""), r.get("legal_basis", ""),
                    r.get("suggestion", ""), r.get("match_count", 0),
                    json.dumps(r.get("matched_items", []), ensure_ascii=False),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                ))

    def get_scan_history(self, scan_id: str) -> Optional[Dict]:
        """获取扫描历史"""
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM scan_history WHERE scan_id = ?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def list_scan_history(self, user_id: str = None, limit: int = 50, offset: int = 0) -> List[Dict]:
        """列出扫描历史"""
        with self._get_conn() as conn:
            if user_id:
                rows = conn.execute("SELECT * FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                                    (user_id, limit, offset)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM scan_history ORDER BY created_at DESC LIMIT ? OFFSET ?",
                                    (limit, offset)).fetchall()
            return [dict(r) for r in rows]

    def get_scan_results(self, scan_id: str) -> List[Dict]:
        """获取扫描结果明细"""
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM scan_results WHERE scan_id = ? ORDER BY risk_level, id",
                                (scan_id,)).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                try:
                    d["matched_items"] = json.loads(d.get("matched_items", "[]"))
                except Exception:
                    d["matched_items"] = []
                results.append(d)
            return results

    def delete_scan_history(self, scan_id: str) -> bool:
        """删除扫描历史（级联删除结果明细）"""
        with self._get_conn() as conn:
            conn.execute("DELETE FROM scan_history WHERE scan_id = ?", (scan_id,))
            return True

    # ========== 统计查询 ==========

    def get_dashboard_stats(self, user_id: str = None, days: int = 30) -> Dict:
        """获取数据看板统计"""
        with self._get_conn() as conn:
            # 总扫描数
            if user_id:
                total = conn.execute("SELECT COUNT(*) FROM scan_history WHERE user_id = ?", (user_id,)).fetchone()[0]
            else:
                total = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]

            # 风险统计
            if user_id:
                risk = conn.execute("""
                    SELECT SUM(high_count) as high, SUM(medium_count) as medium,
                           SUM(low_count) as low, SUM(total_count) as total
                    FROM scan_history WHERE user_id = ? AND status = 'completed'
                """, (user_id,)).fetchone()
            else:
                risk = conn.execute("""
                    SELECT SUM(high_count) as high, SUM(medium_count) as medium,
                           SUM(low_count) as low, SUM(total_count) as total
                    FROM scan_history WHERE status = 'completed'
                """).fetchone()

            # 最近 N 天趋势
            if user_id:
                trend = conn.execute("""
                    SELECT DATE(created_at) as date, COUNT(*) as count,
                           SUM(high_count) as high, SUM(medium_count) as medium
                    FROM scan_history WHERE user_id = ? AND created_at >= date('now', ?)
                    GROUP BY DATE(created_at) ORDER BY date
                """, (user_id, f"-{days} days")).fetchall()
            else:
                trend = conn.execute("""
                    SELECT DATE(created_at) as date, COUNT(*) as count,
                           SUM(high_count) as high, SUM(medium_count) as medium
                    FROM scan_history WHERE created_at >= date('now', ?)
                    GROUP BY DATE(created_at) ORDER BY date
                """, (f"-{days} days",)).fetchall()

            # 按平台统计
            if user_id:
                platforms = conn.execute("""
                    SELECT platform, COUNT(*) as count FROM scan_history
                    WHERE user_id = ? GROUP BY platform
                """, (user_id,)).fetchall()
            else:
                platforms = conn.execute("""
                    SELECT platform, COUNT(*) as count FROM scan_history
                    GROUP BY platform
                """).fetchall()

            return {
                "total_scans": total,
                "risk_summary": dict(risk) if risk else {"high": 0, "medium": 0, "low": 0, "total": 0},
                "trend": [dict(r) for r in trend],
                "platforms": [dict(r) for r in platforms],
            }

    # ========== API Key 操作 ==========

    def create_api_key(self, user_id: str, key_name: str, rate_limit: int = 100,
                       expires_at: str = None) -> Tuple[str, str]:
        """创建 API Key，返回 (key_id, plain_api_key)"""
        key_id = secrets.token_hex(8)
        plain_key = "apc_" + secrets.token_hex(24)
        key_hash = hashlib.sha256(plain_key.encode()).hexdigest()

        with self._get_conn() as conn:
            conn.execute("""
                INSERT INTO api_keys (id, user_id, key_name, api_key_hash, rate_limit, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (key_id, user_id, key_name, key_hash, rate_limit, expires_at,
                  datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

        return key_id, plain_key

    def validate_api_key(self, plain_key: str) -> Optional[Dict]:
        """验证 API Key，返回用户信息"""
        key_hash = hashlib.sha256(plain_key.encode()).hexdigest()
        with self._get_conn() as conn:
            row = conn.execute("""
                SELECT ak.*, u.username, u.is_admin FROM api_keys ak
                JOIN users u ON ak.user_id = u.id
                WHERE ak.api_key_hash = ? AND ak.is_active = 1
            """, (key_hash,)).fetchone()
            if row:
                # 检查过期
                if row["expires_at"] and row["expires_at"] < datetime.now().strftime("%Y-%m-%d %H:%M:%S"):
                    return None
                # 更新使用记录
                conn.execute("UPDATE api_keys SET request_count = request_count + 1, last_used = ? WHERE id = ?",
                             (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), row["id"]))
                return dict(row)
            return None

    def list_api_keys(self, user_id: str) -> List[Dict]:
        """列出用户的 API Key"""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT id, key_name, is_active, rate_limit, request_count, last_used, expires_at, created_at
                FROM api_keys WHERE user_id = ? ORDER BY created_at DESC
            """, (user_id,)).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_key(self, key_id: str) -> bool:
        """撤销 API Key"""
        with self._get_conn() as conn:
            conn.execute("UPDATE api_keys SET is_active = 0 WHERE id = ?", (key_id,))
            return True

    # ========== 系统配置 ==========

    def get_config(self, key: str, default: str = None) -> Optional[str]:
        """获取系统配置"""
        with self._get_conn() as conn:
            row = conn.execute("SELECT value FROM system_config WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_config(self, key: str, value: str, description: str = ""):
        """设置系统配置"""
        with self._get_conn() as conn:
            conn.execute("""
                INSERT INTO system_config (key, value, description, updated_at) VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = ?, description = ?, updated_at = ?
            """, (key, value, description, datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                  value, description, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))


# 全局单例
_db_instance = None


def get_database(db_path: str = "") -> Database:
    """获取全局数据库实例"""
    global _db_instance
    if _db_instance is None:
        _db_instance = Database(db_path)
    return _db_instance
