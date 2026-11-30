"""
SaaS 平台化模块 v13.0
功能：
- 多租户管理（组织/工作空间）
- 订阅计划管理（免费/基础/专业/企业）
- 计费和配额管理（扫描次数/存储/并发）
- 团队协作（成员/角色/权限）
- 使用量统计和账单
- API Key 管理（按租户）
- 租户数据隔离
"""
import os
import sys
import json
import uuid
import time
import logging
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class SubscriptionPlan(Enum):
    """订阅计划"""
    FREE = "free"
    BASIC = "basic"
    PRO = "professional"
    ENTERPRISE = "enterprise"


class TeamRole(Enum):
    """团队角色"""
    OWNER = "owner"           # 所有者（全部权限）
    ADMIN = "admin"           # 管理员（管理成员/设置）
    ANALYST = "analyst"       # 分析师（扫描/查看报告）
    VIEWER = "viewer"         # 查看者（仅查看）


# 订阅计划配额定义
PLAN_QUOTAS = {
    SubscriptionPlan.FREE.value: {
        "name": "免费版",
        "price_monthly": 0,
        "price_yearly": 0,
        "max_scans_per_month": 10,
        "max_storage_mb": 100,
        "max_concurrent_scans": 1,
        "max_team_members": 1,
        "max_api_keys": 1,
        "report_formats": ["html", "json"],
        "features": ["basic_scan", "history", "basic_report"],
        "retention_days": 30,
    },
    SubscriptionPlan.BASIC.value: {
        "name": "基础版",
        "price_monthly": 99,
        "price_yearly": 990,
        "max_scans_per_month": 100,
        "max_storage_mb": 1024,
        "max_concurrent_scans": 2,
        "max_team_members": 5,
        "max_api_keys": 3,
        "report_formats": ["html", "json", "csv", "excel", "pdf", "word"],
        "features": ["basic_scan", "deep_scan", "history", "all_reports", "dashboard"],
        "retention_days": 90,
    },
    SubscriptionPlan.PRO.value: {
        "name": "专业版",
        "price_monthly": 299,
        "price_yearly": 2990,
        "max_scans_per_month": 500,
        "max_storage_mb": 10240,
        "max_concurrent_scans": 5,
        "max_team_members": 20,
        "max_api_keys": 10,
        "report_formats": ["html", "json", "csv", "excel", "pdf", "word"],
        "features": ["basic_scan", "deep_scan", "code_audit", "threat_intel", "ml_detection",
                     "history", "all_reports", "dashboard", "api_access", "priority_support"],
        "retention_days": 365,
    },
    SubscriptionPlan.ENTERPRISE.value: {
        "name": "企业版",
        "price_monthly": 999,
        "price_yearly": 9990,
        "max_scans_per_month": -1,  # 无限
        "max_storage_mb": -1,       # 无限
        "max_concurrent_scans": 20,
        "max_team_members": -1,     # 无限
        "max_api_keys": -1,          # 无限
        "report_formats": ["html", "json", "csv", "excel", "pdf", "word"],
        "features": ["all_features", "custom_integration", "dedicated_support", "sla_99_9",
                     "on_premise_option", "custom_branding", "audit_log"],
        "retention_days": -1,  # 永久
    },
}


class TenantManager:
    """租户管理器"""

    def __init__(self, db_path: str = None):
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "saas.db"
        )
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _init_db(self):
        """初始化数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # 租户表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                slug TEXT UNIQUE,
                plan TEXT DEFAULT 'free',
                status TEXT DEFAULT 'active',
                owner_id TEXT,
                created_at TEXT,
                updated_at TEXT,
                settings_json TEXT DEFAULT '{}'
            )
        """)

        # 团队成员表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS team_members (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                role TEXT DEFAULT 'viewer',
                status TEXT DEFAULT 'active',
                invited_at TEXT,
                joined_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)

        # 订阅表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                plan TEXT NOT NULL,
                status TEXT DEFAULT 'active',
                current_period_start TEXT,
                current_period_end TEXT,
                cancel_at_period_end INTEGER DEFAULT 0,
                created_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)

        # 使用量表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS usage (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                period TEXT NOT NULL,
                scans_count INTEGER DEFAULT 0,
                storage_used_mb REAL DEFAULT 0,
                api_calls INTEGER DEFAULT 0,
                last_reset TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)

        # API Key 表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                name TEXT,
                key_hash TEXT UNIQUE,
                status TEXT DEFAULT 'active',
                last_used TEXT,
                created_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)

        # 审计日志表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT,
                action TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                details_json TEXT,
                ip_address TEXT,
                created_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_members_tenant ON team_members(tenant_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_usage_tenant_period ON usage(tenant_id, period)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_logs(tenant_id)")

        conn.commit()
        conn.close()

    def create_tenant(self, name: str, owner_id: str, plan: str = "free",
                      slug: str = "") -> Dict:
        """创建租户"""
        tenant_id = str(uuid.uuid4())
        slug = slug or name.lower().replace(" ", "-")[:50]
        now = datetime.now().isoformat()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO tenants (id, name, slug, plan, status, owner_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
            """, (tenant_id, name, slug, plan, owner_id, now, now))

            # 添加所有者
            cursor.execute("""
                INSERT INTO team_members (id, tenant_id, user_id, role, status, joined_at)
                VALUES (?, ?, ?, 'owner', 'active', ?)
            """, (str(uuid.uuid4()), tenant_id, owner_id, now))

            # 创建订阅
            cursor.execute("""
                INSERT INTO subscriptions (id, tenant_id, plan, status, current_period_start, current_period_end, created_at)
                VALUES (?, ?, ?, 'active', ?, ?, ?)
            """, (str(uuid.uuid4()), tenant_id, plan, now,
                  (datetime.now() + timedelta(days=30)).isoformat(), now))

            # 初始化使用量
            period = datetime.now().strftime("%Y-%m")
            cursor.execute("""
                INSERT INTO usage (id, tenant_id, period, last_reset)
                VALUES (?, ?, ?, ?)
            """, (str(uuid.uuid4()), tenant_id, period, now))

            conn.commit()
            return {"id": tenant_id, "name": name, "slug": slug, "plan": plan, "created_at": now}
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()

    def get_tenant(self, tenant_id: str) -> Optional[Dict]:
        """获取租户信息"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM tenants WHERE id=?", (tenant_id,))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {
                "id": row[0], "name": row[1], "slug": row[2], "plan": row[3],
                "status": row[4], "owner_id": row[5], "created_at": row[6],
                "updated_at": row[7], "settings": json.loads(row[8] or "{}"),
            }
        return None

    def get_tenant_by_slug(self, slug: str) -> Optional[Dict]:
        """通过 slug 获取租户"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM tenants WHERE slug=?", (slug,))
        row = cursor.fetchone()
        conn.close()
        if row:
            return self.get_tenant(row[0])
        return None

    def update_plan(self, tenant_id: str, new_plan: str) -> Dict:
        """更新订阅计划"""
        if new_plan not in [p.value for p in SubscriptionPlan]:
            raise ValueError(f"无效的计划: {new_plan}")

        now = datetime.now().isoformat()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE tenants SET plan=?, updated_at=? WHERE id=?",
                       (new_plan, now, tenant_id))
        cursor.execute("""
            UPDATE subscriptions SET plan=?, current_period_start=?, current_period_end=?
            WHERE tenant_id=? AND status='active'
        """, (new_plan, now, (datetime.now() + timedelta(days=30)).isoformat(), tenant_id))
        conn.commit()
        conn.close()
        return {"tenant_id": tenant_id, "new_plan": new_plan, "updated_at": now}

    def get_quota(self, tenant_id: str) -> Dict:
        """获取租户配额"""
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            return {}
        plan_quota = PLAN_QUOTAS.get(tenant["plan"], PLAN_QUOTAS["free"])
        usage = self.get_usage(tenant_id)
        return {
            "plan": tenant["plan"],
            "plan_name": plan_quota["name"],
            "quotas": plan_quota,
            "usage": usage,
            "remaining": self._calculate_remaining(plan_quota, usage),
        }

    def get_usage(self, tenant_id: str) -> Dict:
        """获取当前使用量"""
        period = datetime.now().strftime("%Y-%m")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT scans_count, storage_used_mb, api_calls FROM usage WHERE tenant_id=? AND period=?",
                       (tenant_id, period))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {"scans_count": row[0], "storage_used_mb": row[1], "api_calls": row[2], "period": period}
        return {"scans_count": 0, "storage_used_mb": 0, "api_calls": 0, "period": period}

    def increment_usage(self, tenant_id: str, scans: int = 0,
                        storage_mb: float = 0, api_calls: int = 0) -> bool:
        """增加使用量"""
        period = datetime.now().strftime("%Y-%m")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO usage (id, tenant_id, period, scans_count, storage_used_mb, api_calls, last_reset)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id, period) DO UPDATE SET
                scans_count = scans_count + ?,
                storage_used_mb = storage_used_mb + ?,
                api_calls = api_calls + ?
        """, (str(uuid.uuid4()), tenant_id, period, scans, storage_mb, api_calls,
              datetime.now().isoformat(), scans, storage_mb, api_calls))
        conn.commit()
        conn.close()
        return True

    def check_quota(self, tenant_id: str, resource: str = "scans", amount: int = 1) -> bool:
        """检查配额是否足够"""
        quota = self.get_quota(tenant_id)
        if not quota:
            return False
        plan_quota = quota["quotas"]
        usage = quota["usage"]

        limits = {
            "scans": plan_quota["max_scans_per_month"],
            "storage": plan_quota["max_storage_mb"],
            "api_keys": plan_quota["max_api_keys"],
            "concurrent": plan_quota["max_concurrent_scans"],
            "members": plan_quota["max_team_members"],
        }

        limit = limits.get(resource, -1)
        if limit == -1:  # 无限
            return True

        current = {
            "scans": usage["scans_count"],
            "storage": usage["storage_used_mb"],
            "api_keys": self.count_api_keys(tenant_id),
            "concurrent": 0,  # 需要实时统计
            "members": self.count_members(tenant_id),
        }.get(resource, 0)

        return current + amount <= limit

    @staticmethod
    def _calculate_remaining(plan_quota: Dict, usage: Dict) -> Dict:
        """计算剩余配额"""
        def remaining(limit, used):
            if limit == -1:
                return "unlimited"
            return max(0, limit - used)

        return {
            "scans_remaining": remaining(plan_quota["max_scans_per_month"], usage["scans_count"]),
            "storage_remaining_mb": remaining(plan_quota["max_storage_mb"], usage["storage_used_mb"]),
        }

    # 团队成员管理
    def add_member(self, tenant_id: str, user_id: str, role: str = "viewer") -> Dict:
        """添加团队成员"""
        if role not in [r.value for r in TeamRole]:
            raise ValueError(f"无效角色: {role}")
        if not self.check_quota(tenant_id, "members", 1):
            raise PermissionError("团队成员数量已达上限")

        member_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO team_members (id, tenant_id, user_id, role, status, invited_at, joined_at)
            VALUES (?, ?, ?, ?, 'active', ?, ?)
        """, (member_id, tenant_id, user_id, role, now, now))
        conn.commit()
        conn.close()
        return {"id": member_id, "tenant_id": tenant_id, "user_id": user_id, "role": role}

    def update_member_role(self, tenant_id: str, user_id: str, new_role: str) -> bool:
        """更新成员角色"""
        if new_role not in [r.value for r in TeamRole]:
            raise ValueError(f"无效角色: {new_role}")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE team_members SET role=? WHERE tenant_id=? AND user_id=?",
                       (new_role, tenant_id, user_id))
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected > 0

    def remove_member(self, tenant_id: str, user_id: str) -> bool:
        """移除成员"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM team_members WHERE tenant_id=? AND user_id=? AND role != 'owner'",
                       (tenant_id, user_id))
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected > 0

    def list_members(self, tenant_id: str) -> List[Dict]:
        """列出团队成员"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT id, user_id, role, status, joined_at FROM team_members WHERE tenant_id=?",
                       (tenant_id,))
        rows = cursor.fetchall()
        conn.close()
        return [{"id": r[0], "user_id": r[1], "role": r[2], "status": r[3], "joined_at": r[4]} for r in rows]

    def count_members(self, tenant_id: str) -> int:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM team_members WHERE tenant_id=? AND status='active'", (tenant_id,))
        count = cursor.fetchone()[0]
        conn.close()
        return count

    def has_permission(self, tenant_id: str, user_id: str, permission: str) -> bool:
        """检查用户权限"""
        role_permissions = {
            TeamRole.OWNER.value: ["*"],
            TeamRole.ADMIN.value: ["manage_members", "manage_settings", "view_reports", "create_scan", "manage_api_keys"],
            TeamRole.ANALYST.value: ["view_reports", "create_scan", "export_reports"],
            TeamRole.VIEWER.value: ["view_reports"],
        }
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM team_members WHERE tenant_id=? AND user_id=? AND status='active'",
                       (tenant_id, user_id))
        row = cursor.fetchone()
        conn.close()
        if not row:
            return False
        role = row[0]
        perms = role_permissions.get(role, [])
        return "*" in perms or permission in perms

    # API Key 管理
    def create_api_key(self, tenant_id: str, name: str = "") -> Dict:
        """创建 API Key"""
        if not self.check_quota(tenant_id, "api_keys", 1):
            raise PermissionError("API Key 数量已达上限")

        key_id = str(uuid.uuid4())
        api_key = f"apk_{uuid.uuid4().hex[:32]}"
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        now = datetime.now().isoformat()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO api_keys (id, tenant_id, name, key_hash, status, created_at)
            VALUES (?, ?, ?, ?, 'active', ?)
        """, (key_id, tenant_id, name or "Default", key_hash, now))
        conn.commit()
        conn.close()
        return {"id": key_id, "name": name, "api_key": api_key, "created_at": now}

    def validate_api_key(self, api_key: str) -> Optional[Dict]:
        """验证 API Key"""
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT id, tenant_id, name, status FROM api_keys WHERE key_hash=? AND status='active'",
                       (key_hash,))
        row = cursor.fetchone()
        if row:
            cursor.execute("UPDATE api_keys SET last_used=? WHERE id=?",
                           (datetime.now().isoformat(), row[0]))
            conn.commit()
        conn.close()
        if row:
            return {"id": row[0], "tenant_id": row[1], "name": row[2], "status": row[3]}
        return None

    def count_api_keys(self, tenant_id: str) -> int:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM api_keys WHERE tenant_id=? AND status='active'", (tenant_id,))
        count = cursor.fetchone()[0]
        conn.close()
        return count

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE api_keys SET status='revoked' WHERE id=? AND tenant_id=?", (key_id, tenant_id))
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected > 0

    # 审计日志
    def add_audit_log(self, tenant_id: str, user_id: str, action: str,
                      resource_type: str = "", resource_id: str = "",
                      details: Dict = None, ip_address: str = "") -> str:
        """添加审计日志"""
        log_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO audit_logs (id, tenant_id, user_id, action, resource_type, resource_id, details_json, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (log_id, tenant_id, user_id, action, resource_type, resource_id,
              json.dumps(details or {}), ip_address, now))
        conn.commit()
        conn.close()
        return log_id

    def get_audit_logs(self, tenant_id: str, limit: int = 100, offset: int = 0) -> List[Dict]:
        """获取审计日志"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, user_id, action, resource_type, resource_id, details_json, ip_address, created_at
            FROM audit_logs WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?
        """, (tenant_id, limit, offset))
        rows = cursor.fetchall()
        conn.close()
        return [
            {"id": r[0], "user_id": r[1], "action": r[2], "resource_type": r[3],
             "resource_id": r[4], "details": json.loads(r[5] or "{}"),
             "ip_address": r[6], "created_at": r[7]}
            for r in rows
        ]

    def get_billing_info(self, tenant_id: str) -> Dict:
        """获取账单信息"""
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            return {}
        plan_quota = PLAN_QUOTAS.get(tenant["plan"], PLAN_QUOTAS["free"])
        usage = self.get_usage(tenant_id)

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT plan, current_period_start, current_period_end, status
            FROM subscriptions WHERE tenant_id=? AND status='active'
        """, (tenant_id,))
        sub = cursor.fetchone()
        conn.close()

        return {
            "plan": tenant["plan"],
            "plan_name": plan_quota["name"],
            "price_monthly": plan_quota["price_monthly"],
            "price_yearly": plan_quota["price_yearly"],
            "current_period_start": sub[1] if sub else None,
            "current_period_end": sub[2] if sub else None,
            "subscription_status": sub[3] if sub else "inactive",
            "usage": usage,
            "estimated_cost": plan_quota["price_monthly"],
        }

    def list_all_plans(self) -> List[Dict]:
        """列出所有订阅计划"""
        return list(PLAN_QUOTAS.values())


# 全局单例
_tenant_manager_instance = None


def get_tenant_manager(db_path: str = "") -> TenantManager:
    """获取全局租户管理器实例"""
    global _tenant_manager_instance
    if _tenant_manager_instance is None:
        _tenant_manager_instance = TenantManager(db_path)
    return _tenant_manager_instance
