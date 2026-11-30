"""
用户认证系统 v9.0
功能：
- 用户注册/登录/登出
- 密码哈希存储（werkzeug）
- 会话管理
- 登录保护装饰器
- 用户数据隔离
"""
import os
import json
import hashlib
import secrets
from datetime import datetime
from typing import Dict, Optional, List

try:
    from werkzeug.security import generate_password_hash, check_password_hash
    WERKZEUG_AVAILABLE = True
except ImportError:
    WERKZEUG_AVAILABLE = False


class UserManager:
    """用户管理器"""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "users.json"
        )
        self.users = self._load()
        self.sessions = {}  # session_token -> user_id

    def _load(self) -> Dict:
        """加载用户数据"""
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save(self):
        """保存用户数据"""
        try:
            with open(self.db_path, "w", encoding="utf-8") as f:
                json.dump(self.users, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _hash_password(self, password: str) -> str:
        """密码哈希"""
        if WERKZEUG_AVAILABLE:
            return generate_password_hash(password)
        # 降级方案：使用 SHA-256 + salt
        salt = secrets.token_hex(16)
        hash_obj = hashlib.sha256((salt + password).encode())
        return f"sha256${salt}${hash_obj.hexdigest()}"

    def _verify_password(self, password: str, password_hash: str) -> bool:
        """验证密码"""
        if WERKZEUG_AVAILABLE and not password_hash.startswith("sha256$"):
            return check_password_hash(password_hash, password)
        # 降级方案验证
        try:
            parts = password_hash.split("$")
            if len(parts) == 3 and parts[0] == "sha256":
                salt = parts[1]
                expected_hash = parts[2]
                actual_hash = hashlib.sha256((salt + password).encode()).hexdigest()
                return actual_hash == expected_hash
        except Exception:
            pass
        return False

    def register(self, username: str, password: str, email: str = "") -> Dict:
        """
        注册用户
        返回: {"success": bool, "message": str, "user_id": str}
        """
        # 验证用户名
        if not username or len(username) < 3:
            return {"success": False, "message": "用户名至少3个字符"}
        if len(username) > 32:
            return {"success": False, "message": "用户名最多32个字符"}
        if not username.replace("_", "").replace("-", "").isalnum():
            return {"success": False, "message": "用户名只能包含字母、数字、下划线和连字符"}

        # 检查用户名是否已存在
        if username.lower() in (u.get("username", "").lower() for u in self.users.values()):
            return {"success": False, "message": "用户名已存在"}

        # 验证密码
        if not password or len(password) < 6:
            return {"success": False, "message": "密码至少6个字符"}

        # 创建用户
        user_id = secrets.token_hex(8)
        self.users[user_id] = {
            "id": user_id,
            "username": username,
            "email": email,
            "password_hash": self._hash_password(password),
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "last_login": "",
            "is_admin": False,
            "scan_count": 0,
        }
        self._save()

        return {"success": True, "message": "注册成功", "user_id": user_id}

    def login(self, username: str, password: str) -> Dict:
        """
        登录
        返回: {"success": bool, "message": str, "user_id": str, "session_token": str}
        """
        # 查找用户
        user = None
        for u in self.users.values():
            if u.get("username", "").lower() == username.lower():
                user = u
                break

        if not user:
            return {"success": False, "message": "用户名或密码错误"}

        # 验证密码
        if not self._verify_password(password, user.get("password_hash", "")):
            return {"success": False, "message": "用户名或密码错误"}

        # 创建会话
        session_token = secrets.token_hex(32)
        self.sessions[session_token] = {
            "user_id": user["id"],
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "expires_at": "",  # 永不过期（本地工具）
        }

        # 更新最后登录时间
        user["last_login"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._save()

        return {
            "success": True,
            "message": "登录成功",
            "user_id": user["id"],
            "username": user["username"],
            "session_token": session_token,
        }

    def logout(self, session_token: str) -> bool:
        """登出"""
        if session_token in self.sessions:
            del self.sessions[session_token]
            return True
        return False

    def get_user_by_session(self, session_token: str) -> Optional[Dict]:
        """根据会话令牌获取用户"""
        session = self.sessions.get(session_token)
        if not session:
            return None
        user_id = session.get("user_id")
        return self.users.get(user_id)

    def get_user(self, user_id: str) -> Optional[Dict]:
        """根据用户ID获取用户"""
        return self.users.get(user_id)

    def update_user(self, user_id: str, **kwargs) -> bool:
        """更新用户信息"""
        user = self.users.get(user_id)
        if not user:
            return False
        for key, value in kwargs.items():
            if key == "password":
                user["password_hash"] = self._hash_password(value)
            elif key in ["email", "is_admin"]:
                user[key] = value
        self._save()
        return True

    def delete_user(self, user_id: str) -> bool:
        """删除用户"""
        if user_id in self.users:
            del self.users[user_id]
            # 删除相关会话
            to_remove = [k for k, v in self.sessions.items() if v.get("user_id") == user_id]
            for k in to_remove:
                del self.sessions[k]
            self._save()
            return True
        return False

    def list_users(self) -> List[Dict]:
        """列出所有用户（不含密码哈希）"""
        return [
            {k: v for k, v in u.items() if k != "password_hash"}
            for u in self.users.values()
        ]

    def increment_scan_count(self, user_id: str):
        """增加用户扫描次数"""
        user = self.users.get(user_id)
        if user:
            user["scan_count"] = user.get("scan_count", 0) + 1
            self._save()

    def get_stats(self) -> Dict:
        """获取用户统计"""
        return {
            "total_users": len(self.users),
            "active_sessions": len(self.sessions),
            "total_scans": sum(u.get("scan_count", 0) for u in self.users.values()),
        }


# 全局单例
_user_manager = None


def get_user_manager() -> UserManager:
    """获取全局用户管理器"""
    global _user_manager
    if _user_manager is None:
        _user_manager = UserManager()
    return _user_manager
