"""
API 限流与安全模块 v11.0
功能：
- API Key 认证
- 请求限流（基于 IP 或 API Key，滑动窗口算法）
- IP 白名单/黑名单
- 安全中间件（Flask decorator）
- 请求日志
"""
import time
import hashlib
import threading
import logging
from collections import defaultdict, deque
from datetime import datetime
from typing import Dict, List, Optional, Set, Callable
from functools import wraps

logger = logging.getLogger(__name__)


class RateLimiter:
    """滑动窗口限流器"""

    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        """
        初始化限流器

        Args:
            max_requests: 时间窗口内最大请求数
            window_seconds: 时间窗口（秒）
        """
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """
        检查是否允许请求

        Args:
            key: 限流键（IP地址或API Key）

        Returns:
            True 允许，False 限流
        """
        now = time.time()
        with self._lock:
            requests = self._requests[key]
            # 移除过期的请求记录
            while requests and now - requests[0] > self.window_seconds:
                requests.popleft()

            if len(requests) >= self.max_requests:
                return False

            requests.append(now)
            return True

    def get_remaining(self, key: str) -> int:
        """获取剩余请求数"""
        now = time.time()
        with self._lock:
            requests = self._requests.get(key, deque())
            while requests and now - requests[0] > self.window_seconds:
                requests.popleft()
            return max(0, self.max_requests - len(requests))

    def reset(self, key: str = None):
        """重置限流计数"""
        with self._lock:
            if key:
                self._requests.pop(key, None)
            else:
                self._requests.clear()


class IPFilter:
    """IP 过滤器（白名单/黑名单）"""

    def __init__(self):
        self._whitelist: Set[str] = set()
        self._blacklist: Set[str] = set()
        self._use_whitelist = False
        self._lock = threading.Lock()

    def add_whitelist(self, ip: str):
        """添加 IP 到白名单"""
        with self._lock:
            self._whitelist.add(ip)

    def remove_whitelist(self, ip: str):
        """从白名单移除 IP"""
        with self._lock:
            self._whitelist.discard(ip)

    def add_blacklist(self, ip: str):
        """添加 IP 到黑名单"""
        with self._lock:
            self._blacklist.add(ip)

    def remove_blacklist(self, ip: str):
        """从黑名单移除 IP"""
        with self._lock:
            self._blacklist.discard(ip)

    def set_whitelist_mode(self, enabled: bool):
        """设置是否启用白名单模式（白名单模式下只有白名单IP可访问）"""
        with self._lock:
            self._use_whitelist = enabled

    def is_allowed(self, ip: str) -> bool:
        """检查 IP 是否允许访问"""
        with self._lock:
            if ip in self._blacklist:
                return False
            if self._use_whitelist:
                return ip in self._whitelist
            return True

    def get_lists(self) -> Dict:
        """获取白名单和黑名单"""
        with self._lock:
            return {
                "whitelist": sorted(self._whitelist),
                "blacklist": sorted(self._blacklist),
                "use_whitelist": self._use_whitelist,
            }


class RequestLogger:
    """请求日志记录器"""

    def __init__(self, max_logs: int = 10000):
        self.max_logs = max_logs
        self._logs: deque = deque(maxlen=max_logs)
        self._lock = threading.Lock()

    def log(self, ip: str, method: str, path: str, status_code: int,
            api_key: str = None, duration: float = None, user_agent: str = None):
        """记录请求"""
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip": ip,
            "method": method,
            "path": path,
            "status_code": status_code,
            "api_key_hash": hashlib.sha256(api_key.encode()).hexdigest()[:16] if api_key else None,
            "duration_ms": round(duration * 1000, 2) if duration else None,
            "user_agent": user_agent,
        }
        with self._lock:
            self._logs.append(entry)

    def get_logs(self, limit: int = 100, ip: str = None) -> List[Dict]:
        """获取请求日志"""
        with self._lock:
            logs = list(self._logs)
        if ip:
            logs = [l for l in logs if l["ip"] == ip]
        return logs[-limit:][::-1]

    def get_stats(self) -> Dict:
        """获取请求统计"""
        with self._lock:
            logs = list(self._logs)
        if not logs:
            return {"total": 0}
        return {
            "total": len(logs),
            "unique_ips": len(set(l["ip"] for l in logs)),
            "status_2xx": sum(1 for l in logs if 200 <= l["status_code"] < 300),
            "status_4xx": sum(1 for l in logs if 400 <= l["status_code"] < 500),
            "status_5xx": sum(1 for l in logs if 500 <= l["status_code"] < 600),
            "avg_duration_ms": round(sum(l["duration_ms"] for l in logs if l["duration_ms"]) / max(1, sum(1 for l in logs if l["duration_ms"])), 2),
        }


class APISecurityManager:
    """API 安全管理器（整合认证、限流、IP过滤、日志）"""

    def __init__(self, api_keys: Dict[str, Dict] = None, rate_limit: int = 100,
                 rate_window: int = 60):
        """
        初始化安全管理器

        Args:
            api_keys: API Key 字典 {key_hash: {name, user_id, rate_limit, ...}}
            rate_limit: 默认限流阈值
            rate_window: 限流时间窗口
        """
        self.api_keys = api_keys or {}
        self.rate_limiter = RateLimiter(rate_limit, rate_window)
        self.ip_filter = IPFilter()
        self.request_logger = RequestLogger()
        self._require_api_key = False
        self._lock = threading.Lock()

    def set_require_api_key(self, required: bool):
        """设置是否要求 API Key 认证"""
        with self._lock:
            self._require_api_key = required

    def add_api_key(self, key: str, name: str = "", user_id: str = None,
                    rate_limit: int = None) -> str:
        """
        添加 API Key

        Returns:
            key_hash
        """
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            self.api_keys[key_hash] = {
                "name": name,
                "user_id": user_id,
                "rate_limit": rate_limit,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "active": True,
            }
        return key_hash

    def validate_api_key(self, key: str) -> Optional[Dict]:
        """验证 API Key，返回密钥信息"""
        if not key:
            return None
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            info = self.api_keys.get(key_hash)
            if info and info.get("active", True):
                return info
        return None

    def check_request(self, ip: str, api_key: str = None) -> Dict:
        """
        检查请求是否允许（综合 IP过滤 + API Key认证 + 限流）

        Returns:
            {"allowed": bool, "reason": str, "status_code": int, "remaining": int}
        """
        # IP 过滤
        if not self.ip_filter.is_allowed(ip):
            return {"allowed": False, "reason": "IP 被拒绝", "status_code": 403, "remaining": 0}

        # API Key 认证
        key_info = None
        if self._require_api_key:
            key_info = self.validate_api_key(api_key)
            if not key_info:
                return {"allowed": False, "reason": "无效的 API Key", "status_code": 401, "remaining": 0}

        # 限流
        limit_key = key_info.get("user_id", ip) if key_info else ip
        custom_limit = key_info.get("rate_limit") if key_info else None

        if custom_limit:
            limiter = RateLimiter(custom_limit, self.rate_limiter.window_seconds)
            allowed = limiter.allow(limit_key)
            remaining = limiter.get_remaining(limit_key)
        else:
            allowed = self.rate_limiter.allow(limit_key)
            remaining = self.rate_limiter.get_remaining(limit_key)

        if not allowed:
            return {"allowed": False, "reason": "请求过于频繁", "status_code": 429, "remaining": 0}

        return {"allowed": True, "reason": "OK", "status_code": 200, "remaining": remaining}

    def get_status(self) -> Dict:
        """获取安全管理器状态"""
        return {
            "require_api_key": self._require_api_key,
            "api_keys_count": len(self.api_keys),
            "rate_limit": self.rate_limiter.max_requests,
            "rate_window": self.rate_limiter.window_seconds,
            "ip_filter": self.ip_filter.get_lists(),
            "request_stats": self.request_logger.get_stats(),
        }


# Flask 装饰器工厂
def require_security(security_manager: APISecurityManager, require_key: bool = None):
    """
    Flask 路由安全装饰器

    用法:
        @app.route('/api/scan')
        @require_security(security_manager)
        def scan():
            ...
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            from flask import request, jsonify, make_response

            ip = request.remote_addr or "unknown"
            api_key = request.headers.get("X-API-Key") or request.args.get("api_key")

            start_time = time.time()
            check = security_manager.check_request(ip, api_key)

            if not check["allowed"]:
                response = make_response(jsonify({
                    "error": check["reason"],
                    "status_code": check["status_code"],
                }), check["status_code"])
                response.headers["X-RateLimit-Remaining"] = str(check["remaining"])
                security_manager.request_logger.log(
                    ip, request.method, request.path, check["status_code"],
                    api_key, time.time() - start_time, request.user_agent.string
                )
                return response

            result = f(*args, **kwargs)

            duration = time.time() - start_time
            status_code = 200
            if hasattr(result, 'status_code'):
                status_code = result.status_code

            security_manager.request_logger.log(
                ip, request.method, request.path, status_code,
                api_key, duration, request.user_agent.string
            )

            if hasattr(result, 'headers'):
                result.headers["X-RateLimit-Remaining"] = str(check["remaining"])

            return result
        return decorated_function
    return decorator


# 全局单例
_security_manager_instance = None


def get_security_manager(api_keys: Dict = None, rate_limit: int = 100) -> APISecurityManager:
    """获取全局安全管理器实例"""
    global _security_manager_instance
    if _security_manager_instance is None:
        _security_manager_instance = APISecurityManager(api_keys, rate_limit)
    return _security_manager_instance
