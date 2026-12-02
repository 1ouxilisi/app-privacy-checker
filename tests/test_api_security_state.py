#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第九批：API 限流 / IP 过滤 / 认证状态机单元测试。

覆盖 api_security 中纯内存状态、不读文件、不联网、不访问数据库的组件：
- RateLimiter：滑动窗口放行、剩余额度、按 key 重置；
- IPFilter：黑名单拦截、白名单模式、默认放行；
- APISecurityManager：API Key 哈希校验、综合 check_request 的
  403（IP 拒绝）/401（无效 Key）/200（放行）/429（限流）判定。
"""
import hashlib

from scanner.api_security import (
    RateLimiter, IPFilter, APISecurityManager, RequestLogger, get_security_manager,
)


# ---------------------------------------------------------------------------
# RateLimiter 滑动窗口限流
# ---------------------------------------------------------------------------

def test_rate_limiter_allows_until_limit():
    limiter = RateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("1.1.1.1") is True
    assert limiter.allow("1.1.1.1") is True
    # 超出窗口内额度后拒绝
    assert limiter.allow("1.1.1.1") is False


def test_rate_limiter_remaining_decreases_and_resets():
    limiter = RateLimiter(max_requests=3, window_seconds=60)
    assert limiter.get_remaining("k") == 3
    limiter.allow("k")
    assert limiter.get_remaining("k") == 2
    limiter.reset("k")
    assert limiter.get_remaining("k") == 3


def test_rate_limiter_reset_clears_all():
    limiter = RateLimiter(max_requests=1, window_seconds=60)
    limiter.allow("a")
    limiter.allow("b")
    limiter.reset()
    assert limiter.get_remaining("a") == 1
    assert limiter.get_remaining("b") == 1


# ---------------------------------------------------------------------------
# IPFilter 黑白名单
# ---------------------------------------------------------------------------

def test_ip_blacklist_blocks_then_unblocks():
    ipf = IPFilter()
    ipf.add_blacklist("2.2.2.2")
    assert ipf.is_allowed("2.2.2.2") is False
    assert ipf.is_allowed("3.3.3.3") is True
    ipf.remove_blacklist("2.2.2.2")
    assert ipf.is_allowed("2.2.2.2") is True


def test_ip_whitelist_mode_only_allows_listed():
    ipf = IPFilter()
    ipf.set_whitelist_mode(True)
    assert ipf.is_allowed("3.3.3.3") is False  # 白名单模式下未列入即拒绝
    ipf.add_whitelist("3.3.3.3")
    assert ipf.is_allowed("3.3.3.3") is True


def test_ip_default_mode_allows_non_blacklisted():
    ipf = IPFilter()
    assert ipf.is_allowed("8.8.8.8") is True


def test_ipfilter_remove_whitelist():
    ipf = IPFilter()
    ipf.add_whitelist("1.1.1.1")
    ipf.remove_whitelist("1.1.1.1")
    assert "1.1.1.1" not in ipf.get_lists()["whitelist"]


def test_ipfilter_get_lists_structure():
    ipf = IPFilter()
    ipf.add_whitelist("1.1.1.1")
    ipf.add_blacklist("2.2.2.2")
    lists = ipf.get_lists()
    assert lists["whitelist"] == ["1.1.1.1"]
    assert lists["blacklist"] == ["2.2.2.2"]
    assert lists["use_whitelist"] is False


# ---------------------------------------------------------------------------
# APISecurityManager Key 校验与综合判定
# ---------------------------------------------------------------------------

def test_api_key_add_and_validate():
    mgr = APISecurityManager()
    key_hash = mgr.add_api_key("secret-key", name="demo", user_id="u1")
    assert len(key_hash) == 64  # sha256 hex
    info = mgr.validate_api_key("secret-key")
    assert info is not None
    assert info["name"] == "demo"
    assert mgr.validate_api_key("wrong-key") is None
    assert mgr.validate_api_key("") is None


def test_check_request_ip_blocked_returns_403():
    mgr = APISecurityManager()
    mgr.ip_filter.add_blacklist("9.9.9.9")
    result = mgr.check_request("9.9.9.9")
    assert result["allowed"] is False
    assert result["status_code"] == 403


def test_check_request_requires_api_key():
    mgr = APISecurityManager()
    mgr.set_require_api_key(True)
    # 未携带 Key → 401
    assert mgr.check_request("4.4.4.4")["status_code"] == 401
    mgr.add_api_key("secret-key", name="demo")
    # 携带有效 Key → 200
    ok = mgr.check_request("4.4.4.4", api_key="secret-key")
    assert ok["allowed"] is True
    assert ok["status_code"] == 200


def test_check_request_ok_by_default():
    mgr = APISecurityManager()
    result = mgr.check_request("4.4.4.4")
    assert result["allowed"] is True
    assert result["reason"] == "OK"
    assert result["status_code"] == 200


def test_check_request_rate_limited_returns_429():
    mgr = APISecurityManager(rate_limit=1, rate_window=60)
    first = mgr.check_request("5.5.5.5")
    second = mgr.check_request("5.5.5.5")
    assert first["status_code"] == 200
    assert second["status_code"] == 429
    assert second["reason"] == "请求过于频繁"


# ---------------------------------------------------------------------------
# RequestLogger 请求日志（纯内存）
# ---------------------------------------------------------------------------

def test_log_records_fields_and_masks_api_key():
    logger = RequestLogger()
    logger.log("1.2.3.4", "POST", "/api/scan", 200,
               api_key="secret-abc", duration=0.0125, user_agent="pytest-agent")
    entries = logger.get_logs()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["ip"] == "1.2.3.4"
    assert entry["method"] == "POST"
    assert entry["path"] == "/api/scan"
    assert entry["status_code"] == 200
    assert entry["duration_ms"] == 12.5
    assert entry["user_agent"] == "pytest-agent"
    # API Key 只存截断哈希，不明文落日志
    assert entry["api_key_hash"] is not None
    assert "secret-abc" not in entry["api_key_hash"]
    assert len(entry["api_key_hash"]) == 16


def test_get_logs_filters_by_ip_and_reversed_order():
    logger = RequestLogger()
    logger.log("1.1.1.1", "GET", "/a", 200)
    logger.log("2.2.2.2", "GET", "/b", 404)
    logger.log("1.1.1.1", "GET", "/c", 500)
    # 按 IP 过滤，返回最新在前
    one = logger.get_logs(ip="1.1.1.1")
    assert [e["path"] for e in one] == ["/c", "/a"]
    assert len(logger.get_logs()) == 3


def test_get_logs_limit_truncates():
    logger = RequestLogger()
    for i in range(5):
        logger.log("1.1.1.1", "GET", f"/p{i}", 200)
    logs = logger.get_logs(limit=3)
    assert len(logs) == 3
    # 截断后仍是最新的 3 条
    assert [e["path"] for e in logs] == ["/p4", "/p3", "/p2"]


def test_stats_empty_and_by_status_with_duration():
    empty = RequestLogger()
    assert empty.get_stats() == {"total": 0}

    logger = RequestLogger()
    logger.log("1.1.1.1", "GET", "/a", 200, duration=0.010)
    logger.log("1.1.1.1", "GET", "/b", 404, duration=0.020)
    logger.log("2.2.2.2", "GET", "/c", 500, duration=0.030)
    stats = logger.get_stats()
    assert stats["total"] == 3
    assert stats["unique_ips"] == 2
    assert stats["status_2xx"] == 1
    assert stats["status_4xx"] == 1
    assert stats["status_5xx"] == 1
    # (10 + 20 + 30) / 3 = 20.0 ms
    assert stats["avg_duration_ms"] == 20.0


def test_logger_respects_max_logs_capacity():
    logger = RequestLogger(max_logs=2)
    logger.log("1.1.1.1", "GET", "/a", 200)
    logger.log("1.1.1.1", "GET", "/b", 200)
    logger.log("1.1.1.1", "GET", "/c", 200)  # 超出容量，最早的 /a 被挤出
    paths = [e["path"] for e in logger.get_logs()]
    assert paths == ["/c", "/b"]


# ---------------------------------------------------------------------------
# Manager 状态聚合 / 失效 Key / 单例
# ---------------------------------------------------------------------------

def test_get_status_aggregates_state():
    mgr = APISecurityManager(rate_limit=50)
    mgr.set_require_api_key(True)
    mgr.add_api_key("k1", name="one")
    status = mgr.get_status()
    assert status["require_api_key"] is True
    assert status["api_keys_count"] == 1
    assert status["rate_limit"] == 50
    assert status["rate_window"] == 60
    assert "whitelist" in status["ip_filter"]
    assert status["request_stats"] == {"total": 0}


def test_inactive_api_key_is_rejected():
    mgr = APISecurityManager()
    key_hash = mgr.add_api_key("active-key", name="demo")
    assert mgr.validate_api_key("active-key") is not None
    # 把密钥置为失效后，校验应拒绝
    mgr.api_keys[key_hash]["active"] = False
    assert mgr.validate_api_key("active-key") is None


def test_custom_rate_limit_key_reports_remaining():
    mgr = APISecurityManager()
    mgr.add_api_key("limited-key", name="per", user_id="u9", rate_limit=1)
    mgr.set_require_api_key(True)
    ok = mgr.check_request("3.3.3.3", api_key="limited-key")
    assert ok["allowed"] is True
    assert ok["status_code"] == 200
    assert ok["remaining"] == 0  # 自定义额度 1，已用 1


def test_global_security_manager_is_singleton():
    a = get_security_manager()
    b = get_security_manager()
    assert a is b
