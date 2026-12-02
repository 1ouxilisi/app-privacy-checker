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

from scanner.api_security import RateLimiter, IPFilter, APISecurityManager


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
