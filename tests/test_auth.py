#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
用户认证模块单元测试
覆盖：注册校验、登录、会话管理、扫描计数、统计、列表脱敏。
由根目录手动脚本 test_auth.py 移植而来，使用 tmp_path 隔离用户库文件。
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.auth import UserManager


@pytest.fixture
def manager(tmp_path):
    """使用临时 json 文件的用户管理器，测试间互不污染。"""
    db_path = str(tmp_path / "test_users.json")
    return UserManager(db_path)


@pytest.mark.unit
class TestRegister:
    def test_register_success(self, manager):
        result = manager.register("testuser", "password123", "test@example.com")
        assert result["success"], result.get("message")
        assert result["user_id"]

    def test_duplicate_username_rejected(self, manager):
        manager.register("testuser", "password123", "a@example.com")
        second = manager.register("testuser", "password456", "b@example.com")
        assert not second["success"]

    def test_short_username_rejected(self, manager):
        result = manager.register("ab", "password123")
        assert not result["success"]

    def test_short_password_rejected(self, manager):
        result = manager.register("testuser2", "123")
        assert not result["success"]

    def test_list_users_hides_password_hash(self, manager):
        manager.register("testuser", "password123", "test@example.com")
        users = manager.list_users()
        assert len(users) == 1
        assert "password_hash" not in users[0]


@pytest.mark.unit
class TestLoginSession:
    def test_login_success(self, manager):
        manager.register("testuser", "password123", "test@example.com")
        login = manager.login("testuser", "password123")
        assert login["success"]
        assert login["username"] == "testuser"
        assert login["session_token"]

    def test_wrong_password_rejected(self, manager):
        manager.register("testuser", "password123")
        assert not manager.login("testuser", "wrongpassword")["success"]

    def test_unknown_user_rejected(self, manager):
        assert not manager.login("nonexistent", "password123")["success"]

    def test_session_resolves_user(self, manager):
        manager.register("testuser", "password123")
        token = manager.login("testuser", "password123")["session_token"]
        user = manager.get_user_by_session(token)
        assert user is not None
        assert user["username"] == "testuser"

    def test_invalid_session_returns_none(self, manager):
        assert manager.get_user_by_session("invalid_token") is None

    def test_logout_invalidates_session(self, manager):
        manager.register("testuser", "password123")
        token = manager.login("testuser", "password123")["session_token"]
        assert manager.logout(token)
        assert manager.get_user_by_session(token) is None


@pytest.mark.unit
class TestUserStats:
    def test_scan_count_increments(self, manager):
        reg = manager.register("testuser", "password123")
        manager.increment_scan_count(reg["user_id"])
        user = manager.get_user(reg["user_id"])
        assert user["scan_count"] == 1

    def test_get_user_returns_email_and_admin(self, manager):
        reg = manager.register("testuser", "password123", "test@example.com")
        user = manager.get_user(reg["user_id"])
        assert user["email"] == "test@example.com"
        assert user["is_admin"] is False

    def test_stats_aggregate(self, manager):
        first = manager.register("user1", "password123")
        manager.register("user2", "password456")
        manager.increment_scan_count(first["user_id"])
        stats = manager.get_stats()
        assert stats["total_users"] == 2
        assert stats["total_scans"] == 1
