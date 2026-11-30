"""用户认证模块测试脚本"""
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.auth import UserManager

# 使用临时测试文件
test_db = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_users.json")
if os.path.exists(test_db):
    os.remove(test_db)

print("=" * 50)
print("  用户认证模块测试")
print("=" * 50)

um = UserManager(test_db)

# 1. 注册测试
print("\n[1/6] 用户注册测试...")
result = um.register("testuser", "password123", "test@example.com")
print(f"  注册结果: {result}")
assert result["success"], "注册失败"

# 重复注册
result2 = um.register("testuser", "password456", "test2@example.com")
print(f"  重复注册: {result2['message']}")
assert not result2["success"], "重复注册应该失败"

# 用户名太短
result3 = um.register("ab", "password123")
print(f"  短用户名: {result3['message']}")
assert not result3["success"], "短用户名应该失败"

# 密码太短
result4 = um.register("testuser2", "123")
print(f"  短密码: {result4['message']}")
assert not result4["success"], "短密码应该失败"

print("  ✓ 注册测试通过")

# 2. 登录测试
print("\n[2/6] 用户登录测试...")
login_result = um.login("testuser", "password123")
print(f"  登录结果: success={login_result['success']}, user={login_result.get('username')}")
assert login_result["success"], "登录失败"
session_token = login_result["session_token"]

# 错误密码
login_result2 = um.login("testuser", "wrongpassword")
print(f"  错误密码: {login_result2['message']}")
assert not login_result2["success"], "错误密码应该失败"

# 不存在的用户
login_result3 = um.login("nonexistent", "password123")
print(f"  不存在用户: {login_result3['message']}")
assert not login_result3["success"], "不存在用户应该失败"

print("  ✓ 登录测试通过")

# 3. 会话测试
print("\n[3/6] 会话管理测试...")
user = um.get_user_by_session(session_token)
print(f"  会话获取用户: {user['username'] if user else 'None'}")
assert user is not None, "会话应该有效"
assert user["username"] == "testuser", "用户名不匹配"

# 无效会话
user2 = um.get_user_by_session("invalid_token")
print(f"  无效会话: {user2}")
assert user2 is None, "无效会话应该返回None"

print("  ✓ 会话测试通过")

# 4. 用户信息测试
print("\n[4/6] 用户信息测试...")
user_info = um.get_user(login_result["user_id"])
print(f"  用户信息: username={user_info['username']}, email={user_info['email']}")
assert user_info["username"] == "testuser"
assert user_info["email"] == "test@example.com"
assert user_info["is_admin"] == False

# 扫描计数
um.increment_scan_count(login_result["user_id"])
user_info = um.get_user(login_result["user_id"])
print(f"  扫描计数: {user_info['scan_count']}")
assert user_info["scan_count"] == 1

print("  ✓ 用户信息测试通过")

# 5. 登出测试
print("\n[5/6] 用户登出测试...")
logout_result = um.logout(session_token)
print(f"  登出结果: {logout_result}")
assert logout_result, "登出应该成功"

# 登出后会话无效
user_after_logout = um.get_user_by_session(session_token)
print(f"  登出后会话: {user_after_logout}")
assert user_after_logout is None, "登出后会话应该无效"

print("  ✓ 登出测试通过")

# 6. 统计测试
print("\n[6/6] 系统统计测试...")
stats = um.get_stats()
print(f"  统计: {stats}")
assert stats["total_users"] >= 1
assert stats["total_scans"] >= 1

users_list = um.list_users()
print(f"  用户列表: {len(users_list)} 个用户")
assert len(users_list) >= 1
# 确认不包含密码哈希
assert "password_hash" not in users_list[0], "用户列表不应该包含密码哈希"

print("  ✓ 统计测试通过")

# 清理
os.remove(test_db)

print("\n" + "=" * 50)
print("  所有测试通过！")
print("=" * 50)
