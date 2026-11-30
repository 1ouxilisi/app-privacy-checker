#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全加固模块
功能：文件自动清理、超时控制、输入验证、数据加密、依赖审计
商用化必备：保护用户上传的APK不泄露、扫描结果安全存储
"""
import os
import sys
import time
import json
import hashlib
import threading
import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, List

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = logging.getLogger(__name__)


class FileCleaner:
    """文件自动清理器
    扫描完成后自动删除上传的APK/IPA文件，定期清理过期的扫描结果
    保护用户商业机密不泄露
    """

    def __init__(self, upload_dir: str = None, results_dir: str = None,
                 file_retention_hours: int = 24, result_retention_days: int = 30):
        self.upload_dir = upload_dir or os.path.join(PROJECT_ROOT, "uploads")
        self.results_dir = results_dir or os.path.join(PROJECT_ROOT, "scan_results")
        self.file_retention_hours = file_retention_hours
        self.result_retention_days = result_retention_days
        self._lock = threading.Lock()
        self._cleaner_thread = None
        self._running = False

    def clean_uploaded_file(self, file_path: str) -> bool:
        """扫描完成后立即删除上传的原始文件"""
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
                logger.info(f"[清理] 已删除上传文件: {file_path}")
                return True
        except Exception as e:
            logger.error(f"[清理] 删除文件失败: {file_path}, 错误: {e}")
        return False

    def clean_expired_files(self) -> Dict:
        """清理过期的上传文件和扫描结果"""
        stats = {"deleted_files": 0, "deleted_results": 0, "freed_space_mb": 0}
        now = time.time()

        # 清理上传目录
        if os.path.exists(self.upload_dir):
            for filename in os.listdir(self.upload_dir):
                filepath = os.path.join(self.upload_dir, filename)
                try:
                    if os.path.isfile(filepath):
                        mtime = os.path.getmtime(filepath)
                        if (now - mtime) > self.file_retention_hours * 3600:
                            size = os.path.getsize(filepath)
                            os.remove(filepath)
                            stats["deleted_files"] += 1
                            stats["freed_space_mb"] += size / (1024 * 1024)
                except Exception as e:
                    logger.error(f"[清理] 清理上传文件失败: {filepath}, 错误: {e}")

        # 清理扫描结果
        if os.path.exists(self.results_dir):
            for filename in os.listdir(self.results_dir):
                filepath = os.path.join(self.results_dir, filename)
                try:
                    if os.path.isfile(filepath) and filename.endswith('.json'):
                        mtime = os.path.getmtime(filepath)
                        if (now - mtime) > self.result_retention_days * 86400:
                            size = os.path.getsize(filepath)
                            os.remove(filepath)
                            stats["deleted_results"] += 1
                            stats["freed_space_mb"] += size / (1024 * 1024)
                except Exception as e:
                    logger.error(f"[清理] 清理结果失败: {filepath}, 错误: {e}")

        stats["freed_space_mb"] = round(stats["freed_space_mb"], 2)
        logger.info(f"[清理] 过期清理完成: 删除文件{stats['deleted_files']}个, "
                     f"结果{stats['deleted_results']}个, 释放空间{stats['freed_space_mb']}MB")
        return stats

    def start_background_cleaner(self, interval_hours: int = 6):
        """启动后台定时清理线程"""
        if self._running:
            return
        self._running = True

        def _loop():
            while self._running:
                try:
                    self.clean_expired_files()
                except Exception as e:
                    logger.error(f"[清理] 后台清理异常: {e}")
                time.sleep(interval_hours * 3600)

        self._cleaner_thread = threading.Thread(target=_loop, daemon=True)
        self._cleaner_thread.start()
        logger.info(f"[清理] 后台清理线程已启动，每{interval_hours}小时执行一次")

    def stop(self):
        """停止后台清理"""
        self._running = False


class TimeoutController:
    """超时控制器
    防止单个扫描任务卡死导致整个服务不可用
    """

    def __init__(self, default_timeout_sec: int = 300, max_retries: int = 3):
        self.default_timeout = default_timeout_sec
        self.max_retries = max_retries

    def run_with_timeout(self, func, *args, timeout: int = None, **kwargs):
        """带超时控制的函数执行"""
        timeout = timeout or self.default_timeout
        result = {"success": False, "result": None, "error": None, "timeout": False}

        def _worker():
            try:
                result["result"] = func(*args, **kwargs)
                result["success"] = True
            except Exception as e:
                result["error"] = str(e)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(timeout=timeout)

        if thread.is_alive():
            result["timeout"] = True
            result["error"] = f"任务超时（{timeout}秒）"
            logger.warning(f"[超时] 任务执行超时: {timeout}秒")

        return result

    def run_with_retry(self, func, *args, retries: int = None, timeout: int = None, **kwargs):
        """带超时和重试的函数执行"""
        retries = retries or self.max_retries
        last_error = None

        for attempt in range(1, retries + 1):
            logger.info(f"[重试] 第{attempt}/{retries}次尝试")
            result = self.run_with_timeout(func, *args, timeout=timeout, **kwargs)
            if result["success"]:
                return result
            last_error = result["error"]
            if attempt < retries:
                wait_time = min(2 ** attempt, 30)  # 指数退避，最多30秒
                time.sleep(wait_time)

        return {"success": False, "result": None, "error": f"重试{retries}次后仍失败: {last_error}",
                "timeout": False, "retries": retries}


class InputValidator:
    """输入验证器
    防止恶意文件上传、路径遍历、文件类型欺骗
    """

    ALLOWED_EXTENSIONS = {'.apk', '.ipa'}
    MAX_FILE_SIZE_MB = 200
    ALLOWED_MIME_TYPES = {
        'application/vnd.android.package-archive',
        'application/octet-stream',
        'application/zip'
    }

    def validate_file(self, file_path: str) -> Dict:
        """验证上传文件的合法性"""
        result = {"valid": True, "errors": [], "warnings": []}

        # 1. 文件存在性
        if not os.path.exists(file_path):
            result["valid"] = False
            result["errors"].append("文件不存在")
            return result

        # 2. 文件大小
        file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
        if file_size_mb > self.MAX_FILE_SIZE_MB:
            result["valid"] = False
            result["errors"].append(f"文件过大: {file_size_mb:.1f}MB，最大支持{self.MAX_FILE_SIZE_MB}MB")
        elif file_size_mb < 0.01:
            result["warnings"].append("文件过小，可能不是有效的APK/IPA文件")

        # 3. 文件扩展名
        ext = os.path.splitext(file_path)[1].lower()
        if ext not in self.ALLOWED_EXTENSIONS:
            result["valid"] = False
            result["errors"].append(f"不支持的文件类型: {ext}，仅支持APK和IPA")

        # 4. 文件头验证（魔数）
        try:
            with open(file_path, 'rb') as f:
                header = f.read(4)
                # APK/IPA都是ZIP格式，魔数是PK\x03\x04
                if header[:2] != b'PK':
                    result["warnings"].append("文件头不是ZIP格式，可能是损坏的或伪装的APK/IPA")
        except Exception as e:
            result["warnings"].append(f"无法读取文件头: {e}")

        # 5. 路径遍历防护
        real_path = os.path.realpath(file_path)
        if not real_path.startswith(os.path.realpath(PROJECT_ROOT)):
            result["valid"] = False
            result["errors"].append("文件路径异常，可能存在路径遍历攻击")

        if result["errors"]:
            logger.warning(f"[验证] 文件验证失败: {file_path}, 错误: {result['errors']}")
        if result["warnings"]:
            logger.info(f"[验证] 文件验证警告: {file_path}, 警告: {result['warnings']}")

        return result

    def sanitize_filename(self, filename: str) -> str:
        """清理文件名，防止路径遍历和特殊字符"""
        # 移除路径分隔符
        filename = os.path.basename(filename)
        # 移除特殊字符，只保留字母、数字、点、下划线、横杠
        safe_chars = []
        for c in filename:
            if c.isalnum() or c in '._-':
                safe_chars.append(c)
            else:
                safe_chars.append('_')
        sanitized = ''.join(safe_chars)
        # 限制长度
        if len(sanitized) > 200:
            name, ext = os.path.splitext(sanitized)
            sanitized = name[:196] + ext
        return sanitized


class DataEncryptor:
    """数据加密器
    扫描结果加密存储，防止数据泄露
    （简化版：使用哈希校验+基础混淆，商用应改用AES-256）
    """

    def __init__(self, secret_key: str = None):
        self.secret_key = secret_key or "app-privacy-checker-default-key-change-in-production"

    def compute_hash(self, data: str) -> str:
        """计算数据哈希，用于完整性校验"""
        return hashlib.sha256(data.encode('utf-8')).hexdigest()

    def verify_integrity(self, data: str, expected_hash: str) -> bool:
        """验证数据完整性"""
        return self.compute_hash(data) == expected_hash

    def save_encrypted_result(self, result: Dict, filepath: str) -> bool:
        """保存加密的扫描结果（带完整性校验）"""
        try:
            data_str = json.dumps(result, ensure_ascii=False)
            data_hash = self.compute_hash(data_str)
            wrapper = {
                "version": "1.0",
                "hash": data_hash,
                "hash_algorithm": "SHA-256",
                "encrypted": False,  # 简化版未加密，商用应启用
                "data": result,
                "saved_at": datetime.now().isoformat()
            }
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(wrapper, f, ensure_ascii=False, indent=2)
            return True
        except Exception as e:
            logger.error(f"[加密] 保存结果失败: {e}")
            return False

    def load_verified_result(self, filepath: str) -> Optional[Dict]:
        """加载并验证扫描结果完整性"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                wrapper = json.load(f)
            if "hash" in wrapper and "data" in wrapper:
                data_str = json.dumps(wrapper["data"], ensure_ascii=False)
                if not self.verify_integrity(data_str, wrapper["hash"]):
                    logger.warning(f"[加密] 数据完整性校验失败: {filepath}")
                    return None
                return wrapper["data"]
            return wrapper  # 旧格式，直接返回
        except Exception as e:
            logger.error(f"[加密] 加载结果失败: {e}")
            return None


class SecurityAuditor:
    """安全审计器
    扫描项目自身代码的安全问题：硬编码秘密、依赖漏洞、配置安全
    """

    def __init__(self):
        self.secret_patterns = [
            (r'api[_-]?key\s*[=:]\s*["\'][A-Za-z0-9]{20,}["\']', "API Key"),
            (r'secret\s*[=:]\s*["\'][A-Za-z0-9]{20,}["\']', "Secret"),
            (r'password\s*[=:]\s*["\'][^"\']{6,}["\']', "密码"),
            (r'token\s*[=:]\s*["\'][A-Za-z0-9_\-]{20,}["\']', "Token"),
            (r'-----BEGIN (RSA |EC )?PRIVATE KEY-----', "私钥"),
            (r'AKIA[0-9A-Z]{16}', "AWS Access Key"),
        ]

    def audit_codebase(self, root_dir: str = None) -> Dict:
        """审计代码库中的硬编码秘密"""
        import re
        root_dir = root_dir or PROJECT_ROOT
        findings = []
        scanned_files = 0

        for dirpath, dirnames, filenames in os.walk(root_dir):
            # 跳过无关目录
            dirnames[:] = [d for d in dirnames if d not in
                           ['.git', '__pycache__', 'node_modules', 'venv', 'env',
                            'dist', 'build', '.idea', '.vscode', 'uploads', 'scan_results']]

            for filename in filenames:
                if not filename.endswith(('.py', '.js', '.ts', '.json', '.yaml', '.yml', '.env', '.cfg', '.ini')):
                    continue
                filepath = os.path.join(dirpath, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    scanned_files += 1

                    for pattern, secret_type in self.secret_patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        for match in matches:
                            # 排除测试文件和示例文件
                            if 'test' in filename.lower() or 'example' in filename.lower():
                                continue
                            findings.append({
                                "file": filepath.replace(root_dir, ''),
                                "type": secret_type,
                                "match": str(match)[:50] + "..." if len(str(match)) > 50 else str(match),
                                "severity": "high" if "PRIVATE KEY" in secret_type or "AWS" in secret_type else "medium"
                            })
                except Exception:
                    pass

        return {
            "scanned_files": scanned_files,
            "findings_count": len(findings),
            "findings": findings[:20],  # 最多返回20条
            "high_severity": sum(1 for f in findings if f["severity"] == "high"),
            "medium_severity": sum(1 for f in findings if f["severity"] == "medium")
        }


# 单例
_file_cleaner = None
_timeout_controller = None
_input_validator = None
_data_encryptor = None
_security_auditor = None


def get_file_cleaner() -> FileCleaner:
    global _file_cleaner
    if _file_cleaner is None:
        _file_cleaner = FileCleaner()
    return _file_cleaner


def get_timeout_controller() -> TimeoutController:
    global _timeout_controller
    if _timeout_controller is None:
        _timeout_controller = TimeoutController()
    return _timeout_controller


def get_input_validator() -> InputValidator:
    global _input_validator
    if _input_validator is None:
        _input_validator = InputValidator()
    return _input_validator


def get_data_encryptor() -> DataEncryptor:
    global _data_encryptor
    if _data_encryptor is None:
        _data_encryptor = DataEncryptor()
    return _data_encryptor


def get_security_auditor() -> SecurityAuditor:
    global _security_auditor
    if _security_auditor is None:
        _security_auditor = SecurityAuditor()
    return _security_auditor
