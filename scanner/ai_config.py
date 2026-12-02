#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 AI配置管理模块
功能：AI功能开关、大模型API配置、分析策略配置、持久化存储
"""
import os
import sys
import json
import logging
from typing import Dict, Optional
from scanner.version import __version__

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(PROJECT_ROOT, "config", "ai_config.json")
logger = logging.getLogger(__name__)


class AIConfig:
    """AI配置管理器"""

    DEFAULT_CONFIG = {
        "ai_enabled": True,
        "ai_analysis_enabled": True,
        "fp_filter_enabled": True,
        "llm_enabled": False,
        "llm_provider": "doubao",
        "llm_api_key": "",
        "llm_model": "doubao-pro",
        "llm_api_base": "https://ark.cn-beijing.volces.com/api/v3",
        "llm_max_tokens": 2000,
        "llm_temperature": 0.3,
        "llm_timeout": 30,
        "analysis_strategy": {
            "include_overall_assessment": True,
            "include_risk_priority": True,
            "include_remediation_plan": True,
            "include_compliance_trend": True,
            "include_executive_summary": True,
            "include_category_analysis": True,
            "max_issues_for_llm": 30
        },
        "fp_filter_strategy": {
            "auto_filter": True,
            "min_confidence_to_show": 0,
            "hide_likely_fp": False,
            "user_feedback_enabled": True,
            "learn_from_feedback": True
        },
        "cache_enabled": True,
        "cache_ttl_hours": 24,
        "version": "v" + __version__
    }

    def __init__(self, config_path: str = None):
        self.config_path = config_path or CONFIG_PATH
        self._config = self._load_config()

    def _load_config(self) -> Dict:
        """加载配置"""
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    user_config = json.load(f)
                # 合并默认配置（用户配置覆盖默认）
                merged = dict(self.DEFAULT_CONFIG)
                merged.update(user_config)
                return merged
            except Exception as e:
                logger.warning(f"[AI配置] 加载配置失败，使用默认配置: {e}")
        return dict(self.DEFAULT_CONFIG)

    def _save_config(self):
        """保存配置"""
        try:
            os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
            with open(self.config_path, 'w', encoding='utf-8') as f:
                json.dump(self._config, f, ensure_ascii=False, indent=2)
            logger.info(f"[AI配置] 配置已保存: {self.config_path}")
        except Exception as e:
            logger.error(f"[AI配置] 保存配置失败: {e}")

    def get(self, key: str, default=None):
        """获取配置项"""
        return self._config.get(key, default)

    def set(self, key: str, value):
        """设置配置项"""
        self._config[key] = value
        self._save_config()

    def get_all(self) -> Dict:
        """获取全部配置（隐藏敏感信息）"""
        config = dict(self._config)
        if config.get("llm_api_key"):
            config["llm_api_key"] = "***" + config["llm_api_key"][-4:] if len(config["llm_api_key"]) > 4 else "***"
        return config

    def update(self, updates: Dict):
        """批量更新配置"""
        for key, value in updates.items():
            if key in self.DEFAULT_CONFIG or key.startswith("llm_") or key.startswith("analysis_") or key.startswith("fp_"):
                self._config[key] = value
        self._save_config()

    def is_ai_enabled(self) -> bool:
        return self._config.get("ai_enabled", True)

    def is_analysis_enabled(self) -> bool:
        return self._config.get("ai_enabled", True) and self._config.get("ai_analysis_enabled", True)

    def is_fp_filter_enabled(self) -> bool:
        return self._config.get("ai_enabled", True) and self._config.get("fp_filter_enabled", True)

    def is_llm_enabled(self) -> bool:
        return (self._config.get("ai_enabled", True) and
                self._config.get("llm_enabled", False) and
                bool(self._config.get("llm_api_key", "")))

    def get_llm_config(self) -> Dict:
        """获取大模型配置"""
        return {
            "enabled": self.is_llm_enabled(),
            "provider": self._config.get("llm_provider", "doubao"),
            "api_key": self._config.get("llm_api_key", ""),
            "model": self._config.get("llm_model", "doubao-pro"),
            "api_base": self._config.get("llm_api_base", ""),
            "max_tokens": self._config.get("llm_max_tokens", 2000),
            "temperature": self._config.get("llm_temperature", 0.3),
            "timeout": self._config.get("llm_timeout", 30)
        }

    def get_analysis_config(self) -> Dict:
        """获取分析策略配置"""
        return self._config.get("analysis_strategy", self.DEFAULT_CONFIG["analysis_strategy"])

    def get_fp_config(self) -> Dict:
        """获取误报过滤配置"""
        return self._config.get("fp_filter_strategy", self.DEFAULT_CONFIG["fp_filter_strategy"])

    def test_llm_connection(self) -> Dict:
        """测试大模型连接"""
        if not self.is_llm_enabled():
            return {"success": False, "error": "LLM未启用或未配置API Key"}

        try:
            import urllib.request
            llm_config = self.get_llm_config()
            url = f"{llm_config['api_base']}/chat/completions"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {llm_config['api_key']}"
            }
            data = json.dumps({
                "model": llm_config["model"],
                "messages": [{"role": "user", "content": "你好，请回复'连接成功'"}],
                "max_tokens": 50,
                "temperature": 0.1
            }).encode('utf-8')

            req = urllib.request.Request(url, data=data, headers=headers, method='POST')
            with urllib.request.urlopen(req, timeout=llm_config["timeout"]) as resp:
                result = json.loads(resp.read().decode('utf-8'))
                response_text = result.get("choices", [{}])[0].get("message", {}).get("content", "")
                return {"success": True, "response": response_text, "model": llm_config["model"]}
        except Exception as e:
            return {"success": False, "error": str(e)}


# 单例
_ai_config = None


def get_ai_config() -> AIConfig:
    """获取AI配置单例"""
    global _ai_config
    if _ai_config is None:
        _ai_config = AIConfig()
    return _ai_config
