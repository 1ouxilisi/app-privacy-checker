#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第三批纯/可隔离模块单元测试：LRU 缓存、扫描任务队列、AI 配置。

- LRUCache：纯内存结构，命中/未命中/淘汰/TTL/统计。
- TaskQueue：任务状态机，状态流转、暂停继续、分档统计；状态文件写到 tmp_path，
  不触碰工程根 task_queue.json。
- AIConfig：默认值、开关组合、批量更新白名单、密钥脱敏；配置文件写到 tmp_path，
  不触碰工程 config/ai_config.json。
"""
import time

import pytest

from scanner.performance_optimizer import LRUCache
from scanner.task_queue import TaskQueue, TaskStatus
from scanner.ai_config import AIConfig


# ---------------------------------------------------------------------------
# LRUCache 内存缓存
# ---------------------------------------------------------------------------

def test_lru_set_get_hit():
    cache = LRUCache(max_size=10)
    cache.set("a", 1)
    assert cache.get("a") == 1
    assert cache.get_stats()["hits"] == 1


def test_lru_miss_counts():
    cache = LRUCache()
    assert cache.get("nope") is None
    assert cache.get_stats()["misses"] == 1


def test_lru_evicts_oldest_when_full():
    cache = LRUCache(max_size=2)
    cache.set("a", 1)
    cache.set("b", 2)
    cache.set("c", 3)  # 超出容量，淘汰最久未用的 a
    assert cache.get("a") is None
    assert cache.get("b") == 2
    assert cache.get("c") == 3
    assert cache.get_stats()["size"] == 2


def test_lru_delete():
    cache = LRUCache()
    cache.set("a", 1)
    cache.delete("a")
    assert cache.get("a") is None
    # 删除不存在的键不报错
    cache.delete("missing")


def test_lru_clear_resets_counters():
    cache = LRUCache()
    cache.set("a", 1)
    cache.get("a")
    cache.clear()
    stats = cache.get_stats()
    assert stats["size"] == 0
    assert stats["hits"] == 0
    assert stats["misses"] == 0


def test_lru_ttl_expiry():
    cache = LRUCache(ttl=0.05)
    cache.set("a", 1)
    time.sleep(0.1)
    assert cache.get("a") is None  # 过期按未命中处理


def test_lru_stats_fields():
    cache = LRUCache(max_size=5, ttl=600)
    stats = cache.get_stats()
    assert stats["max_size"] == 5
    assert stats["ttl"] == 600
    assert "hit_rate" in stats and stats["hit_rate"] == 0


# ---------------------------------------------------------------------------
# TaskQueue 任务队列状态机
# ---------------------------------------------------------------------------

def _queue(tmp_path):
    return TaskQueue(state_file=str(tmp_path / "queue.json"))


def test_add_task_pending_and_dict(tmp_path):
    q = _queue(tmp_path)
    task = q.add_task("/data/app/demo.apk")
    assert task.status == TaskStatus.PENDING
    assert task.file_name == "demo.apk"
    d = task.to_dict()
    assert d["file_path"] == "/data/app/demo.apk"
    assert d["status"] == "pending"
    assert d["progress"] == 0


def test_add_tasks_batch(tmp_path):
    q = _queue(tmp_path)
    tasks = q.add_tasks(["/data/a.apk", "/data/b.apk"])
    assert len(tasks) == 2
    assert q.get_statistics()["total"] == 2


def test_get_next_task_pending(tmp_path):
    q = _queue(tmp_path)
    q.add_task("/data/a.apk")
    nxt = q.get_next_task()
    assert nxt is not None and nxt.file_name == "a.apk"
    # 没有待办时返回 None
    q.complete_task(nxt, {"issues": []})
    assert q.get_next_task() is None


def test_start_task_marks_running(tmp_path):
    q = _queue(tmp_path)
    t = q.add_task("/data/a.apk")
    q.start_task(t)
    assert t.status == TaskStatus.RUNNING
    assert q.is_running is True


def test_complete_task_records_result(tmp_path):
    q = _queue(tmp_path)
    t = q.add_task("/data/a.apk")
    q.start_task(t)
    q.complete_task(t, {"issues": [1]})
    assert t.status == TaskStatus.COMPLETED
    assert t.progress == 100
    assert t.result == {"issues": [1]}
    assert t.completed_at is not None


def test_fail_task_records_error(tmp_path):
    q = _queue(tmp_path)
    t = q.add_task("/data/a.apk")
    q.fail_task(t, "解析失败")
    assert t.status == TaskStatus.FAILED
    assert t.error == "解析失败"


def test_remove_task_by_id(tmp_path):
    q = _queue(tmp_path)
    t = q.add_task("/data/a.apk")
    q.add_task("/data/b.apk")
    q.remove_task(t.id)
    assert q.get_statistics()["total"] == 1


def test_clear_queue(tmp_path):
    q = _queue(tmp_path)
    q.add_tasks(["/data/a.apk", "/data/b.apk"])
    q.clear()
    assert q.get_statistics()["total"] == 0
    assert q.get_all_tasks() == []


def test_pause_resume(tmp_path):
    q = _queue(tmp_path)
    q.pause()
    assert q.is_paused is True
    q.resume()
    assert q.is_paused is False


def test_statistics_by_status_and_progress(tmp_path):
    q = _queue(tmp_path)
    done = q.add_task("/data/done.apk")
    todo = q.add_task("/data/todo.apk")
    failed = q.add_task("/data/failed.apk")
    q.complete_task(done, {})
    q.fail_task(failed, "err")
    stats = q.get_statistics()
    assert stats["total"] == 3
    assert stats["completed"] == 1
    assert stats["failed"] == 1
    assert stats["pending"] == 1
    assert stats["running"] == 0
    # (完成 + 失败) / 总数 = 2/3
    assert stats["progress"] == int(2 / 3 * 100)


# ---------------------------------------------------------------------------
# AIConfig 配置管理
# ---------------------------------------------------------------------------

def _cfg(tmp_path):
    return AIConfig(config_path=str(tmp_path / "ai_config.json"))


def test_default_switches(tmp_path):
    cfg = _cfg(tmp_path)
    assert cfg.is_ai_enabled() is True
    assert cfg.is_analysis_enabled() is True
    assert cfg.is_fp_filter_enabled() is True
    assert cfg.is_llm_enabled() is False


def test_get_missing_key_returns_default(tmp_path):
    cfg = _cfg(tmp_path)
    assert cfg.get("no_such_key", "fallback") == "fallback"


def test_set_persists_across_reload(tmp_path):
    path = str(tmp_path / "ai_config.json")
    cfg = AIConfig(config_path=path)
    cfg.set("llm_model", "custom-model")
    # 重新实例化，从文件读回
    reloaded = AIConfig(config_path=path)
    assert reloaded.get("llm_model") == "custom-model"


def test_get_all_masks_api_key(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.set("llm_api_key", "sk-1234567890abcd")
    masked = cfg.get_all()["llm_api_key"]
    assert masked.startswith("***")
    assert "1234567890abcd" not in masked


def test_update_whitelist_rejects_unknown(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.update({"llm_model": "x", "analysis_strategy": {"max_issues_for_llm": 10}})
    assert cfg.get("llm_model") == "x"
    # 不在白名单内的键被忽略
    cfg.update({"arbitrary_external_key": "should-not-save"})
    assert cfg.get("arbitrary_external_key") is None


def test_master_disable_shuts_down_sub_switches(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.set("ai_enabled", False)
    assert cfg.is_analysis_enabled() is False
    assert cfg.is_fp_filter_enabled() is False
    assert cfg.is_llm_enabled() is False


def test_llm_requires_key_when_enabled(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.set("llm_enabled", True)
    assert cfg.is_llm_enabled() is False  # 无 key 仍不启用
    cfg.set("llm_api_key", "sk-xxxxsecret")
    assert cfg.is_llm_enabled() is True


def test_strategy_configs_return_sub_dicts(tmp_path):
    cfg = _cfg(tmp_path)
    analysis = cfg.get_analysis_config()
    fp = cfg.get_fp_config()
    assert isinstance(analysis, dict) and "max_issues_for_llm" in analysis
    assert isinstance(fp, dict) and "auto_filter" in fp


def test_llm_config_dict_reflects_state(tmp_path):
    cfg = _cfg(tmp_path)
    llm = cfg.get_llm_config()
    for key in ("enabled", "provider", "api_key", "model", "api_base",
                "max_tokens", "temperature", "timeout"):
        assert key in llm
    assert llm["enabled"] is False
    assert llm["provider"] == "doubao"
    cfg.set("llm_enabled", True)
    cfg.set("llm_api_key", "sk-abcdef123456")
    assert cfg.get_llm_config()["enabled"] is True
