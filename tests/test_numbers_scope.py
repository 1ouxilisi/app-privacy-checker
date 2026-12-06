"""对外口径的代码规模统计，不能被本机临时目录污染。

v19.22 之前的 `code_stats()` 只排除 `_archive`，于是 `relcheck42/`（解压复验目录）里
那份完整副本被一起统计：`py_files` 158 → 318、`code_lines` 38,917 → 78,052。
更糟的是 `check_numbers.py` 会拿这个假数字去"对齐"文档，把对外材料全改错。
"""
import importlib.util
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, 'tools', 'sync_numbers.py')


@pytest.fixture(scope='module')
def mod():
    spec = importlib.util.spec_from_file_location('sync_numbers_under_test', SPEC)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture()
def fake_dirs():
    made = []
    for rel in ('relcheck_test99/pkg/mod.py', 'dist/fake.py', 'output/build.py',
                'build/deep/x.py'):
        path = os.path.join(ROOT, rel.replace('/', os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('x = 1\n')
        made.append(path)
    yield made
    for path in made:
        os.remove(path)
        parent = os.path.dirname(path)
        while parent and parent != ROOT:
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)


def test_local_build_dirs_are_excluded(mod, fake_dirs):
    counted = {os.path.relpath(p, ROOT).replace('\\', '/') for p in mod.python_files()}
    leaked = [os.path.relpath(p, ROOT).replace('\\', '/') for p in fake_dirs if
              os.path.relpath(p, ROOT).replace('\\', '/') in counted]
    assert not leaked, '这些本机临时目录的文件被算进了对外口径：%s' % leaked


def test_real_sources_are_still_counted(mod):
    counted = {os.path.relpath(p, ROOT).replace('\\', '/') for p in mod.python_files()}
    assert 'app_web_v17.py' in counted
    assert 'scanner/apk_scanner.py' in counted
    assert 'tools/sync_numbers.py' in counted


def test_count_returns_none_not_zero_on_failure(mod, monkeypatch):
    """collect-only 超时/异常时必须返回 None（沿用旧值），不能返回 0。

    返回 0 会被写进 numbers.json，然后 sync 把对外材料里的"892 项测试"改成"0 项测试"。
    """
    def boom(*args, **kwargs):
        raise TimeoutError('collect-only timeout')

    monkeypatch.setattr(mod.subprocess, 'run', boom)
    assert mod.test_count() is None


def test_collect_omits_tests_when_unavailable(mod, monkeypatch):
    monkeypatch.setattr(mod, 'test_count', lambda: None)
    nums = mod.collect()
    assert 'tests' not in nums
    assert nums.get('py_files') and nums.get('rules_total')
