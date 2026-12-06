"""文档里的 `python xxx.py ...` 命令，参数必须真的被那个脚本接受。

v19.22 之前 `docs/USER_MANUAL.md`（英文版）三处写 `python main.py scan --apk app.apk`，
而 scan / info 子命令只认 `-f/--file`；英文用户照抄第一条就 `unrecognized arguments: --apk`。
同一句里 `--output report.docx` 还把"输出目录"当成了文件名。

`tools/verify_evidence.py` 确实有 `--apk`，所以不能简单全局禁词——按行里实际调用的脚本判定。

CHANGELOG 记录历史，保留已删除的旧参数，不参与本测试。
"""
import io
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {'dist', '_archive', 'node_modules', '.git', '__pycache__', 'scan_results'}
SKIP_PREFIX = ('relcheck',)
SKIP_FILES = {'docs/CHANGELOG.md'}

_SCRIPT_RE = re.compile(r'python\s+([\w./\\-]+\.py)([^\n&|]*)')
_FLAG_RE = re.compile(r'(--[A-Za-z0-9][A-Za-z0-9-]*)')


def _md_files():
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(SKIP_PREFIX)]
        for f in files:
            if not f.endswith('.md'):
                continue
            rel = os.path.relpath(os.path.join(base, f), ROOT).replace('\\', '/')
            if rel in SKIP_FILES:
                continue
            out.append((rel, os.path.join(base, f)))
    return out


def _flags_of(script_rel):
    path = os.path.join(ROOT, script_rel.replace('/', os.sep))
    if not os.path.isfile(path):
        return None
    src = io.open(path, encoding='utf-8', errors='ignore').read()
    return {f.strip("'\"") for f in re.findall(r"['\"](--[A-Za-z0-9][A-Za-z0-9-]*)['\"]", src)}


@pytest.fixture(scope='module')
def cache():
    return {}


def test_every_documented_flag_is_accepted_by_its_script(cache):
    bad = []
    for rel, path in _md_files():
        for i, raw in enumerate(io.open(path, encoding='utf-8').read().splitlines(), 1):
            line = raw.split('#')[0]
            if 'python ' not in line:
                continue
            for script, args in _SCRIPT_RE.findall(line):
                script_rel = script.replace('\\', '/').lstrip('./')
                if script_rel not in cache:
                    cache[script_rel] = _flags_of(script_rel)
                accepted = cache[script_rel]
                if accepted is None:
                    continue
                for flag in _FLAG_RE.findall(args):
                    if flag not in accepted:
                        bad.append('%s:%d  %s %s' % (rel, i, script_rel, flag))
    assert not bad, '文档里的参数在对应脚本里不存在：\n  ' + '\n  '.join(bad)


def test_main_py_never_gets_apk_flag():
    hits = []
    for rel, path in _md_files():
        for i, line in enumerate(io.open(path, encoding='utf-8').read().splitlines(), 1):
            if 'main.py' in line and '--apk' in line:
                hits.append('%s:%d' % (rel, i))
    assert not hits, 'main.py 从未有过 --apk 参数：%s' % hits
