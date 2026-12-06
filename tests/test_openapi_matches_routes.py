"""docs/openapi.yaml 与真实路由表必须双向一致。

v19.22 之前这份"对外接口文档"写的是 v16 时代的设想：15 条路径里 14 条在 url_map 里根本不存在
（`/api/upload`、`/api/status/{scan_id}`、`/login`、`/register`、`/admin`、`/about`…）。
客户照文档写对接代码，第一步就 404。

这里钉死两件事：
1. 文档里写的每一条路径 + 方法，必须能在 app.url_map 里找到；
2. 代码里每个机器接口（`/api/*`、`/report/*`、`/security/api/*`、`POST /scan`），必须写进文档。

页面路由（`/`、`/role/*`、`/scan/<id>`、`/security/scan*` 的 HTML 部分）不强制入文档。
"""
import io
import os
import re

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC_PATH = os.path.join(ROOT, 'docs', 'openapi.yaml')

HTTP_METHODS = ('get', 'post', 'put', 'patch', 'delete')


class _StrictLoader(yaml.SafeLoader):
    """重复键直接报错：两个 `/api/v18/ai/config:` 写在一起时，PyYAML 默认悄悄丢掉前一个。"""


def _no_duplicate_keys(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise ValueError('openapi.yaml 有重复键：%r' % (key,))
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicate_keys)


@pytest.fixture(scope='module')
def spec():
    with io.open(SPEC_PATH, encoding='utf-8') as f:
        return yaml.load(f, Loader=_StrictLoader)


@pytest.fixture(scope='module')
def app():
    from app_web_v17 import app as flask_app
    return flask_app


@pytest.fixture(scope='module')
def url_map(app):
    out = {}
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith('/static/'):
            continue
        out.setdefault(rule.rule, set()).update(m for m in rule.methods if m not in ('HEAD', 'OPTIONS'))
    return out


def _to_flask(path):
    return re.sub(r'\{([^}]+)\}', r'<\1>', path)


def _to_spec(rule):
    return re.sub(r'<[^>]+>', lambda m: '{' + m.group(0)[1:-1].split(':')[-1] + '}', rule)


def test_spec_parses_without_duplicate_keys(spec):
    assert spec['openapi'].startswith('3.')
    assert isinstance(spec['paths'], dict) and spec['paths']


def test_spec_version_matches_code(spec):
    from scanner.version import __version__
    assert spec['info']['version'] == __version__, (
        'openapi.yaml 写 %s，代码是 %s' % (spec['info']['version'], __version__))


def test_every_documented_path_exists(spec, url_map):
    missing = []
    for path, ops in spec['paths'].items():
        flask_rule = _to_flask(path)
        if flask_rule not in url_map:
            missing.append('%s（代码里没有这条路由）' % path)
            continue
        for method in ops:
            if method not in HTTP_METHODS:
                continue
            if method.upper() not in url_map[flask_rule]:
                missing.append('%s %s（路由存在但不接受该方法：%s）'
                               % (method.upper(), path, sorted(url_map[flask_rule])))
    assert not missing, 'openapi.yaml 声明了不存在的接口：\n  ' + '\n  '.join(missing)


def test_every_machine_route_is_documented(spec, url_map):
    documented = set(_to_flask(p) for p in spec['paths'])
    gaps = []
    for rule, methods in url_map.items():
        if not (rule.startswith('/api/') or rule.startswith('/report/')
                or rule.startswith('/security/api/')):
            if not (rule == '/scan' and 'POST' in methods):
                continue
        for method in sorted(methods):
            if method not in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'):
                continue
            ops = spec['paths'].get(_to_spec(rule)) or {}
            if method.lower() not in ops:
                gaps.append('%s %s' % (method, rule))
    assert not gaps, '这些机器接口没写进 openapi.yaml：\n  ' + '\n  '.join(sorted(gaps))


def test_ghost_paths_never_come_back(spec):
    ghosts = ['/health', '/api/upload', '/api/status/{scan_id}', '/api/result/{scan_id}',
              '/api/download/{scan_id}/{format}', '/history', '/api/history', '/about',
              '/api/info', '/login', '/register', '/logout', '/profile', '/admin']
    present = [g for g in ghosts if g in spec['paths']]
    assert not present, '这些路径代码里从未挂载过，不许重新写进文档：%s' % present


def test_report_types_match_code(spec):
    enum = set(spec['paths']['/report/{scan_id}/{report_type}']['get']['parameters'][1]['schema']['enum'])
    src = io.open(os.path.join(ROOT, 'app_web_v17.py'), encoding='utf-8').read()
    m = re.search(r"valid_types = \{([^}]+)\}", src)
    assert m, 'download_report 里找不到 valid_types'
    code_types = set(re.findall(r"'([a-z]+)':", m.group(1)))
    assert enum == code_types, '文档 %s，代码 %s' % (enum, code_types)


def test_security_download_formats_match_code(spec):
    enum = set(spec['paths']['/security/scan/download/{scan_id}/{format}']['get']
               ['parameters'][1]['schema']['enum'])
    src = io.open(os.path.join(ROOT, 'scanner', 'web_integration.py'), encoding='utf-8').read()
    code_formats = set(re.findall(r"format == '([a-z]+)'", src))
    assert code_formats, 'web_integration 里找不到 format 分支'
    assert enum == code_formats, '文档 %s，代码 %s' % (enum, code_formats)
