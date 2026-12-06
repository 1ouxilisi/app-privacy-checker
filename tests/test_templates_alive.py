# -*- coding: utf-8 -*-
"""v19.24：templates/ 里不许放不可达模板。

判据（与 v19.24 清理时用的一致）：
1. 某个 .py 通过 `render_template('<name>')` 引用它，或 `render_template(f'<prefix>_{...}.html')` 前缀匹配；
2. 或被另一个活模板 `{% extends %}` / `{% include %}`。

任一满足即活；都不满足就是死模板，测试失败并打印清单。
这样"加一个页面但忘了加路由"会在 CI 里立刻暴露，而不是等客户翻源码时才发现。
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TPL_DIR = os.path.join(ROOT, "templates")
SKIP_DIRS = {"dist", "reports", "_archive", "__pycache__", "uploads", "node_modules",
             ".git", "scan_results", "relcheck39", "relcheck40", "relcheck41"}

# render_template(...) 里的字面量或 f-string 前缀
_CALL = re.compile(r"render_template\(\s*(f?)(['\"])([^'\"]+)\2")
_EXT = re.compile(r"\{%-?\s*(extends|include)\s+['\"]([^'\"]+)['\"]")


def _py_sources():
    out = {}
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if not f.endswith(".py"):
                continue
            p = os.path.join(base, f)
            try:
                out[p] = io.open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
    return out


def _referenced_stems(py_src):
    """返回 (静态模板名集合, f-string 前缀集合)"""
    static, prefixes = set(), set()
    for txt in py_src.values():
        for m in _CALL.finditer(txt):
            is_f, name = m.group(1), m.group(3)
            if is_f:
                # f'v17_role_{x}.html' -> 前缀 'v17_role_'
                prefixes.add(name.split("{")[0])
            else:
                static.add(os.path.basename(name))
    return static, prefixes


def compute_alive():
    names = sorted(f for f in os.listdir(TPL_DIR) if f.endswith(".html"))
    static, prefixes = _referenced_stems(_py_sources())
    alive = {}
    for n in names:
        stem = n[:-5]
        if n in static:
            alive[n] = "render_template"
        elif any(stem.startswith(p) and p for p in prefixes):
            alive[n] = "render_template(f-string)"
    # 模板链传播
    texts = {n: io.open(os.path.join(TPL_DIR, n), encoding="utf-8").read() for n in names}
    changed = True
    while changed:
        changed = False
        for n in names:
            if n in alive:
                continue
            for other in list(alive):
                for m in _EXT.finditer(texts[other]):
                    if os.path.basename(m.group(2)) == n:
                        alive[n] = "%s <- %s" % (m.group(1), other)
                        changed = True
                        break
                if n in alive:
                    break
    return names, alive


def test_no_dead_templates():
    names, alive = compute_alive()
    dead = [n for n in names if n not in alive]
    assert not dead, "templates/ 里有不可达模板（没路由也没人 extends/include）：%s" % dead


def test_core_pages_all_present():
    """6 条主干路由用到的模板必须在，且都算活。"""
    names, alive = compute_alive()
    for n in ("v17_dashboard.html", "v17_unified_scan.html", "v17_scan_result.html",
              "v17_role_analyst.html", "v17_role_compliance.html",
              "v17_role_developer.html", "v17_role_manager.html",
              "security_scan.html", "security_result.html", "security_history.html"):
        assert n in names, n
        assert n in alive, n


def test_deleted_templates_stay_deleted():
    """v19.24 删掉的 12 个模板不许回来（会重新制造"有账号体系/有上传页"的假象）。"""
    names, _ = compute_alive()
    for n in ("about.html", "admin.html", "base.html", "dashboard.html", "history.html",
              "index.html", "landing_page.html", "login.html", "profile.html",
              "register.html", "result.html", "scan.html"):
        assert n not in names, n


def test_web_enhanced_removed():
    assert not os.path.exists(os.path.join(ROOT, "scanner", "web_enhanced.py"))


def test_templates_readme_lists_alive():
    readme = io.open(os.path.join(TPL_DIR, "README.md"), encoding="utf-8").read()
    names, alive = compute_alive()
    for n in alive:
        assert n in readme, "templates/README.md 没写到活模板 %s" % n
