# -*- coding: utf-8 -*-
"""锁住 --no-cache：出对外证据时必须能强制重新解析。"""
import inspect
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_scan_help_exposes_no_cache():
    out = subprocess.run([sys.executable, "main.py", "scan", "--help"],
                         cwd=str(ROOT), capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    assert out.returncode == 0
    assert "--no-cache" in out.stdout


def test_scan_single_file_accepts_use_cache():
    sys.path.insert(0, str(ROOT))
    import main as cli
    sig = inspect.signature(cli.scan_single_file)
    assert "use_cache" in sig.parameters
    assert sig.parameters["use_cache"].default is True
