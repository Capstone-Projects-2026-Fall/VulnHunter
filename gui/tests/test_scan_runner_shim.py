"""python3 shim tests (Windows Store alias, not real Python).

The shim lives in gui.scan_runner and is used by fix_env, so the Fix
session finds a real python3 on Windows.
"""
import os
import shutil
import sys

from gui import scan_runner


def test_python3_shim_creates_executable(tmp_path):
    import subprocess
    shim_dir = scan_runner.python3_shim_dir(
        python=sys.executable, home=tmp_path)
    assert shim_dir is not None
    target = shim_dir / scan_runner.python3_shim_name()
    assert target.is_file()
    assert shutil.which(
        scan_runner.python3_shim_name(), path=str(shim_dir)) is not None
    out = subprocess.run(
        [str(target), "--version"], capture_output=True, text=True,
        timeout=10)
    assert out.returncode == 0
    # Idempotent: a second call reuses the shim.
    assert scan_runner.python3_shim_dir(
        python=sys.executable, home=tmp_path) == shim_dir


def test_add_python3_shim_to_env_prepends_path(tmp_path):
    env = scan_runner.add_python3_shim_to_env(
        {"PATH": "/usr/bin"}, python=sys.executable, home=tmp_path)
    shim_dir = str(tmp_path / ".vulnhunter_gui" / "bin")
    assert env["PATH"].startswith(shim_dir + os.pathsep)
    assert env["PATH"].endswith("/usr/bin")
