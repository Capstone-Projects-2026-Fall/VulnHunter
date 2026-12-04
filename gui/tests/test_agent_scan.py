"""Token-free tests for live scans.

The real agent costs model tokens, so these tests run a small stand-in script instead. It
prints log lines, writes a report in the same format the agent produces, and can fail or
hang, which exercises the command, environment, streaming, result parsing and the Stop
button end to end.

Run: ``python -m pytest gui/tests/test_agent_scan.py -q``
"""
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt5")

from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from gui import agent_scan  # noqa: E402
from gui import main_gui as gui  # noqa: E402
from gui.data.mock_data import SAMPLE_FINDINGS, SAMPLE_OUTPUT  # noqa: E402

README = """# Results

### Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|----|-------|-----|----------|--------------|--------|
| [VULN-001](VULN-001.md) | SQL injection in `login()` | CWE-89 | High | PASS | Confirmed |
| VULN-002 | Weak hash | CWE-328 / CWE-327 | Low | FAIL | Disproved |
| VULN-003 | Path traversal in [upload](x.md) | CWE-22 | Medium | PASS | Fixed |
| VULN-001 | Duplicate row | CWE-89 | High | PASS | Confirmed |

## VULN-001: SQL injection

| **Location** | `app/db.py:42` |
| **Root Cause** | string formatting |
"""

FAKE_AGENT = r'''
import json, os, pathlib, subprocess, sys, time
mode, work = sys.argv[1], pathlib.Path(sys.argv[2])
if mode == "ok":
    print("phase 1: recon", flush=True)
    print("phase 2: hunt", flush=True)
    results = work / "repo_VULNHUNT_RESULTS_test"
    results.mkdir(parents=True, exist_ok=True)
    (results / "README.md").write_text(open(os.environ["FAKE_README"]).read())
    names = ["DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "VULNHUNT_ANTHROPIC_AUTH_MODE",
             "VULNHUNT_ANTHROPIC_MODEL"]
    (work / "env.json").write_text(json.dumps({n: os.environ.get(n) for n in names}))
    (work / "argv.json").write_text(json.dumps(sys.argv))
    print("Results:  " + str(results), flush=True)
elif mode == "fail":
    print("boom: clone failed", flush=True)
    sys.exit(3)
elif mode == "hang":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    (work / "child.pid").write_text(str(child.pid))
    print("started", flush=True)
    time.sleep(120)
'''


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def fake_agent(tmp_path, monkeypatch):
    script = tmp_path / "fake_agent.py"
    script.write_text(FAKE_AGENT)
    readme = tmp_path / "README.sample.md"
    readme.write_text(README)
    monkeypatch.setenv("FAKE_README", str(readme))
    return script


def wait_until(cond, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        QTest.qWait(20)
    return False


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


# --------------------------------------------------------------------------- pure helpers
def test_is_repo_url():
    assert agent_scan.is_repo_url("https://github.com/org/repo")
    assert agent_scan.is_repo_url("https://github.com/org/repo.git")
    assert agent_scan.is_repo_url(" https://github.com/org/repo/ ")
    assert not agent_scan.is_repo_url("")
    assert not agent_scan.is_repo_url("C:\\code\\repo")
    assert not agent_scan.is_repo_url("/home/me/repo")
    assert not agent_scan.is_repo_url("http://github.com/org/repo")  # https only
    assert not agent_scan.is_repo_url("https://github.com/org")


def test_command_never_publishes_or_posts_and_has_no_key():
    cmd = agent_scan.build_command("https://github.com/o/r", "deepseek-v4-pro", "/tmp/x")
    for flag in ("--mode=scan", "--no-publish", "--no-issues", "--no-notify-clean-scan", "--no-audit"):
        assert flag in cmd
    assert cmd[cmd.index("--model") + 1] == "deepseek-v4-pro"
    assert "--no-read-only" not in cmd and "--enable-bash" not in cmd


def test_env_for_deepseek_keeps_other_keys_out():
    base = {"ANTHROPIC_API_KEY": "sk-claude", "DEEPSEEK_API_KEY": "old", "PATH": "/bin"}
    env = agent_scan.build_env("deepseek", "sk-deep", "deepseek-v4-pro",
                               "https://api.deepseek.com/anthropic", base)
    assert env["DEEPSEEK_API_KEY"] == "sk-deep"
    assert env["VULNHUNT_ANTHROPIC_AUTH_MODE"] == "deepseek"
    assert env["VULNHUNT_ANTHROPIC_MODEL"] == "deepseek-v4-pro"
    assert "ANTHROPIC_API_KEY" not in env          # a Claude key is never sent to DeepSeek
    assert env["PATH"] == "/bin"


def test_env_for_claude_keeps_other_keys_out():
    base = {"DEEPSEEK_API_KEY": "sk-deep"}
    env = agent_scan.build_env("claude", "sk-claude", "claude-opus-5-5", "", base)
    assert env["ANTHROPIC_API_KEY"] == "sk-claude"
    assert env["VULNHUNT_ANTHROPIC_AUTH_MODE"] == "api_key"
    assert "DEEPSEEK_API_KEY" not in env


def test_env_on_windows_relaxes_sandbox_fail_if_unavailable(monkeypatch):
    monkeypatch.setattr(agent_scan.os, "name", "nt")
    env = agent_scan.build_env("deepseek", "sk-deep", "deepseek-v4-pro", "", {})
    assert env["VULNHUNT_SANDBOX_FAIL_IF_UNAVAILABLE"] == "false"

    monkeypatch.setattr(agent_scan.os, "name", "posix")
    env = agent_scan.build_env("deepseek", "sk-deep", "deepseek-v4-pro", "", {})
    assert "VULNHUNT_SANDBOX_FAIL_IF_UNAVAILABLE" not in env


def test_env_rejects_unsupported_provider():
    with pytest.raises(ValueError):
        agent_scan.build_env("gemini", "k", "m", "", {})


def test_parse_results_dir_reads_confirmed_findings(tmp_path):
    (tmp_path / "README.md").write_text(README)
    found = agent_scan.parse_results_dir(tmp_path)
    assert [f.id for f in found] == ["VULN-001", "VULN-003"]   # Disproved skipped, duplicate dropped
    first, second = found
    assert (first.severity, first.cwe, first.status) == ("High", "CWE-89", "Open")
    assert first.title == "SQL injection in login()"           # code ticks removed
    assert first.location == "app/db.py:42"
    assert second.title == "Path traversal in upload"          # markdown link flattened
    assert second.status == "Fixed" and second.location == ""


def test_parse_results_dir_missing_readme(tmp_path):
    with pytest.raises(FileNotFoundError):
        agent_scan.parse_results_dir(tmp_path)


# --------------------------------------------------------------------------- the thread
def run_agent(app, fake_agent, tmp_path, mode, env_extra=None):
    cmd = [sys.executable, str(fake_agent), mode, str(tmp_path)]
    env = dict(os.environ, **(env_extra or {}))
    seen, result = [], {}
    scan = agent_scan.AgentScan(cmd, env, cwd=str(tmp_path))
    scan.line.connect(seen.append)
    scan.done.connect(lambda ok, msg, f, lines: result.update(ok=ok, msg=msg, findings=f, lines=lines))
    scan.start()
    return scan, seen, result


def test_successful_scan_streams_lines_and_returns_findings(app, fake_agent, tmp_path):
    scan, seen, result = run_agent(app, fake_agent, tmp_path, "ok")
    assert wait_until(lambda: "ok" in result)
    assert result["ok"] is True
    assert [f.id for f in result["findings"]] == ["VULN-001", "VULN-003"]
    assert "phase 1: recon" in seen and "phase 2: hunt" in seen
    assert "Results saved to" in result["msg"]


def test_failed_scan_reports_exit_code_and_keeps_log(app, fake_agent, tmp_path):
    scan, seen, result = run_agent(app, fake_agent, tmp_path, "fail")
    assert wait_until(lambda: "ok" in result)
    assert result["ok"] is False and "code 3" in result["msg"]
    assert "boom: clone failed" in result["lines"]


def test_missing_python_is_reported_not_raised(app, tmp_path):
    scan = agent_scan.AgentScan(["/no/such/python", "-m", "agent"], dict(os.environ), cwd=str(tmp_path))
    result = {}
    scan.done.connect(lambda ok, msg, f, lines: result.update(ok=ok, msg=msg))
    scan.start()
    assert wait_until(lambda: "ok" in result)
    assert result["ok"] is False and "Could not start" in result["msg"]


def test_prerun_problem_stops_before_anything_runs(app, tmp_path):
    scan = agent_scan.AgentScan(["/no/such/python"], dict(os.environ), cwd=str(tmp_path),
                                prerun=lambda: "agent is not set up")
    result = {}
    scan.done.connect(lambda ok, msg, f, lines: result.update(ok=ok, msg=msg))
    scan.start()
    assert wait_until(lambda: "ok" in result)
    assert result == {"ok": False, "msg": "agent is not set up"}


@pytest.mark.skipif(os.name == "nt", reason="process-group check uses POSIX signals")
def test_stop_kills_the_agent_and_its_children(app, fake_agent, tmp_path):
    """Cancelling must stop the whole tree, or the Claude CLI would keep spending tokens."""
    scan, seen, result = run_agent(app, fake_agent, tmp_path, "hang")
    assert wait_until(lambda: (tmp_path / "child.pid").exists() and "started" in seen)
    child = int((tmp_path / "child.pid").read_text())
    assert pid_alive(child)
    scan.cancel()
    assert wait_until(lambda: "ok" in result)
    assert result["ok"] is False and result["msg"] == "Scan stopped."
    assert wait_until(lambda: not pid_alive(child), timeout=10)


def test_format_elapsed():
    from gui.live_scan import format_elapsed

    assert format_elapsed(0) == "0:00"
    assert format_elapsed(65) == "1:05"
    assert format_elapsed(151) == "2:31"


def test_stage_for_line_never_moves_backwards():
    from gui.live_scan import stage_for_line

    assert stage_for_line("[scan] target: https://github.com/org/repo") == 0
    assert stage_for_line("Cloning into 'repo'...", 0) == 0
    assert stage_for_line("agent.runner: Read(/tmp/repo/app.py)", 0) == 1
    assert stage_for_line("Starting Claude SDK: model=deepseek-v4-pro", 1) == 2
    assert stage_for_line("Results:  /tmp/results", 2) == 3
    assert stage_for_line("Cloning into 'repo'...", 3) == 3  # never backwards
    assert stage_for_line("unrelated log line", 2) == 2

