"""Token-free tests for the real Fix and Verify wiring (Batch 4).

Fix and Verify run a fake script instead of the real Claude Code CLI
or agent, the same way test_agent_scan.py does.  No test here talks to
a model, to GitHub, or to any API key: the fake script records the
environment and argv it was given, so the tests can check that the key
went through the environment only and never appeared on the command line.
"""

import copy
import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt5")
from PyQt5.QtWidgets import QApplication

from gui import agent_scan, fix_verify
from gui import main_gui as gui
from gui.data.mock_data import SAMPLE_FINDINGS, SAMPLE_OUTPUT, ScanRecord

FAKE_RUNNER = r'''
import json, os, pathlib, sys, time
mode, work = sys.argv[1], pathlib.Path(sys.argv[2])
print("starting " + mode, flush=True)
names = ["DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY",
         "VULNHUNT_ANTHROPIC_AUTH_MODE", "VULNHUNT_ANTHROPIC_MODEL",
         "RESULTS_PATH", "TARGET_REPO"]
(work / "env.json").write_text(
    json.dumps({n: os.environ.get(n) for n in names}))
(work / "argv.json").write_text(json.dumps(sys.argv))
if mode == "pause":
    print("Phase 1 complete. Proceed to Phase 2?", flush=True)
    time.sleep(2)
    print("continuing after approval", flush=True)
elif mode == "fail":
    print("boom: fix failed", flush=True)
    sys.exit(3)
print("done", flush=True)
'''

ISSUE_URL = "https://github.com/sample-org/sample-backend/issues/42"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def fake_runner(tmp_path, monkeypatch):
    script = tmp_path / "fake_runner.py"
    script.write_text(FAKE_RUNNER)
    return script


def wait_until(cond, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        QApplication.processEvents()
        time.sleep(0.05)
    return cond()


def context(tmp_path):
    return {
        "repo_url": "https://github.com/sample-org/sample-backend",
        "results_dir": str(tmp_path / "results"),
        "clone_dir": str(tmp_path),
        "provider": "claude",
        "model": "Claude Opus",
        "model_id": "claude-opus-5-5",
        "api_key": "SECRET-KEY",
        "base_url": "",
    }


def make_panel(finding, ctx, fake, mode, tmp_path):
    """A FindingPanel wired to the fake runner, with prompts auto-yes."""
    panel = gui.FindingPanel(finding, context=ctx)
    panel.confirm_fix = lambda *a: True
    panel.confirm_verify = lambda *a: True
    panel.phase_dialog = lambda line: True
    panel.preflight_fix = lambda: None
    panel.preflight_verify = lambda: None
    panel.fix_command_factory = (
        lambda results_dir, model_id, provider="claude", finding_id=None: [
            sys.executable, str(fake), mode, str(tmp_path)
        ]
    )
    panel.verify_command_factory = (
        lambda issue_url, model_id, scratch_dir: [
            sys.executable, str(fake), mode, str(tmp_path)
        ]
    )
    return panel


# --- command builders -----------------------------------------------------


def test_build_fix_command(tmp_path):
    cmd = fix_verify.build_fix_command(
        str(tmp_path / "results"), "claude-opus-5-5", claude="claude"
    )
    assert cmd == [
        "claude",
        "-p",
        "--dangerously-skip-permissions",
        "--add-dir",
        str(fix_verify.FIX_SKILL_DIR),
        "--model",
        "claude-opus-5-5",
        "/vulnhunter-fix",
        str(tmp_path / "results"),
    ]
    assert "--mode=fix" not in cmd
    assert "SECRET" not in " ".join(cmd)


def test_build_fix_command_with_finding_id(tmp_path):
    cmd = fix_verify.build_fix_command(
        str(tmp_path / "results"), "claude-opus-5-5",
        claude="claude", finding_id="VULN-001",
    )
    assert "--dangerously-skip-permissions" in cmd
    assert "--add-dir" in cmd
    assert str(fix_verify.FIX_SKILL_DIR) in cmd
    assert cmd[-1].startswith("Fix only VULN-001 from ")
    assert "without asking questions" in cmd[-1]
    assert "AskUserQuestion" in cmd[-1]
    assert "Run locally with no delivery" in cmd[-1]
    assert "Do not push to origin" in cmd[-1]
    assert "do not open a pull request" in cmd[-1]
    assert "do not fork" in cmd[-1]
    assert "The selection is VULN-001" in cmd[-1]
    assert "Do not pause at phase boundaries" in cmd[-1]
    assert "SECRET" not in " ".join(cmd)


def test_build_fix_command_without_finding_id_has_no_prompt(tmp_path):
    cmd = fix_verify.build_fix_command(
        str(tmp_path / "results"), "claude-opus-5-5", claude="claude"
    )
    assert cmd[-1] == str(tmp_path / "results")


def test_build_fix_command_prompt_skips_version_check(tmp_path):
    cmd = fix_verify.build_fix_command(
        str(tmp_path / "results"), "claude-opus-5-5",
        claude="claude", finding_id="VULN-001",
    )
    prompt = cmd[-1]
    assert "Skip the upstream version check (Step 0b)" in prompt
    assert "treat this checkout as the source of truth" in prompt
    assert "proceed from preflight" in prompt
    assert "Run locally with no delivery" in prompt
    # Local only: no fork-delivery instruction, no re-pointing origin.
    assert "deliver the PR to" not in prompt.lower()
    assert "set-url origin" not in prompt.lower()
    assert "your fork" not in prompt.lower()
    assert "point 'origin'" not in prompt.lower()


# --- python3 shim (Windows Store alias, not real Python) -------------------

def test_python3_shim_creates_executable(tmp_path):
    import subprocess
    shim_dir = fix_verify.python3_shim_dir(
        python=sys.executable, home=tmp_path)
    assert shim_dir is not None
    target = shim_dir / fix_verify.python3_shim_name()
    assert target.is_file()
    assert shutil.which(
        fix_verify.python3_shim_name(), path=str(shim_dir)) is not None
    out = subprocess.run(
        [str(target), "--version"], capture_output=True, text=True,
        timeout=10)
    assert out.returncode == 0
    # Idempotent: a second call reuses the shim.
    assert fix_verify.python3_shim_dir(
        python=sys.executable, home=tmp_path) == shim_dir


def test_add_python3_shim_to_env_prepends_path(tmp_path):
    env = fix_verify.add_python3_shim_to_env(
        {"PATH": "/usr/bin"}, python=sys.executable, home=tmp_path)
    shim_dir = str(tmp_path / ".vulnhunter_gui" / "bin")
    assert env["PATH"].startswith(shim_dir + os.pathsep)
    assert env["PATH"].endswith("/usr/bin")


def test_preflight_fix_fails_when_python3_missing_and_shim_fails(
    monkeypatch, tmp_path
):
    def fake_which(name):
        if name == "claude":
            return "/usr/bin/claude"
        if name == "gh":
            return "/usr/bin/gh"
        return None
    monkeypatch.setattr(fix_verify.shutil, "which", fake_which)
    monkeypatch.setattr(fix_verify, "python3_shim_dir", lambda **k: None)
    problem = fix_verify.preflight_fix(home=tmp_path)
    assert problem and "python3" in problem


def test_preflight_fix_passes_with_python3_shim(monkeypatch, tmp_path):
    def fake_which(name):
        if name == "claude":
            return "/usr/bin/claude"
        if name == "gh":
            return "/usr/bin/gh"
        return None
    monkeypatch.setattr(fix_verify.shutil, "which", fake_which)
    assert fix_verify.preflight_fix(
        python=sys.executable, home=tmp_path) is None
    shim = (tmp_path / ".vulnhunter_gui" / "bin"
            / fix_verify.python3_shim_name())
    assert shim.is_file()


def test_build_fix_command_rejects_deepseek(tmp_path):
    with pytest.raises(ValueError, match="Claude"):
        fix_verify.build_fix_command(
            str(tmp_path), "deepseek-v4-pro", provider="deepseek"
        )


def test_build_fix_command_needs_results_dir():
    with pytest.raises(ValueError, match="results"):
        fix_verify.build_fix_command("", "claude-opus-5-5")


# --- claude resolver (Windows npm install is a .cmd wrapper) ---------------

CMD_PATH = r"C:\Users\tanze\AppData\Roaming\npm\claude.cmd"
EXE_PATH = r"C:\Users\tanze\AppData\Roaming\npm\claude.exe"


def test_resolve_claude_command_cmd_on_windows(monkeypatch):
    monkeypatch.setattr(fix_verify.sys, "platform", "win32")
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: CMD_PATH)
    assert fix_verify.resolve_claude_command() == ["cmd", "/c", CMD_PATH]


def test_resolve_claude_command_exe_on_windows(monkeypatch):
    monkeypatch.setattr(fix_verify.sys, "platform", "win32")
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: EXE_PATH)
    assert fix_verify.resolve_claude_command() == [EXE_PATH]


def test_resolve_claude_command_none(monkeypatch):
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: None)
    assert fix_verify.resolve_claude_command() is None


def test_resolve_claude_command_posix_returns_path(monkeypatch):
    monkeypatch.setattr(fix_verify.sys, "platform", "linux")
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: "/usr/bin/claude")
    assert fix_verify.resolve_claude_command() == ["/usr/bin/claude"]


def test_build_fix_command_uses_cmd_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(fix_verify.sys, "platform", "win32")
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: CMD_PATH)
    cmd = fix_verify.build_fix_command(
        str(tmp_path / "results"), "claude-opus-5-5"
    )
    assert cmd[:3] == ["cmd", "/c", CMD_PATH]
    assert cmd[3:] == [
        "-p",
        "--dangerously-skip-permissions",
        "--add-dir",
        str(fix_verify.FIX_SKILL_DIR),
        "--model",
        "claude-opus-5-5",
        "/vulnhunter-fix",
        str(tmp_path / "results"),
    ]
    assert "SECRET" not in " ".join(cmd)


def test_build_fix_command_missing_claude_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: None)
    with pytest.raises(ValueError, match="Claude Code CLI"):
        fix_verify.build_fix_command(str(tmp_path / "results"), "claude-opus-5-5")


def test_build_verify_command(tmp_path):
    scratch = tmp_path / "verify-scratch"
    cmd = fix_verify.build_verify_command(
        ISSUE_URL, "deepseek-v4-pro", scratch
    )
    assert cmd == [
        sys.executable,
        "-m",
        "agent",
        "--mode=verify",
        ISSUE_URL,
        "--model",
        "deepseek-v4-pro",
        "--scratch-dir",
        str(scratch),
        "--no-post",
        "--no-reopen",
    ]
    assert "--no-publish" not in cmd
    assert "--no-issues" not in cmd
    assert "SECRET" not in " ".join(cmd)


def test_build_verify_command_rejects_bad_urls(tmp_path):
    for bad in ("", "not-a-url", "https://github.com/owner/repo",
                "https://github.com/owner/repo/issues/abc"):
        with pytest.raises(ValueError, match="issue URL"):
            fix_verify.build_verify_command(bad, "deepseek-v4-pro", tmp_path)


def test_is_issue_url_and_phase_markers():
    assert fix_verify.is_issue_url(ISSUE_URL)
    assert not fix_verify.is_issue_url(
        "https://github.com/sample-org/sample-backend")
    assert fix_verify.is_phase_boundary(
        "Phase 1 complete. Proceed to Phase 2?")
    # The skill's prose promise is not a pause: on Dec 1, 2026 it fired
    # the Approve dialog before any phase had run.
    assert not fix_verify.is_phase_boundary(
        "Once I have access, I'll pause for your approval at each "
        "phase boundary.")
    assert not fix_verify.is_phase_boundary(
        "Phase complete: Parse. Awaiting approval at phase boundary.")
    assert not fix_verify.is_phase_boundary("phase 1: recon")


def test_fix_evidence_no_changes(tmp_path):
    assert not fix_verify.fix_evidence(tmp_path)
    assert not fix_verify.fix_evidence(None)


def test_fix_evidence_work_json(tmp_path):
    work = tmp_path / ".vulnhunter-fix"
    work.mkdir()
    (work / "work.json").write_text("{}")
    assert fix_verify.fix_evidence(tmp_path)


def _commit_tracked_file(tmp_path, name="fixed.py"):
    """A tracked, committed file in ``tmp_path``; returns its path."""
    import subprocess
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / name
    path.write_text("# fixed\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", name], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "-c", "user.email=test@example.com",
         "-c", "user.name=Test", "commit", "-qm", "init"],
        check=True,
    )
    return path


def test_fix_evidence_git_status(tmp_path):
    path = _commit_tracked_file(tmp_path)
    assert not fix_verify.fix_evidence(tmp_path)
    # An untracked file alone is not evidence: the live scan results
    # folder is untracked inside the checkout and made every run
    # look like a fix on Dec 1, 2026.
    (tmp_path / "other.py").write_text("# other\n")
    assert not fix_verify.fix_evidence(tmp_path)
    path.write_text("# fixed v2\n")
    assert fix_verify.fix_evidence(tmp_path)


def test_fix_evidence_untracked_results_folder_not_evidence(tmp_path):
    import subprocess
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    results = (
        tmp_path
        / "NodeGoat_VULNHUNT_RESULTS_model4_2026-12-01-231332"
    )
    results.mkdir()
    (results / "report.md").write_text("# results\n")
    assert not fix_verify.fix_evidence(tmp_path)


def test_fix_evidence_vulnfix_slash_branch(tmp_path):
    import subprocess
    _commit_tracked_file(tmp_path)
    subprocess.run(
        ["git", "-C", str(tmp_path), "checkout", "-qb",
         "vulnfix/plaintext-password-storage"],
        check=True,
    )
    assert fix_verify.fix_evidence(tmp_path)


def test_fix_evidence_head_changed(tmp_path):
    import subprocess
    path = _commit_tracked_file(tmp_path)
    before = fix_verify.git_head(tmp_path)
    assert before
    assert not fix_verify.fix_evidence(tmp_path, before)
    path.write_text("# fixed v2\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "fixed.py"],
                   check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "-c", "user.email=test@example.com",
         "-c", "user.name=Test", "commit", "-qm", "fix"],
        check=True,
    )
    assert fix_verify.fix_evidence(tmp_path, before)
    assert not fix_verify.fix_evidence(
        tmp_path, fix_verify.git_head(tmp_path))


def test_checkout_dir(tmp_path):
    assert fix_verify.checkout_dir(tmp_path) == tmp_path
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert fix_verify.checkout_dir(tmp_path) == repo

# --- preflight ------------------------------------------------------------


def test_preflight_fix_missing_claude(monkeypatch):
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: None)
    problem = fix_verify.preflight_fix()
    assert problem and "Claude Code CLI" in problem


def test_preflight_fix_passes_with_cmd_wrapper(monkeypatch, tmp_path):
    monkeypatch.setattr(fix_verify.sys, "platform", "win32")
    monkeypatch.setattr(
        fix_verify.shutil, "which",
        lambda name: CMD_PATH if name == "claude" else r"C:\Program Files\GitHub CLI\gh.exe",
    )
    # On Windows preflight ensures the python3 shim; keep it in tmp.
    assert fix_verify.preflight_fix(
        python=sys.executable, home=tmp_path) is None


def test_preflight_verify_uses_agent_preflight(monkeypatch):
    monkeypatch.setattr(agent_scan, "preflight", lambda python=None: "boom")
    assert fix_verify.preflight_verify() == "boom"


# --- threads (fake script, real QThread) -----------------------------------


def _run_thread(thread_cls, fake, mode, tmp_path, provider="claude"):
    env = agent_scan.build_env(
        provider, "SECRET-KEY",
        "claude-opus-5-5" if provider == "claude" else "deepseek-v4-pro",
    )
    thread = thread_cls(
        [sys.executable, str(fake), mode, str(tmp_path)], env, cwd=str(tmp_path)
    )
    got = {"lines": [], "phases": [], "done": None}
    thread.line.connect(got["lines"].append)
    if hasattr(thread, "phase_paused"):
        thread.phase_paused.connect(got["phases"].append)
    thread.done.connect(lambda *a: got.__setitem__("done", a))
    thread.start()
    assert wait_until(lambda: got["done"] is not None), "thread did not finish"
    thread.wait()
    return got


def test_fix_thread_ok_records_env_not_argv(app, fake_runner, tmp_path):
    got = _run_thread(fix_verify.FixThread, fake_runner, "ok", tmp_path)
    ok, message, findings, lines = got["done"]
    assert ok and findings == []
    assert any("starting ok" in line for line in lines)
    assert any("starting ok" in line for line in got["lines"])
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["ANTHROPIC_API_KEY"] == "SECRET-KEY"
    assert env["VULNHUNT_ANTHROPIC_MODEL"] == "claude-opus-5-5"
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert "SECRET-KEY" not in " ".join(argv)


def test_fix_thread_failure_reports_exit_code(app, fake_runner, tmp_path):
    got = _run_thread(fix_verify.FixThread, fake_runner, "fail", tmp_path)
    ok, message, findings, lines = got["done"]
    assert not ok
    assert "code 3" in message
    assert any("boom: fix failed" in line for line in lines)


def test_fix_thread_phase_pause_is_signalled(app, fake_runner, tmp_path):
    got = _run_thread(fix_verify.FixThread, fake_runner, "pause", tmp_path)
    assert got["phases"], "no phase_paused signal was emitted"
    assert "Phase 1 complete" in got["phases"][0]
    assert got["done"][0]


def test_fix_thread_launches_resolved_command(app, tmp_path, monkeypatch):
    """Launch the shape resolve_claude_command() returns, for real.

    On Windows that is ["cmd", "/c", <claude.cmd>]; elsewhere it is a
    plain executable path. The old thread tests bypassed the builder
    with [sys.executable, fake, ...], which is why the WinError 2
    shipped with the suite green.
    """
    if sys.platform == "win32":
        script = tmp_path / "fake_claude.cmd"
        script.write_text("@echo starting resolved\r\n@echo done\r\n")
        resolved = ["cmd", "/c", str(script)]
    else:
        script = tmp_path / "fake_claude"
        script.write_text("#!/bin/sh\necho starting resolved\necho done\n")
        script.chmod(0o755)
        resolved = [str(script)]
    monkeypatch.setattr(fix_verify.shutil, "which", lambda name: str(script))
    assert fix_verify.resolve_claude_command() == resolved
    env = agent_scan.build_env("claude", "SECRET-KEY", "claude-opus-5-5")
    thread = fix_verify.FixThread(resolved, env, cwd=str(tmp_path))
    got = {"lines": [], "done": None}
    thread.line.connect(got["lines"].append)
    thread.done.connect(lambda *a: got.__setitem__("done", a))
    thread.start()
    assert wait_until(lambda: got["done"] is not None), "thread did not finish"
    thread.wait()
    assert got["done"][0]
    assert any("done" in line for line in got["lines"])


def test_verify_thread_ok_and_fail(app, fake_runner, tmp_path):
    got = _run_thread(fix_verify.VerifyThread, fake_runner, "ok", tmp_path,
                       provider="deepseek")
    assert got["done"][0]
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["DEEPSEEK_API_KEY"] == "SECRET-KEY"
    assert env["VULNHUNT_ANTHROPIC_AUTH_MODE"] == "deepseek"
    got = _run_thread(fix_verify.VerifyThread, fake_runner, "fail", tmp_path)
    assert not got["done"][0]
    assert "code 3" in got["done"][1]

# --- FindingPanel ----------------------------------------------------------


def test_fix_without_live_scan_explains_and_starts_nothing(app):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    panel = gui.FindingPanel(finding)
    panel.accept_btn.click()
    assert finding.status == "Open"
    assert "live scan" in panel.action_note.text().lower()
    assert panel._fix_thread is None
    assert panel.accept_btn.isEnabled()


# --- Fix context from a shown history record --------------------------------

def _nodegoat_record(tmp_path):
    """The re-imported Dec 1 NodeGoat scan: DeepSeek model, no clone_dir saved."""
    results = (
        tmp_path / "20261201-181328" / "NodeGoat"
        / "NodeGoat_VULNHUNT_RESULTS_model4_2026-12-01-231332"
    )
    return ScanRecord(
        repo="https://github.com/OWASP/NodeGoat", model="DeepSeek", mode="Live",
        date="Dec 1, 2026", findings=list(SAMPLE_FINDINGS[:1]), output=[],
        tokens="n/a", duration="n/a", results_dir=str(results), clone_dir="",
    )


def _settings_connected_to(provider):
    """A settings_provider stub connected to one provider only."""
    def get_settings(name):
        if name == provider:
            return {"api_key": "SECRET-KEY",
                    "base_url": "https://api.deepseek.com/anthropic" if name == "deepseek" else ""}
        return {"api_key": "", "base_url": ""}
    return get_settings


def test_fix_context_shown_deepseek_record_with_connected_claude(app, tmp_path):
    page = gui.ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    page.settings_provider = _settings_connected_to("claude")
    page.show_record(_nodegoat_record(tmp_path))
    ctx = page._fix_verify_context()
    assert ctx["provider"] == "claude"
    assert ctx["model"] == "Claude Opus"
    assert ctx["model_id"] == "claude-opus-5-5"
    assert ctx["api_key"] == "SECRET-KEY"
    assert ctx["repo_url"] == "https://github.com/OWASP/NodeGoat"
    assert ctx["results_dir"].endswith("NodeGoat_VULNHUNT_RESULTS_model4_2026-12-01-231332")
    assert ctx["clone_dir"] == str(tmp_path / "20261201-181328")
    panel = gui.FindingPanel(copy.deepcopy(SAMPLE_FINDINGS[0]), context=ctx)
    assert panel._fix_context_problem() is None


def test_fix_context_record_without_results_still_needs_live_scan(app):
    page = gui.ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    page.settings_provider = _settings_connected_to("claude")
    record = ScanRecord(
        repo="https://github.com/org/repo", model="DeepSeek", mode="Live",
        date="Dec 1, 2026", findings=[], output=[],
        results_dir="", clone_dir="",
    )
    page.show_record(record)
    panel = gui.FindingPanel(copy.deepcopy(SAMPLE_FINDINGS[0]),
                             context=page._fix_verify_context())
    assert panel._fix_context_problem() == gui.FindingPanel.NO_FIX_CONTEXT_NOTE


def test_fix_context_deepseek_only_still_rejected(app, tmp_path):
    page = gui.ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    page.settings_provider = _settings_connected_to("deepseek")
    page._live_model = "DeepSeek"
    page._live_repo = "https://github.com/OWASP/NodeGoat"
    page._live_results_dir = str(tmp_path / "results")
    page._live_clone_dir = str(tmp_path)
    panel = gui.FindingPanel(copy.deepcopy(SAMPLE_FINDINGS[0]),
                             context=page._fix_verify_context())
    problem = panel._fix_context_problem()
    assert problem is not None and "Claude" in problem


def test_fix_context_live_claude_scan_still_uses_claude(app, tmp_path):
    page = gui.ScanPage(SAMPLE_FINDINGS, SAMPLE_OUTPUT)
    page.settings_provider = _settings_connected_to("claude")
    page._live_model = "Claude Opus"
    page._live_repo = "https://github.com/org/repo"
    page._live_results_dir = str(tmp_path / "results")
    page._live_clone_dir = str(tmp_path)
    ctx = page._fix_verify_context()
    assert ctx["provider"] == "claude"
    assert ctx["model_id"] == "claude-opus-5-5"
    assert ctx["api_key"] == "SECRET-KEY"


def test_fix_starts_right_command_and_marks_fix_accepted(
    app, fake_runner, tmp_path
):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    finding.issue = 0  # live-scan finding: no GitHub issue URL
    # Evidence the skill actually changed something: a tracked file
    # changed in the checkout, as a real fix would leave. An untracked
    # file does not count any more.
    _commit_tracked_file(tmp_path).write_text("# fixed v2\n")
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    panel.accept_btn.click()
    assert wait_until(lambda: finding.status == "Fix accepted"), (
        "fix did not finish: " + panel.action_note.text()
    )
    assert "starting ok" in panel.run_log.toPlainText()
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert "SECRET-KEY" not in " ".join(argv)
    env = json.loads((tmp_path / "env.json").read_text())
    assert env["ANTHROPIC_API_KEY"] == "SECRET-KEY"
    assert env["RESULTS_PATH"] == str(tmp_path / "results")
    assert env["TARGET_REPO"] == ""
    assert not panel.accept_btn.isEnabled()
    # No issue URL for a live-scan finding, so Verify stays disabled.
    assert not panel.verify_btn.isEnabled()
    assert "issue" in panel.verify_btn.toolTip().lower()


def test_fix_passes_finding_id_to_command(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    _commit_tracked_file(tmp_path).write_text("# fixed v2\n")
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    seen = {}
    panel.fix_command_factory = (
        lambda results_dir, model_id, provider="claude", finding_id=None: (
            seen.__setitem__("finding_id", finding_id),
            [sys.executable, str(fake_runner), "ok", str(tmp_path)],
        )[1]
    )
    panel.accept_btn.click()
    assert wait_until(lambda: finding.status == "Fix accepted")
    assert seen["finding_id"] == finding.id


def test_fix_exit_zero_no_changes_is_not_accepted(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    panel.accept_btn.click()
    assert wait_until(lambda: panel._fix_thread is None)
    assert finding.status == "Open"
    assert "no changes were made" in panel.action_note.text()
    assert panel.accept_btn.isEnabled()


def test_fix_exit_zero_with_changed_file_is_accepted(
    app, fake_runner, tmp_path
):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    # A tracked file changed in the checkout, as a real fix would leave.
    _commit_tracked_file(tmp_path).write_text("# fixed v2\n")
    panel.accept_btn.click()
    assert wait_until(lambda: finding.status == "Fix accepted"), (
        "fix did not finish: " + panel.action_note.text()
    )


def test_fix_failure_shows_log_and_recovers_buttons(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    panel = make_panel(finding, context(tmp_path), fake_runner, "fail", tmp_path)
    panel.accept_btn.click()
    assert wait_until(lambda: panel._fix_thread is None)
    assert finding.status == "Open"
    assert "Fix failed" in panel.action_note.text()
    assert "boom: fix failed" in panel.run_log.toPlainText()
    assert panel.accept_btn.isEnabled()
    assert panel.accept_btn.text() == "Accept fix"


def test_verify_without_issue_url_is_disabled_and_starts_nothing(
    app, fake_runner, tmp_path
):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.issue = 0
    finding.status = "Fix accepted"
    assert finding.issue_url == ""
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    assert not panel.verify_btn.isEnabled()
    assert "issue" in panel.verify_btn.toolTip().lower()
    panel._verify()
    assert panel._verify_thread is None
    assert finding.status == "Fix accepted"
    assert "issue" in panel.action_note.text().lower()


def test_verify_without_token_is_disabled_and_starts_nothing(
    app, fake_runner, tmp_path
):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.issue = 42
    finding.status = "Fix accepted"
    assert finding.issue_url != ""
    ctx = context(tmp_path)
    ctx["api_key"] = ""
    panel = make_panel(finding, ctx, fake_runner, "ok", tmp_path)
    assert not panel.verify_btn.isEnabled()
    assert "token" in panel.verify_btn.toolTip().lower()
    panel._verify()
    assert panel._verify_thread is None
    assert finding.status == "Fix accepted"
    assert "token" in panel.action_note.text().lower()


def test_verify_with_issue_url_starts_agent_verify(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Fix accepted"
    finding.issue = 42
    assert finding.issue_url == ISSUE_URL
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    assert panel.verify_btn.isEnabled()
    panel.verify_btn.click()
    assert wait_until(lambda: finding.status == "Verified"), (
        "verify did not finish: " + panel.action_note.text()
    )
    assert "starting ok" in panel.run_log.toPlainText()
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert "SECRET-KEY" not in " ".join(argv)
    assert not panel.verify_btn.isEnabled()


def test_verify_failure_keeps_fix_accepted(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Fix accepted"
    finding.issue = 42
    panel = make_panel(finding, context(tmp_path), fake_runner, "fail", tmp_path)
    panel.verify_btn.click()
    assert wait_until(lambda: panel._verify_thread is None)
    assert finding.status == "Fix accepted"
    assert "Not verified" in panel.action_note.text()
    assert "boom: fix failed" in panel.run_log.toPlainText()
    assert panel.verify_btn.isEnabled()


def test_verify_before_fix_does_not_start(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    finding.issue = 42
    panel = make_panel(finding, context(tmp_path), fake_runner, "ok", tmp_path)
    panel._verify()
    assert panel._verify_thread is None
    assert finding.status == "Open"


def test_fix_phase_pause_asks_operator(app, fake_runner, tmp_path):
    finding = copy.deepcopy(SAMPLE_FINDINGS[0])
    finding.status = "Open"
    _commit_tracked_file(tmp_path).write_text("# fixed v2\n")
    panel = make_panel(finding, context(tmp_path), fake_runner, "pause", tmp_path)
    asked = []
    panel.phase_dialog = lambda line: asked.append(line) or True
    panel.accept_btn.click()
    assert wait_until(lambda: len(asked) == 1), "phase dialog was not shown"
    assert "Phase 1 complete" in asked[0]
    assert wait_until(lambda: finding.status == "Fix accepted")
    assert "Phase 1 complete" in panel.run_log.toPlainText()
