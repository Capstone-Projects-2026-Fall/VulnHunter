"""Live scan pieces: scan_runner, results_parser, LiveScan and the Scan page, with a fake claude CLI.

No network, no API key and no real claude: tests/fixtures/fake_claude.py stands in for the CLI.
"""
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication, QLabel

import gui.live_scan as live_scan
from gui import scan_runner
from gui.live_scan import LiveScan, describe_event, phase_of_path, prior_results, short_number
from gui.data.mock_data import Finding
from gui.results_parser import code_snippet, finding_issue, parse_report, to_record

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "sk-test-not-a-real-key"


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture
def fake_claude(tmp_path, monkeypatch):
    """Put a fake `claude` first on PATH and point it at the sample report."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if os.name == "nt":
        script = bin_dir / "claude.cmd"
        script.write_text(f'@"{sys.executable}" "{FIXTURES / "fake_claude.py"}" %*\n')
    else:
        script = bin_dir / "claude"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FIXTURES / "fake_claude.py"}" "$@"\n')
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("FAKE_README", str(FIXTURES / "sample_report_README.md"))
    monkeypatch.setenv("FAKE_EXPECT_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-claude-key-that-must-not-reach-deepseek")
    monkeypatch.delenv("FAKE_CLAUDE_MODE", raising=False)
    return script


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    """Put a fake `gh` first on PATH (pr view / pr checkout, see fixtures/fake_gh.py)."""
    bin_dir = tmp_path / "ghbin"
    bin_dir.mkdir()
    if os.name == "nt":
        (bin_dir / "gh.cmd").write_text(f'@"{sys.executable}" "{FIXTURES / "fake_gh.py"}" %*\n')
    else:
        script = bin_dir / "gh"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FIXTURES / "fake_gh.py"}" "$@"\n')
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return bin_dir


BRANCH = "vulnfix/injection-hardening"
PR = "https://github.com/me/toy-app/pull/7"


def make_git_repo(folder, branch=BRANCH):
    """A git repo on main, with a fix branch that the fix skill still holds in its own worktree."""
    def git(*args):
        subprocess.run(["git", *args], cwd=folder, check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    git("add", ".")
    git("commit", "-q", "-m", "toy")
    git("checkout", "-q", "-b", branch)
    (folder / "app.py").write_text("print('fixed')\n")
    git("commit", "-qam", "fix")
    git("checkout", "-q", "main")
    worktree = folder / ".vulnhunter-fix" / "worktrees" / "abc123"
    git("worktree", "add", "-q", str(worktree), branch)
    return worktree


def write_fix_results(folder, ids, branch=BRANCH):
    state = folder / ".vulnhunter-fix" / "state"
    state.mkdir(parents=True, exist_ok=True)
    for vuln_id in ids:
        (state / f"{vuln_id}_result.json").write_text(json.dumps(
            {"vuln_id": vuln_id, "status": "VERIFIED_FULL", "branch": branch}))


def run_live_scan(qapp, tmp_path, target, monkeypatch):
    """A main window with a finished live scan of target (fake claude), on the Scan page."""
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.new_scan()
    page = window.scan_page
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    assert pump(qapp, lambda: page._live is None)
    return window, page


@pytest.fixture
def target(tmp_path):
    folder = tmp_path / "toy app"
    folder.mkdir()
    (folder / "app.py").write_text("print('hi')\n")
    return folder


def wait_for(qapp, scan, timeout=20):
    """Run the event loop until the scan finishes or fails."""
    result = {"lines": []}
    scan.line.connect(result["lines"].append)
    scan.finished.connect(lambda report, tokens, duration: result.update(report=report, tokens=tokens,
                                                                        duration=duration))
    scan.failed.connect(lambda message: result.update(error=message))
    deadline = time.monotonic() + timeout
    while "report" not in result and "error" not in result and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    return result


# scan_runner

def test_url_or_folder():
    assert scan_runner.is_repo_url("https://github.com/capitalone/vulnhunter")
    assert scan_runner.is_repo_url("git@github.com:org/repo.git")
    assert not scan_runner.is_repo_url("/Users/me/Senior Year/code")
    assert not scan_runner.is_repo_url("-oProxyCommand=x")


def test_clone_command_stops_option_parsing(tmp_path):
    dest = scan_runner.clone_dest("https://github.com/org/repo.git", tmp_path, stamp="2026-11-30-190000")
    assert dest == tmp_path / "repo-2026-11-30-190000"
    assert scan_runner.clone_command(" https://github.com/org/repo.git ", dest) == [
        "git", "clone", "--depth", "1", "--", "https://github.com/org/repo.git", str(dest)]


def test_results_dir_and_prompt(target):
    results = scan_runner.prepare_results_dir(target, stamp="2026-11-30-190000")
    assert results.is_dir() and results.name == "toy app_VULNHUNT_RESULTS_2026-11-30-190000"
    branch, url = scan_runner.scan_metadata(target)
    assert (branch, url) == ("unknown", "toy app")
    prompt = scan_runner.build_prompt(target, results, branch, url)
    assert prompt.startswith(f"/vulnhunt {target}")
    assert f"- VULNHUNT_DIR: {results}" in prompt
    assert "Bash is NOT available" in prompt and "read-only" in prompt


def test_deepseek_env_drops_the_claude_key():
    env = scan_runner.build_env("deepseek", KEY, base_env={"ANTHROPIC_API_KEY": "claude", "PATH": "/bin"})
    assert "ANTHROPIC_API_KEY" not in env
    assert env["ANTHROPIC_AUTH_TOKEN"] == KEY
    assert env["ANTHROPIC_BASE_URL"] == scan_runner.DEEPSEEK_BASE_URL
    assert env["ANTHROPIC_DEFAULT_OPUS_MODEL"] == scan_runner.DEEPSEEK_PRO_MODEL


def test_deepseek_env_falls_back_to_shell_key_and_needs_one():
    assert scan_runner.build_env("deepseek", "", base_env={"DEEPSEEK_API_KEY": "k"})["ANTHROPIC_AUTH_TOKEN"] == "k"
    with pytest.raises(ValueError):
        scan_runner.build_env("deepseek", "", base_env={})


def test_claude_env_drops_deepseek_routing():
    env = scan_runner.build_env("claude", KEY, base_env={"ANTHROPIC_BASE_URL": "x", "ANTHROPIC_AUTH_TOKEN": "y"})
    expected = {"ANTHROPIC_API_KEY": KEY}
    if os.name == "nt":
        # Windows only: the sandbox is unavailable in this app, so the CLI must
        # not fail when it cannot start one (Batch 5 fix).
        expected["VULNHUNT_SANDBOX_FAIL_IF_UNAVAILABLE"] = "false"
    assert env == expected
    with pytest.raises(ValueError):
        scan_runner.build_env("gemini", KEY, base_env={})


def test_model_and_base_url_from_the_api_screen():
    env = scan_runner.build_env("deepseek", KEY, base_env={}, model="deepseek-x", base_url="https://gw/anthropic")
    assert (env["ANTHROPIC_DEFAULT_OPUS_MODEL"], env["ANTHROPIC_BASE_URL"]) == ("deepseek-x", "https://gw/anthropic")
    env = scan_runner.build_env("claude", KEY, base_env={}, base_url="https://proxy")
    assert env["ANTHROPIC_BASE_URL"] == "https://proxy"
    argv = scan_runner.build_command("claude-opus-5-5")
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5"
    assert scan_runner.build_command("")[3] == "opus"


def test_verify_prompt_and_verdicts(tmp_path):
    out = scan_runner.prepare_verify_dir(tmp_path, stamp="2026-11-30-210000")
    assert out == tmp_path / "verify_2026-11-30-210000" and out.is_dir()
    prompt = scan_runner.build_verify_prompt("/r", "/r/x_VULNHUNT_RESULTS_1", ["VULN-001", "VULN-003"], out)
    assert prompt.splitlines()[:6] == ["/vulnhunt-fix-verify", "", "Arguments:", "  repo:     /r",
                                       "  report:   /r/x_VULNHUNT_RESULTS_1", "  fixed:    VULN-001,VULN-003"]
    assert scan_runner.read_verdicts(out) == {}
    (out / "verify_disposition.json").write_text(json.dumps({"dispositions": [
        {"finding_id": "VULN-001", "verdict": "NOT_FIXED", "rationale": "still concatenated"}]}))
    assert scan_runner.read_verdicts(out) == {"VULN-001": ("NOT_FIXED", "still concatenated")}
    argv = scan_runner.build_command("opus", scan_runner.VERIFY_TOOLS)
    assert "Edit" in argv[argv.index("--allowedTools") + 1] and "Bash" in argv[argv.index("--disallowedTools") + 1]


def test_fix_env_removes_the_keys_the_fix_skill_rejects():
    base = {"DEEPSEEK_API_KEY": "shell", "ANTHROPIC_API_KEY": "claude", "PATH": "/bin"}
    env = scan_runner.fix_env("deepseek", KEY, results_dir="/r/x_VULNHUNT_RESULTS_1", base_env=base)
    assert "DEEPSEEK_API_KEY" not in env and "ANTHROPIC_API_KEY" not in env
    assert (env["ANTHROPIC_AUTH_TOKEN"], env["RESULTS_PATH"]) == (KEY, "/r/x_VULNHUNT_RESULTS_1")
    env = scan_runner.fix_env("claude", KEY, results_dir="/r/x", base_env=base)
    assert "ANTHROPIC_API_KEY" not in env and "ANTHROPIC_AUTH_TOKEN" not in env  # uses the claude login


def test_findings_in_session(tmp_path):
    import os
    from gui.fix_session import findings_in_session
    state = tmp_path / ".vulnhunter-fix" / "state"
    state.mkdir(parents=True)
    old = state / "VULN-009_result.json"
    old.write_text(json.dumps({"vuln_id": "VULN-009"}))
    os.utime(old, (1000, 1000))  # from an earlier session
    (state / "VULN-002_result.json").write_text(json.dumps({"vuln_id": "VULN-002"}))
    (state / "VULN-001_result.json").write_text(json.dumps({"vuln_id": "VULN-001"}))
    (state / "cluster_result.json").write_text(json.dumps({"vuln_id": "cluster-injection"}))
    (state / "bad_result.json").write_text("not json")
    assert findings_in_session(tmp_path, since=2000) == ["VULN-001", "VULN-002"]
    assert findings_in_session(tmp_path / "missing", since=0) == []


def test_vuln_ids_from_answers():
    from gui.fix_session import vuln_ids
    answers = {"Which findings?": ["#1 — VULN-001 — SQLi", "VULN-PLATFORM-AUTHN — no auth", "VULN-001 again"],
               "Proceed?": "Approve"}
    assert vuln_ids(answers) == ["VULN-001", "VULN-PLATFORM-AUTHN"]


def test_scope_question_says_one_pull_request(qapp):
    from gui.fix_session import SCOPE_HINT, QuestionCard
    scope = QuestionCard([{"question": "Which findings?", "multiSelect": True, "options": [
        {"label": "#1 — VULN-001 — SQLi", "description": "High+"}, {"label": "#2 — VULN-002", "description": ""}]}])
    checkpoint = QuestionCard([{"question": "Proceed?", "multiSelect": False, "options": [
        {"label": "Approve", "description": ""}, {"label": "Pause", "description": ""}]}])
    assert SCOPE_HINT in [label.text() for label in scope.findChildren(QLabel)]
    assert SCOPE_HINT not in [label.text() for label in checkpoint.findChildren(QLabel)]


def test_checkout_pull_request(fake_gh, target):
    from gui.fix_session import checkout_pull_request, current_branch, pr_info
    worktree = make_git_repo(target)
    assert pr_info(target, "7") == {"number": 7, "url": PR, "branch": BRANCH, "state": "OPEN"}
    (target / "app.py").write_text("edited\n")
    assert "uncommitted changes" in checkout_pull_request(target, 7, BRANCH)
    subprocess.run(["git", "checkout", "--", "app.py"], cwd=target, check=True)
    assert checkout_pull_request(target, 7, BRANCH) == ""
    assert current_branch(target) == BRANCH and not worktree.exists()


def test_answer_values():
    from gui.fix_session import answer_value
    assert answer_value(["Approve"], "", multi=False) == "Approve"
    assert answer_value([], "only VULN-001 please", multi=False) == "only VULN-001 please"
    assert answer_value(["A", "B"], "", multi=True) == ["A", "B"]
    assert answer_value(["A"], "also C", multi=True) == ["A", "also C"]


def test_command_is_read_only_and_never_holds_the_key():
    argv = scan_runner.build_command()
    assert argv[:2] == ["claude", "-p"]
    assert argv.count("-p") == 1  # the prompt goes on stdin, never in argv
    tools = argv[argv.index("--allowedTools") + 1].split(",")
    assert "Bash" not in tools
    assert "Bash" in argv[argv.index("--disallowedTools") + 1].split(",")
    assert not any(KEY in a for a in argv)


# results_parser

def test_parse_sample_report(tmp_path):
    results = tmp_path / "toy" / "toy_VULNHUNT_RESULTS_2026-11-30-190000"
    results.mkdir(parents=True)
    (results / "README.md").write_text((FIXTURES / "sample_report_README.md").read_text())
    report = parse_report(results)
    assert report.complete
    assert (report.repository, report.branch, report.model) == (
        "https://github.com/sample-org/toy-app", "main [abc1234]", "deepseek-v4-pro")
    assert [(f.id, f.severity, f.status, f.cwe, f.location) for f in report.findings] == [
        ("VULN-001", "High", "Open", "CWE-89", "app/routes.py:42"),
        ("VULN-002", "Medium", "Fix proposed", "CWE-22", "app/files.py:88"),
        ("VULN-003", "Low", "Verified", "CWE-117", ""),
    ]
    assert report.findings[0].title == "SQL injection in /search"
    assert report.findings[0].details == {
        "root_cause": "f-string SQL interpolation", "data_flow": 'q (routes.py:40) → db.execute(f"...{q}") (routes.py:42)',
        "entry_point": "GET /search", "fix": 'Parameterized query: execute("... = ?", (q,))',
        "code_root": str(results.parent)}
    assert report.findings[2].details == {"code_root": str(results.parent)}
    record = to_record(report, "DeepSeek", ["a line"], "1.75M", "19 min")
    assert (record.repo, record.model, record.mode, record.tokens) == ("sample-org/toy-app", "DeepSeek", "Live", "1.75M")
    assert record.results_dir == str(results)


def test_live_finding_text_and_code(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text("".join(f"line {n}\n" for n in range(1, 11)))
    finding = Finding("VULN-001", "High", "SQLi", "app/routes.py:5", "Open", "CWE-89",
                      details={"root_cause": "f-string SQL", "data_flow": "q -> execute",
                               "entry_point": "GET /search", "code_root": str(tmp_path)})
    assert finding_issue(finding) == ("f-string SQL\n\nData flow: q -> execute", "Reachable from GET /search.")
    assert code_snippet(finding) == [(n, f"line {n}") for n in range(2, 9)]
    outside = Finding("VULN-002", "High", "x", "../secret.txt:1", "Open", details={"code_root": str(tmp_path)})
    assert code_snippet(outside) == []
    gone = Finding("VULN-003", "High", "x", "app/missing.py:3", "Open", details={"code_root": str(tmp_path)})
    assert code_snippet(gone) == []


def test_unfinished_run_has_a_note(tmp_path):
    results = tmp_path / "x_VULNHUNT_RESULTS_2026-11-30-190000"
    (results / "results").mkdir(parents=True)
    (results / "phase1_output.md").write_text("recon")
    (results / "results" / "sg-1_inj_results.md").write_text("r")
    report = parse_report(results)
    assert not report.complete and report.findings == []
    assert report.note == "Scan did not finish: README.md is missing (phase1_output.md, 1 result file)."


# live_scan helpers

def test_events_become_log_lines_and_phases(tmp_path):
    lines, paths = describe_event({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "Looking around."},
        {"type": "tool_use", "name": "Read", "input": {"file_path": str(tmp_path / "src" / "app.py")}}]}}, tmp_path)
    assert lines == ["Looking around.", f"Read src{os.sep}app.py"]
    lines, _ = describe_event({"type": "user", "message": {"content": [
        {"type": "tool_result", "is_error": True, "content": "Permission denied\nmore"}]}}, tmp_path)
    assert lines == ["  ! Permission denied"]
    assert describe_event({"type": "result", "subtype": "success", "is_error": False}, tmp_path) == ([], [])
    assert describe_event({"type": "result", "subtype": "error_max_turns", "is_error": True}, tmp_path)[0] == [
        "A turn ended with an error: error_max_turns"]
    assert phase_of_path("skills/vulnhunt/phases/phase2_hunt.md") == 1
    assert phase_of_path("r/poc/VULN-001.md", 1) == 2
    assert phase_of_path("r/README.md") == 3
    assert phase_of_path("src/app.py", 2) == 2  # never moves backwards
    assert (short_number(1750000), short_number(48200), short_number(900)) == ("1.75M", "48.2K", "900")


def test_prior_results(target):
    assert prior_results(target) == []
    (target / "toy app_VULNHUNT_RESULTS_2026-01-01-000000").mkdir()
    assert len(prior_results(target)) == 1


# LiveScan with the fake claude

def test_live_scan_end_to_end(qapp, fake_claude, target):
    scan = LiveScan()
    phases = []
    scan.phase.connect(phases.append)
    scan.start(str(target), "deepseek", KEY)
    result = wait_for(qapp, scan)
    assert "error" not in result, result.get("error")
    checks = next(line for line in result["lines"] if line.startswith("checks "))
    assert all(json.loads(checks[len("checks "):]).values()), checks
    assert not any(KEY in line for line in result["lines"])
    assert [f.id for f in result["report"].findings] == ["VULN-001", "VULN-002", "VULN-003"]
    assert result["tokens"] == "2M"  # 1.75M + 0.25M across two turns
    assert result["duration"].endswith((" s", " min"))
    assert result["lines"].count("Started: model fake-model") == 1
    assert result["lines"].count("Scan finished.") == 1
    assert not any("connectors are disabled" in line for line in result["lines"])
    assert phases == [1, 3]


def test_live_verify_end_to_end(qapp, fake_claude, target):
    results = scan_runner.prepare_results_dir(target)
    scan = LiveScan()
    result = {}
    scan.verified.connect(lambda verdicts: result.update(verdicts=verdicts))
    scan.failed.connect(lambda message: result.update(error=message))
    scan.start_verify(str(target), str(results), ["VULN-001"], "deepseek", KEY)
    deadline = time.monotonic() + 20
    while not result and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    assert result == {"verdicts": {"VULN-001": ("FIXED", "fake rationale")}}


def test_live_scan_bad_folder(qapp):
    scan = LiveScan()
    errors = []
    scan.failed.connect(errors.append)
    scan.start("/no/such/folder", "deepseek", KEY)
    assert errors and "Not a folder" in errors[0]


def test_live_scan_without_claude(qapp, target, tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.setattr(live_scan, "EXTRA_BIN_DIRS", [])
    scan = LiveScan()
    errors = []
    scan.failed.connect(errors.append)
    scan.start(str(target), "deepseek", KEY)
    assert errors and "claude CLI was not found" in errors[0]


def test_live_scan_failure_exit(qapp, fake_claude, target, monkeypatch):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "fail")
    scan = LiveScan()
    scan.start(str(target), "deepseek", KEY)
    result = wait_for(qapp, scan)
    assert "exited with code 3" in result.get("error", "")


def test_live_scan_stop(qapp, fake_claude, target, monkeypatch):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "sleep")
    scan = LiveScan()
    lines = []
    scan.line.connect(lines.append)
    scan.start(str(target), "deepseek", KEY)
    deadline = time.monotonic() + 10
    while "Started: model fake-model" not in lines and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    scan.stop()
    result = wait_for(qapp, scan)
    assert result.get("error") == "Scan stopped."


# Scan page and main window

def test_scan_page_runs_a_live_scan(qapp, fake_claude, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    # History lives in history.json, not in the settings file, so this test
    # uses a throwaway history file: the real one is shared with other runs.
    history_path = str(tmp_path / "history.json")
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                            history_path=history_path)
    window.new_scan()
    page = window.scan_page
    records = []
    page.finished.connect(records.append)
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    deadline = time.monotonic() + 20
    while not records and page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    assert records, page.output.toPlainText()
    record = records[0]
    assert (record.repo, record.model, record.mode) == ("sample-org/toy-app", "DeepSeek", "Live")
    assert page.table.rowCount() == 3
    assert "sample results" not in page.banner.label.text()
    assert page.progress is None and page.scan_btn.isEnabled()
    assert not page.repo_chart_card.isHidden()  # the chart is worked out from the real scan history
    # Saved for the next session, with its findings' report details.
    again = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=history_path)
    saved = again.history[0]
    assert (saved.repo, saved.mode, saved.results_dir) == (record.repo, "Live", record.results_dir)
    assert saved.findings[0].details["entry_point"] == "GET /search"
    again.delete_scan(0)
    third = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=history_path)
    assert not any(r.results_dir for r in third.history)


@pytest.mark.parametrize("verdict, status", [("FIXED", "Verified"), ("NOT_FIXED", "Open"), ("INCONCLUSIVE", "Open")])
def test_verify_button_on_a_live_finding(qapp, fake_claude, target, tmp_path, monkeypatch, verdict, status):
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    monkeypatch.setenv("FAKE_VERDICT", verdict)
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.new_scan()
    page = window.scan_page
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    deadline = time.monotonic() + 20
    while page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    finding = next(f for f in page._rows if f.id == "VULN-001")
    page._expand(page._rows.index(finding))
    assert page.panel.verify_btn.isEnabled()
    assert page.panel.accept_btn.isEnabled()  # live: opens a /vulnhunter-fix session (tested below)
    page.panel.verify_btn.click()
    deadline = time.monotonic() + 20
    while page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    assert finding.status == status
    assert f"Verify: {verdict}. fake rationale" == page.panel.action_note.text()
    again = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    assert next(f for f in again.history[0].findings if f.id == "VULN-001").status == status


def test_accept_fix_on_a_live_finding(qapp, fake_claude, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.new_scan()
    page = window.scan_page
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    deadline = time.monotonic() + 20
    while page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    finding = next(f for f in page._rows if f.id == "VULN-001")
    page._expand(page._rows.index(finding))
    opened = []

    class FakeSession:
        def __init__(self, parent, repo, results, finding_id, provider, connection):
            opened.append((str(repo), str(results), finding_id, provider))
            self.line, self.selected, self.ended = FakeSignal(), FakeSignal(), FakeSignal()

        def is_running(self):
            return True

        def start(self):
            return ""

        def show(self):
            pass

    class FakeSignal:
        def connect(self, slot):
            pass

    monkeypatch.setattr(gui, "FixSession", FakeSession)
    monkeypatch.setattr(gui, "fix_prerequisites", lambda: "")
    monkeypatch.setattr(gui.QMessageBox, "question", lambda *a, **k: gui.QMessageBox.Yes)

    page.panel.accept_btn.click()  # not a git repo with a GitHub origin
    assert "needs the repo on GitHub" in page.panel.action_note.text() and not opened

    monkeypatch.setattr(gui, "scan_metadata", lambda repo: ("main [abc1234]", "https://github.com/me/toy-app"))
    # Fix always runs on Claude Opus, whatever model scanned the repo: the
    # /vulnhunter-fix skill's Step 0 gate stops any non-Opus model. Claude
    # was verified earlier this session, so it stays available even while
    # DeepSeek is the connected scan provider. (Set the key through the form:
    # get_settings refreshes the current provider from the form.)
    window.connector_page.api_key.setText(KEY)
    window.connector_page.verified_providers.add("claude")
    page.panel.accept_btn.click()
    assert opened == [(str(target), page._results_dir, "VULN-001", "claude")]
    assert "Fix session running" in page.panel.action_note.text()
    assert finding.status == "Open"  # nothing is claimed until Verify says so


def test_accept_fix_needs_claude_connected(qapp, fake_claude, target, tmp_path, monkeypatch):
    """Accept fix on a DeepSeek scan with no Claude key verified: no session
    opens, and the user is told to connect Claude first, before the Yes dialog."""
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.new_scan()
    page = window.scan_page
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    deadline = time.monotonic() + 20
    while page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    finding = next(f for f in page._rows if f.id == "VULN-001")
    page._expand(page._rows.index(finding))
    opened = []

    class FakeSession:
        def __init__(self, parent, repo, results, finding_id, provider, connection):
            opened.append(provider)
            self.line, self.selected, self.ended = FakeSignal(), FakeSignal(), FakeSignal()

        def is_running(self):
            return True

        def start(self):
            return ""

        def show(self):
            pass

    class FakeSignal:
        def connect(self, slot):
            pass

    monkeypatch.setattr(gui, "FixSession", FakeSession)
    monkeypatch.setattr(gui, "fix_prerequisites", lambda: "")
    monkeypatch.setattr(gui, "scan_metadata", lambda repo: ("main [abc1234]", "https://github.com/me/toy-app"))
    monkeypatch.setattr(gui.QMessageBox, "question", lambda *a, **k: gui.QMessageBox.Yes)
    monkeypatch.setattr(gui.QMessageBox, "warning", lambda *a, **k: None)

    assert window.connector_page.get_verified_settings("claude") == {}
    page.panel.accept_btn.click()
    assert not opened  # no Fix session, and no Yes dialog was shown
    assert "Connect Claude" in page.panel.action_note.text()


def pump(qapp, done, timeout=15):
    deadline = time.monotonic() + timeout
    while not done() and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    return done()


def test_fix_session_window(qapp, target, monkeypatch):
    from gui.fix_session import FixSession, PermissionCard, QuestionCard
    monkeypatch.setenv("DEEPSEEK_API_KEY", "shell-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-claude-key")
    monkeypatch.setenv("FAKE_EXPECT_KEY", KEY)
    results = scan_runner.prepare_results_dir(target)
    session = FixSession(None, target, results, "VULN-001", "deepseek", {"api_key": KEY},
                         worker=FIXTURES / "fake_fix_worker.py")
    lines, ended, picked = [], [], []
    session.line.connect(lines.append)
    session.selected.connect(picked.append)
    session.ended.connect(lambda pr, ids: ended.append((pr, ids)))
    assert session.start() == ""

    assert pump(qapp, lambda: isinstance(session._card, QuestionCard)), lines
    session._card._rows[0][2][0][1].setChecked(True)  # "Approve"
    first = session._card
    session._card.submit_btn.click()
    assert pump(qapp, lambda: isinstance(session._card, QuestionCard) and session._card is not first), lines
    for _label, box in session._card._rows[0][2]:  # Scope: both findings
        box.setChecked(True)
    session._card.submit_btn.click()
    assert pump(qapp, lambda: isinstance(session._card, PermissionCard)), lines
    session._card.allow_btn.click()
    assert pump(qapp, lambda: session.reply.isEnabled()), lines
    session.reply.setText("continue anyway")
    session.send_btn.click()
    assert pump(qapp, lambda: session.pr_url and session.reply.isEnabled()), lines
    session.end_btn.click()
    assert pump(qapp, lambda: ended), lines

    assert "env ok: True" in lines
    assert any(line.startswith("prompt: /vulnhunter-fix ") and "Start with VULN-001." in line for line in lines)
    assert 'got answer: {"Proceed to Phase 2?": "Approve"}' in lines
    assert "got permission: True" in lines and "got reply: continue anyway" in lines
    assert picked == [["VULN-001", "VULN-002"]]
    assert ended == [("https://github.com/me/toy-app/pull/7", ["VULN-001"])] and session.pr_btn.isVisibleTo(session)
    assert session.stop_btn.text() == "Close" and not any(KEY in line for line in lines)


def test_fix_session_log_wraps_and_window_stays_bounded(qapp, tmp_path):
    """Long log lines wrap inside the Fix window instead of stretching it."""
    from PyQt5.QtWidgets import QPlainTextEdit

    from gui.fix_session import FixSession
    session = FixSession(None, str(tmp_path), str(tmp_path), "VULN-001", "deepseek", {"api_key": KEY})
    session.show()
    qapp.processEvents()
    assert session.log.lineWrapMode() == QPlainTextEdit.WidgetWidth
    assert session.maximumWidth() == 1200
    session._log("C:\\Users\\tanze\\AppData\\Roaming\\npm\\claude.CMD " + "x" * 400
                 + " end of a very long single log line")
    qapp.processEvents()
    assert session.width() <= 1200
    assert session.log.horizontalScrollBar().maximum() == 0
    session.close()


def test_fix_session_never_passes_a_cmd_shim_to_the_sdk(tmp_path, monkeypatch):
    """Windows npm install: only claude.CMD is on PATH, and the Agent SDK refuses .cmd/.bat
    (BatBadBut). The Fix session must pass "" (so the SDK discovers its bundled native exe)
    or a real .exe, never the .cmd shim."""
    import gui.fix_session as fix_session
    from gui.fix_session import resolve_sdk_cli

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "claude.cmd").write_text("@echo off\n")
    monkeypatch.setattr(fix_session, "_bundled_cli", lambda: None)
    assert resolve_sdk_cli(path=str(bin_dir)) == ""

    # A bundled native exe is preferred when one exists.
    monkeypatch.setattr(fix_session, "_bundled_cli", lambda: str(bin_dir / "claude.exe"))
    assert resolve_sdk_cli(path=str(bin_dir)).endswith("claude.exe")

    # A plain claude binary (Linux/macOS) is still passed through.
    # Windows only: shutil.which only finds PATHEXT extensions, so an
    # extensionless file is never a runnable CLI there; the native Windows
    # CLI is claude.exe, covered above. The .cmd rejection above stays
    # unconditional.
    monkeypatch.setattr(fix_session, "_bundled_cli", lambda: None)
    if os.name != "nt":
        script = bin_dir / "claude"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        assert resolve_sdk_cli(path=str(bin_dir)) == str(script)


def statuses(by_id, *ids):
    return [by_id[i].status for i in ids]


def test_fix_lifecycle(qapp, fake_claude, fake_gh, target, tmp_path, monkeypatch):
    """Open -> Fixing (picked on the scope card) -> PR open -> checked out -> Verified, and saved."""
    import gui.main_gui as gui
    from gui.fix_session import current_branch
    make_git_repo(target)
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    by_id = {f.id: f for f in page._findings}
    untouched = by_id["VULN-003"].status  # not picked: must never change
    page._expand(page._rows.index(by_id["VULN-001"]))
    ctx = page._fix_context(by_id["VULN-001"])

    page._on_fix_selected(ctx, ["VULN-001", "VULN-002"])
    assert statuses(by_id, "VULN-001", "VULN-002", "VULN-003") == ["Fixing", "Fixing", untouched]
    assert "together with VULN-002 (one pull request)" in page.panel.action_note.text()
    assert not page.panel.accept_btn.isEnabled() and not page.panel.verify_btn.isEnabled()

    write_fix_results(target, ["VULN-001", "VULN-002"])
    page._on_fix_ended(ctx, PR, ["VULN-001", "VULN-002"])
    assert statuses(by_id, "VULN-001", "VULN-002", "VULN-003") == ["PR open", "PR open", untouched]
    assert by_id["VULN-002"].details["pr_branch"] == BRANCH
    assert "In pull request #7 together with VULN-002" in page.panel.action_note.text()
    row = page.pr_banner.rows[PR]
    assert "Pull request #7 fixes VULN-001, VULN-002. Still to verify: VULN-001, VULN-002" in row["label"].text()
    assert "not checked out" in row["label"].text()

    monkeypatch.setattr(gui.QMessageBox, "question", lambda *a, **k: gui.QMessageBox.Yes)
    row["checkout_btn"].click()
    assert current_branch(target) == BRANCH
    row = page.pr_banner.rows[PR]
    assert "checked out here" in row["label"].text() and not row["checkout_btn"].isVisibleTo(page.pr_banner)

    by_id["VULN-001"].status = "Verified"  # verified earlier: still named, no longer to verify
    page._refresh_pr_banner()
    row = page.pr_banner.rows[PR]
    assert "fixes VULN-001, VULN-002. Still to verify: VULN-002 " in row["label"].text()
    by_id["VULN-001"].status = "PR open"
    page._refresh_pr_banner()
    row = page.pr_banner.rows[PR]
    row["verify_btn"].click()  # one verify run for the PR's findings
    assert pump(qapp, lambda: page._live is None)
    assert statuses(by_id, "VULN-001", "VULN-002", "VULN-003") == ["Verified", "Verified", untouched]
    assert page.panel.action_note.text() == "Verify: FIXED. fake rationale"
    assert page.pr_banner.isHidden()

    again = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    saved = {f.id: f for f in again.history[0].findings}
    assert saved["VULN-002"].status == "Verified" and saved["VULN-002"].details["pr_number"] == 7


def test_fix_session_without_a_pull_request_restores_status(qapp, fake_claude, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    by_id = {f.id: f for f in page._findings}
    before = statuses(by_id, "VULN-001", "VULN-002")
    ctx = page._fix_context(by_id["VULN-001"])
    page._on_fix_selected(ctx, ["VULN-002"])
    assert by_id["VULN-002"].status == "Fixing"
    again = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    assert {f.id: f for f in again.history[0].findings}["VULN-002"].status == "Open"  # stale Fixing is not kept
    page._on_fix_ended(ctx, "", [])
    assert statuses(by_id, "VULN-001", "VULN-002") == before
    assert by_id["VULN-002"].details["note"] == "The fix session ended without a pull request for this finding."
    assert by_id["VULN-001"].details["note"] == "Fix session ended without a pull request."
    assert page.pr_banner.isHidden()


def test_link_pull_request(qapp, fake_claude, fake_gh, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    by_id = {f.id: f for f in page._findings}
    assert page.link_pr_btn.isVisibleTo(page)
    write_fix_results(target, ["VULN-001", "VULN-002"])
    write_fix_results(target, ["VULN-003"], branch="vulnfix/other")
    monkeypatch.setattr(gui.QInputDialog, "getText", lambda *a, **k: ("7", True))
    page._link_pr()
    assert statuses(by_id, "VULN-001", "VULN-002") == ["PR open", "PR open"]
    assert by_id["VULN-003"].status != "PR open"
    assert "Pull request #7 fixes VULN-001, VULN-002. Still to verify" in page.pr_banner.rows[PR]["label"].text()


def test_sample_tag_hides_while_a_live_scan_is_shown(qapp, fake_claude, target, tmp_path, monkeypatch):
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    assert window.sample_tag.isHidden()
    window.show_home()
    assert not window.sample_tag.isHidden()
    window.new_scan()  # a blank scan page is not a live scan
    assert not window.sample_tag.isHidden()
    window.open_record(0)  # the saved live scan
    assert window.sample_tag.isHidden()


def test_fix_session_log_stays_in_its_window(qapp, fake_claude, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    finding = next(f for f in page._rows if f.id == "VULN-001")
    page._expand(page._rows.index(finding))
    connected = []

    class FakeSignal:
        def __init__(self, name):
            self.name = name

        def connect(self, slot):
            connected.append(self.name)

    class FakeSession:
        def __init__(self, *args):
            self.line, self.selected, self.ended = FakeSignal("line"), FakeSignal("selected"), FakeSignal("ended")

        def start(self):
            return ""

        def show(self):
            pass

    # Fix needs a verified Claude key: without one the app shows a message box, which cannot open offscreen.
    page.fix_connection_source = lambda: {"api_key": "test-key"}
    monkeypatch.setattr(gui, "FixSession", FakeSession)
    monkeypatch.setattr(gui, "fix_prerequisites", lambda: "")
    monkeypatch.setattr(gui, "scan_metadata", lambda repo: ("main [abc1234]", "https://github.com/me/toy-app"))
    monkeypatch.setattr(gui.QMessageBox, "question", lambda *a, **k: gui.QMessageBox.Yes)
    log_before = page.output.toPlainText()
    page.panel.accept_btn.click()
    assert connected == ["selected", "ended"]  # the fix log is not copied to the Scan log
    assert page.output.toPlainText() == log_before


@pytest.mark.parametrize("state, expected", [("MERGED", ["Merged", "Merged"]), ("CLOSED", ["Open", "Verified"]),
                                             ("OPEN", ["PR open", "Verified"])])
def test_pr_state_is_checked_when_a_scan_is_opened(qapp, fake_claude, fake_gh, target, tmp_path, monkeypatch,
                                                   state, expected):
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    by_id = {f.id: f for f in page._findings}
    page._mark_pr([by_id["VULN-001"], by_id["VULN-002"]], PR, 7, BRANCH)
    page._update_finding(by_id["VULN-002"], "Verified", "Verify: FIXED.")  # verified, not merged yet
    monkeypatch.setenv("FAKE_PR_STATE", state)
    window.open_record(0)
    assert page._pr_checker is not None
    saved = {f.id: f for f in page._findings}
    assert pump(qapp, lambda: saved["VULN-001"].details.get("pr_state") == state)
    assert [saved["VULN-001"].status, saved["VULN-002"].status] == expected
    if state == "MERGED":
        assert saved["VULN-001"].details["note"] == f"Pull request #7 was merged: {PR}."
    page._pr_checker.wait(5000)


def test_clean_fix_files(qapp, fake_claude, target, tmp_path, monkeypatch):
    import gui.main_gui as gui
    from gui.fix_session import clean_fix_files
    worktree = make_git_repo(target)
    write_fix_results(target, ["VULN-001"])
    window, page = run_live_scan(qapp, tmp_path, target, monkeypatch)
    assert page.clean_fix_btn.isVisibleTo(page)
    by_id = {f.id: f for f in page._findings}
    page._mark_pr([by_id["VULN-001"]], PR, 7, BRANCH)
    assert not page.clean_fix_btn.isVisibleTo(page)  # a PR is still open: its files are needed
    page._update_finding(by_id["VULN-001"], "Verified", "Verify: FIXED.")
    assert page.clean_fix_btn.isVisibleTo(page)
    monkeypatch.setattr(gui.QMessageBox, "question", lambda *a, **k: gui.QMessageBox.Yes)
    page.clean_fix_btn.click()
    assert not (target / ".vulnhunter-fix").exists() and not worktree.exists()
    listed = subprocess.run(["git", "worktree", "list"], cwd=target, capture_output=True, text=True).stdout
    assert len(listed.strip().splitlines()) == 1  # only the main checkout is left
    assert not page.clean_fix_btn.isVisibleTo(page)
    assert clean_fix_files(target) == ""  # nothing left to clean is fine


def test_connected_settings_are_used_for_that_provider_only(qapp, tmp_path):
    import gui.main_gui as gui
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.connector_page.settings["deepseek"]["api_key"] = KEY
    window.connector_page.connected.emit("deepseek", "DeepSeek")
    page = window.scan_page
    assert page.model_box.currentText() == "DeepSeek"
    conn = page._connection_for("deepseek")
    assert (conn["api_key"], conn["model_id"], conn["base_url"]) == (
        KEY, "deepseek-v4-pro", "https://api.deepseek.com/anthropic")
    assert page._connection_for("claude") == {}
    window.connector_page.disconnected.emit()
    assert page._connection_for("deepseek") == {}


def test_live_scan_shows_inline_status_and_timer(qapp, fake_claude, target, tmp_path, monkeypatch):
    """The Scan page shows the live-scan stage and elapsed time inline while a
    scan runs, and the total time stays readable when it finishes."""
    import gui.main_gui as gui
    monkeypatch.setenv("DEEPSEEK_API_KEY", KEY)
    window = gui.MainWindow(settings=QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat),
                           history_path=str(tmp_path / "history.json"))
    window.new_scan()
    page = window.scan_page
    records = []
    page.finished.connect(records.append)
    assert not page._live_status.isVisibleTo(page)
    page.repo.setText(str(target))
    page.model_box.setCurrentText("DeepSeek")
    page.demo.setChecked(False)
    page.start_scan()
    assert page._live_status.isVisibleTo(page)
    assert page._live_stage_label.text() == "Cloning..."
    assert page._live_timer.isActive()
    deadline = time.monotonic() + 20
    while not records and page._live is not None and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    assert records, page.output.toPlainText()
    assert page._live_stage_label.text() == "Done"
    assert not page._live_timer.isActive()
    assert page._live_status.isVisibleTo(page)  # total time stays readable
