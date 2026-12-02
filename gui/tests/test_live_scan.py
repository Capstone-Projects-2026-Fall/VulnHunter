"""Tests for the live scan: everything between "Scan" and the finished record, using a fake `claude`.

The fake (fake_claude.py) never contacts any service. These tests check the wiring: what is checked before a scan,
exactly what is run and with which environment, how the output is read, and what happens when things go wrong.
They do not prove the real Claude Code CLI behaves the same way; that needs a real run.
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from gui.data import live_scan as ls

FAKE = Path(__file__).with_name("fake_claude.py")
KEY = "sk-ant-test-0123456789abcdef"


@pytest.fixture
def skills(tmp_path):
    folder = tmp_path / "skills" / "vulnhunt"
    (folder / "phases").mkdir(parents=True)
    (folder / "SKILL.md").write_text("# skill", encoding="utf-8")
    return folder


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "my-app"
    folder.mkdir()
    (folder / "run.py").write_text("print('hi')\n", encoding="utf-8")
    return folder


@pytest.fixture
def fake():
    return [sys.executable, str(FAKE)]


def run(repo, skills, fake, monkeypatch, tmp_path, mode="ok", provider="claude", spec=None, session=None, key=KEY,
        lines=None, base_url="", timeout=60):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", mode)
    monkeypatch.setenv("FAKE_CLAUDE_RECORD", str(tmp_path / "record.json"))
    session = session or ls.Session()
    lines = [] if lines is None else lines
    record = ls.run_live_scan(
        spec or str(repo), "Claude Opus" if provider == "claude" else "DeepSeek",
        {"provider": provider, "api_key": key, "base_url": base_url}, session,
        lambda line, state: lines.append(line) if line is not None else None, claude=fake, skills_dir=skills, timeout=timeout,
        clone_root=tmp_path / "clones")
    return record


def seen(tmp_path):
    return json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- before the scan

def test_a_scan_needs_a_key_the_cli_and_the_skill(skills, fake, monkeypatch):
    ls.check_ready("claude", KEY, fake, skills)  # all there: no error
    with pytest.raises(ls.LiveScanError, match="no Claude \\(Anthropic\\) API key.*status pill"):
        ls.check_ready("claude", "  ", fake, skills)
    monkeypatch.setattr(ls, "find_claude", lambda env=None: None)
    with pytest.raises(ls.LiveScanError, match="Claude Code is not installed"):
        ls.check_ready("claude", KEY, None, skills)
    with pytest.raises(ls.LiveScanError, match="/vulnhunt skill is not installed"):
        ls.check_ready("claude", KEY, fake, skills.parent / "missing")
    with pytest.raises(ls.LiveScanError, match="Pick Claude Opus or DeepSeek"):
        ls.check_ready("gemini", KEY, fake, skills)


def test_the_cli_is_found_from_an_environment_variable_or_the_path(monkeypatch):
    assert ls.find_claude({"VULNHUNTER_CLAUDE_BIN": "C:/tools/claude.exe"}) == "C:/tools/claude.exe"
    monkeypatch.setattr(ls.shutil, "which", lambda name: "/usr/bin/claude" if name == "claude" else None)
    assert ls.find_claude({}) == "/usr/bin/claude"
    monkeypatch.setattr(ls.shutil, "which", lambda name: None)
    assert ls.find_claude({}) is None


def test_targets_are_a_folder_or_a_github_repo_and_nothing_else(repo):
    assert ls.resolve_target(str(repo)).kind == "local" and ls.resolve_target(str(repo)).label == "my-app"
    github = ls.resolve_target("https://github.com/example-org/demo.git")
    assert (github.kind, github.label, github.url) == ("github", "example-org/demo",
                                                         "https://github.com/example-org/demo.git")
    assert ls.resolve_target("example-org/demo").url == "https://github.com/example-org/demo.git"
    assert ls.resolve_target("github.com/example-org/demo/").label == "example-org/demo"
    for bad in ("", "   ", "not a repo", "ftp://github.com/a/b", "https://evil.example/a/b", "--upload-pack=x/y",
                "-x/y", "../../etc", "file:///etc/passwd", "ext::sh -c id", "https://github.com/a"):
        with pytest.raises(ls.LiveScanError):
            ls.resolve_target(bad)


def test_the_prompt_names_the_results_folder_and_forbids_bash(repo):
    results = ls.create_results_dir(repo)
    assert results.parent == repo and results.name.startswith("my-app_VULNHUNT_RESULTS_") and results.is_dir()
    prompt = ls.build_prompt(repo, results, "main [abc1234]", "https://github.com/a/b")
    assert prompt.startswith(f"/vulnhunt {repo}") and f"VULNHUNT_DIR: {results}" in prompt
    assert "Bash is NOT available" in prompt and "read-only scan" in prompt and "non-interactive headless" in prompt


def test_the_command_is_the_read_only_recipe_of_the_upstream_harness(repo, skills):
    results = ls.create_results_dir(repo)
    args, stdin = ls.build_command(["claude"], "the prompt", repo, results, "opus", skills)
    assert stdin is None and args[:3] == ["claude", "-p", "the prompt"]
    assert args[args.index("--tools") + 1] == "Read,Write,Edit,Grep,Glob,Agent"  # no Bash
    assert "Bash" not in " ".join(args[args.index("--tools"):args.index("--tools") + 2])
    assert args[args.index("--permission-mode") + 1] == "default"
    assert args[args.index("--output-format") + 1] == "stream-json" and "--verbose" in args
    assert args[args.index("--setting-sources") + 1] == "user" and "--strict-mcp-config" in args
    assert args[args.index("--model") + 1] == "opus"
    allowed = args[args.index("--allowedTools") + 1]
    assert allowed.startswith("Edit(//") and allowed.endswith("/**)") and "\\" not in allowed
    assert [args[i + 1] for i, a in enumerate(args) if a == "--add-dir"] == [str(repo), str(skills),
                                                                            str(skills / "phases")]


def test_a_cmd_launcher_gets_the_prompt_on_stdin(repo, skills):
    results = ls.create_results_dir(repo)
    args, stdin = ls.build_command(["C:/Users/x/AppData/Roaming/npm/claude.cmd"], "multi\nline", repo, results,
                                   "opus", skills)
    assert stdin == "multi\nline" and "multi\nline" not in args and args[1] == "-p" and args[2].startswith("--")


@pytest.mark.parametrize("path, expected", [
    ("C:\\Users\\Ana\\proj\\res", "Edit(//c/Users/Ana/proj/res/**)"),
    ("/home/ana/proj/res", "Edit(//home/ana/proj/res/**)"),
])
def test_the_write_rule_uses_the_form_claude_code_documents(monkeypatch, path, expected):
    monkeypatch.setattr(ls.os.path, "realpath", lambda p: p)
    assert ls.edit_rule(path) == expected


def test_only_the_chosen_providers_key_reaches_the_scan(monkeypatch):
    base = {"PATH": "/bin", "ANTHROPIC_API_KEY": "old-claude", "ANTHROPIC_AUTH_TOKEN": "old-token",
            "ANTHROPIC_BASE_URL": "https://old.example", "HOME": "/home/x"}
    claude = ls.child_env("claude", KEY, "", base)
    assert claude["ANTHROPIC_API_KEY"] == KEY and "ANTHROPIC_AUTH_TOKEN" not in claude
    assert "ANTHROPIC_BASE_URL" not in claude and claude["PATH"] == "/bin" and claude["HOME"] == "/home/x"
    deep = ls.child_env("deepseek", "ds-key-123456", "", base)
    assert "ANTHROPIC_API_KEY" not in deep  # a Claude key is never sent to DeepSeek
    assert deep["ANTHROPIC_AUTH_TOKEN"] == "ds-key-123456" and deep["ANTHROPIC_BASE_URL"] == ls.DEEPSEEK_URL
    assert deep["ANTHROPIC_DEFAULT_OPUS_MODEL"] == "deepseek-v4-pro" and deep["CLAUDE_CODE_SUBAGENT_MODEL"] == "inherit"
    assert ls.child_env("deepseek", "k" * 8, "https://gateway.example", base)["ANTHROPIC_BASE_URL"] == \
        "https://gateway.example"
    with pytest.raises(ls.LiveScanError):
        ls.child_env("gemini", KEY)


def test_keys_are_hidden_from_text():
    assert ls.hidden(f"token {KEY} used", [KEY]) == "token [key hidden] used"
    assert ls.hidden("short", ["ab"]) == "short"  # too short to be a key; do not mangle ordinary text
    assert ls.hidden("nothing", [""]) == "nothing" and ls.hidden("x", []) == "x"


# ---------------------------------------------------------------- reading the output

def test_the_stream_is_turned_into_log_lines_phases_and_token_counts():
    state = ls.StreamState()
    assert state.feed(json.dumps({"type": "system", "subtype": "init", "model": "opus-x"})) == [
        "Claude Code started with opus-x."]
    usage = {"input_tokens": 5, "output_tokens": 20, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 900}
    lines = state.feed(json.dumps({"type": "assistant", "message": {"usage": usage, "content": [
        {"type": "text", "text": "  Looking   at\nthe code  "},
        {"type": "tool_use", "name": "Agent", "input": {"description": "Phase 2b verify"}},
        {"type": "tool_use", "name": "Read", "input": {"file_path": "x"}}]}}))
    assert lines == ["Looking at the code", "Started agent: Phase 2b verify"]
    assert (state.phase, state.agents, state.work_tokens, state.cache_read_tokens) == (2, 1, 125, 900)
    state.feed(json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "Agent", "input": {"description": "Phase 1 recon"}}]}}))
    assert state.phase == 2  # the step never goes back
    state.feed(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "is_error": True}]}}))
    assert state.tool_errors == 1
    assert state.feed(json.dumps({"type": "result", "is_error": False})) == ["The scan has finished."]
    assert state.result["type"] == "result"


@pytest.mark.parametrize("line", ["", "   ", "not json at all", "[1, 2]", "null", '{"type": 5}', '{"type":"assistant",'
                                  '"message": "text"}', '{"type":"assistant","message":{"content":[5,"x",null]}}',
                                  '{"type":"user","message":{"content":"x"}}'])
def test_odd_output_never_crashes_the_reader(line):
    state = ls.StreamState()
    assert isinstance(state.feed(line), list)


def test_tokens_and_cost_come_from_the_result_event():
    state = ls.StreamState(output_tokens=7)
    result = {"total_cost_usd": 2.5, "modelUsage": {
        "a": {"inputTokens": 10, "outputTokens": 20, "cacheCreationInputTokens": 30, "cacheReadInputTokens": 999},
        "b": {"inputTokens": 1, "outputTokens": 2}}}
    assert ls.result_usage(result, state) == (63, 2.5)
    assert ls.result_usage({"usage": {"input_tokens": 4, "output_tokens": 5}}, state) == (9, None)
    assert ls.result_usage({"total_cost_usd": 0}, state) == (7, None)  # falls back to what was seen on the way
    assert ls.result_usage(None, state) == (7, None)
    assert ls.result_usage({"modelUsage": "oops", "total_cost_usd": "free"}, state) == (7, None)


# ---------------------------------------------------------------- a whole scan, with the fake CLI

def test_a_live_scan_runs_and_becomes_a_record(repo, skills, fake, monkeypatch, tmp_path):
    lines = []
    record = run(repo, skills, fake, monkeypatch, tmp_path, lines=lines)
    assert record.mode == "Live" and record.model == "Claude Opus" and record.repo == "example-org/live-app"
    assert [f.id for f in record.findings] == ["VULN-001", "VULN-002"]
    assert record.findings[0].severity == "High" and record.findings[0].imported
    assert record.tokens == "10k" and record.cost_usd == 1.25  # 100 + 2000 + 8000 work tokens, as the CLI reported
    assert record.duration.endswith(("s", "min")) and Path(record.source).parent == repo
    assert record.run_id.startswith("my-app_VULNHUNT_RESULTS_")
    assert "Claude Code started with claude-opus-4-8." in lines and "Started agent: INJ trace SG-1" in lines
    assert lines[0].startswith("Scanning my-app with Claude Opus")
    assert any(line == "The scan has finished." for line in record.output)


def test_what_the_cli_is_given(repo, skills, fake, monkeypatch, tmp_path):
    run(repo, skills, fake, monkeypatch, tmp_path)
    given = seen(tmp_path)
    assert given["cwd"] == str(repo.resolve()) or Path(given["cwd"]) == repo.resolve()
    assert KEY not in " ".join(given["args"]) and KEY not in given["prompt"]  # the key is never on the command line
    assert given["env"]["ANTHROPIC_API_KEY"] == KEY and "ANTHROPIC_AUTH_TOKEN" not in given["env"]
    assert "--tools" in given["args"] and given["prompt"].startswith("/vulnhunt ")
    assert "Bash is NOT available" in given["prompt"]


def test_a_deepseek_scan_uses_its_own_endpoint_and_no_claude_key(repo, skills, fake, monkeypatch, tmp_path):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-claude-key-that-must-not-leak")
    record = run(repo, skills, fake, monkeypatch, tmp_path, provider="deepseek", key="ds-secret-key-9999")
    env = seen(tmp_path)["env"]
    assert record.model == "DeepSeek"
    assert "ANTHROPIC_API_KEY" not in env and env["ANTHROPIC_AUTH_TOKEN"] == "ds-secret-key-9999"
    assert env["ANTHROPIC_BASE_URL"] == ls.DEEPSEEK_URL


def test_the_key_never_shows_in_the_log_even_if_the_scan_prints_it(repo, skills, fake, monkeypatch, tmp_path):
    lines = []
    record = run(repo, skills, fake, monkeypatch, tmp_path, mode="echo_key", lines=lines)
    assert not any(KEY in line for line in lines) and not any(KEY in line for line in record.output)
    assert any("[key hidden]" in line for line in lines)


def test_the_phase_follows_the_agents_the_scan_starts(repo, skills, fake, monkeypatch, tmp_path):
    phases = []
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "ok")
    ls.run_live_scan(str(repo), "Claude Opus", {"provider": "claude", "api_key": KEY}, ls.Session(),
                     lambda line, state: phases.append(state.phase) if state else None, claude=fake,
                     skills_dir=skills)
    assert phases == sorted(phases) and phases[-1] == 3 and 1 in phases and 2 in phases


@pytest.mark.parametrize("mode, message", [
    ("no_report", "ended without writing a report.*I could not write the report"),
    ("rate_limit", "rate limiting this key"),
    ("auth", "rejected the API key \\(error 401\\)"),
    ("crash", "ended without writing a report \\(exit code 1\\)"),
])
def test_failures_say_what_went_wrong(repo, skills, fake, monkeypatch, tmp_path, mode, message):
    with pytest.raises(ls.LiveScanError, match=message):
        run(repo, skills, fake, monkeypatch, tmp_path, mode=mode)


def test_a_scan_can_be_cancelled_while_it_runs(repo, skills, fake, monkeypatch, tmp_path):
    session = ls.Session()
    started = threading.Event()
    outcome = {}

    def work():
        try:
            run(repo, skills, fake, monkeypatch, tmp_path, mode="slow", session=session,
                lines=_Signal(started), timeout=120)
        except ls.LiveScanError as error:
            outcome["error"] = error

    thread = threading.Thread(target=work)
    thread.start()
    assert started.wait(20)
    began = time.time()
    session.cancel()
    thread.join(20)
    assert not thread.is_alive() and time.time() - began < 15  # it stopped, it did not wait out the 30 s sleep
    assert isinstance(outcome["error"], ls.LiveScanCancelled)


class _Signal(list):
    """A list that sets an event once the scan has started an agent."""

    def __init__(self, event):
        super().__init__()
        self.event = event

    def append(self, line):
        super().append(line)
        if line.startswith("Started agent"):
            self.event.set()


def test_a_scan_that_runs_too_long_is_stopped(repo, skills, fake, monkeypatch, tmp_path):
    with pytest.raises(ls.LiveScanError, match="took too long"):
        run(repo, skills, fake, monkeypatch, tmp_path, mode="slow", timeout=2)


def test_a_missing_program_is_reported_not_raised_as_a_crash(repo, skills, monkeypatch, tmp_path):
    with pytest.raises(ls.LiveScanError, match="Could not start Claude Code"):
        run(repo, skills, [str(tmp_path / "no-such-program")], monkeypatch, tmp_path)


def test_bad_targets_stop_before_anything_runs(skills, fake, monkeypatch, tmp_path):
    with pytest.raises(ls.LiveScanError, match="not a folder on this computer"):
        run(None, skills, fake, monkeypatch, tmp_path, spec="definitely not a repo")
    assert not (tmp_path / "record.json").exists()  # the CLI was never started


def test_a_github_target_is_cloned_first(skills, fake, monkeypatch, tmp_path):
    cloned = []

    def fake_clone(target, dest, session, secrets=(), timeout=0):
        cloned.append((target.url, Path(dest)))
        Path(dest).mkdir(parents=True)
        return Path(dest)

    monkeypatch.setattr(ls, "clone_repo", fake_clone)
    lines = []
    record = run(None, skills, fake, monkeypatch, tmp_path, spec="example-org/live-app", lines=lines)
    assert cloned[0][0] == "https://github.com/example-org/live-app.git"
    assert cloned[0][1].parent == tmp_path / "clones" and "example-org__live-app_" in cloned[0][1].name
    assert lines[0] == "Downloading example-org/live-app from GitHub..." and record.repo == "example-org/live-app"


def test_cloning_only_ever_uses_github_https_and_reports_failures(tmp_path, monkeypatch):
    target = ls.Target("github", "a/b", url="https://evil.example/a/b.git")
    with pytest.raises(ls.LiveScanError, match="Only GitHub addresses"):
        ls.clone_repo(target, tmp_path / "x", ls.Session())
    calls = []

    class Done:
        returncode = 128

        def communicate(self, timeout=None):
            return ("fatal: repository 'https://user:pw@github.com/a/b.git/' not found", None)

        def kill(self):
            pass

    monkeypatch.setattr(ls.subprocess, "Popen", lambda cmd, **kw: calls.append((cmd, kw)) or Done())
    good = ls.Target("github", "a/b", url="https://github.com/a/b.git")
    with pytest.raises(ls.LiveScanError, match="Could not download the repository") as error:
        ls.clone_repo(good, tmp_path / "clone", ls.Session())
    assert calls[0][0][:6] == ["git", "clone", "--depth", "1", "--", "https://github.com/a/b.git"]
    assert calls[0][1]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert "pw" not in str(error.value)


def test_a_cmd_launcher_really_works_on_windows(repo, skills, monkeypatch, tmp_path):
    """The prompt is multi-line and the write rule has parentheses: check they survive a .cmd launcher."""
    if os.name != "nt":
        pytest.skip("Windows only")
    launcher = tmp_path / "claude.cmd"
    launcher.write_text(f'@echo off\r\n"{sys.executable}" "{FAKE}" %*\r\n', encoding="utf-8")
    record = run(repo, skills, [str(launcher)], monkeypatch, tmp_path)
    given = seen(tmp_path)
    assert [f.id for f in record.findings] == ["VULN-001", "VULN-002"]
    assert given["stdin_used"] and "VULNHUNT_DIR:" in given["prompt"]
    assert any(a.startswith("Edit(//") and a.endswith("/**)") for a in given["args"])


# ---------------------------------------------------------------- spotting a stuck agent

def tool_call(name, inputs, agent="t1"):
    return json.dumps({"type": "assistant", "parent_tool_use_id": agent,
                       "message": {"content": [{"type": "tool_use", "name": name, "id": "x", "input": inputs}]}})


def test_the_same_call_three_times_raises_one_loop_warning():
    state = ls.StreamState()
    lines = []
    for _ in range(5):
        lines += state.feed(tool_call("Read", {"file_path": "/repo/app/files.py"}))
    assert state.loops == 1
    alerts = state.take_alerts()
    assert len(alerts) == 1 and "Read call (files.py) 3 times" in alerts[0] and "loop" in alerts[0]
    assert state.take_alerts() == []  # passed on once
    assert [line for line in lines if line.startswith("Warning:")] == [f"Warning: {alerts[0]}"]  # and it is in the log


def test_different_inputs_or_different_agents_are_not_a_loop():
    state = ls.StreamState()
    for i in range(5):
        state.feed(tool_call("Read", {"file_path": f"/repo/file{i}.py"}))
    for agent in ("a", "b"):
        state.feed(tool_call("Grep", {"pattern": "eval"}, agent))
        state.feed(tool_call("Grep", {"pattern": "eval"}, agent))
    assert state.loops == 0 and state.take_alerts() == []
    state.feed(tool_call("Grep", {"pattern": "eval"}, "a"))
    assert state.loops == 1 and state.take_alerts()[0].startswith("An agent made the same Grep call (eval)")
