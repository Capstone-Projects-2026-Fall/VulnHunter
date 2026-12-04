"""Runs one real /vulnhunt scan in the background for the Scan page.

A repository given as a URL is shallow-cloned into ~/VulnHunterScans first. Then the claude CLI
runs the scan (command and environment from scan_runner) and its stream-json events become plain
log lines and a scan phase. When it ends, the results folder is read with results_parser.
The API key goes only into the child's environment and is never logged.
"""
import json
import os
import shutil
import time
from pathlib import Path

from PyQt5.QtCore import QObject, QProcess, QProcessEnvironment, QTimer, pyqtSignal

from gui.results_parser import parse_report
from gui.scan_runner import (
    SCANS_DIR, VERIFY_TOOLS, build_command, build_env, build_prompt, build_verify_prompt, clone_command,
    clone_dest, is_repo_url, prepare_results_dir, prepare_verify_dir, read_verdicts, scan_metadata,
)

# Where the claude CLI usually lives when the app was started without a shell PATH (e.g. from Finder).
EXTRA_BIN_DIRS = ["~/.local/bin", "~/.claude/local", "/opt/homebrew/bin", "/usr/local/bin"]

# Phase (0 Recon, 1 Hunt, 2 Verification, 3 Report) from the files the scan reads or writes:
# the skill's own phase instructions, and the artifacts it saves in the results folder.
_PHASE_MARKERS = [
    ("phase4_report", 3), ("README.md", 3),
    ("phase2b_verify", 2), ("phase3", 2), ("/poc/", 2), ("/exploit_tests/", 2),
    ("phase2_", 1), ("phase1_output.md", 1), ("/partitions/", 1), ("/results/", 1),
]

STOP_GRACE_MS = 3000
REPEAT_LIMIT = 3  # the same tool call with the same input this many times looks like a loop
TOKEN_WARNING = 1_000_000  # input and output tokens; cache reads are not counted

# Stages shown in the inline scan status on the Scan page, in order. A live scan
# never reports a total, so the bar is indeterminate and the stage is the progress.
LIVE_STAGE_NAMES = ("Cloning", "Reading files", "Analyzing", "Saving results")


def provider_for_label(label: str) -> str:
    """'Claude Opus' -> 'claude', 'DeepSeek' -> 'deepseek'. Raises ValueError otherwise."""
    text = (label or "").lower().strip()
    for key in ("claude", "deepseek"):
        if text.startswith(key):
            return key
    raise ValueError(f"Unsupported model '{label}'. Live scans support Claude and DeepSeek.")


def format_elapsed(seconds) -> str:
    """Seconds as mm:ss, for the scan timer."""
    seconds = max(0, int(seconds))
    return f"{seconds // 60}:{seconds % 60:02d}"


def stage_for_line(line: str, current: int = 0) -> int:
    """Stage (0 to 3) a live-scan log line belongs to. Unknown lines keep the
    current stage, and the stage never moves backwards."""
    text = line or ""
    if text.startswith("Results:") or "Results saved to" in text \
            or text.startswith("[done]") or text.startswith("[+]"):
        return max(current, 3)
    if "Starting Claude SDK" in text or text.startswith("[phase"):
        return max(current, 2)
    if "Read(" in text or "Clone complete" in text:
        return max(current, 1)
    if "Cloning" in text or "agent.clone" in text or text.startswith("[scan]"):
        return max(current, 0)
    return current

# Expected stderr lines that only confuse: a DeepSeek key replaces the claude.ai login.
QUIET_STDERR = ("claude.ai connectors are disabled",)


def prior_results(folder):
    """Results folders an earlier scan left in this folder. A new scan could read them, so ask first."""
    folder = Path(folder).expanduser()
    return sorted(p for p in folder.glob("*_VULNHUNT_RESULTS_*") if p.is_dir()) if folder.is_dir() else []


def find_program(name, path=None):
    """Full path of a program on PATH or in the usual install folders, else None."""
    found = shutil.which(name, path=path)
    if found:
        return found
    extra = os.pathsep.join(str(Path(d).expanduser()) for d in EXTRA_BIN_DIRS)
    return shutil.which(name, path=extra) if extra else None


def phase_of_path(path, current=0):
    """Scan phase a file path points to. Unknown paths keep the phase; it never moves backwards."""
    text = str(path).replace("\\", "/")
    for marker, phase in _PHASE_MARKERS:
        if marker in text:
            return max(current, phase)
    return current


def short_number(n):
    """1750000 -> '1.75M', 48200 -> '48.2K'."""
    for size, suffix in ((1_000_000, "M"), (1_000, "K")):
        if n >= size:
            return f"{n / size:.2f}".rstrip("0").rstrip(".") + suffix
    return str(n)


def short_duration(ms):
    minutes = round(ms / 60000)
    return f"{minutes} min" if minutes else f"{max(1, round(ms / 1000))} s"


def _relative(path, root):
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return str(path)


def describe_event(event, root):
    """(log lines, file paths touched) for one stream-json event from the claude CLI."""
    lines, paths = [], []
    kind = event.get("type")
    if kind == "system" and event.get("subtype") == "init":
        lines.append(f"Started: model {event.get('model', '?')}")
    elif kind == "assistant":
        prefix = "  [agent] " if event.get("parent_tool_use_id") else ""
        for block in (event.get("message") or {}).get("content") or []:
            if block.get("type") == "text" and block.get("text", "").strip():
                text = " ".join(block["text"].split())
                lines.append(prefix + (text if len(text) <= 240 else text[:237] + "..."))
            elif block.get("type") == "tool_use":
                name, args = block.get("name", "?"), block.get("input") or {}
                target = args.get("file_path") or args.get("path") or ""
                if target:
                    paths.append(target)
                if name in ("Read", "Write", "Edit") and target:
                    lines.append(f"{prefix}{name} {_relative(target, root)}")
                elif name in ("Grep", "Glob"):
                    lines.append(f"{prefix}{name} {args.get('pattern', '')}".rstrip())
                elif name in ("Agent", "Task"):
                    lines.append(f"{prefix}Agent: {args.get('description', '')}".rstrip())
                else:
                    lines.append(f"{prefix}{name}")
    elif kind == "user":
        for block in (event.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_result" and block.get("is_error"):
                content = block.get("content")
                if isinstance(content, list):
                    content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
                first = (str(content or "").strip().splitlines() or ["tool error"])[0]
                lines.append(f"  ! {first[:200]}")
    elif kind == "result":
        # One per turn: background agents finishing start new turns. "Scan finished." is logged once, at exit.
        if event.get("is_error") or event.get("subtype") != "success":
            lines.append(f"A turn ended with an error: {event.get('subtype', 'error')}")
    return lines, paths


class LiveScan(QObject):
    """One scan or verify run. Signals: line(text), phase(index), finished(report, tokens, duration),
    verified({VULN id: (verdict, rationale)}), failed(message)."""
    line = pyqtSignal(str)
    phase = pyqtSignal(int)
    finished = pyqtSignal(object, str, str)
    verified = pyqtSignal(object)
    failed = pyqtSignal(str)
    alert = pyqtSignal(str)  # looks stuck, or is using a lot of tokens; the scan keeps running

    def __init__(self, parent=None):
        super().__init__(parent)
        self.process = None
        self.target = None
        self.results_dir = None
        self._provider = ""
        self._api_key = ""
        self._model = ""
        self._base_url = ""
        self._verify_out = None
        self._buffer = b""
        self._phase = 0
        self._stopping = False
        self._done = False
        self._token_total = 0
        self.cost_usd = None  # as the CLI reports it, if it does
        self._calls = {}  # (agent, tool, input) -> times seen
        self._work_tokens = {}  # message id -> input + output tokens
        self._warned_tokens = False
        self._seen_init = False
        self._started = 0.0

    def is_running(self):
        return self.process is not None and self.process.state() != QProcess.NotRunning

    # ---- start
    def start(self, target_text, provider, api_key="", model="", base_url=""):
        """model and base_url come from the API screen; blank keeps the defaults."""
        self._provider, self._api_key = provider, api_key
        self._model, self._base_url = model, base_url
        if provider == "deepseek" and (base_url or "").strip().rstrip("/").endswith("/v1"):
            return self._fail(
                f"DeepSeek base URL must not end in /v1 (the CLI appends /v1/messages itself), got {base_url}. "
                "Remove /v1 from the base URL, for example https://api.deepseek.com/anthropic.")
        target_text = target_text.strip()
        if is_repo_url(target_text):
            git = find_program("git")
            if git is None:
                return self._fail("git was not found. Install git, then try again.")
            dest = clone_dest(target_text)
            try:
                Path(SCANS_DIR).mkdir(parents=True, exist_ok=True)
            except OSError as e:
                return self._fail(f"Could not create {SCANS_DIR}: {e}")
            self.line.emit(f"Cloning {target_text} into {dest} ...")
            argv = clone_command(target_text, dest)
            self._run(git, argv[1:], str(SCANS_DIR), None, lambda code: self._after_clone(code, dest))
            return
        folder = Path(target_text).expanduser()
        if not target_text or not folder.is_dir():
            return self._fail(f"Not a folder or a repository URL: {target_text or '(empty)'}")
        self._start_claude(folder.resolve())

    def start_verify(self, repo, results_dir, finding_ids, provider, api_key="", model="", base_url=""):
        """Run /vulnhunt-fix-verify on the scanned folder for these findings (read-only)."""
        self._provider, self._api_key = provider, api_key
        self._model, self._base_url = model, base_url
        if provider == "deepseek" and (base_url or "").strip().rstrip("/").endswith("/v1"):
            return self._fail(
                f"DeepSeek base URL must not end in /v1 (the CLI appends /v1/messages itself), got {base_url}. "
                "Remove /v1 from the base URL, for example https://api.deepseek.com/anthropic.")
        found = self._claude_and_env()
        if found is None:
            return
        claude, env = found
        try:
            self._verify_out = prepare_verify_dir(results_dir)
        except OSError as e:
            return self._fail(f"Could not create the verify folder: {e}")
        self.target, self.results_dir = Path(repo), Path(results_dir)
        prompt = build_verify_prompt(repo, results_dir, finding_ids, self._verify_out)
        argv = build_command(self._cli_model(), VERIFY_TOOLS)
        self.line.emit(f"Verifying {', '.join(finding_ids)} in {repo} ({provider}, read-only)")
        self._started = time.monotonic()
        self._run(claude, argv[1:], str(repo), env, self._after_verify, stdin_text=prompt)

    def _after_verify(self, code):
        if self._stopping:
            return self._fail("Verify stopped.")
        verdicts = read_verdicts(self._verify_out)
        if not verdicts:
            return self._fail(f"Verify ended (exit code {code}) without writing verify_disposition.json.")
        self.line.emit("Verify finished.")
        self._done = True
        self.verified.emit(verdicts)

    def _after_clone(self, code, dest):
        if self._stopping:
            return self._fail("Scan stopped.")
        if code != 0:
            return self._fail("git clone failed. Check the URL and that you can access the repository.")
        self._start_claude(dest)

    def _claude_and_env(self):
        """(claude path, environment), or None after reporting why not."""
        try:
            env = build_env(self._provider, self._api_key, model=self._model, base_url=self._base_url)
        except ValueError as e:
            self._fail(str(e))
            return None
        claude = find_program("claude", env.get("PATH"))
        if claude is None:
            self._fail("The claude CLI was not found. Install Claude Code, then run ./install.sh.")
            return None
        return claude, env

    def _cli_model(self):
        # DeepSeek maps "opus" to its model through the environment; Claude takes the model directly.
        return self._model if self._provider == "claude" and self._model else "opus"

    def _start_claude(self, target):
        found = self._claude_and_env()
        if found is None:
            return
        claude, env = found
        try:
            self.results_dir = prepare_results_dir(target)
        except OSError as e:
            return self._fail(f"Could not create the results folder: {e}")
        self.target = Path(target)
        branch, repo_url = scan_metadata(target)
        argv = build_command(self._cli_model())
        self.line.emit(f"Scanning {target} ({self._provider}, read-only)")
        # "Results folder:" on purpose: the stage helper reads a bare
        # "Results:" line as the scan finishing (stage 3), and this
        # folder is only being prepared here, before the scan starts.
        self.line.emit(f"Results folder: {self.results_dir}")
        self._started = time.monotonic()
        self._run(claude, argv[1:], str(target), env, self._after_claude,
                  stdin_text=build_prompt(target, self.results_dir, branch, repo_url))

    def _run(self, program, args, cwd, env, on_exit, stdin_text=None):
        process = QProcess(self)
        process.setWorkingDirectory(cwd)
        if env is not None:
            qenv = QProcessEnvironment()
            for name, value in env.items():
                qenv.insert(name, value)
            process.setProcessEnvironment(qenv)
        process.readyReadStandardOutput.connect(self._read_stdout)
        process.readyReadStandardError.connect(self._read_stderr)
        process.errorOccurred.connect(self._on_error)
        process.finished.connect(lambda code, _status: self._on_exit(on_exit, code))
        self._buffer = b""
        self.process = process
        process.start(program, args)
        if stdin_text is not None:
            # The prompt goes through stdin, not argv: on Windows the claude
            # command is a .cmd shim and cmd.exe cuts an argument off at its
            # first newline, so a multi-line prompt would arrive truncated.
            # `claude -p` with no prompt argument reads it from stdin.
            process.write(stdin_text.encode("utf-8"))
        process.closeWriteChannel()

    # ---- output
    def _read_stdout(self):
        self._buffer += bytes(self.process.readAllStandardOutput())
        *complete, self._buffer = self._buffer.split(b"\n")
        for raw in complete:
            self._handle_line(raw.decode("utf-8", errors="replace").strip())

    def _read_stderr(self):
        text = bytes(self.process.readAllStandardError()).decode("utf-8", errors="replace")
        for text_line in text.splitlines():
            if text_line.strip() and not any(quiet in text_line for quiet in QUIET_STDERR):
                self.line.emit(text_line.rstrip())

    def _handle_line(self, text):
        if not text:
            return
        try:
            event = json.loads(text)
        except ValueError:
            self.line.emit(text)
            return
        if not isinstance(event, dict):
            return
        if event.get("type") == "system" and event.get("subtype") == "init":
            if self._seen_init:  # every turn re-announces the model
                return
            self._seen_init = True
        self._watch(event)
        lines, paths = describe_event(event, self.target or Path("."))
        for entry in lines:
            self.line.emit(entry)
        for path in paths:
            self._set_phase(phase_of_path(path, self._phase))
        if event.get("type") == "result":
            usage = event.get("usage") or {}
            total = sum(int(usage.get(k) or 0) for k in (
                "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
            self._token_total += total  # each turn reports its own usage
            if event.get("total_cost_usd") is not None:  # already a running total
                self.cost_usd = float(event["total_cost_usd"])

    def _watch(self, event):
        """Raise an alert for a repeated identical tool call, or once past the token warning."""
        if event.get("type") != "assistant":
            return
        message = event.get("message") or {}
        for block in message.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                key = (event.get("parent_tool_use_id"), block.get("name", "?"),
                       json.dumps(block.get("input") or {}, sort_keys=True))
                self._calls[key] = self._calls.get(key, 0) + 1
                if self._calls[key] == REPEAT_LIMIT:
                    self.alert.emit(f"An agent made the same {key[1]} call {REPEAT_LIMIT} times with the same input. "
                                    "It may be stuck in a loop and burning tokens.")
        usage = message.get("usage") or {}
        if usage:  # a message is repeated once per block: count each once
            self._work_tokens[message.get("id")] = sum(int(usage.get(k) or 0)
                                                       for k in ("input_tokens", "output_tokens"))
            total = sum(self._work_tokens.values())
            if total >= TOKEN_WARNING and not self._warned_tokens:
                self._warned_tokens = True
                self.alert.emit(f"This scan has used {short_number(total)} input and output tokens, past the "
                                f"{short_number(TOKEN_WARNING)} warning limit. It is still running.")

    def _set_phase(self, phase):
        if phase != self._phase:
            self._phase = phase
            self.phase.emit(phase)

    # ---- end
    def _on_error(self, error):
        if error == QProcess.FailedToStart and not self._stopping:
            self._fail("Could not start the scan process.")

    def _on_exit(self, on_exit, code):
        self._read_stdout()  # anything not read before the exit
        self._read_stderr()
        if self._buffer.strip():
            self._handle_line(self._buffer.decode("utf-8", errors="replace").strip())
            self._buffer = b""
        if not self._done:
            on_exit(code)

    def _after_claude(self, code):
        if self._stopping:
            return self._fail("Scan stopped.")
        tokens = short_number(self._token_total) if self._token_total else "n/a"
        duration = short_duration(int((time.monotonic() - self._started) * 1000)) if self._started else "n/a"
        report = parse_report(self.results_dir)
        if not report.complete and code != 0:
            return self._fail(f"The scan exited with code {code}. {report.note}")
        self.line.emit("Scan finished.")
        self._done = True
        self.finished.emit(report, tokens, duration)

    def _fail(self, message):
        if self._done:
            return
        self._done = True
        self.failed.emit(message)

    def stop(self):
        """End the scan. claude gets a few seconds to exit, then is killed."""
        self._stopping = True
        if not self.is_running():
            return self._fail("Scan stopped.")
        process = self.process
        process.terminate()
        QTimer.singleShot(STOP_GRACE_MS, lambda: process.state() != QProcess.NotRunning and process.kill())
