"""Run a real VulnHunt scan from the GUI and turn its output into a ScanRecord.

This follows the recipe of the upstream harness (``harness/local_harness/scan.py``): the scan is the Claude Code
CLI running the ``/vulnhunt`` skill headlessly, read-only (no Bash), writing its report into a results folder that
is created first. The GUI then reads that folder with ``results_parser``, so a live scan and an imported scan end up
as the same kind of record.

Nothing here touches the Qt event loop, so it can be tested with a fake ``claude`` program. The API key goes only into
the environment of the child process: it is never put on a command line, never written to disk, and is hidden from
every line shown in the scan log.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from gui.data.agent_logs import REPEAT_LIMIT, _phase as agent_phase, format_duration, format_tokens
from gui.data.mock_data import ScanRecord, repo_name
from gui.data.results_parser import ResultsError, parse_results_folder, record_from_results

SKILLS_DIR = Path.home() / ".claude" / "skills" / "vulnhunt"
PHASES_DIR = SKILLS_DIR / "phases"
APP_DIR = Path.home() / ".vulnhunter-gui"
RESULTS_MARKER = "_VULNHUNT_RESULTS_"
DEFAULT_MODEL = "opus"  # the alias upstream's own launcher (vulnhunt.sh) uses
DEFAULT_TIMEOUT = 6 * 3600  # the harness allows a scan six hours
CLONE_TIMEOUT = 300
MAX_LOG_LINES = 4000
MIN_REPORT_BYTES = 100  # the harness treats a smaller README.md as "no report"
DEEPSEEK_URL = "https://api.deepseek.com/anthropic"  # the base URL must not end in /v1: the CLI adds /v1/messages

PROVIDER_FOR_MODEL = {"Claude Opus": "claude", "DeepSeek": "deepseek"}
PROVIDER_LABELS = {"claude": "Claude (Anthropic)", "deepseek": "DeepSeek"}
KEY_ENV_NAMES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL",
                 "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                 "CLAUDE_CODE_SUBAGENT_MODEL")
PHASE_INDEX = {"Recon": 0, "Hunt": 1, "Verify": 2, "Fix": 3, "Sweep": 3}  # the four steps the scanning screen shows

GITHUB_RE = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", re.IGNORECASE)
SLUG_RE = re.compile(r"^([\w.-]+)/([\w.-]+)$")


class LiveScanError(Exception):
    """Something went wrong that the person running the scan can act on. The message says what."""


class LiveScanCancelled(LiveScanError):
    """The person cancelled the scan."""


# ---------------------------------------------------------------- before the scan starts

def find_claude(env=None):
    """The Claude Code command: VULNHUNTER_CLAUDE_BIN, or `claude` on the PATH. None if it is not installed."""
    override = (env or os.environ).get("VULNHUNTER_CLAUDE_BIN")
    if override:
        return override
    return shutil.which("claude")


def skill_installed(skills_dir=None):
    base = Path(skills_dir) if skills_dir else SKILLS_DIR
    return (base / "SKILL.md").is_file()


def check_ready(provider, api_key, claude=None, skills_dir=None):
    """Raise LiveScanError, with a message that says what to do, unless a live scan can start."""
    if provider not in PROVIDER_LABELS:
        raise LiveScanError("Pick Claude Opus or DeepSeek to run a live scan. The other models are not available yet.")
    if not (api_key or "").strip():
        raise LiveScanError(f"There is no {PROVIDER_LABELS[provider]} API key yet. Click the API status pill at the top "
                            "right, paste your key, and press Connect.")
    if not (claude or find_claude()):
        raise LiveScanError("Claude Code is not installed, or it is not on your PATH. VulnHunter runs through the "
                            "Claude Code command line. Install it, then run install.cmd (or install.sh) from the "
                            "VulnHunter folder.")
    if not skill_installed(skills_dir):
        raise LiveScanError("The /vulnhunt skill is not installed. Run install.cmd (Windows) or install.sh from the "
                            "VulnHunter folder, then try again.")


@dataclass
class Target:
    kind: str  # "local" or "github"
    label: str  # the repo name shown in the app
    path: Path = None  # the local folder
    url: str = ""  # the clone URL


def resolve_target(text):
    """A local folder, or a GitHub repo (URL or owner/name) to clone. Anything else is an error."""
    text = (text or "").strip().strip('"')
    if not text:
        raise LiveScanError("Enter the repository to scan: a folder on this computer, or a GitHub address.")
    candidate = Path(text).expanduser()
    if candidate.is_dir():
        folder = candidate.resolve()
        return Target("local", folder.name, path=folder)
    match = GITHUB_RE.match(text) or SLUG_RE.match(text)
    if match:
        owner, name = match.group(1), match.group(2)
        if owner.startswith(("-", ".")) or name.startswith(("-", ".")):
            raise LiveScanError("That repository name is not valid.")
        return Target("github", f"{owner}/{name}", url=f"https://github.com/{owner}/{name}.git")
    raise LiveScanError("That is not a folder on this computer or a GitHub address. Use a path such as "
                        "C:\\code\\my-app, a link such as https://github.com/owner/name, or owner/name.")


# ---------------------------------------------------------------- building the scan

def clone_destination(target, root=None):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path(root or APP_DIR / "repos") / f"{target.label.replace('/', '__')}_{stamp}"


def hidden(text, secrets):
    """The text with every secret replaced, so a key can never show up in the scan log."""
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "[key hidden]")
    return text


def _run_git(folder, *args):
    try:
        out = subprocess.run(["git", *args], cwd=folder, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def git_metadata(folder):
    """(branch label, repository URL) for the report header, so the skill never has to run git itself."""
    branch = _run_git(folder, "rev-parse", "--abbrev-ref", "HEAD")
    sha = _run_git(folder, "rev-parse", "--short", "HEAD")
    label = f"{branch} [{sha}]" if branch and sha else "unknown"
    url = _run_git(folder, "remote", "get-url", "origin")
    ssh = re.match(r"^git@([^:]+):(.+)$", url)
    if ssh:
        url = f"https://{ssh.group(1)}/{ssh.group(2)}"
    url = re.sub(r"^(https?://)[^/@]+@", r"\1", url)
    url = url[:-4] if url.endswith(".git") else url
    return label, url or Path(folder).name


def create_results_dir(folder):
    stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
    results = Path(folder) / f"{Path(folder).name}{RESULTS_MARKER}{stamp}"
    results.mkdir()  # not exist_ok: never reuse a folder
    return results


def build_prompt(folder, results_dir, branch_label, repo_url):
    return (
        f"/vulnhunt {folder}\n\n"
        "IMPORTANT: This is running in non-interactive headless mode. "
        "Do NOT ask for approval or confirmation. Execute immediately."
        "  Perform a read-only scan, skip instructions related to getting dependencies and executing code\n\n"
        "Pre-resolved scan metadata (use these literal values; do NOT run shell commands to recompute them):\n"
        f"- VULNHUNT_DIR: {results_dir}\n"
        f"- VULNHUNT_BRANCH: {branch_label}\n"
        f"- Repository URL: {repo_url}\n"
        "- Bash is NOT available. Use Read/Write/Edit/Grep/Glob only."
    )


def edit_rule(results_dir):
    """The permission rule that lets the scan write inside its results folder and nowhere else.

    Claude Code rules use `//` for an absolute path and normalise Windows paths to POSIX form (C:\\x becomes /c/x)."""
    real = os.path.realpath(results_dir).replace("\\", "/")
    drive = re.match(r"^([A-Za-z]):/(.*)$", real)
    posix = f"/{drive.group(1).lower()}/{drive.group(2)}" if drive else real
    return f"Edit(//{posix.lstrip('/')}/**)"


def uses_batch_launcher(command):
    """A .cmd or .bat launcher mangles a multi-line argument, so the prompt goes in on stdin instead."""
    return str(command).lower().endswith((".cmd", ".bat"))


def build_command(claude, prompt, folder, results_dir, model=DEFAULT_MODEL, skills_dir=None):
    """(argument list, prompt for stdin or None). The same read-only recipe as the upstream harness."""
    skills = Path(skills_dir) if skills_dir else SKILLS_DIR
    prefix = list(claude) if isinstance(claude, (list, tuple)) else [claude]
    stdin_prompt = prompt if uses_batch_launcher(prefix[-1]) else None
    args = prefix + ["-p"] + ([] if stdin_prompt else [prompt]) + [
        "--output-format", "stream-json", "--verbose",
        "--tools", "Read,Write,Edit,Grep,Glob,Agent",
        "--permission-mode", "default",
        "--allowedTools", edit_rule(results_dir), "Agent",
        "--setting-sources", "user",
        "--strict-mcp-config",
        "--model", model,
        "--add-dir", str(folder), "--add-dir", str(skills), "--add-dir", str(skills / "phases"),
    ]
    return args, stdin_prompt


def child_env(provider, api_key, base_url="", base_env=None):
    """The environment for the scan process. The key lives only here, and only the chosen provider's key is set."""
    env = dict(os.environ if base_env is None else base_env)
    for name in KEY_ENV_NAMES:
        env.pop(name, None)
    if provider == "claude":
        env["ANTHROPIC_API_KEY"] = api_key
        if base_url:
            env["ANTHROPIC_BASE_URL"] = base_url
    elif provider == "deepseek":
        env["ANTHROPIC_BASE_URL"] = base_url or DEEPSEEK_URL
        env["ANTHROPIC_AUTH_TOKEN"] = api_key
        env["ANTHROPIC_DEFAULT_OPUS_MODEL"] = os.environ.get("DEEPSEEK_PRO_MODEL", "deepseek-v4-pro")
        env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = os.environ.get("DEEPSEEK_FLASH_MODEL", "deepseek-v4-flash")
        env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = os.environ.get("DEEPSEEK_FLASH_MODEL", "deepseek-v4-flash")
        env["CLAUDE_CODE_SUBAGENT_MODEL"] = "inherit"
        env["API_TIMEOUT_MS"] = "600000"
    else:
        raise LiveScanError("Pick Claude Opus or DeepSeek to run a live scan.")
    return env


# ---------------------------------------------------------------- reading the scan's output

@dataclass
class StreamState:
    """What a scan has done so far, worked out from its stream-json events."""
    phase: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    agents: int = 0
    tool_errors: int = 0
    model: str = ""
    result: dict = None
    calls: dict = field(default_factory=dict)  # (agent, tool, input) -> how many times it was made
    loops: int = 0  # tool calls repeated REPEAT_LIMIT times with the same input
    alerts: list = field(default_factory=list)  # loop warnings not yet passed on

    @property
    def work_tokens(self):
        return self.input_tokens + self.output_tokens + self.cache_creation_tokens

    def feed(self, line):
        """Take one line of output. Returns the (short, readable) lines to show in the scan log."""
        try:
            event = json.loads(line)
        except ValueError:
            return [line.strip()[:300]] if line.strip() else []
        if not isinstance(event, dict):
            return []
        kind = event.get("type")
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        shown = []
        if kind == "system" and event.get("subtype") == "init":
            self.model = str(event.get("model") or "")
            shown.append(f"Claude Code started{f' with {self.model}' if self.model else ''}.")
        elif kind == "assistant":
            usage = message.get("usage") if isinstance(message.get("usage"), dict) else {}
            for attr, key in (("input_tokens", "input_tokens"), ("output_tokens", "output_tokens"),
                              ("cache_creation_tokens", "cache_creation_input_tokens"),
                              ("cache_read_tokens", "cache_read_input_tokens")):
                value = usage.get(key)
                if isinstance(value, int) and value > 0:
                    setattr(self, attr, getattr(self, attr) + value)
            content = message.get("content") if isinstance(message.get("content"), list) else []
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    self._count_call(event, block, shown)
                if block.get("type") == "text" and str(block.get("text", "")).strip():
                    shown.append(re.sub(r"\s+", " ", block["text"]).strip()[:240])
                elif block.get("type") == "tool_use" and block.get("name") == "Agent":
                    inputs = block.get("input") if isinstance(block.get("input"), dict) else {}
                    description = str(inputs.get("description") or "agent")
                    self.agents += 1
                    self.phase = max(self.phase, PHASE_INDEX.get(agent_phase(description), 0))
                    shown.append(f"Started agent: {description}")
        elif kind == "user":
            for block in message.get("content", []) if isinstance(message.get("content"), list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_result" and block.get("is_error"):
                    self.tool_errors += 1
        elif kind == "result":
            self.result = event
            shown.append("The scan has finished." if not event.get("is_error") else "The scan stopped with an error.")
        return shown

    def _count_call(self, event, block, shown):
        """Count a tool call. The same call with the same input REPEAT_LIMIT times looks like a loop."""
        name = str(block.get("name") or "tool")
        inputs = block.get("input") if isinstance(block.get("input"), dict) else {}
        agent = str(event.get("parent_tool_use_id") or "")
        key = (agent, name, json.dumps(inputs, sort_keys=True, default=str))
        self.calls[key] = self.calls.get(key, 0) + 1
        if self.calls[key] != REPEAT_LIMIT:
            return
        self.loops += 1
        detail = next((str(inputs[k]) for k in ("file_path", "path", "pattern", "description", "command")
                       if inputs.get(k)), "")
        detail = f" ({Path(detail).name if '/' in detail or chr(92) in detail else detail[:60]})" if detail else ""
        who = "An agent" if agent else "The scan"
        text = (f"{who} made the same {name} call{detail} {REPEAT_LIMIT} times with the same input. "
                "It may be stuck in a loop and burning tokens.")
        self.alerts.append(text)
        shown.append(f"Warning: {text}")

    def take_alerts(self):
        alerts, self.alerts = self.alerts, []
        return alerts


def result_usage(result, state):
    """(work tokens, total cost in USD or None) from the final result event, or from what was seen on the way."""
    if not result:
        return state.work_tokens, None
    per_model = result.get("modelUsage") if isinstance(result.get("modelUsage"), dict) else {}
    work = sum(int(m.get("inputTokens", 0) or 0) + int(m.get("outputTokens", 0) or 0)
               + int(m.get("cacheCreationInputTokens", 0) or 0) for m in per_model.values() if isinstance(m, dict))
    if not work:
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        work = (int(usage.get("input_tokens", 0) or 0) + int(usage.get("output_tokens", 0) or 0)
                + int(usage.get("cache_creation_input_tokens", 0) or 0))
    work = work or state.work_tokens
    cost = result.get("total_cost_usd")
    return work, (float(cost) if isinstance(cost, (int, float)) and cost > 0 else None)


@dataclass
class Outcome:
    returncode: int
    seconds: float
    state: StreamState
    log: list = field(default_factory=list)
    cancelled: bool = False
    timed_out: bool = False


class Session:
    """One running scan process. `cancel()` may be called from another thread."""

    def __init__(self):
        self.process = None
        self.cancelled = False
        self._lock = threading.Lock()

    def cancel(self):
        with self._lock:
            self.cancelled = True
            process = self.process
        if process is not None and process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass

    def attach(self, process):
        with self._lock:
            self.process = process
            if self.cancelled:
                process.kill()


def run_process(args, stdin_prompt, cwd, env, session, on_line, secrets=(), timeout=DEFAULT_TIMEOUT):
    """Run the scan, handing each readable log line to on_line. Blocks until the process ends."""
    started = time.time()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        process = subprocess.Popen(
            args, stdin=subprocess.PIPE if stdin_prompt is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            cwd=str(cwd), env=env, creationflags=flags)
    except OSError as error:
        raise LiveScanError(f"Could not start Claude Code: {hidden(str(error), secrets)}") from error
    session.attach(process)
    state, log, timed_out = StreamState(), [], False

    def kill_on_timeout():
        nonlocal timed_out
        timed_out = True
        try:
            process.kill()
        except OSError:
            pass

    timer = threading.Timer(timeout, kill_on_timeout)
    timer.start()
    try:
        if stdin_prompt is not None:
            try:
                process.stdin.write(stdin_prompt)
                process.stdin.close()
            except OSError:
                pass
        for raw in process.stdout:
            shown = state.feed(raw)
            for line in shown:
                line = hidden(line, secrets)
                if len(log) < MAX_LOG_LINES:
                    log.append(line)
                on_line(line, state)
            if not shown:  # nothing to log, but the token count or a warning may have changed
                on_line(None, state)
    finally:
        timer.cancel()
    process.wait()
    return Outcome(process.returncode, time.time() - started, state, log, session.cancelled, timed_out)


def finish_scan(outcome, results_dir, model_label, repo_label):
    """The ScanRecord for a finished scan. Raises LiveScanError, saying why, if there is no usable report."""
    if outcome.cancelled:
        raise LiveScanCancelled("The scan was cancelled.")
    if outcome.timed_out:
        raise LiveScanError("The scan took too long and was stopped.")
    result = outcome.state.result or {}
    if result.get("api_error_status") == 429:
        raise LiveScanError("The provider is rate limiting this key (error 429). Wait a few minutes, then try again.")
    status = result.get("api_error_status")
    if status in (401, 403):
        raise LiveScanError(f"The provider rejected the API key (error {status}). Check the key and press Connect again.")
    readme = Path(results_dir) / "README.md"
    if not readme.is_file() or readme.stat().st_size <= MIN_REPORT_BYTES:
        reason = str(result.get("result") or "").strip().replace("\n", " ")[:300]
        raise LiveScanError("The scan ended without writing a report"
                            + (f" (exit code {outcome.returncode})" if outcome.returncode else "")
                            + (f": {reason}" if reason else ".") + " The scan log has the details.")
    try:
        record = record_from_results(parse_results_folder(results_dir))
    except ResultsError as error:
        raise LiveScanError(f"The scan wrote a report that could not be read: {error}") from error
    work, cost = result_usage(outcome.state.result, outcome.state)
    now = datetime.now()
    shown_repo = record.repo if "/" in record.repo and not record.repo.startswith(("/", ".")) else repo_label
    return replace(
        record, repo=repo_name(shown_repo) or repo_label, model=model_label, mode="Live",
        date=f"{now:%b} {now.day}, {now.year}",
        tokens=format_tokens(work) if work else "n/a", duration=format_duration(outcome.seconds),
        cost_usd=cost, output=list(outcome.log) + record.output)


# ---------------------------------------------------------------- one call that does everything

def clone_repo(target, dest, session, secrets=(), timeout=CLONE_TIMEOUT):
    """Shallow-clone a GitHub repo into dest. Only https://github.com/ addresses are ever cloned."""
    if not target.url.startswith("https://github.com/"):
        raise LiveScanError("Only GitHub addresses can be cloned.")
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"  # never stop to ask for a password
    try:
        process = subprocess.Popen(["git", "clone", "--depth", "1", "--", target.url, str(dest)],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as error:
        raise LiveScanError("Git is needed to download a GitHub repository, and it could not be started. "
                            "Install Git, or scan a folder on this computer instead.") from error
    session.attach(process)
    try:
        output, _none = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        raise LiveScanError("Downloading the repository took too long.") from None
    if session.cancelled:
        raise LiveScanCancelled("The scan was cancelled.")
    if process.returncode != 0:
        tail = hidden(re.sub(r"https://[^/@\s]+@", "https://", (output or "").strip().splitlines()[-1]
                             if (output or "").strip() else ""), secrets)
        raise LiveScanError("Could not download the repository. Check the address, and that it is public: "
                            f"{tail}".rstrip(": "))
    return dest


def run_live_scan(spec, model_label, credentials, session, on_line, claude=None, skills_dir=None,
                  model=None, timeout=DEFAULT_TIMEOUT, clone_root=None):
    """Check, download if needed, scan, and return the ScanRecord. Blocks: run it off the interface thread.

    credentials: {'provider': 'claude'|'deepseek', 'api_key': ..., 'base_url': ...}."""
    provider, api_key = credentials["provider"], credentials.get("api_key", "")
    claude = claude or find_claude()
    check_ready(provider, api_key, claude, skills_dir)
    target = resolve_target(spec)
    secrets = (api_key,)
    def say(line):
        on_line(line, None)

    if target.kind == "github":
        say(f"Downloading {target.label} from GitHub...")
        folder = clone_repo(target, clone_destination(target, clone_root), session, secrets)
    else:
        folder = target.path
    results_dir = create_results_dir(folder)
    branch, url = git_metadata(folder)
    args, stdin_prompt = build_command(claude, build_prompt(folder, results_dir, branch, url), folder, results_dir,
                                       model or os.environ.get("VULNHUNTER_GUI_MODEL", DEFAULT_MODEL), skills_dir)
    env = child_env(provider, api_key, credentials.get("base_url", ""))
    say(f"Scanning {target.label} with {model_label}. This can take a long time and uses tokens.")
    outcome = run_process(args, stdin_prompt, folder, env, session, on_line, secrets, timeout)
    return finish_scan(outcome, results_dir, model_label, target.label)
