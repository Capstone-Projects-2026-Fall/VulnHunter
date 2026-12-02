"""Builds a real /vulnhunt scan for the GUI: target, results folder, prompt, environment and command.

No Qt here, so it can be tested on its own. The scan runs through the ``claude`` CLI, started the
same way vulnhunt.sh starts it, and uses the skill's agent-driven path (a "Pre-resolved scan
metadata" block) so it never stops to ask a question. The API key only ever goes into the
environment, never into the command line or a file.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# Where repositories given as a URL are cloned before scanning.
SCANS_DIR = Path.home() / "VulnHunterScans"

# DeepSeek's Anthropic-compatible endpoint and models. Same defaults and override
# variables as vulnhunt.sh. The base URL must NOT end in /v1 (the CLI appends /v1/messages).
DEEPSEEK_BASE_URL = "https://api.deepseek.com/anthropic"
DEEPSEEK_PRO_MODEL = "deepseek-v4-pro"
DEEPSEEK_FLASH_MODEL = "deepseek-v4-flash"

# Read-only tool set: the agent's default (Agent, Glob, Read, Write) plus Grep. No Bash.
ALLOWED_TOOLS = ["Agent", "Glob", "Grep", "Read", "Write"]

# Tools the agent gives /vulnhunt-fix-verify (vulnhunter-agent/agent/verify_runner.py). No Bash.
VERIFY_TOOLS = ["Read", "Write", "Edit", "Glob", "Grep", "Agent"]

# Same wording vulnhunter-agent/agent/runner.py uses for headless, read-only scans.
HEADLESS_NOTE = (
    "\n\nIMPORTANT: This is running in non-interactive headless mode. "
    "Do NOT ask for approval or confirmation. Execute immediately."
)
READ_ONLY_NOTE = (
    " Perform a read-only scan, skip instructions related to "
    "getting dependencies and executing code."
)

_URL_RE = re.compile(r"^(https://[^\s/@]+/\S+|git@[^\s:]+:\S+)$")


def _timestamp():
    return datetime.now().strftime("%Y-%m-%d-%H%M%S")


def is_repo_url(text):
    """True for https://host/org/repo or git@host:org/repo; anything else is treated as a folder."""
    return bool(_URL_RE.match(text.strip()))


def _normalize_repo_url(raw):
    """git@host:org/repo(.git) or https://user:token@host/org/repo.git -> https://host/org/repo.

    Same rules as the agent's runner._normalize_repo_url.
    """
    url = raw.strip()
    if not url:
        return ""
    ssh = re.match(r"^git@([^:]+):(.+)$", url)
    if ssh:
        url = f"https://{ssh.group(1)}/{ssh.group(2)}"
    url = re.sub(r"^(https?://)[^/@]+@", r"\1", url)
    if url.endswith(".git"):
        url = url[: -len(".git")]
    return url


def clone_command(url, dest):
    """git argv for a shallow clone. ``--`` stops a URL from being read as an option."""
    return ["git", "clone", "--depth", "1", "--", url.strip(), str(dest)]


def clone_dest(url, scans_dir=SCANS_DIR, stamp=None):
    """~/VulnHunterScans/<repo>-<timestamp>/ for a repository given as a URL."""
    name = _normalize_repo_url(url).rstrip("/").rpartition("/")[2] or "repo"
    return Path(scans_dir) / f"{name}-{stamp or _timestamp()}"


def prepare_results_dir(target, stamp=None):
    """Create <target>/<name>_VULNHUNT_RESULTS_<YYYY-MM-DD-HHMMSS>, the folder the skill writes into."""
    target = Path(target)
    results = target / f"{target.name}_VULNHUNT_RESULTS_{stamp or _timestamp()}"
    results.mkdir()
    return results


def _run_git(target, *args):
    try:
        done = subprocess.run(["git", *args], cwd=str(target), capture_output=True, text=True,
                              timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def scan_metadata(target):
    """(branch label, repository URL) for the prompt, read from git.

    Branch label is "<branch> [<short sha>]", or "unknown" outside a git repo. The URL falls
    back to the folder name when there is no origin remote. Same fallbacks as the agent.
    """
    target = Path(target)
    branch = _run_git(target, "rev-parse", "--abbrev-ref", "HEAD")
    sha = _run_git(target, "rev-parse", "--short", "HEAD")
    branch_label = f"{branch} [{sha}]" if branch and sha else "unknown"
    repo_url = _normalize_repo_url(_run_git(target, "remote", "get-url", "origin")) or target.name
    return branch_label, repo_url


def build_prompt(target, results_dir, branch_label, repo_url):
    """The /vulnhunt kickoff prompt, with the metadata block that keeps the skill non-interactive."""
    tools = "/".join(t for t in ALLOWED_TOOLS if t != "Agent")
    return (
        f"/vulnhunt {target}{HEADLESS_NOTE}{READ_ONLY_NOTE}\n\n"
        "Pre-resolved scan metadata (use these literal values — do NOT "
        "run shell commands to recompute them):\n"
        f"- VULNHUNT_DIR: {results_dir}\n"
        f"- VULNHUNT_BRANCH: {branch_label}\n"
        f"- Repository URL: {repo_url}\n"
        f"- Bash is NOT available — use {tools} only."
    )


def build_env(provider, api_key="", base_env=None, model="", base_url=""):
    """Environment for the claude process.

    deepseek: routes the CLI to DeepSeek exactly as vulnhunt.sh does, and drops ANTHROPIC_API_KEY
    so a Claude key is never sent to DeepSeek. The key comes from the app, else DEEPSEEK_API_KEY.
    claude: uses the key from the app if given, else ANTHROPIC_API_KEY or the normal claude login.
    Any DeepSeek routing left in the shell is dropped so a Claude key only goes to Anthropic.
    model and base_url come from the API screen; blank keeps the defaults above.
    """
    env = dict(os.environ if base_env is None else base_env)
    if os.name == "nt":
        # Windows: the sandbox is unavailable in this app, so the CLI
        # must not fail when it cannot start one (Batch 5 fix).
        env["VULNHUNT_SANDBOX_FAIL_IF_UNAVAILABLE"] = "false"
    if provider == "deepseek":
        key = api_key or env.get("DEEPSEEK_API_KEY", "")
        if not key:
            raise ValueError("No DeepSeek API key. Connect one in the app or set DEEPSEEK_API_KEY.")
        env.pop("ANTHROPIC_API_KEY", None)
        flash = env.get("DEEPSEEK_FLASH_MODEL", DEEPSEEK_FLASH_MODEL)
        env.update({
            "ANTHROPIC_BASE_URL": base_url or env.get("DEEPSEEK_BASE_URL", DEEPSEEK_BASE_URL),
            "ANTHROPIC_AUTH_TOKEN": key,
            "ANTHROPIC_DEFAULT_OPUS_MODEL": model or env.get("DEEPSEEK_PRO_MODEL", DEEPSEEK_PRO_MODEL),
            "ANTHROPIC_DEFAULT_SONNET_MODEL": flash,
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": flash,
            "CLAUDE_CODE_SUBAGENT_MODEL": "inherit",
            "API_TIMEOUT_MS": "600000",
        })
    elif provider == "claude":
        for name in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"):
            env.pop(name, None)
        if api_key:
            env["ANTHROPIC_API_KEY"] = api_key
        if base_url:
            env["ANTHROPIC_BASE_URL"] = base_url
    else:
        raise ValueError(f"Unknown provider '{provider}'. Use 'claude' or 'deepseek'.")
    return env


def build_command(model="opus", tools=None):
    """claude argv for a headless run that streams JSON events to stdout. tools defaults to the scan's.

    The prompt is NOT in argv: it goes on stdin instead (see LiveScan._run). On Windows the
    claude command is a .cmd shim and cmd.exe cuts an argument off at its first newline, so a
    multi-line prompt passed as an argument would arrive truncated and the scan would fail.
    """
    return [
        "claude", "-p",
        "--model", model or "opus",
        "--output-format", "stream-json", "--verbose",
        "--permission-mode", "acceptEdits",
        "--allowedTools", ",".join(tools or ALLOWED_TOOLS),
        # --allowedTools only pre-approves; some read-only shell commands still run without it.
        # Deny Bash outright so a read-only scan never executes anything.
        "--disallowedTools", "Bash",
    ]


def prepare_verify_dir(results_dir, stamp=None):
    """Create <results>/verify_<YYYY-MM-DD-HHMMSS>, the output folder the verify skill needs to exist."""
    out = Path(results_dir) / f"verify_{stamp or _timestamp()}"
    out.mkdir()
    return out


def build_verify_prompt(repo, report, finding_ids, out):
    """The /vulnhunt-fix-verify kickoff, in the shape the agent's verify_runner uses. Paths are absolute."""
    return "\n".join([
        "/vulnhunt-fix-verify",
        "",
        "Arguments:",
        f"  repo:     {repo}",
        f"  report:   {report}",
        f"  fixed:    {','.join(finding_ids)}",
        f"  out:      {out}",
        "",
    ])


def read_verdicts(out):
    """{VULN id: (verdict, rationale)} from <out>/verify_disposition.json; {} if missing or unreadable."""
    try:
        data = json.loads((Path(out) / "verify_disposition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    verdicts = {}
    for item in data.get("dispositions", []) if isinstance(data, dict) else []:
        if isinstance(item, dict) and item.get("finding_id"):
            verdicts[str(item["finding_id"])] = (str(item.get("verdict", "INCONCLUSIVE")),
                                                 str(item.get("rationale", "")))
    return verdicts


def build_fix_prompt(results_dir, finding_id):
    """One-line kickoff for an interactive /vulnhunter-fix session in in-place mode."""
    return (f"/vulnhunter-fix Use the local VulnHunter results in RESULTS_PATH ({results_dir}) "
            f"in in-place mode. Start with {finding_id}.")


def python3_shim_name():
    """The python3 executable name on this platform."""
    return "python3.exe" if sys.platform == "win32" else "python3"


def python3_shim_dir(python=None, home=None):
    """Ensure a real ``python3`` executable exists, return its folder.

    The skill calls ``python3`` in about 30 places (preflight and every
    later phase), but Windows Python ships only ``python.exe`` and the
    ``python3`` name on Taha's machine is a Windows Store alias that
    opens the Store instead of running Python.  This creates a shim
    under ``~/.vulnhunter_gui/bin`` by hard-linking (or copying) the
    current Python executable to ``python3`` / ``python3.exe``, so the
    Fix subprocess can find a real ``python3`` on its PATH. On Windows inside a
    venv the base interpreter is used instead: a venv python.exe only runs next
    to its own pyvenv.cfg and a shim copied from it exits 106. The shim
    is for Fix only, inside the user's own home folder, and is
    idempotent: an existing shim file is reused.  Returns the folder
    Path, or None when the shim could not be created.
    """
    base = (Path(home) if home else Path.home()) / ".vulnhunter_gui" / "bin"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    target = base / python3_shim_name()
    if target.is_file():
        return base
    src = Path(python or sys.executable)
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        # Inside a venv, python.exe only runs next to its own pyvenv.cfg, so a shim
        # copied from it exits 106 ("failed to locate pyvenv.cfg"). Shim the base
        # interpreter instead: it runs standalone from anywhere.
        base_exe = getattr(sys, "_base_executable", None) or str(Path(sys.base_prefix) / "python.exe")
        src = Path(base_exe)
    try:
        try:
            os.link(src, target)
        except OSError:
            shutil.copy2(src, target)
    except OSError:
        return None
    return base if target.is_file() else None


def add_python3_shim_to_env(env, python=None, home=None):
    """Return a copy of ``env`` with the python3 shim dir first on PATH."""
    new_env = dict(env or {})
    shim_dir = python3_shim_dir(python=python, home=home)
    if shim_dir is not None:
        path = new_env.get("PATH", os.environ.get("PATH", ""))
        new_env["PATH"] = str(shim_dir) + os.pathsep + path if path else str(shim_dir)
    return new_env


def fix_env(provider, api_key="", model="", base_url="", results_dir="", base_env=None):
    """Environment for the fix session worker: the scan's provider routing, plus RESULTS_PATH.

    The fix skill's preflight refuses to run while a cloud key variable is set, so DEEPSEEK_API_KEY and
    ANTHROPIC_API_KEY are removed; DeepSeek still reaches its endpoint through ANTHROPIC_AUTH_TOKEN, and
    Claude uses the normal claude login.
    """
    env = build_env(provider, api_key, base_env, model=model, base_url=base_url)
    env.pop("DEEPSEEK_API_KEY", None)
    env.pop("ANTHROPIC_API_KEY", None)
    env["RESULTS_PATH"] = str(results_dir)
    return add_python3_shim_to_env(env)
