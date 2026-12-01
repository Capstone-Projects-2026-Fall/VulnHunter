"""Builds a real /vulnhunt scan for the GUI: target, results folder, prompt, environment and command.

No Qt here, so it can be tested on its own. The scan runs through the ``claude`` CLI, started the
same way vulnhunt.sh starts it, and uses the skill's agent-driven path (a "Pre-resolved scan
metadata" block) so it never stops to ask a question. The API key only ever goes into the
environment, never into the command line or a file.
"""
import json
import os
import re
import shlex
import subprocess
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


def build_command(prompt, model="opus", tools=None):
    """claude argv for a headless run that streams JSON events to stdout. tools defaults to the scan's."""
    return [
        "claude", "-p", prompt,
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


def fix_launcher(repo, results_dir, finding_id, provider, vulnhunt_sh, model="", base_url="", windows=False):
    """(file name, script text) that opens an interactive /vulnhunter-fix session in the scanned repo.

    The script holds no secret: the key comes from the shell (DEEPSEEK_API_KEY, or the claude login).
    macOS/Linux reuse vulnhunt.sh for the DeepSeek routing; Windows sets the same variables in cmd.
    """
    prompt = build_fix_prompt(results_dir, finding_id)
    if not windows:
        lines = ["#!/bin/bash", f"cd {shlex.quote(str(repo))} || exit 1",
                 f"export RESULTS_PATH={shlex.quote(str(results_dir))}"]
        if provider == "deepseek" and model:
            lines.append(f"export DEEPSEEK_PRO_MODEL={shlex.quote(model)}")
        if provider == "deepseek" and base_url:
            lines.append(f"export DEEPSEEK_BASE_URL={shlex.quote(base_url)}")
        lines.append(f"exec bash {shlex.quote(str(vulnhunt_sh))} {provider} {shlex.quote(prompt)}")
        return "vulnhunter-fix.command", "\n".join(lines) + "\n"
    lines = ["@echo off", f'cd /d "{repo}" || exit /b 1', f'set "RESULTS_PATH={results_dir}"']
    if provider == "deepseek":
        lines += [
            'if "%DEEPSEEK_API_KEY%"=="" (echo DEEPSEEK_API_KEY is not set. & pause & exit /b 1)',
            'set "ANTHROPIC_API_KEY="',
            f'set "ANTHROPIC_BASE_URL={base_url or DEEPSEEK_BASE_URL}"',
            'set "ANTHROPIC_AUTH_TOKEN=%DEEPSEEK_API_KEY%"',
            f'set "ANTHROPIC_DEFAULT_OPUS_MODEL={model or DEEPSEEK_PRO_MODEL}"',
            f'set "ANTHROPIC_DEFAULT_SONNET_MODEL={DEEPSEEK_FLASH_MODEL}"',
            f'set "ANTHROPIC_DEFAULT_HAIKU_MODEL={DEEPSEEK_FLASH_MODEL}"',
            'set "CLAUDE_CODE_SUBAGENT_MODEL=inherit"',
            'set "API_TIMEOUT_MS=600000"',
        ]
    lines.append(f'claude --model opus "{prompt}"')
    return "vulnhunter-fix.cmd", "\r\n".join(lines) + "\r\n"
