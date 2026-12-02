"""A stand-in for the `claude` command, for tests. It never contacts any service.

It reads the arguments the GUI passes, finds the results folder named in the prompt (VULNHUNT_DIR), writes a small
VulnHunt report there, and prints stream-json events in the shape of a real run. FAKE_CLAUDE_MODE picks what it does:
ok, no_report, rate_limit, auth, slow, echo_key, crash. FAKE_CLAUDE_RECORD names a file to save what it was given to.
"""

import json
import os
import re
import sys
import time

REPORT = """# VulnHunter Security Audit Report

**Run ID**: {run_id}
**Repository**: https://github.com/example-org/live-app
**Audit Date**: 2026-11-30
**Branch**: main [abc1234]
**Model**: claude-opus-4-8
**Findings Summary**: 0 High+, 1 High, 0 Medium, 1 Low, 0 Informational

## Summary

| ID | Title | CWE | Severity | Status |
|---|---|---|---|---|
| VULN-001 | Command injection in run.py | CWE-78 | High | Confirmed |
| VULN-002 | Path traversal in files.py | CWE-22 | Low | Confirmed |

### [VULN-001] Command injection in run.py
| Field | Value |
|---|---|
| **Title** | Command injection in run.py |
| **CWE** | CWE-78: OS command injection |
| **Severity** | High |
| **Location** | app/run.py:10 |
| **Entry Point** | python run.py <arg> |
| **Data Flow** | arg to cmd to os.system |
| **Impact** | Arbitrary commands run as the operator. |
| **Fix** | Use subprocess.run with a list and no shell. |
| **Root Cause** | RC-1: shell string built from input |
| **Status** | Confirmed |

### [VULN-002] Path traversal in files.py
| Field | Value |
|---|---|
| **Title** | Path traversal in files.py |
| **CWE** | CWE-22 |
| **Severity** | Low |
| **Location** | app/files.py:5 |
| **Impact** | Files are written outside the output folder. |
| **Fix** | Resolve the path and check it. |
| **Status** | Confirmed |
"""


def emit(event):
    print(json.dumps(event), flush=True)


def assistant(text=None, agent=None, usage=None):
    content = []
    if text:
        content.append({"type": "text", "text": text})
    if agent:
        content.append({"type": "tool_use", "name": "Agent", "id": "t1", "input": {"description": agent}})
    emit({"type": "assistant", "message": {"model": "claude-opus-4-8", "content": content,
                                           "usage": usage or {"input_tokens": 10, "output_tokens": 50,
                                                              "cache_creation_input_tokens": 1000,
                                                              "cache_read_input_tokens": 4000}}})


def main():
    args = sys.argv[1:]
    mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
    prompt = args[args.index("-p") + 1] if "-p" in args and not args[args.index("-p") + 1].startswith("--") else None
    if prompt is None:
        prompt = sys.stdin.read()
    record = os.environ.get("FAKE_CLAUDE_RECORD")
    if record:
        keys = {k: os.environ[k] for k in os.environ if k.startswith("ANTHROPIC_") or k.startswith("CLAUDE_CODE_")
                or k == "API_TIMEOUT_MS"}
        with open(record, "w", encoding="utf-8") as handle:
            json.dump({"args": args, "prompt": prompt, "env": keys, "cwd": os.getcwd(),
                       "stdin_used": "-p" in args and args[args.index("-p") + 1].startswith("--")}, handle)
    match = re.search(r"VULNHUNT_DIR: (.+)", prompt)
    results_dir = match.group(1).strip() if match else None

    emit({"type": "system", "subtype": "init", "model": "claude-opus-4-8"})
    if mode == "crash":
        print("Claude Code could not start", file=sys.stderr, flush=True)
        sys.exit(1)
    assistant("Starting the scan.")
    assistant(agent="Phase 1 recon")
    if mode == "slow":
        time.sleep(30)
    if mode == "echo_key":
        assistant("The key is " + os.environ.get("ANTHROPIC_API_KEY", os.environ.get("ANTHROPIC_AUTH_TOKEN", "")))
    if mode in ("loop", "loop_slow"):
        for _ in range(4):  # the same Read, again and again
            emit({"type": "assistant", "parent_tool_use_id": "t1", "message": {"content": [
                {"type": "tool_use", "name": "Read", "id": "r1", "input": {"file_path": "/repo/app/files.py"}}],
                "usage": {"input_tokens": 10, "output_tokens": 50, "cache_creation_input_tokens": 300000}}})
        if mode == "loop_slow":
            time.sleep(90)  # long enough for a test to act on the warning under load
    assistant(agent="INJ trace SG-1")
    assistant(agent="Phase 2b verify")
    assistant(agent="Phase 3 reproduce/test/fix")
    if mode != "no_report" and results_dir and mode not in ("rate_limit", "auth"):
        os.makedirs(results_dir, exist_ok=True)
        with open(os.path.join(results_dir, "README.md"), "w", encoding="utf-8") as handle:
            handle.write(REPORT.format(run_id=os.path.basename(results_dir)))
    result = {"type": "result", "subtype": "success", "is_error": False, "result": "Done.", "num_turns": 4,
              "total_cost_usd": 1.25, "duration_api_ms": 1000,
              "modelUsage": {"claude-opus-4-8": {"inputTokens": 100, "outputTokens": 2000,
                                                 "cacheReadInputTokens": 50000, "cacheCreationInputTokens": 8000}}}
    if mode == "rate_limit":
        result.update(is_error=True, subtype="error", api_error_status=429, result="Rate limited")
    if mode == "auth":
        result.update(is_error=True, subtype="error", api_error_status=401, result="Invalid API key")
    if mode == "no_report":
        result["result"] = "I could not write the report."
    emit(result)
    sys.exit(1 if mode in ("rate_limit", "auth") else 0)


if __name__ == "__main__":
    main()
