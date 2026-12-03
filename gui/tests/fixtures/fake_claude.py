"""Stands in for the claude CLI in tests: prints stream-json events and writes a results README.

FAKE_CLAUDE_MODE: "ok" (default) writes the sample report, "sleep" waits to be stopped,
"fail" exits with code 3 before writing anything.
A /vulnhunt-fix-verify prompt writes verify_disposition.json instead, with FAKE_VERDICT (default FIXED).
"""
import json
import os
import re
import sys
import time
from pathlib import Path


def emit(event):
    print(json.dumps(event), flush=True)


args = sys.argv[1:]
# The prompt arrives on stdin, exactly as the real CLI gets it: `claude -p`
# with no prompt argument reads stdin. (It used to be an argv item, but on
# Windows cmd.exe cuts a .cmd argument off at its first newline, so the
# multi-line prompt arrived truncated and the scan failed.)
prompt = sys.stdin.read()
mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
print("⚠ claude.ai connectors are disabled because ANTHROPIC_API_KEY is set", file=sys.stderr, flush=True)
emit({"type": "system", "subtype": "init", "model": "fake-model"})
if mode == "sleep":
    time.sleep(60)
    sys.exit(0)
if mode == "fail":
    print("fake failure", file=sys.stderr, flush=True)
    sys.exit(3)

if prompt.startswith("/vulnhunt-fix-verify"):
    out = Path(re.search(r"out:\s+(.+)", prompt).group(1).strip())
    ids = re.search(r"fixed:\s+(.+)", prompt).group(1).strip().split(",")
    tools = args[args.index("--allowedTools") + 1].split(",")
    ok = "Edit" in tools and "Bash" not in tools and out.is_dir() and Path.cwd() == out.parent.parent
    verdict = os.environ.get("FAKE_VERDICT", "FIXED") if ok else "INCONCLUSIVE"
    (out / "verify_disposition.json").write_text(json.dumps({"schema_version": "1", "dispositions": [
        {"finding_id": i, "verdict": verdict, "rationale": "fake rationale"} for i in ids]}))
    emit({"type": "result", "subtype": "success", "is_error": False, "usage": {"input_tokens": 10}})
    sys.exit(0)

results = Path(re.search(r"VULNHUNT_DIR: (.+)", prompt).group(1).strip())
expected = os.environ.get("FAKE_EXPECT_KEY", "")
checks = {
    "auth_token": os.environ.get("ANTHROPIC_AUTH_TOKEN") == expected,
    "no_claude_key": "ANTHROPIC_API_KEY" not in os.environ,
    "key_not_in_args": bool(expected) and expected not in " ".join(args),
    "cwd_is_target": Path.cwd() == results.parent,
    "no_bash": "Bash" not in args[args.index("--allowedTools") + 1].split(","),
    "bash_denied": "Bash" in args[args.index("--disallowedTools") + 1].split(","),
}
emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "checks " + json.dumps(checks, sort_keys=True)}]}})
(results / "phase1_output.md").write_text("recon\n")
emit({"type": "assistant", "message": {"content": [
    {"type": "tool_use", "name": "Write", "input": {"file_path": str(results / "phase1_output.md")}}]}})
# A background agent finishing starts a second turn, with its own init and result.
emit({"type": "result", "subtype": "success", "is_error": False, "usage": {"input_tokens": 200000, "output_tokens": 50000}})
emit({"type": "system", "subtype": "init", "model": "fake-model"})
(results / "README.md").write_text(Path(os.environ["FAKE_README"]).read_text())
emit({"type": "assistant", "message": {"content": [
    {"type": "tool_use", "name": "Write", "input": {"file_path": str(results / "README.md")}}]}})
emit({"type": "result", "subtype": "success", "is_error": False, "duration_ms": 1140000,
      "usage": {"input_tokens": 1200000, "output_tokens": 50000, "cache_read_input_tokens": 500000}})
