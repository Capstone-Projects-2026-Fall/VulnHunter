"""Stands in for the claude CLI in tests: prints stream-json events and writes a results README.

FAKE_CLAUDE_MODE: "ok" (default) writes the sample report, "sleep" waits to be stopped,
"fail" exits with code 3 before writing anything.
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
prompt = args[args.index("-p") + 1]
mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
print("⚠ claude.ai connectors are disabled because ANTHROPIC_API_KEY is set", file=sys.stderr, flush=True)
emit({"type": "system", "subtype": "init", "model": "fake-model"})
if mode == "sleep":
    time.sleep(60)
    sys.exit(0)
if mode == "fail":
    print("fake failure", file=sys.stderr, flush=True)
    sys.exit(3)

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
