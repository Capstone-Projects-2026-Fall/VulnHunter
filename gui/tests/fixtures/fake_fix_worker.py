"""Stands in for gui/fix_worker.py in tests: a scripted session that asks a question, asks for a
permission, waits for a reply, reports a pull request, then waits to be ended."""
import json
import os
import sys
from pathlib import Path


def emit(**event):
    print(json.dumps(event), flush=True)


def read():
    line = sys.stdin.readline()
    return json.loads(line) if line else {"type": "end"}


config = json.loads(sys.argv[1])
env_ok = ("DEEPSEEK_API_KEY" not in os.environ and "ANTHROPIC_API_KEY" not in os.environ
          and os.environ.get("ANTHROPIC_AUTH_TOKEN") == os.environ.get("FAKE_EXPECT_KEY")
          and bool(os.environ.get("RESULTS_PATH")) and Path.cwd() == Path(config["repo"]).resolve())
emit(type="line", text=f"env ok: {env_ok}")
emit(type="line", text=f"prompt: {config['prompt']}")
emit(type="ask", id="1", questions=[{
    "question": "Proceed to Phase 2?", "header": "Checkpoint", "multiSelect": False,
    "options": [{"label": "Approve", "description": "Plan the fix"}, {"label": "Pause", "description": "Stop here"}]}])
emit(type="line", text=f"got answer: {json.dumps(read().get('answers'))}")
emit(type="ask", id="1b", questions=[{
    "question": "Which findings should I fix?", "header": "Scope", "multiSelect": True,
    "options": [{"label": "#1 — VULN-001 — SQL injection", "description": "High+, CWE-89"},
                {"label": "#2 — VULN-002 — command injection", "description": "High+, CWE-78"}]}])
emit(type="line", text=f"got scope: {json.dumps(read().get('answers'))}")
emit(type="permission", id="2", tool="WebFetch", input='{"url": "https://example.com"}')
emit(type="line", text=f"got permission: {read().get('allow')}")
emit(type="waiting")
emit(type="line", text=f"got reply: {read().get('text')}")
state = Path(config["repo"]) / ".vulnhunter-fix" / "state"
state.mkdir(parents=True, exist_ok=True)
(state / "VULN-001_result.json").write_text(json.dumps({"vuln_id": "VULN-001", "status": "VERIFIED_FULL"}))
emit(type="line", text="Opened https://github.com/me/toy-app/pull/7")
emit(type="waiting")
read()
emit(type="done", ok=True, message="Session ended.")
