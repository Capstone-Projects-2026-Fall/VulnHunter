"""Runs one interactive /vulnhunter-fix session for the GUI's Fix session window (gui/fix_session.py).

The window starts this script with the provider routing already in its environment (and with
DEEPSEEK_API_KEY / ANTHROPIC_API_KEY removed, which the fix skill's preflight requires). It uses the
Claude Agent SDK so the skill's questions and permission requests come back here instead of a terminal.

Talks to the window in JSON lines.
  stdout: {"type": "line", "text"}                      a log line
          {"type": "ask", "id", "questions"}            AskUserQuestion: show the questions, wait for "answer"
          {"type": "permission", "id", "tool", "input"} a tool that is not auto-allowed: wait for "permission"
          {"type": "waiting"}                           the turn ended: wait for "reply" or "end"
          {"type": "done", "ok", "message"}             the session is over
  stdin:  {"type": "answer", "id", "answers"}           {question text: label, [labels] or typed text}
          {"type": "permission", "id", "allow", "message"}
          {"type": "reply", "text"}
          {"type": "end"}
"""
import asyncio
import itertools
import json
import sys
import threading

# Shell commands, reads and sub-agents run without asking (every command is shown in the log);
# edits inside the repo are allowed by acceptEdits. Anything else comes to the window as a permission card.
AUTO_ALLOWED = ["Bash", "Read", "Glob", "Grep", "Agent", "Skill", "TodoWrite"]
PREVIEW_CHARS = 2000


def emit(**event):
    print(json.dumps(event), flush=True)


def describe(message, seen):
    """Log lines for one SDK message. seen keeps state (the init line is shown once)."""
    from claude_agent_sdk import (
        AssistantMessage, ResultMessage, SystemMessage, TextBlock, ToolResultBlock, ToolUseBlock, UserMessage,
    )
    lines = []
    if isinstance(message, SystemMessage) and message.subtype == "init" and not seen.get("init"):
        seen["init"] = True
        lines.append(f"Started: model {message.data.get('model', '?')}")
    elif isinstance(message, AssistantMessage):
        prefix = "  [agent] " if message.parent_tool_use_id else ""
        for block in message.content:
            if isinstance(block, TextBlock) and block.text.strip():
                lines.append(prefix + block.text.strip())
            elif isinstance(block, ToolUseBlock):
                args = block.input or {}
                if block.name == "AskUserQuestion":
                    continue  # shown as a question card
                if block.name == "Bash":
                    lines.append(f"{prefix}$ {args.get('command', '')}")
                elif block.name in ("Read", "Write", "Edit") and args.get("file_path"):
                    lines.append(f"{prefix}{block.name} {args['file_path']}")
                elif block.name in ("Grep", "Glob"):
                    lines.append(f"{prefix}{block.name} {args.get('pattern', '')}".rstrip())
                elif block.name in ("Agent", "Task"):
                    lines.append(f"{prefix}Agent: {args.get('description', '')}".rstrip())
                elif block.name == "Skill":
                    lines.append(f"{prefix}Skill: {args.get('skill') or args.get('command', '')}".rstrip())
                else:
                    lines.append(f"{prefix}{block.name}")
    elif isinstance(message, UserMessage) and isinstance(message.content, list):
        for block in message.content:
            if isinstance(block, ToolResultBlock) and block.is_error:
                content = block.content
                if isinstance(content, list):
                    content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
                first = (str(content or "").strip().splitlines() or ["tool error"])[0]
                lines.append(f"  ! {first[:300]}")
    elif isinstance(message, ResultMessage) and message.is_error:
        lines.append(f"The turn ended with an error: {message.subtype}")
    return lines


def preview(data):
    text = json.dumps(data, indent=2, default=str)
    return text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + "\n..."


async def run(config):
    try:
        from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient
        from claude_agent_sdk.types import PermissionResultAllow, PermissionResultDeny
    except ImportError:
        emit(type="done", ok=False,
             message="The Claude Agent SDK is not installed. Run: .venv/bin/python -m pip install claude-agent-sdk")
        return

    loop = asyncio.get_running_loop()
    pending = {}  # request id -> future for the window's answer
    replies = asyncio.Queue()  # reply text, or None to end
    ids = itertools.count(1)

    def on_input(raw):
        try:
            msg = json.loads(raw)
        except ValueError:
            return
        kind = msg.get("type")
        if kind in ("answer", "permission"):
            future = pending.pop(str(msg.get("id")), None)
            if future is not None and not future.done():
                future.set_result(msg)
        elif kind == "reply":
            replies.put_nowait(str(msg.get("text", "")))
        elif kind == "end":
            replies.put_nowait(None)

    def read_stdin():  # a thread, so this works the same on macOS and Windows
        for raw in sys.stdin:
            loop.call_soon_threadsafe(on_input, raw)
        loop.call_soon_threadsafe(replies.put_nowait, None)

    threading.Thread(target=read_stdin, daemon=True).start()

    async def ask_window(kind, **payload):
        request_id = str(next(ids))
        future = loop.create_future()
        pending[request_id] = future
        emit(type=kind, id=request_id, **payload)
        return await future

    async def can_use_tool(tool_name, input_data, context):
        if tool_name == "AskUserQuestion":
            questions = input_data.get("questions", [])
            msg = await ask_window("ask", questions=questions)
            return PermissionResultAllow(updated_input={"questions": questions, "answers": msg.get("answers", {})})
        msg = await ask_window("permission", tool=tool_name, input=preview(input_data))
        if msg.get("allow"):
            return PermissionResultAllow(updated_input=input_data)
        return PermissionResultDeny(message=msg.get("message") or "The user declined this action.")

    options = ClaudeAgentOptions(
        cwd=config["repo"],
        model=config.get("model") or "opus",
        permission_mode="acceptEdits",
        allowed_tools=AUTO_ALLOWED,
        setting_sources=["user"],  # the installed skills; never the scanned repo's own settings
        can_use_tool=can_use_tool,
        cli_path=config.get("cli") or None,
    )
    seen = {}
    try:
        async with ClaudeSDKClient(options) as client:
            prompt = config["prompt"]
            while prompt is not None:
                emit(type="line", text=f"> {prompt}")
                await client.query(prompt)
                async for message in client.receive_response():
                    for line in describe(message, seen):
                        emit(type="line", text=line)
                emit(type="waiting")
                prompt = await replies.get()
    except Exception as e:  # report anything the SDK raises to the window instead of a traceback
        emit(type="done", ok=False, message=f"The fix session stopped: {e}")
        return
    emit(type="done", ok=True, message="Session ended.")


def main():
    config = json.loads(sys.argv[1])
    asyncio.run(run(config))


if __name__ == "__main__":
    main()
