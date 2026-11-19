"""Read the logs of a VulnHunt run: what the orchestrator and each subagent did, and what it cost in tokens.

A scan session leaves ``orchestrator_session.jsonl`` and one ``subagents/agent-<id>.jsonl`` per agent
(Claude Code session logs). The orchestrator's Agent tool calls name each agent, and each log carries
timestamps, token usage and tool calls. This module turns them into an ``AgentRun``.

The logs are untrusted data and can be large: they are read line by line as JSON, nothing in them is
run, and damaged lines are counted and skipped. Token figures are summed as logged, and no price is
applied, so no cost is shown.
"""

import json
import re
import statistics
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ORCHESTRATOR_FILE = "orchestrator_session.jsonl"
MAX_LOG_BYTES = 200 * 1024 * 1024  # per file
RUN_ID_RE = re.compile(r"[\w.-]+_VULNHUNT_RESULTS_[\w-]+")
HANDBACK_TOOL = "SubagentHandback"
HANDBACK_LIMIT = 800

# Heuristics for "worth a look". They are signals, not verdicts: a heavy agent may simply have had more to do.
REPEAT_LIMIT = 3  # the same tool call with the same input this many times looks like a loop
HEAVY_FACTOR = 2.5  # output tokens as a multiple of the median agent's
MIN_AGENTS_FOR_HEAVY = 4

PHASES = [  # (pattern in the agent's description, phase name)
    (re.compile(r"recon", re.I), "Recon"),
    (re.compile(r"sink", re.I), "Hunt"),
    (re.compile(r"trace", re.I), "Hunt"),
    (re.compile(r"verif", re.I), "Verify"),
    (re.compile(r"reproduc|exploit|fix|test", re.I), "Fix"),
    (re.compile(r"sweep", re.I), "Sweep"),
]


class LogsError(Exception):
    """The folder is not a readable set of VulnHunt agent logs."""


@dataclass
class AgentActivity:
    agent_id: str
    name: str
    phase: str
    started: datetime = None
    ended: datetime = None
    model: str = ""
    messages: int = 0
    tool_counts: dict = field(default_factory=dict)
    tool_errors: int = 0
    max_repeat: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    handback: str = ""
    has_handback: bool = False

    @property
    def seconds(self):
        return max((self.ended - self.started).total_seconds(), 0.0) if self.started and self.ended else 0.0

    @property
    def work_tokens(self):
        """Tokens the agent read fresh or wrote: input, output and cache creation. Cache reads are separate."""
        return self.input_tokens + self.output_tokens + self.cache_creation_tokens

    @property
    def tool_calls(self):
        return sum(self.tool_counts.values())


@dataclass
class AgentRun:
    folder: Path
    run_id: str = ""
    orchestrator: AgentActivity = None
    agents: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    @property
    def everyone(self):
        return [self.orchestrator] + self.agents if self.orchestrator else list(self.agents)

    @property
    def started(self):
        times = [a.started for a in self.everyone if a.started]
        return min(times) if times else None

    @property
    def ended(self):
        times = [a.ended for a in self.everyone if a.ended]
        return max(times) if times else None

    @property
    def wall_seconds(self):
        return (self.ended - self.started).total_seconds() if self.started and self.ended else 0.0

    @property
    def work_tokens(self):
        return sum(a.work_tokens for a in self.everyone)

    @property
    def output_tokens(self):
        return sum(a.output_tokens for a in self.everyone)

    @property
    def cache_read_tokens(self):
        return sum(a.cache_read_tokens for a in self.everyone)

    def flags(self, agent):
        """Short labels for what deserves a look about one subagent."""
        found = []
        if not agent.has_handback:
            found.append("No handback")
        if agent.max_repeat >= REPEAT_LIMIT:
            found.append("Repeats")
        outputs = [a.output_tokens for a in self.agents]
        if len(outputs) >= MIN_AGENTS_FOR_HEAVY:
            median = statistics.median(outputs)
            if median and agent.output_tokens >= HEAVY_FACTOR * median:
                found.append("Heavy")
        return found

    def flag_reason(self, agent, flag):
        if flag == "No handback":
            return "The agent's log ends without handing a result back to the orchestrator."
        if flag == "Repeats":
            return f"The same tool call with the same input was made {agent.max_repeat} times, which can mean a loop."
        median = statistics.median([a.output_tokens for a in self.agents]) if self.agents else 0
        ratio = agent.output_tokens / median if median else 0
        return f"Wrote {ratio:.1f} times the median agent's output tokens. It may simply have had more to do."


def format_tokens(count):
    if count >= 1_000_000:
        return f"{count / 1_000_000:.2f}M"
    if count >= 1_000:
        return f"{count / 1_000:.0f}k"
    return str(count)


def format_duration(seconds):
    if seconds >= 90:
        return f"{round(seconds / 60)} min"
    return f"{round(seconds)} s"


def _phase(description):
    for pattern, name in PHASES:
        if pattern.search(description or ""):
            return name
    return "Other"


def _time(text):
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _read(path):
    """Yield the JSON objects of a log file, skipping lines that are damaged. Returns (objects, bad line count)."""
    if path.stat().st_size > MAX_LOG_BYTES:
        raise LogsError(f"{path.name} is too large to read.")
    objects, bad = [], 0
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(value, dict):
                objects.append(value)
            else:
                bad += 1
    return objects, bad


def _blocks(entry):
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _activity(agent_id, name, entries):
    activity = AgentActivity(agent_id=agent_id, name=name, phase=_phase(name))
    models, tools, calls = Counter(), Counter(), Counter()
    for entry in entries:
        stamp = _time(entry.get("timestamp"))
        if stamp:
            activity.started = min(activity.started, stamp) if activity.started else stamp
            activity.ended = max(activity.ended, stamp) if activity.ended else stamp
        message = entry.get("message") if isinstance(entry.get("message"), dict) else {}
        if entry.get("type") == "assistant":
            activity.messages += 1
            if message.get("model"):
                models[message["model"]] += 1
            usage = message.get("usage") if isinstance(message.get("usage"), dict) else {}
            for attr, key in (("input_tokens", "input_tokens"), ("output_tokens", "output_tokens"),
                              ("cache_creation_tokens", "cache_creation_input_tokens"),
                              ("cache_read_tokens", "cache_read_input_tokens")):
                value = usage.get(key)
                if isinstance(value, int):
                    setattr(activity, attr, getattr(activity, attr) + value)
        for block in _blocks(entry):
            if block.get("type") == "tool_use":
                tool = str(block.get("name", "?"))
                if tool == HANDBACK_TOOL:
                    activity.has_handback = True
                    text = block.get("input", {}).get("message", "") if isinstance(block.get("input"), dict) else ""
                    activity.handback = str(text)[:HANDBACK_LIMIT]
                else:
                    tools[tool] += 1
                    calls[(tool, json.dumps(block.get("input"), sort_keys=True, default=str))] += 1
            elif block.get("type") == "tool_result" and block.get("is_error"):
                activity.tool_errors += 1
    activity.tool_counts = dict(tools)
    activity.max_repeat = max(calls.values(), default=0)
    activity.model = models.most_common(1)[0][0] if models else ""
    return activity


def _find_logs_dir(folder):
    """The folder holding orchestrator_session.jsonl: the folder itself, or its ``logs`` child."""
    if (folder / ORCHESTRATOR_FILE).is_file():
        return folder
    if (folder / "logs" / ORCHESTRATOR_FILE).is_file():
        return folder / "logs"
    raise LogsError("No agent logs found: expected orchestrator_session.jsonl in this folder or its logs folder.")


def parse_agent_logs(path):
    """Read a logs folder into an AgentRun. Raises LogsError if it is not a set of VulnHunt agent logs."""
    folder = Path(path)
    if not folder.is_dir():
        raise LogsError("That is not a folder.")
    logs = _find_logs_dir(folder)
    try:
        orchestrator_entries, bad = _read(logs / ORCHESTRATOR_FILE)
    except OSError as error:
        raise LogsError(f"Could not read the orchestrator log: {error.strerror or error}") from error
    run = AgentRun(folder=logs)
    if bad:
        run.warnings.append(f"{bad} damaged lines in {ORCHESTRATOR_FILE} were skipped.")

    names, run_ids = {}, Counter()
    for entry in orchestrator_entries:
        result = entry.get("toolUseResult")
        if isinstance(result, dict) and result.get("agentId"):
            names[str(result["agentId"])] = str(result.get("description") or "")
        message = entry.get("message")
        if entry.get("type") == "user" and isinstance(message, dict):
            for found in RUN_ID_RE.findall(json.dumps(message.get("content"), default=str)[:50000]):
                run_ids[found] += 1
    run.run_id = run_ids.most_common(1)[0][0] if run_ids else ""
    run.orchestrator = _activity("orchestrator", "Orchestrator", orchestrator_entries)
    run.orchestrator.phase = "Orchestrator"

    subagents = logs / "subagents"
    files = sorted(subagents.glob("agent-*.jsonl")) if subagents.is_dir() else []
    for file in files:
        agent_id = file.stem.removeprefix("agent-")
        try:
            entries, bad = _read(file)
        except (OSError, LogsError) as error:
            run.warnings.append(f"{file.name}: {error}")
            continue
        if bad:
            run.warnings.append(f"{bad} damaged lines in {file.name} were skipped.")
        name = names.get(agent_id) or f"Agent {agent_id[:8]}"
        run.agents.append(_activity(agent_id, name, entries))
    run.agents.sort(key=lambda a: (a.started is None, a.started))
    launched = set(names)
    missing = sorted(launched - {a.agent_id for a in run.agents})
    if missing:
        run.warnings.append(f"{len(missing)} agent(s) launched by the orchestrator have no log file.")
    if not run.agents:
        run.warnings.append("No subagent logs were found.")
    return run
