"""The activity history: what happened in the app, when, and why.

Every scan that finishes, every import, and every decision on a finding adds one event. Events are kept newest first,
saved in the app's settings, and shown as Recent activity on Reports and as the History inside each finding.
"""

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

SETTINGS_KEY = "activity/events"
MAX_EVENTS = 500
KINDS = ("scan", "imported", "fix_accepted", "verified", "disputed", "deleted")


@dataclass
class Event:
    when: str  # ISO time, e.g. 2026-11-30T10:42:11
    kind: str
    repo: str = ""
    finding_id: str = ""
    text: str = ""


def now_iso(now=None):
    return (now or datetime.now()).strftime("%Y-%m-%dT%H:%M:%S")


def parse_when(text):
    try:
        return datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def when_label(event):
    moment = parse_when(event.when)
    return f"{moment:%b} {moment.day}, {moment:%H:%M}" if moment else str(event.when)


def make_event(kind, repo="", finding_id="", text="", now=None):
    return Event(now_iso(now), kind, repo, finding_id, text)


def finding_event(repo, finding, now=None):
    """The event for a decision just made on a finding, or None if its status is not one that is recorded."""
    status = finding.status
    if status == "Fix accepted":
        return make_event("fix_accepted", repo, finding.id, f"{finding.id} fix accepted", now)
    if status == "Verified":
        return make_event("verified", repo, finding.id, f"{finding.id} verified", now)
    if status == "Disputed":
        detail = f": {finding.reason}" if finding.reason else ""
        note = f". Note: {finding.note}" if finding.note else ""
        return make_event("disputed", repo, finding.id, f"{finding.id} disputed{detail}{note}", now)
    return None


def scan_event(record, now=None):
    count = len(record.findings)
    noun = "finding" if count == 1 else "findings"
    if record.mode == "Imported":
        return make_event("imported", record.repo, "", f"Imported results: {record.repo}, {count} {noun}", now)
    return make_event("scan", record.repo, "", f"Scan finished: {record.repo}, {count} {noun}, {record.model}", now)


def deleted_event(record, now=None):
    return make_event("deleted", record.repo, "", f"Deleted the {record.date} scan of {record.repo}", now)


def add(events, event):
    """The list with the new event first, trimmed to the most recent MAX_EVENTS."""
    return ([event] + list(events))[:MAX_EVENTS]


def for_finding(events, repo, finding_id, limit=5):
    return [e for e in events if e.finding_id == finding_id and e.repo == repo][:limit]


def recent(events, limit=12):
    return list(events)[:limit]


def last_days(events, days=7, now=None):
    """How many events of each kind happened in the last `days` days."""
    cutoff = (now or datetime.now()) - timedelta(days=days)
    counts = Counter()
    for event in events:
        moment = parse_when(event.when)
        if moment and moment >= cutoff:
            counts[event.kind] += 1
    return counts


def load_events(settings):
    """Saved events, newest first. Damaged or unexpected data is ignored, never raised."""
    try:
        data = json.loads(settings.value(SETTINGS_KEY, "[]", type=str) or "[]")
    except (TypeError, ValueError):
        return []
    events = []
    for item in data if isinstance(data, list) else []:
        if isinstance(item, dict) and isinstance(item.get("when"), str) and isinstance(item.get("kind"), str):
            events.append(Event(item["when"], item["kind"], str(item.get("repo", "")),
                                str(item.get("finding_id", "")), str(item.get("text", ""))))
    return events[:MAX_EVENTS]


def save_events(settings, events):
    settings.setValue(SETTINGS_KEY, json.dumps([asdict(e) for e in list(events)[:MAX_EVENTS]]))
    settings.sync()
