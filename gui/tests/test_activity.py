"""Tests for the activity history data: building events, keeping them, saving them, and counting them."""

from datetime import datetime, timedelta

import pytest
from PyQt5.QtCore import QSettings

from gui.data import activity as ac
from gui.data.mock_data import Finding, ScanRecord

NOW = datetime(2026, 11, 30, 10, 42, 11)


def finding(status, reason="", note=""):
    return Finding("VULN-006", "High", "t", "a.py:1", status, "CWE-78", reason=reason, note=note)


def test_decisions_become_readable_events():
    accepted = ac.finding_event("org/api", finding("Fix accepted"), NOW)
    assert (accepted.kind, accepted.text, accepted.when) == ("fix_accepted", "VULN-006 fix accepted", "2026-11-30T10:42:11")
    assert ac.finding_event("org/api", finding("Verified"), NOW).text == "VULN-006 verified"
    disputed = ac.finding_event("org/api", finding("Disputed", "Fix would break the system", "Breaks the cluster"), NOW)
    assert disputed.kind == "disputed"
    assert disputed.text == "VULN-006 disputed: Fix would break the system. Note: Breaks the cluster"
    assert ac.finding_event("org/api", finding("Disputed"), NOW).text == "VULN-006 disputed"
    assert ac.finding_event("org/api", finding("Open"), NOW) is None  # only recorded decisions make events


def test_scans_imports_and_deletes_become_events():
    scan = ScanRecord("org/api", "Claude Opus", "Live", "Nov 30, 2026", [finding("Open")] * 2, [])
    assert ac.scan_event(scan, NOW).text == "Scan finished: org/api, 2 findings, Claude Opus"
    assert ac.scan_event(ScanRecord("org/api", "m", "Demo", "d", [finding("Open")], []), NOW).text.endswith("1 finding, m")
    imported = ac.scan_event(ScanRecord("org/web", "Claude Opus", "Imported", "d", [], []), NOW)
    assert imported.kind == "imported" and imported.text == "Imported results: org/web, 0 findings"
    assert ac.deleted_event(scan, NOW).text == "Deleted the Nov 30, 2026 scan of org/api"


def test_events_are_kept_newest_first_and_trimmed():
    events = []
    for i in range(ac.MAX_EVENTS + 20):
        events = ac.add(events, ac.make_event("scan", text=f"e{i}", now=NOW))
    assert len(events) == ac.MAX_EVENTS and events[0].text == f"e{ac.MAX_EVENTS + 19}"
    assert [e.text for e in ac.recent(events, 3)] == [f"e{ac.MAX_EVENTS + 19}", f"e{ac.MAX_EVENTS + 18}",
                                                       f"e{ac.MAX_EVENTS + 17}"]


def test_history_for_one_finding_ignores_other_findings_and_repos():
    events = [ac.make_event("verified", "org/api", "VULN-001", "a", NOW), ac.make_event("disputed", "org/web", "VULN-001", "b", NOW),
              ac.make_event("verified", "org/api", "VULN-002", "c", NOW), ac.make_event("fix_accepted", "org/api", "VULN-001", "d", NOW)]
    assert [e.text for e in ac.for_finding(events, "org/api", "VULN-001")] == ["a", "d"]
    assert ac.for_finding(events, "org/api", "VULN-001", limit=1)[0].text == "a"
    assert ac.for_finding([], "org/api", "VULN-001") == []


def test_the_last_seven_days_are_counted_by_kind():
    events = [ac.make_event("scan", now=NOW - timedelta(days=1)), ac.make_event("scan", now=NOW - timedelta(days=6, hours=23)),
              ac.make_event("scan", now=NOW - timedelta(days=8)), ac.make_event("disputed", now=NOW),
              ac.Event("garbage", "verified")]
    counts = ac.last_days(events, 7, NOW)
    assert counts["scan"] == 2 and counts["disputed"] == 1 and counts["verified"] == 0


def test_times_are_shown_briefly_and_odd_times_are_kept_as_written():
    assert ac.when_label(ac.make_event("scan", now=NOW)) == "Nov 30, 10:42"
    assert ac.when_label(ac.Event("sometime", "scan")) == "sometime"
    assert ac.parse_when("2026-13-45T99:00:00") is None


def test_events_survive_a_restart_and_damaged_data_is_ignored(tmp_path):
    settings = QSettings(str(tmp_path / "a.ini"), QSettings.IniFormat)
    events = ac.add(ac.add([], ac.make_event("scan", "org/api", "", "one", NOW)), ac.make_event("verified", "org/api", "V-1", "two", NOW))
    ac.save_events(settings, events)
    again = ac.load_events(QSettings(str(tmp_path / "a.ini"), QSettings.IniFormat))
    assert [e.text for e in again] == ["two", "one"] and again[0].finding_id == "V-1"
    for bad in ("{not json", "[1, 2, null]", '{"a": 1}', '[{"when": 5, "kind": "scan"}, {"kind": "x"}]', ""):
        settings.setValue(ac.SETTINGS_KEY, bad)
        assert ac.load_events(settings) == []
    settings.setValue(ac.SETTINGS_KEY, '[{"when": "2026-11-30T10:00:00", "kind": "scan", "text": 7, "extra": 1}]')
    assert ac.load_events(settings)[0].text == "7"
