"""Numbers for the Reports page, worked out from the scans and findings that are in the app.

Everything here is a plain function of the scan history (a list of ScanRecord, newest first), so the
Reports page changes whenever a scan is added or deleted, or a finding is accepted, verified or disputed.
Nothing is invented: when the data to work something out is missing (for example no scan measured its
tokens) the function returns None and the page shows n/a.
"""

import re
from collections import Counter
from datetime import datetime

from gui.data.agent_logs import format_tokens
from gui.data.mock_data import (
    ALL_REPOS, SEVERITY_ORDER, STATUS_GROUPS, cwe_name, is_open, latest_scan_indexes, split_location,
    status_group,
)

FIX_STATUSES = ("Fix accepted", "PR open", "Verified", "Merged")  # a fix exists or was accepted
NO_CWE = "No CWE"
NO_REASON = "No reason given"


def scoped_entries(history, repo=ALL_REPOS):
    """[(scan, finding), ...] for the latest scan of every repo (or of one repo)."""
    entries = []
    for name, index in latest_scan_indexes(history).items():
        if repo in (ALL_REPOS, name):
            entries += [(history[index], finding) for finding in history[index].findings]
    return entries


def scoped_scans(history, repo=ALL_REPOS):
    return [r for r in history if repo in (ALL_REPOS, r.repo)]


def status_counts(entries):
    """{status group: number of findings}, with every group present."""
    counts = Counter(status_group(f.status) for _scan, f in entries)
    return {group: counts.get(group, 0) for group in STATUS_GROUPS}


def _by_group(findings):
    counts = Counter(status_group(f.status) for f in findings)
    return {group: counts.get(group, 0) for group in STATUS_GROUPS}


def severity_by_status(entries):
    """[(severity, {group: n}), ...] for the severities that have findings, worst first."""
    seen = {}
    for _scan, f in entries:
        seen.setdefault(f.severity, []).append(f)
    order = [t for t in SEVERITY_ORDER if t in seen] + sorted(t for t in seen if t not in SEVERITY_ORDER)
    return [(tier, _by_group(seen[tier])) for tier in order]


def weakness_counts(entries):
    """[(cwe, name, {group: n}), ...], the most common weakness first."""
    seen = {}
    for _scan, f in entries:
        seen.setdefault(f.cwe or NO_CWE, []).append(f)
    rows = [(cwe, cwe_name(cwe), _by_group(fs)) for cwe, fs in seen.items()]
    return sorted(rows, key=lambda r: (-sum(r[2].values()), r[0]))


def repo_counts(entries):
    """[(repo, {group: n}), ...], the repo with the most findings first."""
    seen = {}
    for scan, f in entries:
        seen.setdefault(scan.repo, []).append(f)
    rows = [(repo, _by_group(fs)) for repo, fs in seen.items()]
    return sorted(rows, key=lambda r: (-sum(r[1].values()), r[0].casefold()))


def dispute_reasons(entries):
    """[(reason, number of disputes), ...], the most common reason first."""
    reasons = Counter((f.reason or NO_REASON) for _scan, f in entries if f.status == "Disputed")
    return sorted(reasons.items(), key=lambda item: (-item[1], item[0]))


def review_summary(entries):
    """How far the findings have been reviewed, and what the reviewers decided."""
    total = len(entries)
    statuses = [f.status for _scan, f in entries]
    reviewed = sum(status_group(s) != "Open" for s in statuses)
    disputed = statuses.count("Disputed")
    fixes = sum(s in FIX_STATUSES for s in statuses)
    verified = statuses.count("Verified")
    return {
        "total": total, "reviewed": reviewed, "disputed": disputed, "fixes": fixes, "verified": verified,
        "dispute_rate": disputed / reviewed if reviewed else None,
        "verified_rate": verified / fixes if fixes else None,
    }


def dispute_rate_by_model(entries):
    """[(model, disputed, findings), ...] for the models behind the latest scans."""
    found, disputed = Counter(), Counter()
    for scan, f in entries:
        found[scan.model] += 1
        disputed[scan.model] += f.status == "Disputed"
    return sorted(((m, disputed[m], found[m]) for m in found), key=lambda r: (-r[2], r[0]))


# ---- tokens and durations (kept as text on a scan, so they are read back here)

def parse_tokens(text):
    """'1.75M' -> 1750000, '337k' -> 337000, 'n/a' or anything else -> None."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kKmMbB]?)\s*", str(text or ""))
    if not match:
        return None
    value = float(match.group(1)) * {"": 1, "k": 1e3, "m": 1e6, "b": 1e9}[match.group(2).lower()]
    return int(round(value)) if value > 0 else None


def parse_seconds(text):
    """'19 min' -> 1140, '42 s' -> 42, '1.5 h' -> 5400, 'n/a' -> None."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(h|hr|hrs|min|mins|m|s|sec|secs)\s*", str(text or ""), re.IGNORECASE)
    if not match:
        return None
    unit = match.group(2).lower()
    factor = 3600 if unit.startswith("h") else 60 if unit.startswith("m") else 1
    return float(match.group(1)) * factor


def tokens_per_finding(scans):
    """(tokens, findings, tokens per finding) over the scans that measured tokens and found something, or None."""
    tokens = findings = 0
    for scan in scans:
        used = parse_tokens(scan.tokens)
        if used and scan.findings:
            tokens += used
            findings += len(scan.findings)
    return (tokens, findings, tokens / findings) if findings else None


def cost_per_finding(scans):
    """(dollars, findings, dollars per finding) over the scans whose cost was measured and that found something, or None.

    Only live scans carry a cost (Claude Code reports it). Demo and imported scans have none and are left out."""
    cost = 0.0
    findings = 0
    for scan in scans:
        if scan.cost_usd is not None and scan.findings:
            cost += scan.cost_usd
            findings += len(scan.findings)
    return (cost, findings, cost / findings) if findings else None


def format_dollars(amount):
    return f"${amount:.2f}" if amount >= 0.1 else f"${amount:.3f}"


def format_count(number):
    return format_tokens(int(round(number)))


# ---- time

def parse_date(text):
    try:
        return datetime.strptime(str(text).strip(), "%b %d, %Y")
    except ValueError:
        return None


def open_over_time(history, repo=ALL_REPOS):
    """[(label, open findings), ...] in the order the scans were run.

    For all repos, each point is the open findings across every repo as of that scan (each repo counts
    from its latest scan so far)."""
    scans = [(i, r) for i, r in enumerate(history) if repo in (ALL_REPOS, r.repo)]
    far = datetime.max
    scans.sort(key=lambda item: (parse_date(item[1].date) or far, -item[0]))  # older scans sit later in the list
    latest, points = {}, []
    for _index, scan in scans:
        latest[scan.repo] = sum(is_open(f) for f in scan.findings)
        stamp = parse_date(scan.date)
        label = f"{stamp:%b} {stamp.day}" if stamp else str(scan.date)
        points.append((label, sum(latest.values())))
    return points


# ---- models

def model_summary(history, repo=ALL_REPOS):
    """One row per model: scans, findings found, and tokens and time when scans measured them."""
    rows = {}
    for scan in scoped_scans(history, repo):
        row = rows.setdefault(scan.model, {"model": scan.model, "scans": 0, "findings": 0, "scan_list": [],
                                           "seconds": []})
        row["scans"] += 1
        row["findings"] += len(scan.findings)
        row["scan_list"].append(scan)
        seconds = parse_seconds(scan.duration)
        if seconds is not None:
            row["seconds"].append(seconds)
    result = []
    for row in rows.values():
        measured = [parse_tokens(s.tokens) for s in row["scan_list"] if parse_tokens(s.tokens)]
        per = tokens_per_finding(row["scan_list"])
        result.append({
            "model": row["model"], "scans": row["scans"], "findings": row["findings"],
            "per_scan": row["findings"] / row["scans"],
            "tokens": sum(measured) if measured else None,
            "tokens_per_finding": per[2] if per else None,
            "avg_seconds": sum(row["seconds"]) / len(row["seconds"]) if row["seconds"] else None,
        })
    return sorted(result, key=lambda r: (-r["scans"], r["model"].casefold()))


def comparable_repos(history):
    """Repos that have been scanned by at least two different models."""
    models = {}
    for scan in history:
        models.setdefault(scan.repo, set()).add(scan.model)
    return [repo for repo in latest_scan_indexes(history) if len(models.get(repo, ())) >= 2]


def models_for_repo(history, repo):
    """The models that scanned this repo, the most recent first."""
    return list(dict.fromkeys(r.model for r in history if r.repo == repo))


def _key(finding):
    path, line = split_location(finding.location)
    return (finding.cwe.lower(), path.lower(), line)


def compare_models(history, repo, model_a, model_b):
    """Which findings the latest scans of two models on one repo share. Findings match on weakness and location,
    since two models may number the same finding differently.

    Returns {'both': [...], 'only_a': [...], 'only_b': [...]} of findings, or None if either model has no scan."""
    def latest(model):
        return next((r for r in history if r.repo == repo and r.model == model), None)
    a, b = latest(model_a), latest(model_b)
    if a is None or b is None:
        return None
    keys_b = {_key(f) for f in b.findings}
    keys_a = {_key(f) for f in a.findings}
    return {
        "both": [f for f in a.findings if _key(f) in keys_b],
        "only_a": [f for f in a.findings if _key(f) not in keys_b],
        "only_b": [f for f in b.findings if _key(f) not in keys_a],
    }


def source_counts(history):
    """(sample scans, imported scans), for saying where the numbers come from."""
    imported = sum(r.mode == "Imported" for r in history)
    return len(history) - imported, imported
