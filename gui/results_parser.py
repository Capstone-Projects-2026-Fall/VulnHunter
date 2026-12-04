"""Reads a finished /vulnhunt results folder into the GUI's Finding and ScanRecord objects.

The skill's phase 4 writes <results>/README.md: a header (Run ID, Repository, Branch, Model,
Findings Summary), a summary table with one row per confirmed finding, and a "### [VULN-NNN]"
section per finding whose field table holds the Location. A run that stopped early has no
README.md; parse_report then returns no findings and a note saying how far it got.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from gui.data.mock_data import Finding, ScanRecord, split_location
from gui.data.results_parser import github_link

# Report status -> GUI status. The audit never edits source files, so a "Fixed" finding has a
# validated fix proposed, not applied.
STATUS_MAP = {
    "confirmed": "Open",
    "fixed": "Fix proposed",
    "verified": "Verified",
}

_HEADER_RE = re.compile(r"^\*\*(Run ID|Repository|Audit Date|Branch|Model|Findings Summary)\*\*:\s*(.*?)\s*$")
_SECTION_RE = re.compile(r"^#{2,4}\s*\[?(VULN-[A-Z0-9-]+)\]?")
_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_CWE_RE = re.compile(r"CWE-\d+")
_LOCATION_RE = re.compile(r"[\w./\-]+:\d+")


@dataclass
class Report:
    results_dir: Path
    run_id: str = ""
    repository: str = ""
    audit_date: str = ""
    branch: str = ""
    model: str = ""
    summary: str = ""
    findings: list = field(default_factory=list)
    complete: bool = False
    note: str = ""


def _clean(cell):
    """Table cell -> plain text: links to their text, no bold or backticks."""
    return _LINK_RE.sub(r"\1", cell).replace("**", "").replace("`", "").strip()


def _cells(line):
    return [_clean(c) for c in line.strip().strip("|").split("|")]


def _is_divider(line):
    return bool(re.match(r"^\|?\s*:?-{3,}", line.strip()))


def _summary_rows(lines):
    """Rows of the first table whose header has ID, Title and Severity, as {column: value}."""
    for index, line in enumerate(lines):
        if not line.lstrip().startswith("|"):
            continue
        header = [c.lower() for c in _cells(line)]
        if not {"id", "title", "severity"} <= set(header):
            continue
        rows = []
        for row in lines[index + 1:]:
            if not row.lstrip().startswith("|"):
                break
            if _is_divider(row):
                continue
            rows.append(dict(zip(header, _cells(row))))
        return rows
    return []


def _sections(lines):
    """{VULN id: {field: value}} from each finding section's field table (first value wins)."""
    found, current = {}, None
    for line in lines:
        section = _SECTION_RE.match(line)
        if section:
            current = section.group(1)
            found.setdefault(current, {})
            continue
        if current and line.lstrip().startswith("|"):
            cells = _cells(line)
            if len(cells) >= 2 and cells[0] and cells[0].lower() != "field":
                found[current].setdefault(cells[0].lower(), cells[1])
    return found


def _location(fields):
    match = _LOCATION_RE.search(fields.get("location", ""))
    return match.group(0) if match else fields.get("location", "")


def _progress_note(results_dir):
    """What an unfinished run left behind, e.g. 'phase1_output.md, 11 result files'."""
    parts = []
    if (results_dir / "phase1_output.md").is_file():
        parts.append("phase1_output.md")
    results = sorted((results_dir / "results").glob("*.md")) if (results_dir / "results").is_dir() else []
    if results:
        parts.append(f"{len(results)} result file{'s' if len(results) != 1 else ''}")
    left = ", ".join(parts) if parts else "no phase output"
    return f"Scan did not finish: README.md is missing ({left})."


def parse_report(results_dir):
    """Parse <results_dir>/README.md into a Report. A missing README gives an incomplete Report."""
    results_dir = Path(results_dir)
    report = Report(results_dir=results_dir, run_id=results_dir.name)
    readme = results_dir / "README.md"
    if not readme.is_file():
        report.note = _progress_note(results_dir)
        return report

    lines = readme.read_text(encoding="utf-8", errors="replace").splitlines()
    keys = {"Run ID": "run_id", "Repository": "repository", "Audit Date": "audit_date",
            "Branch": "branch", "Model": "model", "Findings Summary": "summary"}
    for line in lines:
        header = _HEADER_RE.match(line.strip())
        if header and header.group(2):
            setattr(report, keys[header.group(1)], _clean(header.group(2)))

    sections = _sections(lines)
    for row in _summary_rows(lines):
        finding_id = row.get("id", "")
        if not finding_id.startswith("VULN-"):
            continue
        cwe = _CWE_RE.search(row.get("cwe", ""))
        fields = sections.get(finding_id, {})
        details = {key: fields[name] for key, name in (
            ("root_cause", "root cause"), ("data_flow", "data flow"), ("entry_point", "entry point"),
            ("input", "input"), ("fix", "fix")) if fields.get(name)}
        details["code_root"] = str(results_dir.parent)
        report.findings.append(Finding(
            id=finding_id,
            severity=row.get("severity", ""),
            title=row.get("title", ""),
            location=_location(fields),
            status=STATUS_MAP.get(row.get("status", "").lower(), "Open"),
            cwe=cwe.group(0) if cwe else "",
            details=details,
            github_url=github_link(report.repository, report.branch, _location(fields)),
        ))
    report.complete = True
    return report


def repo_label(repository, fallback):
    """'https://github.com/org/repo' -> 'org/repo', the form History and Reports use."""
    parts = [p for p in repository.rstrip("/").split("/") if p]
    if repository.startswith("http") and len(parts) >= 4:
        return f"{parts[-2]}/{parts[-1]}"
    return repository or fallback


def to_record(report, model, output, tokens="n/a", duration="n/a"):
    """A History row for a live scan. model is the menu label (e.g. 'DeepSeek')."""
    now = datetime.now()
    return ScanRecord(
        repo=repo_label(report.repository, report.results_dir.parent.name),
        model=model,
        mode="Live",
        date=f"{now:%b} {now.day}, {now.year}",
        findings=list(report.findings),
        output=list(output),
        tokens=tokens,
        duration=duration,
        results_dir=str(report.results_dir),
        run_id=report.results_dir.name,  # agent logs of the same run carry it
    )


def finding_issue(finding):
    """(what is wrong, what an attacker can do) for a live finding, from its report fields."""
    details = finding.details
    wrong = details.get("root_cause") or finding.title
    if details.get("data_flow"):
        wrong += f"\n\nData flow: {details['data_flow']}"
    attacker = f"Reachable from {details['entry_point']}." if details.get("entry_point") else \
        "See the PoC in the results folder."
    if details.get("input"):
        attacker += f" Input: {details['input']}."
    return wrong, attacker


def code_snippet(finding, context=3):
    """[(line number, text), ...] around a live finding's line, read from the scanned folder.

    Empty when the folder or file is gone, or the location points outside the scanned folder.
    """
    root = finding.details.get("code_root", "")
    path, line = split_location(finding.location)
    if not root or not line:
        return []
    root = Path(root).resolve()
    source = (root / path).resolve()
    if root not in source.parents:
        return []
    try:
        lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [(n, lines[n - 1]) for n in range(max(1, line - context), min(len(lines), line + context) + 1)]
