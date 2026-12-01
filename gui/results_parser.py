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

from gui.data.mock_data import Finding, ScanRecord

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


def _locations(lines):
    """{VULN id: location} from each finding section's **Location** row."""
    found, current = {}, None
    for line in lines:
        section = _SECTION_RE.match(line)
        if section:
            current = section.group(1)
            continue
        if current and current not in found and line.lstrip().startswith("|"):
            cells = _cells(line)
            if len(cells) >= 2 and cells[0].lower() == "location":
                match = _LOCATION_RE.search(cells[1])
                found[current] = match.group(0) if match else cells[1]
    return found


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

    locations = _locations(lines)
    for row in _summary_rows(lines):
        finding_id = row.get("id", "")
        if not finding_id.startswith("VULN-"):
            continue
        cwe = _CWE_RE.search(row.get("cwe", ""))
        report.findings.append(Finding(
            id=finding_id,
            severity=row.get("severity", ""),
            title=row.get("title", ""),
            location=locations.get(finding_id, ""),
            status=STATUS_MAP.get(row.get("status", "").lower(), "Open"),
            cwe=cwe.group(0) if cwe else "",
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
    )
