"""Read a VulnHunt results folder into findings the GUI can show.

A VulnHunt scan writes a folder (``<repo>_VULNHUNT_RESULTS_<date>``) whose ``README.md`` is the
report: a header, a summary table, and one ``### [VULN-NNN] Title`` section per finding with a
``| **Field** | Value |`` table (see ``vulnhunt/phases/phase4_report.md``). This module turns that
README into ``Finding`` and ``ScanRecord`` objects.

The folder is untrusted data. Nothing in it is run or imported: the README is read as text with a
size limit, and a linked PoC file is only recorded when it resolves inside the results folder.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote
from pathlib import Path

from gui.data.mock_data import MODEL_IDS, SEVERITY_ORDER, Finding, ScanRecord, repo_name

MAX_README_BYTES = 5 * 1024 * 1024
REPORT_TITLE = "VulnHunter Security Audit Report"

HEADER_RE = re.compile(
    r"^\*\*(Run ID|Repository|Audit Date|Branch|Model|Findings Summary)\*\*:\s*(.*?)\s*$", re.MULTILINE)
BLOCK_RE = re.compile(r"^###\s*\[(?P<id>[A-Za-z]+-[\w-]+)\]\s*(?P<title>.*?)\s*$", re.MULTILINE)
HEADING_RE = re.compile(r"^#{1,3}\s", re.MULTILINE)
ROW_RE = re.compile(r"^\|\s*\*\*(?P<key>[^*|]+?)\*\*\s*\|(?P<value>.*)\|\s*$")
LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
LOCATION_RE = re.compile(r"([^\s`()\[\],;]+?\.[A-Za-z0-9_+-]+):(\d+)")
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
SUMMARY_COUNT_RE = re.compile(r"(\d+)\s*(High\+|High|Medium|Low|Informational)", re.IGNORECASE)

# What a report calls a finding's state -> the status the app shows.
STATUS_MAP = {"confirmed": "Open", "fixed": "Merged", "verified": "Verified"}


class ResultsError(Exception):
    """The folder is not a readable VulnHunt results folder."""


@dataclass
class ParsedResults:
    folder: Path
    run_id: str = ""
    repo: str = ""
    audit_date: str = ""
    branch: str = ""
    model: str = ""
    summary: dict = field(default_factory=dict)  # severity -> count, as the report header states it
    findings: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _plain(text):
    """A table cell as plain text: links keep their label, backticks and bold marks go."""
    text = LINK_RE.sub(lambda m: m.group(1) or m.group(2), text)
    text = text.replace("`", "").replace("**", "").replace("\\|", "|")
    return re.sub(r"\s+", " ", text).strip()


def _link_target(cell):
    """The file a PoC cell points at: a markdown link target, or a path in backticks."""
    link = LINK_RE.search(cell)
    if link:
        return link.group(2).strip()
    code = re.search(r"`([^`]+)`", cell)
    if code:
        return code.group(1).strip()
    text = cell.strip()
    return text if "/" in text or text.lower().endswith(".md") else ""


def _inside(folder, target):
    """The absolute path of target when it is an existing file inside folder, else ''."""
    if not target or re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) and not re.match(r"^[a-z]:[\\/]", target, re.I):
        return ""  # a URL, not a file
    try:
        base = folder.resolve()
        path = (base / target.replace("${VULNHUNT_DIR}/", "")).resolve()
        path.relative_to(base)
    except (OSError, ValueError):
        return ""  # missing, unreadable, or outside the results folder
    return str(path) if path.is_file() else ""


def _severity(text):
    word = _plain(text)
    for tier in SEVERITY_ORDER:
        if word.lower() == tier.lower():
            return tier
    return word


def _date(text):
    try:
        parsed = datetime.strptime(text.strip(), "%Y-%m-%d")
    except ValueError:
        return text.strip()
    return f"{parsed:%b} {parsed.day}, {parsed.year}"


def _cells(line):
    """The cells of one markdown table row, split on pipes that are not escaped."""
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\|"):
        inner = inner[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", inner)]


def _summary_rows(text):
    """{finding id: {column name: cell}} from the summary table, found by its ID header row."""
    rows = {}
    lines = text.splitlines()
    for index, line in enumerate(lines):
        cells = _cells(line) if line.lstrip().startswith("|") else []
        if cells and cells[0].lower() == "id" and "title" in [c.lower() for c in cells]:
            names = [c.lower() for c in cells]
            for row in lines[index + 2:]:  # skip the separator row
                if not row.lstrip().startswith("|"):
                    break
                values = _cells(row)
                if values and re.match(r"^[A-Za-z]+-[\w-]+$", _plain(values[0])):
                    rows[_plain(values[0])] = dict(zip(names, values))
            break
    return rows


def _status(report_status):
    return STATUS_MAP.get(_plain(report_status).lower(), "Open")


def _finding(folder, fid, title, fields, warnings):
    severity = _severity(fields.get("severity", ""))
    if not severity:
        warnings.append(f"{fid}: no severity in the report")
    detail = _plain(fields.get("location", ""))
    located = LOCATION_RE.search(detail)
    location = f"{located.group(1)}:{located.group(2)}" if located else detail.split(" ")[0] if detail else ""
    cwe_match = CWE_RE.search(fields.get("cwe", ""))
    report_status = _plain(fields.get("status", ""))
    return Finding(
        id=fid, severity=severity, title=_plain(title) or _plain(fields.get("title", "")),
        location=location, status=_status(report_status),
        cwe=cwe_match.group(0).upper() if cwe_match else "",
        imported=True,
        entry_point=_plain(fields.get("entry point", "")),
        data_flow=_plain(fields.get("data flow", "")),
        impact=_plain(fields.get("impact", "")),
        root_cause=_plain(fields.get("root cause", "")),
        fix=_plain(fields.get("fix", "")),
        poc_path=_inside(folder, _link_target(fields.get("poc", ""))),
        location_detail=detail,
        report_status=report_status,
    )


def _locate_report(folder):
    """The folder holding README.md: the folder itself, or its one child that holds a report."""
    if (folder / "README.md").is_file():
        return folder
    children = [d for d in sorted(folder.iterdir()) if d.is_dir() and (d / "README.md").is_file()] \
        if folder.is_dir() else []
    reports = []
    for child in children:
        try:
            head = (child / "README.md").read_text(encoding="utf-8", errors="replace")[:400]
        except OSError:
            continue
        if REPORT_TITLE in head:
            reports.append(child)
    if len(reports) == 1:
        return reports[0]
    if len(reports) > 1:
        raise ResultsError("This folder holds several scan results. Choose one of them.")
    raise ResultsError("No VulnHunt report (README.md) found in this folder.")


def parse_results_folder(path):
    """Read a results folder into ParsedResults. Raises ResultsError if it is not a VulnHunt report."""
    folder = Path(path)
    if not folder.is_dir():
        raise ResultsError("That is not a folder.")
    folder = _locate_report(folder)
    readme = folder / "README.md"
    try:
        if readme.stat().st_size > MAX_README_BYTES:
            raise ResultsError("README.md is too large to read (over 5 MB).")
        text = readme.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise ResultsError(f"Could not read README.md: {error.strerror or error}") from error
    if REPORT_TITLE not in text and "**Run ID**" not in text:
        raise ResultsError("This README.md is not a VulnHunt scan report.")

    result = ParsedResults(folder=folder)
    header = {name.lower(): value for name, value in HEADER_RE.findall(text)}
    result.run_id = _plain(header.get("run id", folder.name))
    result.repo = _plain(header.get("repository", ""))
    result.audit_date = _plain(header.get("audit date", ""))
    result.branch = _plain(header.get("branch", ""))
    result.model = _plain(header.get("model", ""))
    result.summary = {tier.title() if tier.lower() != "high+" else "High+": int(n)
                      for n, tier in SUMMARY_COUNT_RE.findall(header.get("findings summary", ""))}
    for tier in list(result.summary):
        canonical = _severity(tier)
        if canonical != tier:
            result.summary[canonical] = result.summary.pop(tier)
    if not result.repo:
        result.warnings.append("The report does not name the repository.")

    summary_rows = _summary_rows(text)
    seen = set()
    matches = list(BLOCK_RE.finditer(text))
    for match in matches:
        fid, title = match.group("id"), match.group("title")
        end = HEADING_RE.search(text, match.end())
        block = text[match.end():end.start() if end else len(text)]
        fields = {}
        for line in block.splitlines():
            row = ROW_RE.match(line.strip())
            if row:
                fields[row.group("key").strip().lower()] = row.group("value").strip().replace("\\|", "|")
        for key, value in (summary_rows.get(fid) or {}).items():  # the summary fills what the section lacks
            fields.setdefault(key, value)
        if fid in seen:
            result.warnings.append(f"{fid}: listed twice, the first one is used")
            continue
        seen.add(fid)
        result.findings.append(_finding(folder, fid, title, fields, result.warnings))
    for fid, row in summary_rows.items():  # a finding in the summary table with no section of its own
        if fid not in seen:
            seen.add(fid)
            result.warnings.append(f"{fid}: no section in the report, only its summary row is shown")
            result.findings.append(_finding(folder, fid, row.get("title", ""), row, result.warnings))

    stated = sum(result.summary.values()) if result.summary else None
    if stated is not None and stated != len(result.findings):
        result.warnings.append(
            f"The header says {stated} findings but {len(result.findings)} were read from the report.")
    return result


def _model_label(model_id):
    for label, known in MODEL_IDS.items():
        if known == model_id:
            return label
    return model_id or "unknown"


GITHUB_REPO = re.compile(r"github\.com[/:]([A-Za-z0-9][\w.-]*)/([A-Za-z0-9_.-]+?)(?:\.git)?(?=$|[/\s\])>`])")
LOCATION = re.compile(r"^`?([^:`\s]+):(\d+)(?:\s*-\s*(\d+))?")


def github_link(repository, branch, location):
    """The GitHub address of the flagged file and line, or "" unless the report names a GitHub repository and the
    location is a plain relative path with a line number. The commit is used when the report gives one."""
    repo = GITHUB_REPO.search(str(repository or ""))
    place = LOCATION.match(str(location or "").strip())
    if not repo or not place:
        return ""
    path = place.group(1).replace("\\", "/")
    if path.startswith("/") or ".." in path.split("/"):
        return ""
    commit = re.search(r"\b[0-9a-f]{7,40}\b", str(branch or ""))
    name = re.match(r"\s*([\w./-]+)", str(branch or ""))
    ref = commit.group(0) if commit else name.group(1) if name else "HEAD"
    lines = f"#L{place.group(2)}" + (f"-L{place.group(3)}" if place.group(3) else "")
    return f"https://github.com/{repo.group(1)}/{repo.group(2)}/blob/{quote(ref)}/{quote(path)}{lines}"


def record_from_results(parsed):
    """A ScanRecord for the scan history. Tokens and duration stay n/a: the README does not carry them."""
    for finding in parsed.findings:
        finding.github_url = github_link(parsed.repo, parsed.branch, finding.location)
    summary = ", ".join(f"{n} {tier}" for tier, n in parsed.summary.items() if n) or "no findings"
    log = [f"Imported from {parsed.folder}",
           f"Run ID: {parsed.run_id}",
           f"Repository: {parsed.repo or 'unknown'}",
           f"Model: {parsed.model or 'unknown'}",
           f"Findings: {summary}"] + [f"Warning: {w}" for w in parsed.warnings]
    return ScanRecord(
        repo=repo_name(parsed.repo) or parsed.run_id,
        model=_model_label(parsed.model),
        mode="Imported",
        date=_date(parsed.audit_date) or "n/a",
        findings=parsed.findings,
        output=log,
        tokens="n/a",
        duration="n/a",
        source=str(parsed.folder),
        run_id=parsed.run_id,
    )
