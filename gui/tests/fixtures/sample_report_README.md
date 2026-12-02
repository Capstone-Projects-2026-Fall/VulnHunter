# VulnHunter Security Audit Report

**Run ID**: toy_VULNHUNT_RESULTS_2026-11-30-190000
**Repository**: https://github.com/sample-org/toy-app
**Audit Date**: 2026-11-30
**Branch**: main [abc1234]
**Model**: deepseek-v4-pro
**Findings Summary**: 0 High+, 1 High, 1 Medium, 1 Low, 0 Informational

## Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](#vuln-001) | SQL injection in `/search` | CWE-89: SQL Injection | High | PASS | Confirmed |
| VULN-002 | Path traversal in download | CWE-22 | Medium | PASS | Fixed |
| VULN-003 | Log injection | CWE-117 | Low | PASS | Verified |

### [VULN-001] SQL injection in /search
| Field | Value |
|---|---|
| **Title** | SQL injection |
| **Location** | `app/routes.py:42` (primary instance) |
| **Entry Point** | GET /search |
| **Data Flow** | `q` (routes.py:40) → `db.execute(f"...{q}")` (routes.py:42) |
| **Fix** | Parameterized query: `execute("... = ?", (q,))` |
| **Root Cause** | f-string SQL interpolation |

### [VULN-002] Path traversal in download
| Field | Value |
|---|---|
| **Location** | app/files.py:88 |
