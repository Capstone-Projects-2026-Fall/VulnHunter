# CIS PROJECT README

# Quick Rundown
**VulnGUI** is a desktop interface for the VulnHunter security tool. It runs real VulnHunter scans, shows the findings, fixes them through pull requests and verifies the fixes, all from the app. For an explanation of VulnHunter itself, see the **VulnHunter** section below.

Demo mode still replays sample data, with no API key, network or Claude access needed.

# Vulnhunter Tool Testing (For Those who want to test)
### Follow the Usage Guide Below
## NOTE:
If you have a claude sub, and decide to test the tool, please send footage and or results to tyler.sutowski@temple.edu

# The GUI

The GUI is a PyQt5 app and needs **Python 3.11 or newer** (tested on 3.12). The steps below are the full run, in order, from a fresh clone to a live scan, fix and verify. Windows commands are PowerShell from VS Code, in the repo root, with `.venv` active unless stated otherwise.

A Windows `.exe` release is also on the Releases page. Run from source to fix findings, see Known limits below.

### What live mode needs
| For | You need |
|---|---|
| Scans and Verify | The Claude Code CLI (`claude`) and the VulnHunter skills: run the install script from the repo root once, see Step 3 |
| A model | A **DeepSeek** API key, or **Claude** (an Anthropic API key or a `claude` login). Connect it on the API screen (the status light, top right), or set `DEEPSEEK_API_KEY` / `ANTHROPIC_API_KEY` in your shell |
| Fixing findings | The GitHub CLI signed in (`gh auth login`), a `claude` login (see Step 6), and the Claude Agent SDK in `.venv` (included in `gui/requirements.txt`) |

## Step 1. Get the code

```powershell
git clone https://github.com/Capstone-Projects-2026-Fall/VulnHunter.git VulnHunter-batch5
cd VulnHunter-batch5
git checkout main
git pull
git log -1 --oneline
```

## Step 2. Set up the Python virtual environment

Keep the virtual environment active for every install and run below. If the agent is installed while the virtual environment is not active, it goes to system Python instead, and the GUI fails later with `No module named httpx`.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r gui/requirements.txt
pip install -r gui/requirements-dev.txt
pip install -e vulnhunter-agent
```

On macOS or Linux, use `source .venv/bin/activate` instead of the Activate.ps1 line. If VS Code asks if you want to select the new environment, click Yes.

## Step 3. Install Node.js, Claude Code, the skills, and the GitHub CLI

The GUI live scan uses the Claude Code CLI and the `/vulnhunt` skill.

```powershell
node --version
```

If Node.js is not installed, install it, then restart VS Code so the new path is picked up.

```powershell
winget install OpenJS.NodeJS.LTS
```

Tested versions: Node.js 26.14.0, npm 11.21.3, Claude Code 2.1.334.

If `npm --version` fails with `npm.ps1 cannot be loaded because running scripts is disabled`, run this once, then try again.

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force
```

Then install Claude Code and the skills.

```powershell
npm install -g @anthropic-ai/claude-code
claude --version
.\install.cmd
Test-Path "$env:USERPROFILE\.claude\skills\vulnhunt\SKILL.md"
```

On macOS or Linux, use `./install.sh` instead of `.\install.cmd`. The last check should return `True`.

Sign in to the GitHub CLI, so Fix can work. In the same terminal:

```powershell
gh auth login
gh auth status
```

## Step 4. Run the GUI tests

With the virtual environment active, from the repo root:

```powershell
$env:QT_QPA_PLATFORM="offscreen"
python -m pytest gui/tests -q --deselect gui/tests/test_live_scan.py::test_fix_session_log_stays_in_its_window
```

Expected: 227 passed.

The tests use a fake `claude`, a fake `gh` and a fake fix worker, so they need no key or network, and they run on Qt's offscreen screen. The deselected test hangs, so it is left out of the run.

## Step 5. Start the GUI

Remove the offscreen variable first. Do not start the GUI from a terminal that ran the tests with offscreen set, or the GUI window never opens.

```powershell
Remove-Item Env:QT_QPA_PLATFORM
python gui/main_gui.py
```

`gui/run_gui.sh` and `gui/run_gui.cmd` also start the GUI from source. They create `.venv` and install PyQt5 on the first run, but they do not install the dev requirements, the agent, or the skills, so use Steps 2 and 3 above for a full live run.

## Step 6. Connect a model

1. Click the status light (top right). Pick DeepSeek, model `deepseek-v4-pro`, paste your DeepSeek API key, and click Connect. You should see a green Connected pill.
2. If you plan to fix findings, connect Claude too. Switch the provider to Claude, paste your Anthropic key, and click Connect. Then switch the provider back to DeepSeek and connect again. Both keys stay in memory.
3. Fix needs a Claude Code login as well. In the VS Code terminal, with the GUI left open, run `claude /login`, pick the Anthropic Console account, and sign in with your Console account. Fix authenticates through that login, not through the pasted API key.

The key is session only. It is not saved, so you must re-enter it after every restart. Never paste a key in chat.

Fix runs on Claude Opus, whatever model scanned the repo. The scan model dropdown is scan only. If Fix says it is not logged in, run `claude /login` and retry Fix.

## Step 7. Run a live scan

1. Click New Scan. Pick a repo from the recent repos list (the last 5 repos, newest first, click to fill) or paste a repo URL, or use Browse to pick a local folder.
2. Uncheck **Demo**, press Scan, and confirm the cost warning.
3. The scan is read-only: the scanner never runs code from the repo (Bash is blocked). A scan takes from a few minutes to about an hour. **Stop scan** ends it.
4. The radar popup is modal, so the GUI waits while the scan history. The popup shows the current stage and live log lines, and the scan page also shows the stage and an elapsed timer inline.

Cheap first test, to prove a live scan history end to end:

- Repo: https://github.com/TahaAnwar24/bipolar-stigma
- Result on Dec 1, 2026: 0 findings, about $0.06 with DeepSeek.

Then a vulnerable repo, to prove the scan finds things:

- Repo: https://github.com/OWASP/NodeGoat
- Result on Dec 2, 2026: 43 findings (3 High+, 12 High, 28 Medium) with DeepSeek.

## Step 8. Check history

Live scans are saved to `~/.vulnhunter_gui/history.json` and survive a restart. Scan clones and result files are under `~/VulnHunterScans/` (on Windows, `C:\Users\<user>\VulnHunterScans\`). Close the GUI, reopen it, and your live scans should still be in Scan history.

## Imports, reports and the board

**Import a real scan:** click **Import results** in the sidebar and pick the `README.md` inside a VulnHunt results folder, or a `.zip` of that folder. The GUI reads the report into findings, with the report's own data flow, fix and PoC link. Imported scans are marked *Imported* and come back at the next launch until you delete them. Nothing in the folder is run, and tokens and duration show n/a because the report does not carry them.

**Reports are computed from your scans:** every number and chart on the Reports page is worked out from the scans and findings in the app, so it changes when you run or delete a scan, import results, or accept, verify or dispute a finding. Overview shows findings by status, severity, weakness type and repository, and open findings after each scan. Providers compares models (and which findings two models share on one repo). Quality shows review outcomes such as the dispute rate. Tokens, time and cost show n/a until a scan measures them (only live scans report a cost). The built-in sample scans are invented data; scans you import or run are included as they are added.

**See what the agents did:** on Reports, open the **Agents** tab and click **Open Agent Logs**, then choose a scan's logs folder (the one holding `orchestrator_session.jsonl` and `subagents/`). You get a timeline of every agent, its tokens, tools and model, and flags for agents that did not hand back a result, repeated the same call, or used far more output than the others. The flags are signals to look at, not verdicts. Logs that carry the same run id as an imported scan fill in that scan's Tokens and Duration. No price is applied, so no cost is shown. The logs hold full prompts and local paths: keep them out of git.

**Findings board and history:** the Findings page can show **List** or **Board** (one column per status, one card per finding). Column titles carry small sort arrows. Every scan, import and decision (fix accepted, verified, disputed with its reason) is added to an activity history, shown as Recent activity on Reports and as History inside each finding; it is kept between sessions. **Import results** accepts a `.zip` of a results folder or its `README.md`; zips are unpacked into the app's own folder with checks against unsafe paths, links and oversized archives.

**Open in GitHub:** an imported or live finding whose report names a GitHub repository links to the exact file and line at the scanned commit.

**Live scan warnings:** the scan page warns when an agent makes the same call three times, or the scan passes 1M input and output tokens. The scan keeps running.

## Step 9. Fix a finding

1. Click a finding, then **Accept fix**. Click Yes on the dialog. Fix runs on Claude Opus.
2. A Fix session window runs `/vulnhunter-fix` in the scanned repo and shows every command it runs. Answer its questions in the GUI cards. Every finding you check on its scope question is fixed together in one pull request, so check only the finding you want to fix.
3. Fix is local only. It works in a local branch and worktree. Nothing is pushed and no pull request is opened unless you approve delivery. Do not approve a pull request to a public upstream repo you cannot push to, for example OWASP/NodeGoat. If the session asks to proceed to delivery, choose Pause, then End session.

Proven on Dec 2, 2026: NodeGoat VULN-001, `eval(req.body.preTax)` changed to `Number(req.body.preTax)` in `app/routes/contributions.js`, local commit `11c786d`, MITIGATION, no pull request to OWASP.

Each finding follows one path: **Open -> Fixing -> PR open -> Verified** (or back to Open if the fix does not hold). Verified, merged and disputed findings are greyed out and listed after the open ones; the severity panel counts open findings.

## Step 10. Verify a finding

1. Click a finding, then **Verify**. Verify runs `/vulnhunt-fix-verify` by finding ID, read-only, with no issue URL needed.
2. Verify checks the scanned folder's current code. If the fix was made in a Fix worktree only, apply the fix files to the scanned folder first, then run Verify. If a pull request is open, use **Check out the fix** first, so Verify checks the pull request code. **Link PR...** connects a pull request from an earlier fix session to the scan's findings.
3. Read the verdict in the finding detail pane. FIXED means the sink is gone. NOT_FIXED means the sink is still there, and the detail pane says why.

Proven on Dec 2, 2026: NodeGoat VULN-001, first Verify was NOT_FIXED because the fix was only in the Fix worktree. After applying the fix files to the scanned folder, the second Verify was FIXED, `eval(req.body.preTax)` to `Number(req.body.preTax)` at `app/routes/contributions.js:34`, 1 FIXED, High+ 3 to 2.

### Building the Windows folder

Run `gui\build_exe.cmd` (or `gui/build_exe.sh`). The result is `dist/VulnHunterGUI/`; zip the whole folder to share it. The build is unsigned, so Windows may warn on first run.

### Known limits

- The `.exe` build does not include the fix session yet (run from source to fix findings).
- Reports and charts are worked out from the scans in the app; sample scans, if loaded, are invented.
- `/vulnhunter-fix` checks that the installed skills match the upstream repo; installs from this fork fail that check. Reply *continue anyway* in the Fix session, or install the skills from an upstream clone.
- The skills are tuned for Claude Opus; DeepSeek works, with best-effort fix quality.
- Dispute is still mocked, and works on sample data only.

## Troubleshooting

- `No module named httpx` when a scan starts: the agent was installed outside the virtual environment. Close the GUI, activate `.venv`, and run `python -m pip install -e vulnhunter-agent` and `python -m pip install httpx`, then run the GUI again.
- `npm` is not recognized: Node.js is not installed. Run `winget install OpenJS.NodeJS.LTS`, then restart VS Code.
- `npm.ps1 cannot be loaded because running scripts is disabled`: run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force`, then try npm again.
- `sandbox required but unavailable` on Windows: fixed in code. No manual environment variable is needed now. Pull the latest `main` and try again.
- API shows not connected after a restart: the key is session only. Re-enter it on the API Connector page.
- `No module named pytest`: the dev requirements were not installed in the active virtual environment. With `.venv` active, run `pip install -r gui/requirements-dev.txt`.
- The GUI never opens after running the tests: `QT_QPA_PLATFORM` is still set to `offscreen` in that terminal. Run `Remove-Item Env:QT_QPA_PLATFORM`, or use a fresh PowerShell window, then run `python gui/main_gui.py`.
- Fix says it is not logged in: leave the GUI open, run `claude /login` in the VS Code terminal, pick the Anthropic Console account, sign in, then retry Fix. Do not close the GUI first, or the session keys are lost.


The sections below describe the upstream VulnHunter tool.

# VulnHunter

> **From pattern-matching to provability.**

VulnHunter is an open-source, **agentic AI security tool** that applies proactive, attacker-first analysis directly to source code. 

Unlike traditional, passive SAST scanners that flag suspicious patterns and often cause false positives, VulnHunter reasons like an adversary. It **identifies** which defects are actually exploitable, maps prospective attack paths, and proposes targeted, evidence-backed fixes.

Modern software supply chains are deeply interconnected. A single vulnerability in a widely-used open-source component can ripple across thousands of enterprises simultaneously.

Developed internally at Capital One, VulnHunter is released to the community because no single organization can solve this challenge alone.

----

> [!WARNING]
> **Cyber-safeguard disclaimer**
> VulnHunter performs dual-use cybersecurity work (vulnerability discovery and exploitation). If you run it against an Anthropic account that is **not** enrolled in Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude), real-time cyber safeguards may block requests and your usage may be flagged for cyber abuse. If you intend to use VulnHunter on Anthropic's first-party platforms (Claude API / Claude Code), we strongly recommend enrolling first via the [verification portal](https://portal.anthropic.com/programs/cvp).

---

> [!IMPORTANT]
> **Prerequisites & Model Requirements**
> Built and optimized for **Claude Opus** running in **[Claude Code](https://docs.claude.com/en/docs/claude-code)**. 
> The framework depends on deep, multi-step reasoning and requires frontier Opus-class models. **You supply your own model access.**

---

## Why VulnHunter is Different

* **Attacker-First Forward Analysis:** Conventional tools often leverage "sink-first" analysis, looking at potentially dangerous code patterns to search backward for a hypothetical attacker, flooding teams with false positives. VulnHunter flips this model to simulate a bad actor's exact journey. It begins at potential attacker-accessible entry points (APIs, network messages, file uploads) and reasons *forward* to evaluate whether an attacker can truly break through.
* **Falsification Engine:** After finding a potential vulnerability, VulnHunter runs a structured reasoning workflow specifically designed to *disprove* its own argument. It searches for flawed assumptions, logic gaps, or security controls that would block the attack. It is designed to immediately discard findings that rely on unsupported assumptions. What reaches you is a high-priority, actionable defect.
* **Evidence-Backed Remediation:** When a defect survives the falsification engine, VulnHunter maps the exact exploit path, explains the structural flaw, details the specific capabilities or access an attacker would gain, and generates focused, targeted code changes for review.

---

## The Closed Loop: Hunt → Fix → Verify

VulnHunter ships as three composable [Claude Code](https://docs.claude.com/en/docs/claude-code) skills that form a complete, automated remediation loop:

| Skill | Phase | Core Responsibility |
| :--- | :--- | :--- |
| **`/vulnhunt`** | **Hunt** | Maps entry points to dangerous sinks. Filters findings through a multi-stage falsification pipeline (Recon → Parallel Hunt → Adversarial Disprove → Capability Filter). Emits only verified issues with an executable exploit and a proposed fix. |
| **`/vulnhunter-fix`** | **Fix** | Developer-led, test-driven remediation. It writes an exploit demo, creates a failing security test (**RED**), implements the code fix (**GREEN**), verifies the exploit is blocked without regressions, and cuts a reviewable PR. |
| **`/vulnhunt-fix-verify`** | **Verify** | A completely separate, read-only agent that independently validates whether a finding was successfully remediated. It emits a per-finding verdict so fixes are proven, not taken on faith. |

> **Note:** For running this loop unattended at scale, `vulnhunter-agent/` wraps the scanner in a headless runtime, while `harness/` drives it across multiple repositories in batch.

> **On the naming:** the suite is **VulnHunter**, but the core scanner command is `/vulnhunt` (and the verifier `/vulnhunt-fix-verify`) — the shorter form is intentional, not a typo. The `/vulnhunter-fix` remediation skill and the `vulnhunter-agent/` runtime keep the full spelling.

---

## Repository Layout

Each component is organized into a self-contained subtree:

| Path | Description |
| :--- | :--- |
| `vulnhunt/` | The core `/vulnhunt` scanner skill (Prompt-only: `SKILL.md` + phases). See [`vulnhunt/README.md`](vulnhunt/README.md). |
| `vulnhunter-fix/` | The `/vulnhunter-fix` skill, its companion Python helper package, and tests. See [`vulnhunter-fix/README.md`](vulnhunter-fix/README.md). |
| `vulnhunt-fix-verify/` | The `/vulnhunt-fix-verify` standalone verification skill (Prompt-only). See [`vulnhunt-fix-verify/README.md`](vulnhunt-fix-verify/README.md). |
| `vulnhunter-agent/` | Config-driven headless runtime wrapper that runs scans and files GitHub issues. See [`vulnhunter-agent/README.md`](vulnhunter-agent/README.md). |
| `harness/` | Developer tooling for running large batch-scans and benchmarking detection accuracy. See [`harness/README.md`](harness/README.md). |

---

## Requirements & Setup

### Prerequisites
* [Claude Code CLI](https://docs.claude.com/en/docs/claude-code), authenticated with access to **Claude Opus**.
* Python 3.12+ (Required only for the runtime agent and the benchmarking harness).
* *Responsibility Check:* Ensure you are only scanning code bases you are explicitly authorized to analyze.

### Installation

```bash
# Clone the repository
git clone https://github.com/capitalone/vulnhunter.git
cd vulnhunter

# Copy skills into ~/.claude/skills/
./install.sh      

# (Optional) To clean up or remove installed skills
# ./uninstall.sh    
```

On Windows, use the `.cmd` equivalents from a `cmd.exe` or PowerShell prompt:

```bat
git clone https://github.com/capitalone/vulnhunter.git
cd vulnhunter

REM Copy skills into %USERPROFILE%\.claude\skills\
.\install.cmd

REM (Optional) To clean up or remove installed skills
REM .\uninstall.cmd
```

> [!NOTE]
> `install.sh`/`install.cmd` copy files directly (rather than symlinking) because symlinks can break `find`/`glob` functionality inside subagents. Re-run the install script after pulling updates to refresh your local environment.

---

## Usage Guide

### 1. Run the Scanner
```bash
claude --model opus --add-dir ~/.claude/skills/vulnhunt --add-dir ~/.claude/skills/vulnhunt/phases

# Inside the Claude Code session, invoke:
/vulnhunt
```

### 2. Run the Fixer
The fixer requires `git`, the GitHub CLI (`gh`) authenticated to your target repositories, and its Python helpers installed (`pip install -e ".[dev]"` inside the `vulnhunter-fix/` directory).

```bash
claude --model opus --add-dir ~/.claude/skills/vulnhunter-fix

# Inside the Claude Code session, invoke:
/vulnhunter-fix
```
*See [`vulnhunter-fix/README.md`](vulnhunter-fix/README.md) for advanced operational modes and configuration settings.*

### 3. Run the Fix Verifier
The verifier runs strictly read-only over trusted roots under a tight tool envelope (Read/Write/Edit/Glob/Grep/Agent—**no Bash execution, no network access**). The caller must pre-create the output (`out`) directory.

```bash
claude --model opus --add-dir ~/.claude/skills/vulnhunt-fix-verify \
       --add-dir ~/.claude/skills/vulnhunt-fix-verify/phases

# Inside the Claude Code session, invoke:
/vulnhunt-fix-verify repo=<abs_path> report=<abs_path> fixed=VULN-001,... out=<abs_path> [comments=<abs_path>] [additional_repos=<path1>,<path2>]
```

---

## Automation & Scale

### Headless Runtime Agent (`vulnhunter-agent/`)
For non-interactive or CI/CD pipelines, `vulnhunter-agent/` wraps the scanner into a headless workflow. It clones targets, executes `/vulnhunt`, publishes results, and opens GitHub issues for confirmed bugs. It connects natively via the direct Anthropic API. 

Review the [`vulnhunter-agent/README.md`](vulnhunter-agent/README.md) for deployment blueprints.

### Local Harness (`harness/`)
The `harness/` directory provides workstation-scale developer tooling. To initialize, run `cd harness && pip install -e ".[dev]"`.

#### Batch Scanning
Manage your target list in `harness/local_harness/batch/REPO_LIST.txt` (one GitHub URL per line, lines starting with `#` are ignored):

```bash
cd harness
python -m local_harness.batch.run scan                  # Clone and scan every repo in the list
python -m local_harness.batch.run scan --resume         # Skip repositories already processed
python -m local_harness.batch.run status                # Monitor progress across your batch
python -m local_harness.batch.run collect               # Gather all findings for centralized review
```

#### Benchmarking Mode
Evaluate scanner accuracy against a known-vulnerable vulnerability corpus (Clone → Scan → LLM-Judge → Tally Metrics):

```bash
python -m local_harness.benchmark.run                  # Execute full benchmark run
python -m local_harness.benchmark.run --repos "name"   # Benchmark a single target repository
python -m local_harness.benchmark.run --tally-only      # Re-generate the analytical report only
```

> **Bring Your Own Corpus:** This repository ships with a minimal synthetic example (`harness/local_harness/benchmark/ground_truth/EXAMPLE.json`) mapped to public targets like OWASP NodeGoat, Juice Shop, and WebGoat. Build out your own testing suites inside `ground_truth/<repo>.json`. Define your target scanning/judging engines in `harness/local_harness/config.py`.

---

## Running Tests

Each Python component maintains its own isolated testing suite. Run them using `pytest`:

```bash
cd harness          && pip install -e ".[dev]" && python -m pytest tests/ --cov=local_harness
cd vulnhunter-fix   && pip install -e ".[dev]" && python -m pytest -q
cd vulnhunter-agent && pip install -e ".[dev]" && python -m pytest -q
```

---

## Contributing, Security & License

* **A Note on Models:** VulnHunter was precision-tuned for **Claude Opus** and **Claude Code**. Its low false-positive discipline relies heavily on frontier-class reasoning, though the underlying orchestration patterns can be adapted to other advanced foundation models.
* **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) to propose core framework improvements, prompt updates, or wider model support configurations.
* **Security:** Review [SECURITY.md](SECURITY.md) for instructions on how to safely report security vulnerabilities found within VulnHunter itself.
* **License:** Distributed under the terms of the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
