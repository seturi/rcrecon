# rcrecon

[한국어](README.ko.md)

A digital forensic tool that reconstructs remote control of AI coding agents on Windows desktop apps from their official Android apps.

## Overview

The Claude and ChatGPT Android apps can send prompts from a phone to a coding agent running on a Windows PC.
Because the resulting commands run on the PC, the PC alone does not easily show whether a command was typed at the PC or sent from the phone.

rcrecon reads the artifacts left on the PC and the phone and reconstructs:

- The remote control lifecycle: enabling the feature, pairing devices, opening and closing sessions
- Prompts per session and the input source of each prompt (PC, remote, or system)
- What remote inputs did on the PC (commands, file changes, deletions, web access, screen control, and so on)
- Linking keys between PC and phone records, and the device that sent each remote input

Every verdict records the file path and location of its source evidence, and findings are reported on an evidence level scale from 0 to 5.

### Supported targets

| Agent | PC (Windows) | Phone (Android) |
|---|---|---|
| Claude Code | Code tab in Claude Desktop | Claude app |
| Codex | ChatGPT desktop app (bundled Codex) | ChatGPT app |

Cases with only the PC, only the phone, or both devices can be analyzed.
The app versions each parser was verified against are listed in its `supported_versions`; other versions may differ in some fields.

### Evidence levels

| Level | Claim |
|---|---|
| 0 | Account and devices exist |
| 1 | Remote control was available |
| 2 | Remote control was used in a specific session |
| 3 | Each prompt or approval is distinguished as local or remote |
| 4 | Actions executed by the input |
| 5 | The remote device that sent the input is identified |

An input source is marked "confirmed" when two independent sources reach the same conclusion, and "single" when only one source supports it.

## Requirements

- Python 3.12 or later (standard library only; no packages to install)
- Windows 10/11 for live identification and acquisition on this PC, the native Windows file dialog, and the evtx conversion script. The tool was developed and tested on Windows 11.
- Optional: `adb` for live Android acquisition (root access is needed to read app folders)

## Installation

```
git clone https://github.com/seturi/rcrecon.git
cd rcrecon
python -I rcrecon.py -h
```

No installation step is required. Running with `-I` (isolated mode) keeps other Python files in the current folder from being imported.

## Usage

### GUI

```
python -I rcrecon.py gui [--workspace <folder>] [--port <port>] [--no-browser]
```

A local web interface bound to `127.0.0.1` opens in the browser. It loads no external resources.
Case data is stored in the workspace folder: the `RCRECON_WORKSPACE` environment variable if set, otherwise `workspaces/` inside the tool folder.

The interface proceeds in five stages:

1. **Load evidence**: create a case and add PC and phone evidence.
   - Windows: mounted volume, user profile folder, VHD/VHDX, this PC (live), existing collection
   - Android: full file system extraction (tar/zip), extracted folder, adb, existing collection
2. **Identify and acquire**: find installed agents and remote control indicators, then collect only the artifacts needed for analysis, keeping their original paths. Each collection includes a hash manifest.
3. **Artifact analysis**: browse parsed artifacts as a file tree, raw view, and parsed view.
4. **Remote control analysis**: review the verdict summary, prompts per session, conversation view, actions of remote inputs, lifecycle timeline, and cross-device analysis.
5. **Report**: export HTML and Markdown reports and CSV files.

### Command line

Command-line analysis takes a case file (JSON) as input.

```
python -I rcrecon.py check   <case.json>                  # verify collection hashes (--quick: compare sizes only)
python -I rcrecon.py parse   <case.json> -o <out folder>  # build common event records (events.jsonl) only
python -I rcrecon.py build   <case.json> -o <out folder>  # parse -> link sessions -> verdicts -> report
python -I rcrecon.py compare <case.json> -o <out folder>  # compare PC only (H) with PC + phone (H+M)
python -I rcrecon.py identify offline <collection folders...> -o <service_profile.json>
python -I rcrecon.py parsers                              # list registered parsers
```

Pass `--combo H` to `build` to decide verdicts from PC evidence only.

### Case file

```json
{
  "case_id": "CASE-001",
  "product": "codex",
  "root": "D:/evidence",
  "sources": {
    "win_full": "windows/<PC collection folder>",
    "and_l1": "android/<phone collection folder>",
    "and_l2": ["android_l2/<app data extraction.tar>"]
  },
  "timezones": {}
}
```

| Key | Description |
|---|---|
| `product` | `claude` or `codex` |
| `root` | Base folder for collection paths (may be relative to the case file) |
| `sources.win_full` | PC collection folder |
| `sources.win_evtjson` | Folder of evtx converted to JSON Lines (optional, e.g. Sysmon) |
| `sources.and_l1` | Phone system information collection (dumpsys and similar) |
| `sources.and_l2` | Phone app data extraction (folder or tar; more than one allowed) |
| `timezones` | Time zone for sources that do not record one (e.g. `{"claude_main_log": "+09:00"}`) |

### Output

`build` writes the following files to the output folder.

| File | Contents |
|---|---|
| `events.jsonl` | Common event records extracted from all sources |
| `commands.json`, `sessions.json` | Prompt-level commands and session groups |
| `verdicts.json`, `verdicts.csv` | Input source verdict per prompt and the rules behind it |
| `matrix.json`, `matrix.csv` | Stage matrix per prompt (input, approval, execution, result) |
| `behaviors.json` | Summary of actions remote inputs performed on the PC |
| `levels.json` | Whether each evidence level 0 to 5 is established |
| `lifecycle.json`, `crossdev.json` | Remote control lifecycle and cross-device analysis |
| `report.html`, `report.md` | Report |

### evtx conversion (optional)

```
powershell -ExecutionPolicy Bypass -File win/evtx_to_jsonl.ps1 -EvtxDir <evtx folder> -OutDir <out folder>
```

## Project layout

| Folder | Contents |
|---|---|
| `core/` | Event records, time normalization, case files, session linking, command grouping, rule engine, evidence levels, reports |
| `parsers/` | Parsers per source (new files register automatically) |
| `rules/` | Verdict rules per agent |
| `catalog/` | Artifact definitions shared by identification, acquisition, and analysis |
| `acquire/` | Service identification and acquisition engine |
| `evidence/` | Windows and Android evidence adapters |
| `analysis/` | Analysis mode selection and execution, artifact index, conversation reconstruction |
| `gui/` | Local web GUI |
| `win/` | PowerShell scripts for Windows |

## Notes

- Source evidence is only read. SQLite databases are opened from temporary copies.
- Live identification and acquisition target the PC running the tool or a connected phone. An acquisition plan is shown for confirmation before anything is collected.
- Reports may contain case information such as parts of prompt text and file paths; handle them accordingly.
