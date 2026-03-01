# 🛡️ SIEM-Lite & System Performance Monitor

A proactive log monitoring utility that identifies both security threats (acting as a lightweight SIEM) and system performance bottlenecks by parsing Linux/auth log files using regex-based detection.

## Overview

This tool streams system and authentication logs, applies IOC/TTP detection patterns, uses a sliding-window algorithm to detect brute-force attacks, and generates automated security metric reports in Excel format.

### Key Features

- **Regex-based log parsing** for SSH brute-force, invalid users, privilege escalation, new account creation
- **Performance anomaly detection**: OOM kills, disk I/O errors, kernel panics
- **Sliding-window brute-force detector**: fires alert when threshold failures occur within configurable time window
- **Alert manager** with pluggable callback handlers
- **Excel SIEM dashboard** with events table, alerts sheet, severity breakdown chart, and top attacker IPs

## Tech Stack

| Component        | Technology          |
|------------------|---------------------|
| Log Parsing      | Python `re` module  |
| Detection Engine | Sliding-window algo |
| Reporting        | Openpyxl, Excel     |
| Platform         | Linux/WSL logs      |
| Testing          | unittest            |

## Project Structure

```
project2/
├── src/
│   ├── log_parser.py   # Regex patterns & event parsing
│   ├── detector.py     # Brute-force & alert management
│   ├── siem_report.py  # Excel report generation
│   └── main.py         # CLI entry point
├── data/
│   └── logs/
│       └── sample_auth.log
├── outputs/            # Generated SIEM reports
├── tests/
│   └── test_project2.py
└── requirements.txt
```

## Installation

```bash
cd project2
pip install -r requirements.txt
```

## Usage

```bash
# Scan sample log file (default)
cd src
python main.py scan

# Scan a specific log file
python main.py scan --log /var/log/auth.log

# Scan without generating report
python main.py scan --no-report
```

## Detected Event Types

| Event Type          | Description                              | Severity |
|--------------------|------------------------------------------|----------|
| SSH_FAILED_LOGIN    | Failed SSH password attempt              | MEDIUM   |
| SSH_INVALID_USER    | SSH attempt for non-existent user        | MEDIUM   |
| SSH_LOGIN_SUCCESS   | Successful SSH login                     | INFO     |
| SUDO_COMMAND        | Sudo command executed                    | LOW      |
| USER_CREATED        | New system user account created          | HIGH     |
| OOM_KILL            | Out-of-memory process kill               | HIGH     |
| DISK_ERROR          | Disk I/O error detected                  | HIGH     |
| KERNEL_ERROR        | Kernel panic / BUG                       | HIGH     |

## Alert Rules

| Rule                  | Trigger Condition                                     |
|-----------------------|-------------------------------------------------------|
| BRUTE_FORCE_DETECTED  | ≥5 failed SSH logins from same IP within 60 seconds   |
| HIGH_SEV_EVENT        | Any USER_CREATED, KERNEL_ERROR, OOM_KILL, DISK_ERROR  |

Both thresholds are configurable:
```python
manager = AlertManager(brute_threshold=3, brute_window=30)
```

## Report Sheets

| Sheet          | Contents                                       |
|----------------|------------------------------------------------|
| SIEM Dashboard | KPI metrics, event breakdown, top attacker IPs |
| All Events     | Full parsed events with severity colour-coding |
| Alerts         | All fired alerts with severity and timestamps  |

## Running Tests

```bash
python tests/test_project2.py
```

Expected: **15 tests, 0 failures**

## Real Deployment

Point the scanner at real Linux auth logs:
```bash
python main.py scan --log /var/log/auth.log
python main.py scan --log /var/log/syslog
```

## Impact

- Provides data-driven insights for risk assessments
- Accelerates issue resolution during development and production incidents
- Consolidates security and performance monitoring into a single tool
- Generates audit-ready Excel reports for stakeholder review
