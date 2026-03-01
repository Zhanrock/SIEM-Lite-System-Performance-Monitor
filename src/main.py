"""
main.py - CLI for the SIEM-Lite & System Performance Monitor.

Usage:
    python main.py scan --log path/to/auth.log
    python main.py scan                         # uses sample log
    python main.py scan --log path/to/auth.log --report
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from log_parser import parse_log_file
from detector import AlertManager
from siem_report import generate_siem_report

SAMPLE_LOG = os.path.join(os.path.dirname(__file__), "..", "data", "logs", "sample_auth.log")


def run_scan(log_path: str, generate_report: bool = True) -> None:
    print(f"\n[SIEM] Scanning: {log_path}")
    print("=" * 60)

    manager = AlertManager(brute_threshold=5, brute_window=60)

    # Print handler
    def _print_alert(alert):
        print(f"  [ALERT] {alert['alert_type']} | "
              f"Severity: {alert['severity']} | {alert.get('triggered_at', '')}")

    manager.add_handler(_print_alert)

    events = []
    for event in parse_log_file(log_path):
        events.append(event)
        manager.process(event)

    summary = manager.summary()
    print(f"\n[SIEM] Scan complete.")
    print(f"  Events parsed : {len(events)}")
    print(f"  Alerts fired  : {summary['total_alerts']}")
    print(f"  Alert types   : {summary['by_type']}")

    if generate_report:
        path = generate_siem_report(events, manager.alerts)
        print(f"\n[SIEM] Report: {path}")


def main():
    parser = argparse.ArgumentParser(description="SIEM-Lite & System Performance Monitor")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan a log file")
    scan_p.add_argument("--log",    default=SAMPLE_LOG, help="Path to log file")
    scan_p.add_argument("--report", action="store_true", default=True,
                        help="Generate Excel report (default: True)")
    scan_p.add_argument("--no-report", dest="report", action="store_false")

    args = parser.parse_args()
    if args.command == "scan":
        run_scan(args.log, args.report)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
