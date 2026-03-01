"""
siem_report.py - Generate automated security metric reports and health
                 dashboards from parsed events and alerts.
"""

import os
from datetime import date
from typing import List, Dict, Any
from collections import Counter

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter
from openpyxl.chart import BarChart, Reference

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs")

SEV_FILL = {
    "CRITICAL": "FF0000",
    "HIGH":     "FF6600",
    "MEDIUM":   "FFCC00",
    "LOW":      "92D050",
    "INFO":     "DDEBF7",
}


def _style_header(ws, row: int, color: str = "2E75B6") -> None:
    fill = PatternFill("solid", fgColor=color)
    font = Font(bold=True, color="FFFFFF")
    for cell in ws[row]:
        if cell.value is not None:
            cell.fill = fill
            cell.font = font
            cell.alignment = Alignment(horizontal="center")


def _auto_width(ws) -> None:
    for col in ws.columns:
        width = max((len(str(c.value)) if c.value else 0) for c in col) + 4
        ws.column_dimensions[get_column_letter(col[0].column)].width = width


def _write_events_sheet(wb, events: List[Dict]) -> None:
    ws = wb.create_sheet("All Events")
    headers = ["event_type", "severity", "timestamp", "details", "raw_line"]
    ws.append(headers)
    _style_header(ws, 1)
    for ev in events:
        sev = ev.get("severity", "INFO")
        ws.append([
            ev.get("event_type", ""),
            sev,
            ev.get("timestamp", ""),
            str(ev.get("details", {})),
            ev.get("raw_line", "")[:120],
        ])
        fill = PatternFill("solid", fgColor=SEV_FILL.get(sev, "FFFFFF"))
        for cell in ws[ws.max_row]:
            cell.fill = fill
    _auto_width(ws)


def _write_alerts_sheet(wb, alerts: List[Dict]) -> None:
    ws = wb.create_sheet("Alerts")
    ws.append(["alert_type", "severity", "triggered_at", "src_ip", "count", "details"])
    _style_header(ws, 1, "C00000")
    for al in alerts:
        ws.append([
            al.get("alert_type", ""),
            al.get("severity", ""),
            al.get("triggered_at", ""),
            al.get("src_ip", "N/A"),
            al.get("count", ""),
            str(al.get("event", al.get("last_event", {})))[:100],
        ])
        sev = al.get("severity", "")
        fill = PatternFill("solid", fgColor=SEV_FILL.get(sev, "FFFFFF"))
        for cell in ws[ws.max_row]:
            cell.fill = fill
    _auto_width(ws)


def _write_dashboard(wb, events: List[Dict], alerts: List[Dict]) -> None:
    ws = wb.create_sheet("SIEM Dashboard")
    ws["A1"] = "SIEM-LITE SECURITY DASHBOARD"
    ws["A1"].font = Font(bold=True, size=16, color="2E75B6")
    ws["A1"].alignment = Alignment(horizontal="left")

    ws.append([])
    ws.append(["METRIC", "VALUE"])
    _style_header(ws, ws.max_row)

    total_events = len(events)
    total_alerts = len(alerts)
    sec_events   = [e for e in events if e.get("severity") not in (None, "INFO")]
    ws.append(["Total Log Events Parsed", total_events])
    ws.append(["Security Events Detected", len(sec_events)])
    ws.append(["Alerts Fired", total_alerts])

    # Breakdown by event type
    ws.append([])
    ws.append(["EVENT TYPE BREAKDOWN", ""])
    _style_header(ws, ws.max_row, "375623")
    type_counts = Counter(e.get("event_type", "UNKNOWN") for e in events)
    for etype, cnt in type_counts.most_common():
        ws.append([etype, cnt])

    # Breakdown by severity
    ws.append([])
    ws.append(["SEVERITY BREAKDOWN", ""])
    _style_header(ws, ws.max_row, "7030A0")
    sev_counts = Counter(e.get("severity", "INFO") for e in events)
    sev_start_row = ws.max_row + 1
    for sev, cnt in sev_counts.most_common():
        ws.append([sev, cnt])
    sev_end_row = ws.max_row

    # Top attacker IPs
    ws.append([])
    ws.append(["TOP SOURCE IPs (Failed Logins)", ""])
    _style_header(ws, ws.max_row, "C00000")
    failed_ips = [
        e["details"]["src_ip"]
        for e in events
        if e.get("event_type") in ("SSH_FAILED_LOGIN", "SSH_INVALID_USER")
        and "src_ip" in e.get("details", {})
    ]
    ip_counts = Counter(failed_ips)
    for ip, cnt in ip_counts.most_common(10):
        ws.append([ip, cnt])

    _auto_width(ws)

    # Bar chart: severity breakdown
    if sev_end_row > sev_start_row:
        chart = BarChart()
        chart.type = "col"
        chart.title = "Events by Severity"
        chart.y_axis.title = "Count"
        data   = Reference(ws, min_col=2, min_row=sev_start_row - 1,
                           max_row=sev_end_row)
        cats   = Reference(ws, min_col=1, min_row=sev_start_row,
                           max_row=sev_end_row)
        chart.add_data(data, titles_from_data=True)
        chart.set_categories(cats)
        ws.add_chart(chart, "D2")


def generate_siem_report(
    events: List[Dict],
    alerts: List[Dict],
    output_dir: str = OUTPUT_DIR,
) -> str:
    os.makedirs(output_dir, exist_ok=True)
    wb = openpyxl.Workbook()
    wb.remove(wb.active)

    _write_dashboard(wb, events, alerts)
    _write_events_sheet(wb, events)
    _write_alerts_sheet(wb, alerts)

    filename = f"siem_report_{date.today().isoformat()}.xlsx"
    out_path = os.path.join(output_dir, filename)
    wb.save(out_path)
    print(f"[SIEM] Report saved to {out_path}")
    return out_path
