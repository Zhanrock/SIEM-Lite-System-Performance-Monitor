"""
log_parser.py - Stream and parse system/auth logs for IOCs, TTPs, and
                system performance anomalies using regex-based detection.
"""

import re
import os
from datetime import datetime
from typing import Iterator, List, Dict, Any

# ---------------------------------------------------------------------------
# Regex patterns for security (IOC / TTP detection)
# ---------------------------------------------------------------------------

# SSH brute-force indicators
RE_SSH_FAILED = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+)\s+\S+\s+sshd.*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>[\d.]+)"
)

RE_SSH_ACCEPTED = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+)\s+\S+\s+sshd.*?"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<src_ip>[\d.]+)"
)

RE_INVALID_USER = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+)\s+\S+\s+sshd.*?"
    r"Invalid user (?P<user>\S+) from (?P<src_ip>[\d.]+)"
)

RE_SUDO_CMD = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+)\s+\S+\s+sudo.*?"
    r"(?P<user>\S+)\s*:.*COMMAND=(?P<command>.+)"
)

RE_USERADD = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+)\s+\S+\s+useradd.*?"
    r"new user: name=(?P<new_user>\S+)"
)

# System performance patterns
RE_OOM = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+).*?Out of memory.*?Kill process (?P<pid>\d+)"
)

RE_DISK_ERROR = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+).*?(?:I/O error|disk error|blk_update_request)"
)

RE_CPU_SPIKE = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+).*?(?:CPU usage|load average).*?(?P<value>[\d.]+)"
)

RE_KERNEL_ERROR = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s[\d:]+).*?kernel.*?(?:error|panic|oops|BUG)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Event data classes
# ---------------------------------------------------------------------------

class SecurityEvent:
    """Represents a parsed security event."""
    def __init__(self, event_type: str, timestamp: str, details: Dict[str, Any],
                 raw_line: str, severity: str = "INFO"):
        self.event_type = event_type
        self.timestamp  = timestamp
        self.details    = details
        self.raw_line   = raw_line.strip()
        self.severity   = severity  # INFO | LOW | MEDIUM | HIGH | CRITICAL

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "timestamp":  self.timestamp,
            "severity":   self.severity,
            "details":    self.details,
            "raw_line":   self.raw_line,
        }


class PerfEvent:
    """Represents a parsed performance event."""
    def __init__(self, event_type: str, timestamp: str, details: Dict[str, Any],
                 raw_line: str):
        self.event_type = event_type
        self.timestamp  = timestamp
        self.details    = details
        self.raw_line   = raw_line.strip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "timestamp":  self.timestamp,
            "details":    self.details,
            "raw_line":   self.raw_line,
        }


# ---------------------------------------------------------------------------
# Core parser
# ---------------------------------------------------------------------------

def parse_log_file(log_path: str) -> Iterator[Dict[str, Any]]:
    """
    Stream a log file line by line and yield parsed event dicts.
    Yields both security events and performance events.
    """
    if not os.path.isfile(log_path):
        raise FileNotFoundError(f"Log file not found: {log_path}")

    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            event = _parse_line(line)
            if event:
                yield event


def _parse_line(line: str) -> Dict[str, Any] | None:
    """Try all patterns against a line. Return first match as a dict."""

    # Security patterns
    m = RE_SSH_FAILED.search(line)
    if m:
        return SecurityEvent(
            "SSH_FAILED_LOGIN",
            m.group("timestamp"),
            {"user": m.group("user"), "src_ip": m.group("src_ip")},
            line, "MEDIUM"
        ).to_dict()

    m = RE_INVALID_USER.search(line)
    if m:
        return SecurityEvent(
            "SSH_INVALID_USER",
            m.group("timestamp"),
            {"user": m.group("user"), "src_ip": m.group("src_ip")},
            line, "MEDIUM"
        ).to_dict()

    m = RE_SSH_ACCEPTED.search(line)
    if m:
        return SecurityEvent(
            "SSH_LOGIN_SUCCESS",
            m.group("timestamp"),
            {"user": m.group("user"), "src_ip": m.group("src_ip")},
            line, "INFO"
        ).to_dict()

    m = RE_SUDO_CMD.search(line)
    if m:
        return SecurityEvent(
            "SUDO_COMMAND",
            m.group("timestamp"),
            {"user": m.group("user"), "command": m.group("command").strip()},
            line, "LOW"
        ).to_dict()

    m = RE_USERADD.search(line)
    if m:
        return SecurityEvent(
            "USER_CREATED",
            m.group("timestamp"),
            {"new_user": m.group("new_user")},
            line, "HIGH"
        ).to_dict()

    # Performance patterns
    m = RE_OOM.search(line)
    if m:
        return PerfEvent(
            "OOM_KILL",
            m.group("timestamp"),
            {"pid": m.group("pid")},
            line
        ).to_dict()

    m = RE_DISK_ERROR.search(line)
    if m:
        return PerfEvent(
            "DISK_ERROR",
            m.group("timestamp"),
            {},
            line
        ).to_dict()

    m = RE_KERNEL_ERROR.search(line)
    if m:
        return PerfEvent(
            "KERNEL_ERROR",
            m.group("timestamp"),
            {},
            line
        ).to_dict()

    return None
