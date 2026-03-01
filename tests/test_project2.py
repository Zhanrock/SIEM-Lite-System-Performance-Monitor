"""
test_project2.py - Unit tests for SIEM-Lite & System Performance Monitor
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from log_parser import parse_log_file, _parse_line
from detector import BruteForceDetector, AlertManager
from siem_report import generate_siem_report


SAMPLE_LINES = [
    "Jan 15 08:01:23 webserver sshd[1234]: Failed password for root from 192.168.1.100 port 51234 ssh2",
    "Jan 15 08:01:25 webserver sshd[1234]: Accepted password for alice from 10.0.0.5 port 48100 ssh2",
    "Jan 15 08:06:00 webserver sudo[1300]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
    "Jan 15 08:10:00 webserver useradd[1400]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash",
    "Jan 15 08:20:00 webserver kernel: [12345.678] Out of memory: Kill process 9876 (java) score 900 or sacrifice child",
    "Jan 15 08:25:00 webserver kernel: [12400.000] blk_update_request: I/O error, dev sda, sector 1234567",
    "Jan 15 08:30:00 webserver kernel: [12500.000] kernel: BUG: unable to handle kernel NULL pointer dereference",
    "Jan 15 08:15:00 webserver sshd[1500]: Invalid user oracle from 203.0.113.42 port 22",
]


class TestLogParser(unittest.TestCase):
    def test_parse_ssh_failed(self):
        line = "Jan 15 08:01:23 webserver sshd[1234]: Failed password for root from 192.168.1.100 port 51234 ssh2"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "SSH_FAILED_LOGIN")
        self.assertEqual(ev["details"]["src_ip"], "192.168.1.100")
        self.assertEqual(ev["details"]["user"], "root")

    def test_parse_ssh_accepted(self):
        line = "Jan 15 08:05:00 webserver sshd[1235]: Accepted password for alice from 10.0.0.5 port 48100 ssh2"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "SSH_LOGIN_SUCCESS")

    def test_parse_sudo(self):
        line = "Jan 15 08:06:00 webserver sudo[1300]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "SUDO_COMMAND")

    def test_parse_useradd(self):
        line = "Jan 15 08:10:00 webserver useradd[1400]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "USER_CREATED")

    def test_parse_oom(self):
        line = "Jan 15 08:20:00 webserver kernel: [12345.678] Out of memory: Kill process 9876 (java) score 900 or sacrifice child"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "OOM_KILL")

    def test_parse_disk_error(self):
        line = "Jan 15 08:25:00 webserver kernel: [12400.000] blk_update_request: I/O error, dev sda, sector 1234567"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "DISK_ERROR")

    def test_parse_kernel_error(self):
        line = "Jan 15 08:30:00 webserver kernel: [12500.000] kernel: BUG: unable to handle NULL pointer"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "KERNEL_ERROR")

    def test_parse_invalid_user(self):
        line = "Jan 15 08:15:00 webserver sshd[1500]: Invalid user oracle from 203.0.113.42 port 22"
        ev = _parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["event_type"], "SSH_INVALID_USER")

    def test_unknown_line(self):
        ev = _parse_line("Jan 15 08:00:00 webserver kernel: just a normal boot message")
        self.assertIsNone(ev)

    def test_parse_file(self):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w") as f:
            for line in SAMPLE_LINES:
                f.write(line + "\n")
        events = list(parse_log_file(path))
        os.unlink(path)
        self.assertGreater(len(events), 0)

    def test_missing_log_raises(self):
        with self.assertRaises(FileNotFoundError):
            list(parse_log_file("/no/such/file.log"))


class TestDetector(unittest.TestCase):
    def test_brute_force_not_triggered_below_threshold(self):
        det = BruteForceDetector(threshold=5, window_seconds=60)
        for _ in range(4):
            ev = {"event_type": "SSH_FAILED_LOGIN", "details": {"src_ip": "1.2.3.4"}}
            alert = det.feed(ev)
            self.assertIsNone(alert)

    def test_brute_force_triggered_at_threshold(self):
        det = BruteForceDetector(threshold=5, window_seconds=60)
        for _ in range(5):
            ev = {"event_type": "SSH_FAILED_LOGIN", "details": {"src_ip": "1.2.3.4"}}
            alert = det.feed(ev)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["alert_type"], "BRUTE_FORCE_DETECTED")
        self.assertEqual(alert["src_ip"], "1.2.3.4")

    def test_alert_manager_user_created(self):
        manager = AlertManager()
        ev = {"event_type": "USER_CREATED", "severity": "HIGH",
              "timestamp": "Jan 15 08:00", "details": {"new_user": "hacker"},
              "raw_line": ""}
        manager.process(ev)
        self.assertEqual(len(manager.alerts), 1)

    def test_report_generation(self):
        events = [_parse_line(l) for l in SAMPLE_LINES if _parse_line(l)]
        alerts = [{"alert_type": "TEST", "severity": "HIGH",
                   "triggered_at": "2024-01-01T00:00:00"}]
        with tempfile.TemporaryDirectory() as out_dir:
            path = generate_siem_report(events, alerts, output_dir=out_dir)
            self.assertTrue(os.path.isfile(path))


if __name__ == "__main__":
    unittest.main(verbosity=2)
