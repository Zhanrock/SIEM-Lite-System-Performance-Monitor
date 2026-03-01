"""
detector.py - Sliding-window brute-force detection and alert generation.
              Mimics core SIEM correlation rules.
"""

from collections import defaultdict, deque
from datetime import datetime
from typing import Dict, List, Any, Callable


# ---------------------------------------------------------------------------
# Brute-force detector (sliding window)
# ---------------------------------------------------------------------------

class BruteForceDetector:
    """
    Detect brute-force SSH login attempts using a sliding time window.

    Fires an alert when a single source IP accumulates >= threshold
    failures within window_seconds.
    """

    def __init__(self, threshold: int = 5, window_seconds: int = 60):
        self.threshold      = threshold
        self.window_seconds = window_seconds
        # {src_ip: deque of epoch timestamps}
        self._windows: Dict[str, deque] = defaultdict(deque)
        self.alerts: List[Dict[str, Any]] = []

    def feed(self, event: Dict[str, Any]) -> Dict[str, Any] | None:
        """
        Feed a parsed event. Returns an alert dict if a brute-force is
        detected, otherwise None.
        """
        if event.get("event_type") not in ("SSH_FAILED_LOGIN", "SSH_INVALID_USER"):
            return None

        src_ip = event["details"].get("src_ip", "unknown")
        # Use current time since sample logs may not carry a full epoch
        now = datetime.now().timestamp()

        win = self._windows[src_ip]
        win.append(now)

        # Evict events outside the window
        cutoff = now - self.window_seconds
        while win and win[0] < cutoff:
            win.popleft()

        if len(win) >= self.threshold:
            alert = {
                "alert_type": "BRUTE_FORCE_DETECTED",
                "severity":   "HIGH",
                "src_ip":     src_ip,
                "count":      len(win),
                "window_sec": self.window_seconds,
                "triggered_at": datetime.now().isoformat(),
                "last_event": event,
            }
            self.alerts.append(alert)
            # Reset window to avoid duplicate alert storms
            win.clear()
            return alert

        return None


# ---------------------------------------------------------------------------
# General alert manager
# ---------------------------------------------------------------------------

HIGH_SEVERITY_TYPES = {"USER_CREATED", "KERNEL_ERROR", "OOM_KILL", "DISK_ERROR"}

class AlertManager:
    """
    Evaluate every parsed event against alert rules and collect alerts.
    """

    def __init__(self, brute_threshold: int = 5, brute_window: int = 60):
        self._bf_detector = BruteForceDetector(brute_threshold, brute_window)
        self.alerts: List[Dict[str, Any]] = []
        self._handlers: List[Callable] = []

    def add_handler(self, fn: Callable) -> None:
        """Register a callback fired on every new alert."""
        self._handlers.append(fn)

    def _fire(self, alert: Dict[str, Any]) -> None:
        self.alerts.append(alert)
        for handler in self._handlers:
            handler(alert)

    def process(self, event: Dict[str, Any]) -> None:
        """Process a single parsed event dict."""
        # Brute-force check
        bf_alert = self._bf_detector.feed(event)
        if bf_alert:
            self._fire(bf_alert)

        # High-severity event types
        if event.get("event_type") in HIGH_SEVERITY_TYPES:
            alert = {
                "alert_type":   f"HIGH_SEV_EVENT:{event['event_type']}",
                "severity":     "HIGH" if event.get("severity") else "MEDIUM",
                "event":        event,
                "triggered_at": datetime.now().isoformat(),
            }
            self._fire(alert)

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = defaultdict(int)
        for a in self.alerts:
            counts[a["alert_type"]] += 1
        return {"total_alerts": len(self.alerts), "by_type": dict(counts)}
