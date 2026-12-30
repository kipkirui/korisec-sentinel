"""Log collector sensor (§10.1).

Tails application/access logs and emits normalized ``RawEvent`` objects to the
KoriSec ingest API (§20.3). Designed to run as a sidecar or DaemonSet on app
nodes, shipping auth, traffic, and endpoint-probe signals into the bus.

Usage:

    KORISEC_INGEST_BASE=http://korisec-ingest:8081 \
    KORISEC_LOG_PATH=/var/log/app/access.log \
    python sensors/log_collector.py

Env:
  KORISEC_INGEST_BASE  — ingest API base URL (default http://localhost:8081)
  KORISEC_LOG_PATH     — path to the log file to tail
  KORISEC_SOURCE_AGENT — source_agent tag (default log-collector)
  KORISEC_POLL_INTERVAL — seconds between tail checks (default 1.0)
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Optional

import httpx

# Common log regex (nginx/apache combined + JSON). Override via subclass if needed.
LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<endpoint>\S+) (?P<proto>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


class LogCollector:
    """Tail a log file and forward parsed entries as RawEvents."""

    def __init__(
        self,
        ingest_base: str,
        log_path: str,
        source_agent: str = "log-collector",
        poll_interval: float = 1.0,
    ) -> None:
        self.ingest_base = ingest_base.rstrip("/")
        self.log_path = log_path
        self.source_agent = source_agent
        self.poll_interval = poll_interval
        self._offset = 0
        self._client = httpx.Client(timeout=5.0)

    # ------------------------------------------------------------------ #
    # Parsing
    # ------------------------------------------------------------------ #
    def _parse_line(self, line: str) -> Optional[dict]:
        line = line.strip()
        if not line:
            return None

        # Try JSON log first.
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and "endpoint" in obj:
                return obj
        except json.JSONDecodeError:
            pass

        # Try combined log format.
        m = LOG_RE.search(line)
        if m:
            return {
                "ip": m.group("ip"),
                "method": m.group("method"),
                "endpoint": m.group("endpoint"),
                "status_code": int(m.group("status")),
                "timestamp_observed": m.group("time"),
            }
        return None

    def _event_type(self, parsed: dict) -> str:
        ep = parsed.get("endpoint", "").lower()
        status = parsed.get("status_code", 0)
        if any(k in ep for k in ("otp", "verify", "auth", "login", "password")):
            return "AuthAttempt"
        if status >= 400 or "probe" in ep or ep in ("/admin", "/config", "/.env"):
            return "EndpointProbe"
        if status == 429:
            return "RateLimitHit"
        return "TrafficAnomaly"

    # ------------------------------------------------------------------ #
    # Tail loop
    # ------------------------------------------------------------------ #
    def _read_new_lines(self) -> list[str]:
        lines: list[str] = []
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self._offset)
                for line in f:
                    lines.append(line)
                self._offset = f.tell()
        except FileNotFoundError:
            pass
        return lines

    def _emit(self, parsed: dict) -> None:
        payload = {
            "source_agent": self.source_agent,
            "event_type": self._event_type(parsed),
            "normalized": {
                "endpoint": parsed.get("endpoint", "/"),
                "method": parsed.get("method", "GET"),
                "ip": parsed.get("ip"),
                "status_code": parsed.get("status_code"),
                "timestamp_observed": parsed.get("timestamp_observed", ""),
                "user_agent": parsed.get("user_agent"),
            },
            "raw": {"line": parsed.get("_raw", "")},
        }
        try:
            self._client.post(f"{self.ingest_base}/events", json=payload)
        except httpx.RequestError:
            pass  # ingest may be down; retry next tick

    def run(self) -> None:
        print(f"[log-collector] tailing {self.log_path} -> {self.ingest_base}/events")
        while True:
            for line in self._read_new_lines():
                parsed = self._parse_line(line)
                if parsed:
                    parsed["_raw"] = line
                    self._emit(parsed)
            time.sleep(self.poll_interval)


def main() -> int:
    ingest_base = os.getenv("KORISEC_INGEST_BASE", "http://localhost:8081")
    log_path = os.getenv("KORISEC_LOG_PATH", "/var/log/app/access.log")
    source_agent = os.getenv("KORISEC_SOURCE_AGENT", "log-collector")
    poll_interval = float(os.getenv("KORISEC_POLL_INTERVAL", "1.0"))

    collector = LogCollector(
        ingest_base=ingest_base,
        log_path=log_path,
        source_agent=source_agent,
        poll_interval=poll_interval,
    )
    collector.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
