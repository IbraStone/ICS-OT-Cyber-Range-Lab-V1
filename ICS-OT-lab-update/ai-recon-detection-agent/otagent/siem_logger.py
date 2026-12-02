"""
Structured logging for the agent, shaped so your SIEM can ingest it.

Writes two sinks:
  1. A JSON-lines file (one event per line) — easy to tail or forward.
  2. Optional syslog over UDP to OT_SIEM (CEF-ish flat key=value), so the
     agent's activity shows up next to your detections.

Nothing here is offensive. It just records what the agent did, when, and
which ATT&CK for ICS technique it maps to.
"""

import json
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from . import mitre_ics


class SiemLogger:
    def __init__(self, jsonl_path: str, syslog_host: str | None = None,
                 syslog_port: int = 514, source_id: str = "OT_KALI_AGENT"):
        self.jsonl_path = Path(jsonl_path)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.source_id = source_id
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if syslog_host else None

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def event(self, phase: str, action: str, target: str = "",
              technique: str = "", status: str = "info", detail: dict | None = None):
        rec = {
            "ts": self._now(),
            "source": self.source_id,
            "phase": phase,
            "action": action,
            "target": target,
            "technique": technique,
            "technique_desc": mitre_ics.describe(technique) if technique else "",
            "status": status,
            "detail": detail or {},
        }
        # Sink 1: JSON lines
        with self.jsonl_path.open("a") as f:
            f.write(json.dumps(rec) + "\n")

        # Sink 2: syslog (optional)
        if self._sock and self.syslog_host:
            flat = (
                f"{self.source_id} phase={phase} action={action} "
                f"target={target} technique={technique} status={status}"
            )
            # <134> = local0.info
            msg = f"<134>{datetime.now().strftime('%b %d %H:%M:%S')} {self.source_id} otagent: {flat}"
            try:
                self._sock.sendto(msg.encode("utf-8"), (self.syslog_host, self.syslog_port))
            except OSError:
                pass  # never let logging break the run

        return rec
