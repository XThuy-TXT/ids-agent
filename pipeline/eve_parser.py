"""Doc file eve.json cua Suricata va chuan hoa cac su kien alert.

eve.json la file NDJSON: moi dong la 1 object JSON. Ta chi lay dong
co event_type == "alert".
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional


@dataclass
class Alert:
    ts: datetime                 # gio cua sensor, da bo timezone (theo quy uoc docs/schema.md)
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]      # None voi ICMP
    proto: str
    signature: str
    signature_id: Optional[int]
    category: str
    severity: int                # Suricata: 1 = cao nhat, 3 = thap nhat
    action: str                  # "allowed" (IDS) hoac "blocked" (IPS drop)
    app_proto: Optional[str] = None
    http: dict = field(default_factory=dict)   # hostname, url, http_user_agent, ...


@dataclass
class ParseStats:
    lines: int = 0
    alerts: int = 0
    other_events: int = 0
    bad_lines: int = 0


def parse_timestamp(value: str) -> datetime:
    """Suricata ghi dang 2026-11-20T09:01:00.123456+0700.

    Python 3.9 fromisoformat khong doc duoc '+0700' nen dung strptime.
    Tra ve gio dia phuong cua sensor, bo tzinfo.
    """
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=None)
        except ValueError:
            pass
    # Da bo timezone san, hoac dinh dang ISO co dau ':' trong offset
    return datetime.fromisoformat(value).replace(tzinfo=None)


def _to_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def event_to_alert(ev: dict) -> Alert:
    a = ev["alert"]
    return Alert(
        ts=parse_timestamp(ev["timestamp"]),
        src_ip=ev["src_ip"],
        dst_ip=ev["dest_ip"],
        src_port=_to_int(ev.get("src_port")),
        dst_port=_to_int(ev.get("dest_port")),
        proto=str(ev.get("proto", "")).upper(),
        signature=a.get("signature", "unknown"),
        signature_id=_to_int(a.get("signature_id")),
        category=a.get("category", ""),
        severity=_to_int(a.get("severity")) or 3,
        action=a.get("action", "allowed"),
        app_proto=ev.get("app_proto"),
        http=ev.get("http") or {},
    )


def read_alerts(path: Path, stats: Optional[ParseStats] = None) -> Iterator[Alert]:
    """Doc tung dong (khong nap ca file vao RAM), bo qua dong hong."""
    stats = stats if stats is not None else ParseStats()
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            stats.lines += 1
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                stats.bad_lines += 1
                continue
            if ev.get("event_type") != "alert":
                stats.other_events += 1
                continue
            try:
                alert = event_to_alert(ev)
            except (KeyError, ValueError, TypeError):
                stats.bad_lines += 1
                continue
            stats.alerts += 1
            yield alert
