"""Kiem thu pipeline. Chay: python -m unittest discover pipeline"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from eve_parser import ParseStats, parse_timestamp, read_alerts  # noqa: E402
from grouper import group_alerts  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample" / "eve_sample.jsonl"


def ev(t, src="10.0.0.1", dst="10.0.0.2", port=22, sig="SIG A", **extra):
    e = {
        "timestamp": t, "event_type": "alert", "src_ip": src, "src_port": 40000,
        "dest_ip": dst, "dest_port": port, "proto": "TCP",
        "alert": {"signature": sig, "signature_id": 1, "category": "c", "severity": 2},
    }
    e.update(extra)
    return json.dumps(e)


def write_tmp(lines) -> Path:
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    f.write("\n".join(lines) + "\n")
    f.close()
    return Path(f.name)


class TestParse(unittest.TestCase):
    def test_timestamp_formats(self):
        expected = datetime(2026, 11, 20, 9, 1, 0, 123456)
        self.assertEqual(parse_timestamp("2026-11-20T09:01:00.123456+0700"), expected)
        self.assertEqual(parse_timestamp("2026-11-20T09:01:00.123456+07:00"), expected)
        self.assertEqual(parse_timestamp("2026-11-20T09:01:00"), datetime(2026, 11, 20, 9, 1))

    def test_skip_non_alert_and_bad_lines(self):
        path = write_tmp([
            ev("2026-11-20T09:00:00.000000+0700"),
            '{"event_type": "flow"}',
            "{not json",
            '{"event_type": "alert"}',  # thieu truong bat buoc
        ])
        stats = ParseStats()
        alerts = list(read_alerts(path, stats))
        self.assertEqual(len(alerts), 1)
        self.assertEqual((stats.lines, stats.other_events, stats.bad_lines), (4, 1, 2))


class TestGroup(unittest.TestCase):
    def group(self, lines, **kw):
        return group_alerts(read_alerts(write_tmp(lines)), **kw)

    def test_split_by_window(self):
        lines = [
            ev("2026-11-20T09:00:00.000000+0700"),
            ev("2026-11-20T09:04:00.000000+0700"),  # cach 240s -> cung su co
            ev("2026-11-20T09:20:00.000000+0700"),  # cach 16 phut -> su co moi
        ]
        incs = self.group(lines, window_seconds=300)
        self.assertEqual([i["alert_count"] for i in incs], [2, 1])
        self.assertEqual(incs[0]["end"], "2026-11-20T09:04:00")

    def test_separate_pairs(self):
        lines = [
            ev("2026-11-20T09:00:00.000000+0700", src="1.1.1.1"),
            ev("2026-11-20T09:00:01.000000+0700", src="2.2.2.2"),
        ]
        self.assertEqual(len(self.group(lines)), 2)

    def test_fields_match_schema(self):
        lines = [
            ev("2026-11-20T09:00:00.000000+0700", port=80, sig="B"),
            ev("2026-11-20T09:00:01.000000+0700", port=22, sig="A"),
            ev("2026-11-20T09:00:02.000000+0700", port=22, sig="A"),
        ]
        inc = self.group(lines, start_id=7)[0]
        for key in ["incident_id", "src_ip", "dst_ip", "start", "end",
                    "alert_count", "signatures", "dest_ports"]:
            self.assertIn(key, inc)
        self.assertEqual(inc["incident_id"], 7)
        self.assertEqual(inc["signatures"], ["A", "B"])  # sap theo so lan xuat hien
        self.assertEqual(inc["dest_ports"], [22, 80])

    def test_min_alerts(self):
        lines = [ev("2026-11-20T09:00:00.000000+0700")]
        self.assertEqual(self.group(lines, min_alerts=2), [])

    def test_sample_file(self):
        incs = group_alerts(read_alerts(SAMPLE))
        self.assertEqual(len(incs), 5)
        self.assertEqual(incs[-1]["dest_ports"], [])  # ICMP khong co cong


if __name__ == "__main__":
    unittest.main()
