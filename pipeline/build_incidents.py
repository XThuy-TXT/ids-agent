"""Doc eve.json cua Suricata -> gom su co -> ghi file JSON incident.

Vi du:
    python pipeline/build_incidents.py data/sample/eve_sample.jsonl
    python pipeline/build_incidents.py D:/suricata/log/eve.json -o data/incidents.json --window 120
    python pipeline/build_incidents.py eve.json --start-id 100 --min-alerts 3

Sau do nap vao CSDL:
    python app/load_incidents.py data/incidents.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from eve_parser import ParseStats, read_alerts
from grouper import group_alerts

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT = BASE_DIR / "data" / "incidents.json"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Gom alert Suricata thanh su co")
    p.add_argument("eve", type=Path, help="Duong dan toi eve.json")
    p.add_argument("-o", "--out", type=Path, default=DEFAULT_OUT,
                   help=f"File JSON dau ra (mac dinh {DEFAULT_OUT.relative_to(BASE_DIR)})")
    p.add_argument("--window", type=int, default=300,
                   help="So giay toi da giua 2 alert lien tiep trong cung su co (mac dinh 300)")
    p.add_argument("--min-alerts", type=int, default=1,
                   help="Bo cac su co co it hon N alert (mac dinh 1)")
    p.add_argument("--start-id", type=int, default=1,
                   help="incident_id bat dau (tranh trung voi su co da co trong CSDL)")
    args = p.parse_args(argv)

    if not args.eve.exists():
        print(f"Khong tim thay: {args.eve}", file=sys.stderr)
        return 1

    stats = ParseStats()
    incidents = group_alerts(
        read_alerts(args.eve, stats),
        window_seconds=args.window,
        min_alerts=args.min_alerts,
        start_id=args.start_id,
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(incidents, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"Doc {stats.lines} dong: {stats.alerts} alert, "
        f"{stats.other_events} su kien khac, {stats.bad_lines} dong loi."
    )
    print(f"Tao {len(incidents)} su co -> {args.out}")
    for inc in incidents:
        sig = inc["signatures"][0] if inc["signatures"] else "-"
        print(f"  #{inc['incident_id']:<3} {inc['src_ip']:>15} -> {inc['dst_ip']:<15} "
              f"{inc['alert_count']:>5} alert  {sig}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
