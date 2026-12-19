"""Gom cac alert thanh su co (incident).

Quy tac: cac alert cung cap (src_ip, dst_ip) duoc gom vao mot su co,
neu khoang cach giua 2 alert lien tiep khong vuot qua `window` giay.
Vuot qua `window` thi mo su co moi.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Iterable, List

from eve_parser import Alert

MAX_SAMPLES = 5  # so mau URL / User-Agent giu lai de dua cho LLM


def _split_by_gap(alerts: List[Alert], window: timedelta) -> List[List[Alert]]:
    clusters: List[List[Alert]] = []
    for a in alerts:
        if clusters and a.ts - clusters[-1][-1].ts <= window:
            clusters[-1].append(a)
        else:
            clusters.append([a])
    return clusters


def _unique_keep_order(values) -> list:
    seen, out = set(), []
    for v in values:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def summarize(cluster: List[Alert], incident_id: int) -> dict:
    sig_counts = Counter(a.signature for a in cluster)
    first, last = cluster[0], cluster[-1]
    dest_ports = sorted({a.dst_port for a in cluster if a.dst_port is not None})

    incident = {
        # ---- cac truong bat buoc theo docs/schema.md ----
        "incident_id": incident_id,
        "src_ip": first.src_ip,
        "dst_ip": first.dst_ip,
        "start": first.ts.isoformat(timespec="seconds"),
        "end": last.ts.isoformat(timespec="seconds"),
        "alert_count": len(cluster),
        "signatures": [s for s, _ in sig_counts.most_common()],
        "dest_ports": dest_ports,
        # ---- ngu canh them cho agent/LLM (tuy chon) ----
        "context": {
            "signature_counts": dict(sig_counts.most_common()),
            "signature_ids": sorted({a.signature_id for a in cluster if a.signature_id}),
            "categories": _unique_keep_order(a.category for a in cluster),
            "max_severity": min(a.severity for a in cluster),  # 1 = nghiem trong nhat
            "protocols": sorted({a.proto for a in cluster if a.proto}),
            "app_protos": sorted({a.app_proto for a in cluster if a.app_proto}),
            "actions": dict(Counter(a.action for a in cluster)),
            "distinct_src_ports": len({a.src_port for a in cluster if a.src_port is not None}),
            "duration_seconds": int((last.ts - first.ts).total_seconds()),
            "http_urls": _unique_keep_order(a.http.get("url") for a in cluster)[:MAX_SAMPLES],
            "http_user_agents": _unique_keep_order(
                a.http.get("http_user_agent") for a in cluster
            )[:MAX_SAMPLES],
            "http_hostnames": _unique_keep_order(a.http.get("hostname") for a in cluster)[:MAX_SAMPLES],
        },
    }
    return incident


def group_alerts(
    alerts: Iterable[Alert],
    window_seconds: int = 300,
    min_alerts: int = 1,
    start_id: int = 1,
) -> List[dict]:
    by_pair = defaultdict(list)
    for a in alerts:
        by_pair[(a.src_ip, a.dst_ip)].append(a)

    window = timedelta(seconds=window_seconds)
    clusters: List[List[Alert]] = []
    for pair_alerts in by_pair.values():
        pair_alerts.sort(key=lambda a: a.ts)
        clusters.extend(_split_by_gap(pair_alerts, window))

    clusters = [c for c in clusters if len(c) >= min_alerts]
    clusters.sort(key=lambda c: (c[0].ts, c[0].src_ip, c[0].dst_ip))

    return [summarize(c, start_id + i) for i, c in enumerate(clusters)]
