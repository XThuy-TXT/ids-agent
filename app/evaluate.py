"""Cham ket qua phan tich (agent / baseline) voi dap an.

Ke hoach: tuan 2 #25 (ban dau) + tuan 3 (so sanh 3 cau hinh).

Vi du:
    # 1 cau hinh, dap an theo tung su co
    python app/evaluate.py --labels data/sample/labels_fake.json --run "Agent=data/analyses.json"

    # 3 cau hinh, ghi bang ket qua cho bao cao
    python app/evaluate.py --labels data/labels_lab.json --incidents data/sample/incidents_lab.json ^
        --run "Chỉ Suricata=data/results/baseline.json" ^
        --run "Agent không tra cứu=data/results/agent_nolookup.json" ^
        --run "Agent có tra cứu=data/results/agent_lookup.json" ^
        --out docs/results_v1.md

    # doc thang ket qua dang nam trong CSDL
    python app/evaluate.py --labels data/sample/labels_fake.json --run "Trong CSDL=app/ids.db"

    # Danh gia chinh thuc (ke hoach nuoc rut): dap an da ghep cua TV1, chi so canh bao gia giong agent/score_lab.py
    python app/evaluate.py --labels data/sample/matched_lab.json --alert-all "Chỉ Suricata" ^
        --run "Chỉ Suricata=data/results/baseline.json" ^
        --run "Agent không tra cứu=data/results/cf_lab_nolookup.json" ^
        --run "Agent có tra cứu=data/results/cf_lab_lookup.json" --out docs/results_v1.md

Dap an co 3 dang (tu nhan biet):
  1. Theo tung su co:  [{"incident_id": 1, "attack_type": "port_scan", "attack_technique": "T1046"}, ...]
  2. Theo dot tan cong (labels_lab.json cua TV1), can them --incidents:
     [{"src_ip": "...", "dst_ip": "...", "start": "2026-12-03T17:36:32", "end": "...",
       "attack_type": "port_scan", "attack_technique": "T1046"}, ...]
     Su co duoc gan dap an cua dot co cung cap IP va khoang thoi gian chong len nhau.
     Su co khong khop dot nao => benign (canh bao gia).
  3. Da ghep san (matched_lab.json cua TV1): moi su co co ground_truth_attack_type / ground_truth_technique.
     Gia tri null = su co khong khop dot nao trong attack_log: khong cham dung/sai loai, nhung tinh la benign
     khi dem canh bao gia.

Canh bao gia (giong agent/score_lab.py): su co benign (dap an benign hoac null) ma cau hinh gan la tan cong;
su co loi / khong co ket qua cung tinh la canh bao gia. Cau hinh trong --alert-all (vd "Chỉ Suricata") bao
canh bao cho moi su co, nen moi su co benign deu la canh bao gia. Muc giam = (canh bao gia cua cau hinh
--alert-all - cua cau hinh dang xet) / canh bao gia cua cau hinh --alert-all.
Ket qua .json co file <ten>.errors.json di kem (analyze_batch.py) thi cac su co trong do tinh la loi.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from constants import ATTACK_TYPE_ALIASES, ATTACK_TYPES  # noqa: E402
from mitre import technique_info  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent.parent
_warned: set = set()


# ---------------------------------------------------------------- doc du lieu

def normalize_type(value, source: str) -> Optional[str]:
    if value is None:
        return None
    v = str(value).strip().lower()
    if v in ATTACK_TYPE_ALIASES:
        key = (source, v)
        if key not in _warned:
            _warned.add(key)
            print(f"[CANH BAO] {source}: nhan cu '{v}' -> '{ATTACK_TYPE_ALIASES[v]}'. "
                  f"Hay doi sang bo nhan da chot {ATTACK_TYPES}.", file=sys.stderr)
        v = ATTACK_TYPE_ALIASES[v]
    return v


def base_technique(t) -> Optional[str]:
    """T1110.001 va T1110 coi la cung ky thuat goc."""
    if not isinstance(t, str) or not t.strip():
        return None
    return t.strip().upper().split(".")[0]


def parse_time(value) -> datetime:
    s = str(value).strip().replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=None)
        except ValueError:
            pass
    return datetime.fromisoformat(s).replace(tzinfo=None)


def _get(d: dict, *keys):
    for k in keys:
        if d.get(k) is not None:
            return d[k]
    return None


def load_predictions(path: Path, name: str) -> Dict[int, dict]:
    if path.suffix == ".db":
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        cols = {r[1] for r in conn.execute("PRAGMA table_info(analyses)")}
        pm = "processing_ms" if "processing_ms" in cols else "NULL AS processing_ms"
        rows = [dict(r) for r in conn.execute(
            f"SELECT incident_id, attack_type, attack_technique, {pm} FROM analyses")]
        conn.close()
    else:
        rows = json.loads(path.read_text(encoding="utf-8"))
    preds = {}
    err_path = path.with_suffix(".errors.json")
    if path.suffix == ".json" and err_path.exists():
        for e in json.loads(err_path.read_text(encoding="utf-8")):
            preds[int(e["incident_id"])] = {"attack_type": None, "attack_technique": None,
                                            "processing_ms": None, "error": True}
    for r in rows:
        preds[int(r["incident_id"])] = {
            "attack_type": normalize_type(r.get("attack_type"), name),
            "attack_technique": r.get("attack_technique"),
            "processing_ms": r.get("processing_ms"),
        }
    return preds


def load_labels(labels_path: Path, incidents_path: Optional[Path]) -> Dict[int, dict]:
    raw = json.loads(labels_path.read_text(encoding="utf-8"))
    src = labels_path.name
    if raw and all("ground_truth_attack_type" in r for r in raw):
        return {int(r["incident_id"]): {"attack_type": normalize_type(r["ground_truth_attack_type"], src),
                                        "attack_technique": r.get("ground_truth_technique")} for r in raw}
    if raw and all("incident_id" in r for r in raw):
        return {int(r["incident_id"]): {"attack_type": normalize_type(r["attack_type"], src),
                                        "attack_technique": r.get("attack_technique")} for r in raw}

    # Dap an theo dot tan cong -> gan cho tung su co
    if incidents_path is None:
        raise SystemExit("Dap an theo dot tan cong (khong co incident_id): can them --incidents <file su co>.")
    windows = []
    for r in raw:
        windows.append({
            "src": _get(r, "src_ip", "ip_src", "source_ip"),
            "dst": _get(r, "dst_ip", "dest_ip", "ip_dst", "target_ip"),
            "start": parse_time(_get(r, "start", "start_time", "begin")),
            "end": parse_time(_get(r, "end", "end_time", "finish")),
            "attack_type": normalize_type(r["attack_type"], src),
            "attack_technique": r.get("attack_technique"),
        })
    labels = {}
    for inc in json.loads(incidents_path.read_text(encoding="utf-8")):
        s = parse_time(_get(inc, "start", "start_time"))
        e = parse_time(_get(inc, "end", "end_time"))
        # Uu tien dot tan cong hon dot benign: khung benign thuong dai (vd duyet web 17 phut)
        # va bao trum ca dot tan cong ngan chay xen giua; trong cung nhom thi chon dot chong lan nhieu nhat.
        best, best_key = None, None
        for w in windows:
            if w["src"] and w["src"] != inc["src_ip"]:
                continue
            if w["dst"] and w["dst"] != inc["dst_ip"]:
                continue
            overlap = (min(e, w["end"]) - max(s, w["start"])).total_seconds()
            if overlap < 0:  # >= 0: su co 1 canh bao van tinh
                continue
            key = (w["attack_type"] != "benign", overlap)
            if best_key is None or key > best_key:
                best, best_key = w, key
        labels[int(inc["incident_id"])] = (
            {"attack_type": best["attack_type"], "attack_technique": best["attack_technique"]}
            if best else {"attack_type": "benign", "attack_technique": None}
        )
    return labels


# ---------------------------------------------------------------- cham diem

def score(labels: Dict[int, dict], preds: Dict[int, dict], alert_all: bool = False,
          pending: frozenset = frozenset()) -> Tuple[dict, List[dict]]:
    detail = []
    type_ok = tech_ok = tech_total = missing = invalid_code = 0
    benign_total = benign_ok = attacks_missed = false_alarms = errors = 0
    fa_pool = 0  # so su co benign dung de tinh canh bao gia
    times = []
    per_class = {t: Counter() for t in ATTACK_TYPES}  # tp, fp, fn

    scored_ids = [i for i in sorted(labels) if labels[i]["attack_type"] is not None]
    for iid in sorted(labels):
        gold, pred = labels[iid], preds.get(iid)
        if pred is not None and pred.get("error"):
            errors += 1
            pred = None
        if pred is not None and pred.get("processing_ms") is not None:
            times.append(float(pred["processing_ms"]))  # thoi gian TB tinh tren moi su co co ket qua
        # Canh bao gia: tinh tren moi su co benign, ke ca su co khong co dap an (null)
        if gold["attack_type"] in (None, "benign") and iid not in pending:
            fa_pool += 1
            false_alarms += alert_all or pred is None or pred["attack_type"] != "benign"
        if gold["attack_type"] is None:
            continue
        g_type, g_tech = gold["attack_type"], base_technique(gold["attack_technique"])
        p_type = pred["attack_type"] if pred else None
        p_tech_raw = pred["attack_technique"] if pred else None
        p_tech = base_technique(p_tech_raw)

        if pred is None:
            missing += 1
        if p_tech_raw and technique_info(str(p_tech_raw).strip().upper()) is None \
                and technique_info(p_tech or "") is None:
            invalid_code += 1

        t_ok = p_type == g_type
        type_ok += t_ok
        if g_tech is not None:
            tech_total += 1
            tech_ok += p_tech == g_tech
        if g_type == "benign":
            benign_total += 1
            benign_ok += p_type == "benign"
        elif p_type == "benign":
            attacks_missed += 1

        for t in ATTACK_TYPES:
            if p_type == t and g_type == t:
                per_class[t]["tp"] += 1
            elif p_type == t:
                per_class[t]["fp"] += 1
            elif g_type == t:
                per_class[t]["fn"] += 1

        detail.append({
            "incident_id": iid, "gold_type": g_type, "pred_type": p_type or "-",
            "gold_tech": gold["attack_technique"] or "-", "pred_tech": p_tech_raw or "-",
            "type_ok": t_ok, "tech_ok": (p_tech == g_tech) if g_tech else None,
            "missing": pred is None,
        })

    f1s = []
    for t, c in per_class.items():
        if c["tp"] + c["fn"] == 0:  # lop khong co trong dap an -> bo qua
            continue
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
        r = c["tp"] / (c["tp"] + c["fn"])
        f1s.append(2 * p * r / (p + r) if p + r else 0.0)

    n = len(scored_ids)
    summary = {
        "n": n,
        "type_ok": type_ok,
        "type_acc": type_ok / n if n else 0.0,
        "macro_f1": sum(f1s) / len(f1s) if f1s else 0.0,
        "tech_ok": tech_ok, "tech_total": tech_total,
        "tech_acc": tech_ok / tech_total if tech_total else None,
        "benign_ok": benign_ok, "benign_total": benign_total,
        "false_alarms": false_alarms, "fa_pool": fa_pool, "errors": errors,
        "attacks_missed": attacks_missed,
        "invalid_code": invalid_code, "missing": missing,
        "avg_ms": sum(times) / len(times) if times else None,
        "timed": len(times),
        "per_class": {t: dict(c) for t, c in per_class.items()},
    }
    return summary, detail


# ---------------------------------------------------------------- in bang

def pct(a, b) -> str:
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "-"


def render(results: List[Tuple[str, dict, List[dict]]], labels: Dict[int, dict],
           ref_name: Optional[str] = None) -> str:
    names = [r[0] for r in results]
    S = [r[1] for r in results]
    ref = next((r[1] for r in results if r[0] == ref_name), None)
    scored = {i: l for i, l in labels.items() if l["attack_type"] is not None}
    n_null = len(labels) - len(scored)

    def reduction(s):
        if ref is None or not ref["false_alarms"]:
            return "-"
        return f"{100 * (ref['false_alarms'] - s['false_alarms']) / ref['false_alarms']:.0f}%"
    head = "| Chỉ số | " + " | ".join(names) + " |\n|---|" + "---|" * len(names)

    def row(label, f):
        return f"| {label} | " + " | ".join(f(s) for s in S) + " |"

    lines = [
        f"Số sự cố có đáp án: **{len(scored)}** "
        f"({', '.join(f'{t}: {c}' for t, c in Counter(l['attack_type'] for l in scored.values()).most_common())})"
        + (f"; **{n_null}** sự cố không khớp đợt nào trong attack_log (chỉ dùng cho chỉ số cảnh báo giả)"
           if n_null else ""),
        "",
        head,
        row("Đúng loại tấn công", lambda s: pct(s["type_ok"], s["n"])),
        row("Macro-F1 loại tấn công", lambda s: f"{s['macro_f1']:.2f}"),
        row("Đúng mã ATT&CK (kỹ thuật gốc)", lambda s: pct(s["tech_ok"], s["tech_total"])),
        row("Sự cố bình thường được loại đúng", lambda s: pct(s["benign_ok"], s["benign_total"])),
        row("Cảnh báo giả / sự cố benign", lambda s: pct(s["false_alarms"], s["fa_pool"])),
        *([row(f"Mức giảm cảnh báo giả so với {ref_name}", reduction)] if ref is not None else []),
        row("Tấn công bị bỏ sót (→ benign)", lambda s: str(s["attacks_missed"])),
        row("Mã ATT&CK ngoài danh sách kỹ thuật của dự án", lambda s: str(s["invalid_code"])),
        row("Sự cố lỗi / không có kết quả", lambda s: str(s["missing"])),
        row("Thời gian TB / sự cố", lambda s: f"{s['avg_ms']:.0f} ms" if s["avg_ms"] is not None else "-"),
        "",
        "**Độ phủ (recall) theo loại tấn công**",
        "",
        head.replace("Chỉ số", "Loại (số sự cố)"),
    ]
    gold_counts = Counter(l["attack_type"] for l in scored.values())
    for t in ATTACK_TYPES:
        if gold_counts[t]:
            lines.append(row(f"{t} ({gold_counts[t]})",
                             lambda s, t=t: pct(s["per_class"][t].get("tp", 0), gold_counts[t])))

    lines += ["", "**Chi tiết từng sự cố**", "",
              "| Sự cố | Đáp án | " + " | ".join(names) + " |",
              "|---|---|" + "---|" * len(names)]
    by_id = [{d["incident_id"]: d for d in r[2]} for r in results]
    for iid in sorted(scored):
        g = labels[iid]
        cells = []
        for m in by_id:
            d = m[iid]
            mark = "✓" if d["type_ok"] else "✗"
            tech = "" if d["tech_ok"] is None else (" ✓" if d["tech_ok"] else " ✗")
            cells.append(f"{mark} {d['pred_type']} · {d['pred_tech']}{tech}")
        lines.append(f"| {iid} | {g['attack_type']} · {g['attack_technique'] or '-'} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Cham ket qua phan tich voi dap an")
    ap.add_argument("--labels", type=Path, default=BASE_DIR / "data" / "sample" / "labels_fake.json")
    ap.add_argument("--incidents", type=Path, help="File su co, can khi dap an theo dot tan cong")
    ap.add_argument("--run", action="append", metavar="TEN=DUONG_DAN",
                    help="Mot cau hinh can cham (file analyses .json hoac CSDL .db). Lap lai de so sanh.")
    ap.add_argument("--alert-all", action="append", default=[], metavar="TEN",
                    help="Cau hinh bao canh bao cho moi su co (vd 'Chỉ Suricata'): moi su co benign la canh bao gia; "
                         "cau hinh dau tien la moc tinh muc giam")
    ap.add_argument("--pending", default="",
                    help="Su co cho xac nhan dap an, khong tinh vao canh bao gia (vd 7,18)")
    ap.add_argument("--out", type=Path, help="Ghi bang ket qua ra file Markdown (vd docs/results_v1.md)")
    args = ap.parse_args(argv)

    runs = args.run or [f"Kết quả=" + str(BASE_DIR / "data" / "sample" / "analyses.json")]
    labels = load_labels(args.labels, args.incidents)

    results = []
    for spec in runs:
        name, sep, path = spec.partition("=")
        if not sep:
            name, path = Path(spec).stem, spec
        p = Path(path)
        if not p.exists():
            print(f"Khong tim thay: {p}", file=sys.stderr)
            return 1
        pending = frozenset(int(x) for x in args.pending.split(",") if x.strip())
        summary, detail = score(labels, load_predictions(p, name), alert_all=name in args.alert_all,
                                pending=pending)
        results.append((name, summary, detail))

    report = render(results, labels, args.alert_all[0] if args.alert_all else None)
    print(report)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        header = (f"# Kết quả đánh giá\n\nChạy lúc {stamp}. Đáp án: `{args.labels.as_posix()}`"
                  + (f", sự cố: `{args.incidents.as_posix()}`" if args.incidents else "") + ".\n\n"
                  + "\n".join(f"- {n}: `{s.partition('=')[2] or s}`" for n, s in
                              zip([r[0] for r in results], runs)) + "\n\n")
        args.out.write_text(header + report + "\n", encoding="utf-8")
        print(f"\nDa ghi {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
