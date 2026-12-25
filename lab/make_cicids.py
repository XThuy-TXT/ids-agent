"""
make_cicids.py

Dung bo kiem thu tu dataset cong khai CIC-IDS2017 (UNB / CIC, 2017) cho de tai.
Dau vao: cac file alert (eve.json chi giu event_type=alert) do Suricata sinh ra
khi doc lai pcap tung ngay (suricata -r). Xem data/cicids2017/README.md.

Cac buoc (lam lai duoc, khong goi LLM):
  1. Doc alert bang pipeline/parse_eve.read_alerts, gom su co bang
     pipeline/group_incidents.group_incidents (cung cap IP co huong, gap 5 phut),
     lam rieng tung ngay.
  2. Gan dap an theo lich tan cong cua CIC-IDS2017 va IP (khong dung file CSV
     nhan cua CIC):
       - may tan cong -> nan nhan, giao voi khung tan cong duoc dung -> loai cua khung
       - nan nhan -> may tan cong trong khung tan cong -> role "response",
         khong dua vao file dap an
       - giao voi khung bi loai (FTP-Patator, Heartbleed, Infiltration, Botnet)
         va dinh toi IP cua khung do -> bo han
       - con lai -> benign
  3. Lay mau: giu het su co tan cong va response; benign toi da N moi ngay,
     chon ngau nhien voi seed co dinh.
  4. Thong ke so canh bao / so su co theo tung khung tan cong.

Vi du:
    python lab/make_cicids.py \
        --alerts tuesday=data/cicids2017/alerts/alerts_tuesday.json \
        --alerts wednesday=data/cicids2017/alerts/alerts_wednesday.json \
        --alerts thursday=data/cicids2017/alerts/alerts_thursday.json \
        --alerts friday=data/cicids2017/alerts/alerts_friday.json \
        --outdir data/cicids2017

    # Xem so canh bao theo phut (de do mui gio va IP may tan cong):
    python lab/make_cicids.py --alerts thursday=... --timeline
"""
import argparse
import json
import random
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))

from parse_eve import read_alerts  # noqa: E402
from group_incidents import group_incidents  # noqa: E402

# Gio dia phuong cua CIC (New Brunswick, Canada, thang 7/2017 la ADT) = UTC + offset.
# Gia tri nay duoc do tu du lieu (xem README), co the doi bang --offset-hours.
DEFAULT_OFFSET_HOURS = -3
# pipeline cua nhom doi moi moc thoi gian sang Asia/Ho_Chi_Minh (UTC+7)
PIPELINE_TZ_HOURS = 7

DAY_DATES = {
    "tuesday": "2017-07-04",
    "wednesday": "2017-07-05",
    "thursday": "2017-07-06",
    "friday": "2017-07-07",
}
DAY_ORDER = ["tuesday", "wednesday", "thursday", "friday"]

# IP cua may tan cong va nan nhan NHU XUAT HIEN TRONG PCAP (sau NAT).
# Tai lieu CIC: Kali 205.174.165.73, WebServer 205.174.165.68 / 192.168.10.50.
# Gia tri o day duoc xac dinh tu du lieu, xem README muc "Mui gio va IP".
ATTACKER = ["172.16.0.1"]
VICTIM_WEB = ["192.168.10.50"]
# Dai IP phia tan cong (NAT va mang ngoai cua CIC)
ATTACKER_SIDE_PREFIXES = ("172.16.0.", "205.174.165.")

# Khung tan cong theo tai lieu CIC-IDS2017 (gio dia phuong, phut).
# use=True: dung de gan nhan; use=False: loai bo han (ngoai pham vi de tai).
# hosts: IP lien quan toi khung (dung cho khung bi loai).
WINDOWS = [
    # --- Thu Ba ---
    {"day": "tuesday", "name": "FTP-Patator", "start": "09:20", "end": "10:20",
     "use": False, "hosts": ATTACKER + VICTIM_WEB},
    {"day": "tuesday", "name": "SSH-Patator", "start": "14:00", "end": "15:00",
     "use": True, "attack_type": "ssh_bruteforce", "technique": "T1110",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    # --- Thu Tu ---
    {"day": "wednesday", "name": "DoS Slowloris", "start": "09:47", "end": "10:10",
     "use": True, "attack_type": "dos", "technique": "T1499",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "wednesday", "name": "DoS Slowhttptest", "start": "10:14", "end": "10:35",
     "use": True, "attack_type": "dos", "technique": "T1499",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "wednesday", "name": "DoS Hulk", "start": "10:43", "end": "11:00",
     "use": True, "attack_type": "dos", "technique": "T1499",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "wednesday", "name": "DoS GoldenEye", "start": "11:10", "end": "11:23",
     "use": True, "attack_type": "dos", "technique": "T1499",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "wednesday", "name": "Heartbleed", "start": "15:12", "end": "15:32",
     "use": False, "hosts": ATTACKER + ["192.168.10.51"]},
    # --- Thu Nam ---
    {"day": "thursday", "name": "Web Attack Brute Force", "start": "09:20", "end": "10:00",
     "use": True, "attack_type": "web_attack", "technique": "T1190",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "thursday", "name": "Web Attack XSS", "start": "10:15", "end": "10:35",
     "use": True, "attack_type": "web_attack", "technique": "T1190",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "thursday", "name": "Web Attack SQL Injection", "start": "10:40", "end": "10:42",
     "use": True, "attack_type": "web_attack", "technique": "T1190",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "thursday", "name": "Infiltration", "start": "14:19", "end": "15:45",
     "use": False, "hosts": ATTACKER + ["192.168.10.8", "192.168.10.25"]},
    # --- Thu Sau ---
    {"day": "friday", "name": "Botnet ARES", "start": "10:02", "end": "11:02",
     "use": False, "hosts": ATTACKER + ["192.168.10.5", "192.168.10.8", "192.168.10.9",
                                        "192.168.10.14", "192.168.10.15"]},
    {"day": "friday", "name": "PortScan", "start": "13:55", "end": "15:29",
     "use": True, "attack_type": "port_scan", "technique": "T1046",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
    {"day": "friday", "name": "DDoS LOIT", "start": "15:56", "end": "16:16",
     "use": True, "attack_type": "dos", "technique": "T1499",
     "attackers": ATTACKER, "victims": VICTIM_WEB},
]


def window_bounds(w, offset_hours):
    """Khung (gio dia phuong CIC, phut) -> (start, end) theo gio cua pipeline.
    end lay toi het phut cuoi (HH:MM:59.999999)."""
    date = DAY_DATES[w["day"]]
    shift = timedelta(hours=PIPELINE_TZ_HOURS - offset_hours)
    ws = datetime.fromisoformat(f"{date}T{w['start']}:00") + shift
    we = datetime.fromisoformat(f"{date}T{w['end']}:00") + shift + timedelta(seconds=59.999999)
    return ws, we


def parse_ts(s):
    return datetime.fromisoformat(s)


def overlaps(a0, a1, b0, b1):
    return a0 <= b1 and b0 <= a1


def label_incident(inc, day, offset_hours):
    """Tra ve (role, [khung]) voi role thuoc attack / response / drop / ambiguous / benign.
    Mot su co co the giao nhieu khung lien tiep (vd DoS thu Tu chay noi tiep nhau
    nen bi gom thanh 1 su co): ghi lai moi khung giao."""
    i0, i1 = parse_ts(inc["start"]), parse_ts(inc["end"])
    src, dst = inc["src_ip"], inc["dst_ip"]
    attack, response = [], []
    for w in WINDOWS:
        if w["day"] != day:
            continue
        ws, we = window_bounds(w, offset_hours)
        if not overlaps(i0, i1, ws, we):
            continue
        if not w["use"]:
            if src in w["hosts"] or dst in w["hosts"]:
                return "drop", [w]
            continue
        if src in w["attackers"] and dst in w["victims"]:
            attack.append(w)
        elif src in w["victims"] and dst in w["attackers"]:
            response.append(w)
    if attack:
        if len({w["attack_type"] for w in attack}) > 1:
            return "ambiguous", attack
        return "attack", attack
    if response:
        return "response", response
    # Luu luong cua dai IP phia tan cong (NAT 172.16.0.x, 205.174.165.x) ma khong
    # khop cap may tan cong <-> nan nhan cua khung nao: khong chac la benign,
    # nen tach rieng (khong dua vao bo kiem thu), liet ke trong README de hoi lai.
    if src.startswith(ATTACKER_SIDE_PREFIXES) or dst.startswith(ATTACKER_SIDE_PREFIXES):
        return "ambiguous", []
    return "benign", []


def build_day(day, alerts_path, gap, offset_hours):
    df = read_alerts(alerts_path)
    with tempfile.TemporaryDirectory() as tmp:
        csv = Path(tmp) / f"alerts_{day}.csv"
        df.to_csv(csv, index=False)
        incidents = group_incidents(str(csv), gap)
    out = []
    for inc in incidents:
        role, ws = label_incident(inc, day, offset_hours)
        out.append({"inc": inc, "role": role, "windows": ws})
    return df, out


def window_stats(day, df, items, offset_hours):
    rows = []
    ts = df["timestamp"].dt.tz_localize(None)
    for w in WINDOWS:
        if w["day"] != day:
            continue
        ws, we = window_bounds(w, offset_hours)
        in_win = (ts >= ws) & (ts <= we)
        if w["use"]:
            fwd = in_win & df["src_ip"].isin(w["attackers"]) & df["dest_ip"].isin(w["victims"])
            rev = in_win & df["src_ip"].isin(w["victims"]) & df["dest_ip"].isin(w["attackers"])
        else:
            fwd = in_win & (df["src_ip"].isin(w["hosts"]) | df["dest_ip"].isin(w["hosts"]))
            rev = fwd & False
        n_att = sum(1 for it in items if w in it["windows"] and it["role"] == "attack")
        n_resp = sum(1 for it in items if w in it["windows"] and it["role"] == "response")
        n_drop = sum(1 for it in items if w in it["windows"] and it["role"] == "drop")
        top = Counter(df.loc[fwd, "signature"]).most_common(3)
        rows.append({
            "day": day, "window": w["name"], "local_time": f"{w['start']}-{w['end']}",
            "pipeline_time": f"{ws:%H:%M}-{we:%H:%M}", "use": w["use"],
            "alerts_attacker_to_victim": int(fwd.sum()), "alerts_victim_to_attacker": int(rev.sum()),
            "attack_incidents": n_att, "response_incidents": n_resp, "dropped_incidents": n_drop,
            "top_signatures": [f"{s} ({c})" for s, c in top],
            "note": ("Suricata bo sot" if w["use"] and int(fwd.sum()) == 0 else ""),
        })
    return rows


def timeline(day, df, top_n=8):
    """In so canh bao theo phut (gio pipeline va gio UTC) cho cac cap IP nhieu canh bao nhat."""
    df = df.copy()
    df["utc_min"] = df["timestamp"].dt.tz_convert("UTC").dt.strftime("%H:%M")
    pairs = Counter(zip(df["src_ip"], df["dest_ip"])).most_common(top_n)
    print(f"\n=== {day}: {len(df)} canh bao; top cap IP ===")
    for (s, d), c in pairs:
        sub = df[(df["src_ip"] == s) & (df["dest_ip"] == d)]
        mins = sub["utc_min"].value_counts().sort_index()
        print(f"\n{s} -> {d}: {c} canh bao, UTC {mins.index.min()} .. {mins.index.max()}")
        sigs = Counter(sub["signature"]).most_common(3)
        print("  " + "; ".join(f"{x} ({n})" for x, n in sigs))
        # gom theo 5 phut cho gon
        buckets = defaultdict(int)
        for m, n in mins.items():
            h, mm = m.split(":")
            buckets[f"{h}:{int(mm)//5*5:02d}"] += int(n)
        print("  " + " ".join(f"{k}={v}" for k, v in sorted(buckets.items())))


def main():
    ap = argparse.ArgumentParser(description="Dung bo kiem thu CIC-IDS2017 tu file alert cua Suricata")
    ap.add_argument("--alerts", action="append", required=True, metavar="NGAY=DUONG_DAN",
                    help="vd thursday=alerts_thursday.json (ngay: tuesday/wednesday/thursday/friday)")
    ap.add_argument("--outdir", type=Path, default=ROOT / "data" / "cicids2017")
    ap.add_argument("--gap", type=int, default=5)
    ap.add_argument("--offset-hours", type=float, default=DEFAULT_OFFSET_HOURS,
                    help="gio dia phuong CIC = UTC + offset (mac dinh -3)")
    ap.add_argument("--benign-per-day", type=int, default=15)
    ap.add_argument("--seed", type=int, default=2017)
    ap.add_argument("--timeline", action="store_true", help="chi in so canh bao theo phut, khong ghi file")
    args = ap.parse_args()

    days = {}
    for a in args.alerts:
        day, _, path = a.partition("=")
        day = day.strip().lower()
        if day not in DAY_DATES or not path:
            ap.error(f"--alerts sai: {a}")
        days[day] = path

    rng = random.Random(args.seed)
    selected, all_stats, counts, ambiguous = [], [], {}, []
    for day in DAY_ORDER:
        if day not in days:
            continue
        if args.timeline:
            timeline(day, read_alerts(days[day]))
            continue
        df, items = build_day(day, days[day], args.gap, args.offset_hours)
        all_stats += window_stats(day, df, items, args.offset_hours)
        by_role = Counter(it["role"] for it in items)
        counts[day] = {"alerts": int(len(df)), "incidents": len(items), **dict(by_role)}
        keep = [it for it in items if it["role"] in ("attack", "response")]
        benign = [it for it in items if it["role"] == "benign"]
        k = min(args.benign_per_day, len(benign))
        picked = rng.sample(range(len(benign)), k)
        keep += [benign[i] for i in sorted(picked)]
        keep.sort(key=lambda it: it["inc"]["start"])
        for it in keep:
            it["day"] = day
        selected += keep
        counts[day]["benign_sampled"] = k
        ambiguous += [{"day": day, **{k2: it["inc"][k2] for k2 in ("src_ip", "dst_ip", "start", "end", "alert_count", "signatures")}}
                      for it in items if it["role"] == "ambiguous"]

    if args.timeline:
        return

    incidents, annotated, labels = [], [], []
    for new_id, it in enumerate(selected, start=1):
        inc = dict(it["inc"])
        inc.pop("incident_id", None)
        clean = {**inc, "incident_id": new_id}
        incidents.append(clean)
        annotated.append({**clean, "day": it["day"], "role": it["role"],
                          "windows": [w["name"] for w in it["windows"]]})
        if it["role"] == "response":
            continue
        ws = it["windows"]
        labels.append({
            **clean,
            "ground_truth_attack_type": ws[0]["attack_type"] if ws else "benign",
            "ground_truth_technique": ws[0]["technique"] if ws else None,
            "ground_truth_notes": ([f"CIC-IDS2017 {it['day']} {w['name']} {w['start']}-{w['end']} (gio dia phuong CIC)" for w in ws]
                                   if ws else [f"CIC-IDS2017 {it['day']}: ngoai moi khung tan cong (benign)"]),
        })

    args.outdir.mkdir(parents=True, exist_ok=True)

    def dump(name, obj):
        (args.outdir / name).write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    dump("incidents_cic.json", incidents)
    dump("incidents_cic_annotated.json", annotated)
    dump("labels_cic.json", labels)
    dump("stats_cic.json", {"seed": args.seed, "gap_minutes": args.gap, "offset_hours": args.offset_hours,
                            "benign_per_day": args.benign_per_day, "per_day": counts, "windows": all_stats,
                            "ambiguous_incidents": ambiguous})

    print("Theo ngay:")
    for d, c in counts.items():
        print(f"  {d}: {c}")
    print("\nTheo khung tan cong:")
    for r in all_stats:
        flag = " [BO]" if not r["use"] else ""
        print(f"  {r['day']:9s} {r['window']:26s}{flag} canh bao {r['alerts_attacker_to_victim']:>7} / nguoc {r['alerts_victim_to_attacker']:>6}"
              f"  su co tan cong {r['attack_incidents']:>3} response {r['response_incidents']:>3} bo {r['dropped_incidents']:>3} {r['note']}")
    n_role = Counter(a["role"] for a in annotated)
    if ambiguous:
        print(f"\nSu co mo ho (dai IP phia tan cong, khong khop khung nao), KHONG dua vao bo: {len(ambiguous)}")
        for a in ambiguous:
            print(f"  {a['day']} {a['src_ip']} -> {a['dst_ip']} {a['start']} .. {a['end']} {a['alert_count']} canh bao {a['signatures'][:3]}")
    print(f"\nDa ghi {len(incidents)} su co ({dict(n_role)}), {len(labels)} dap an vao {args.outdir}")


if __name__ == "__main__":
    main()
