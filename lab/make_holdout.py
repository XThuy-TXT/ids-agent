"""Gom bo kiem thu giu lai (holdout) cua TV1 thanh su co va gan dap an.

Dau vao: data/holdout/eve_round_<N>.json (moi dot mot file, TV1 trich rieng) va bang dap an
lab/attack_log_holdout.md (dap an ghi TRUOC khi chay agent; dap an cua tung dot chep vao ROUNDS ben duoi).
Dau ra:
  data/holdout/incidents_holdout.json  tat ca su co (agent chay tren file nay; khong co role/round)
  data/holdout/incidents_holdout_annotated.json  nhu tren, kem role/round (KHONG dua cho agent)
  data/holdout/labels_holdout.json     dap an dang matched (ground_truth_*), dung cho app/evaluate.py
  data/holdout/rounds_summary.json     moi dot sinh ra nhung su co nao, dot nao Suricata bo sot

Quy tac gan dap an (chot truoc khi chay agent):
  - Dot tan cong, su co theo chieu tan cong (may tan cong .102 -> nan nhan .101): dap an = loai cua dot.
  - Dot tan cong, su co chieu nguoc lai (.101 -> .102): la goi tra loi cua chinh cuoc tan cong
    (vd "ATTACK_RESPONSE passwd file Outbound"), khong phai tan cong moi cung khong phai binh thuong.
    Khong dua vao file dap an, nen khong tinh vao dung loai lan bao dong gia; agent van chay de bao cao rieng.
  - Su co cua cap IP khac (canh bao nen, vd "LOCAL TEST ICMP" IPv6 multicast): benign.
  - Dot binh thuong (14, 15, 16, 25, 26): moi su co la benign.
  - Ma ATT&CK cua dap an: ma goc cua loai (evaluate.py cham theo ma goc).

Cach chay (tu thu muc goc):  python lab/make_holdout.py
"""
import json
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "pipeline"))
from group_incidents import group_incidents  # noqa: E402
from parse_eve import read_alerts  # noqa: E402

ATTACKER, VICTIM = "192.168.56.102", "192.168.56.101"
TECHNIQUE = {"port_scan": "T1046", "ssh_bruteforce": "T1110", "web_attack": "T1190", "dos": "T1499", "benign": None}
# (dot, dap an, ky thuat) theo lab/attack_log_holdout.md
ROUNDS = [
    (1, "port_scan", "Nmap FIN scan"), (2, "port_scan", "Nmap UDP scan"), (3, "port_scan", "Nmap script vuln"),
    (4, "ssh_bruteforce", "Hydra rat cham"), (5, "ssh_bruteforce", "Hydra cong 2222"),
    (6, "ssh_bruteforce", "Password spraying"), (7, "web_attack", "Quet thu muc dirb"),
    (8, "web_attack", "Command injection"), (9, "web_attack", "LFI / path traversal"),
    (10, "web_attack", "XSS reflected"), (11, "dos", "Slowloris"), (12, "dos", "HTTP flood (ab)"),
    (13, "dos", "UDP flood"), (14, "benign", "Go sai mat khau SSH roi dung"),
    (15, "benign", "curl lien tuc"), (16, "benign", "Ping lien tuc"),
    # Dot 17-26 (25/12): can bang lop, cong cu khac
    (17, "port_scan", "Nmap -sV 1000 cong"), (18, "port_scan", "Nmap -sV cong dich vu"),
    (19, "port_scan", "Nmap -A"), (20, "port_scan", "Nmap -sV -sT"),
    (21, "ssh_bruteforce", "Hydra 16 luong"), (22, "ssh_bruteforce", "Hydra nhieu tai khoan"),
    (23, "ssh_bruteforce", "ncrack"), (24, "ssh_bruteforce", "medusa"),
    (25, "benign", "wget mot file"), (26, "benign", "curl duyet web lap"),
]
TMP = Path(tempfile.gettempdir()) / "holdout_alerts_tmp.csv"


def main():
    incidents, labels, summary, next_id = [], [], [], 1
    for rnd, answer, technique in ROUNDS:
        path = BASE / "data" / "holdout" / f"eve_round_{rnd}.json"
        df = read_alerts(str(path)) if path.stat().st_size else None
        row = {"round": rnd, "answer": answer, "technique": technique, "incidents": [], "attack_direction_incident": False}
        if df is not None and not df.empty:
            df.to_csv(TMP, index=False)
            for inc in group_incidents(str(TMP), 5):
                inc["incident_id"], inc["round"] = next_id, rnd
                next_id += 1
                incidents.append(inc)
                forward = inc["src_ip"] == ATTACKER and inc["dst_ip"] == VICTIM
                backward = inc["src_ip"] == VICTIM and inc["dst_ip"] == ATTACKER
                if answer != "benign" and forward:
                    role, gold = "attack", answer
                    row["attack_direction_incident"] = True
                elif answer != "benign" and backward:
                    role, gold = "response", None
                else:
                    role, gold = "benign", "benign"
                inc["role"] = role
                row["incidents"].append({"incident_id": inc["incident_id"], "role": role,
                                         "src_ip": inc["src_ip"], "dst_ip": inc["dst_ip"],
                                         "alert_count": inc["alert_count"], "signatures": inc["signatures"]})
                if role != "response":
                    labels.append({**inc, "ground_truth_attack_type": gold,
                                   "ground_truth_technique": TECHNIQUE[gold],
                                   "ground_truth_notes": [f"dot {rnd}: {technique}"]})
        row["suricata_missed"] = answer != "benign" and not row["attack_direction_incident"]
        summary.append(row)
    TMP.unlink(missing_ok=True)
    out = BASE / "data" / "holdout"
    # Agent gui nguyen su co cho LLM, nen file dau vao KHONG duoc chua role/round (role chinh la dap an).
    clean = [{k: v for k, v in inc.items() if k not in ("role", "round")} for inc in incidents]
    (out / "incidents_holdout.json").write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "incidents_holdout_annotated.json").write_text(
        json.dumps(incidents, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "labels_holdout.json").write_text(json.dumps(labels, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "rounds_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    for r in summary:
        print(f"Dot {r['round']:>2} {r['answer']:<15} {r['technique']:<30} "
              f"{'SURICATA BO SOT' if r['suricata_missed'] else ''}")
        for i in r["incidents"]:
            print(f"     su co {i['incident_id']:>2} [{i['role']:<8}] {i['src_ip'][-12:]} -> {i['dst_ip'][-12:]} "
                  f"{i['alert_count']:>5} canh bao | {'; '.join(i['signatures'])[:70]}")
    print(f"\nTong: {len(incidents)} su co, {len(labels)} co dap an "
          f"({sum(1 for l in labels if l['ground_truth_attack_type'] != 'benign')} tan cong).")


if __name__ == "__main__":
    main()
