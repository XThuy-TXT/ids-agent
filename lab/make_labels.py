"""
make_labels.py

Chuyen doi "dap an" cac bai kiem thu trong lab/attack_log.md thanh file
data/labels_lab.json (ground truth) de phuc vu danh gia (evaluate.py) va
doi chieu voi cac su co (incidents) do pipeline/group_incidents.py tao ra.

Du lieu duoi day duoc nhap tay truc tiep tu attack_log.md (nguoi thuc hien
kiem thu la tac gia cua file nay, nen la nguon du lieu dang tin cay hon
viec tu dong parse markdown, von de gay loi do dinh dang khong dong nhat
giua cac muc Kiem thu).
"""
import argparse
import json

# Moi ban ghi: 1 cua so thoi gian tuong ung 1 hanh dong tan cong thuc te
# da ghi trong attack_log.md. attack_type theo quy uoc docs/schema.md:
# port_scan, ssh_bruteforce, web_attack, dos, benign.
LABELS = [
    # --- Tuan 1 ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-03T17:36:32", "end": "2026-12-03T17:38:58",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 1: Nmap quet cong co ban - Tuan 1"},

    # --- Tuan 2 ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-10T08:51:58", "end": "2026-12-10T08:55:38",
     "attack_type": "benign", "attack_technique": None,
     "note": "Kiem thu 2: SSH hop le (benign)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-10T16:13:33", "end": "2026-12-10T16:14:12",
     "attack_type": "benign", "attack_technique": None,
     "note": "Kiem thu 3: Web hop le qua Nginx/Docker (benign)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T18:51:35", "end": "2026-12-17T18:51:36",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 4: SSH Brute Force (Hydra) - Tuan 2"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T22:13:02", "end": "2026-12-17T22:13:18",
     "attack_type": "dos", "attack_technique": "T1499.001",
     "note": "Kiem thu 5 (Lan 2): DoS SYN Flood voi luat tu viet - Tuan 2"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T22:30:00", "end": "2026-12-17T22:30:10",
     "attack_type": "web_attack", "attack_technique": "T1190",
     "note": "Kiem thu 6b: SQL Injection boolean-based (khong bi phat hien)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T22:31:25", "end": "2026-12-17T22:31:35",
     "attack_type": "web_attack", "attack_technique": "T1190",
     "note": "Kiem thu 6a: SQL Injection UNION-based - Tuan 2"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T22:08:43", "end": "2026-12-17T22:25:35",
     "attack_type": "benign", "attack_technique": None,
     "note": "Kiem thu 7: Duyet DVWA binh thuong (benign)"},

    # --- Tuan 3: Nmap da dang (Kiem thu 8) ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:11:05", "end": "2026-12-19T01:11:36",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.1: Nmap -sS -T4 -p1-1000"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:11:58", "end": "2026-12-19T01:12:13",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.2: Nmap -sT -T4 -p1-1000"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:12:22", "end": "2026-12-19T01:12:40",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.3: Nmap -sV -T4 -p1-1000"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:12:46", "end": "2026-12-19T01:13:39",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.4: Nmap -sV -T4 -p22,80,443,3306"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:13:39", "end": "2026-12-19T01:13:42",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.5: Nmap -sS -T2 cham (khong bi phat hien)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:17:39", "end": "2026-12-19T01:19:00",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.6: Nmap -sU UDP (khong bi phat hien)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:20:04", "end": "2026-12-19T01:21:45",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 8.7: Nmap -sS -p- 65535 cong (khong bi phat hien)"},

    # --- Tuan 3: Hydra da dang (Kiem thu 9) ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:40:12", "end": "2026-12-19T01:40:36",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 9.1: Hydra 1 luong"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:41:42", "end": "2026-12-19T01:41:50",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 9.2: Hydra 16 luong"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:47:43", "end": "2026-12-19T01:47:56",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 9.3: Hydra tai khoan khong ton tai (admin)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:59:24", "end": "2026-12-19T01:59:59",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 9.4: Hydra nhieu tai khoan"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T01:49:07", "end": "2026-12-19T01:49:38",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 9.5: Hydra wordlist lon"},

    # --- Tuan 3: DoS thoi luong (Kiem thu 10) ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T02:12:52", "end": "2026-12-19T02:13:05",
     "attack_type": "dos", "attack_technique": "T1499.001",
     "note": "Kiem thu 10.1: DoS ngan (~10s)"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T02:16:09", "end": "2026-12-19T02:17:40",
     "attack_type": "dos", "attack_technique": "T1499.001",
     "note": "Kiem thu 10.2: DoS dai (~90s)"},

    # --- Tuan 3: SQLi nang cao (Kiem thu 11) ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T02:35:37", "end": "2026-12-19T02:35:43",
     "attack_type": "web_attack", "attack_technique": "T1190",
     "note": "Kiem thu 11: SQLi time-based blind (SLEEP(5))"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T02:37:39", "end": "2026-12-19T02:38:14",
     "attack_type": "web_attack", "attack_technique": "T1190",
     "note": "Kiem thu 11: SQLi error-based (extractvalue)"},

    # --- Tuan 3: sqlmap (Kiem thu 12) ---
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-19T02:45:46", "end": "2026-12-19T02:46:07",
     "attack_type": "web_attack", "attack_technique": "T1190",
     "note": "Kiem thu 12: SQLi tu dong bang sqlmap"},
         {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-03T17:19:14", "end": "2026-12-03T17:19:25",
     "attack_type": "port_scan", "attack_technique": "T1046",
     "note": "Kiem thu 1 (so bo): Nmap do OS/host truoc luot chinh thuc - Tuan 1"},
    {"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-17T07:24:56", "end": "2026-12-17T07:24:57",
     "attack_type": "ssh_bruteforce", "attack_technique": "T1110",
     "note": "Kiem thu 4 (lan dau, gio bi lech dong ho): Hydra SSH Brute Force - Tuan 2"},
]


def main():
    parser = argparse.ArgumentParser(
        description="Tao data/labels_lab.json tu danh sach dap an trong script nay"
    )
    parser.add_argument(
        "-o", "--output", default="data/labels_lab.json",
        help="Duong dan file JSON dau ra (mac dinh: data/labels_lab.json)",
    )
    args = parser.parse_args()

    for i, item in enumerate(LABELS, start=1):
        item.setdefault("label_id", i)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(LABELS, f, ensure_ascii=False, indent=2)

    counts = {}
    for item in LABELS:
        counts[item["attack_type"]] = counts.get(item["attack_type"], 0) + 1

    print(f"Da ghi {len(LABELS)} nhan vao {args.output}")
    for attack_type, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {attack_type}: {n}")


if __name__ == "__main__":
    main()