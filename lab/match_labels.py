"""
match_labels.py

Doi chieu tung su co (incident) trong data/sample/incidents_lab.json voi
dap an (ground truth) trong data/labels_lab.json, dua theo cap IP nguon/dich
va thoi gian giao nhau. Dung de kiem tra group_incidents.py co tach dung
tung dot tan cong hay khong, va ho tro chon gap threshold phu hop (Ngay 5).
"""
import argparse
import json
from datetime import datetime


def parse_ts(s):
    # incidents_lab.json va labels_lab.json deu dung ISO8601 (xem docs/schema.md)
    return datetime.fromisoformat(s.split("+")[0].split("Z")[0])


def overlaps(a_start, a_end, b_start, b_end):
    return a_start <= b_end and b_start <= a_end


def main():
    parser = argparse.ArgumentParser(description="Doi chieu incidents voi labels")
    parser.add_argument("--incidents", default="data/sample/incidents_lab.json")
    parser.add_argument("--labels", default="data/labels_lab.json")
    parser.add_argument("-o", "--output", default="data/sample/matched_lab.json")
    args = parser.parse_args()

    with open(args.incidents, encoding="utf-8") as f:
        incidents = json.load(f)
    with open(args.labels, encoding="utf-8") as f:
        labels = json.load(f)

    matched = []
    matched_label_ids = set()

    for inc in incidents:
        i_start = parse_ts(inc["start"])
        i_end = parse_ts(inc["end"])
        hits = []
        for lb in labels:
            if lb["src_ip"] != inc["src_ip"] or lb["dst_ip"] != inc["dst_ip"]:
                continue
            l_start = parse_ts(lb["start"])
            l_end = parse_ts(lb["end"])
            if overlaps(i_start, i_end, l_start, l_end):
                hits.append(lb)
                matched_label_ids.add(lb["label_id"])

        record = dict(inc)
        if hits:
            record["ground_truth_attack_type"] = hits[0]["attack_type"]
            record["ground_truth_technique"] = hits[0]["attack_technique"]
            record["ground_truth_notes"] = [h["note"] for h in hits]
        else:
            record["ground_truth_attack_type"] = None
            record["ground_truth_technique"] = None
            record["ground_truth_notes"] = []
        matched.append(record)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(matched, f, ensure_ascii=False, indent=2)

    n_matched_incidents = sum(1 for r in matched if r["ground_truth_attack_type"])
    unmatched_labels = [lb for lb in labels if lb["label_id"] not in matched_label_ids]

    print(f"Tong so su co: {len(incidents)}")
    print(f"  - Khop voi it nhat 1 nhan: {n_matched_incidents}")
    print(f"  - Khong khop nhan nao (benign/nhieu hoac khong gan nhan): {len(incidents) - n_matched_incidents}")
    print(f"Tong so nhan (ground truth): {len(labels)}")
    print(f"  - Khop voi it nhat 1 su co: {len(matched_label_ids)}")
    if unmatched_labels:
        print(f"  - KHONG khop su co nao ({len(unmatched_labels)}):")
        for lb in unmatched_labels:
            print(f"      - {lb['note']} ({lb['start']} -> {lb['end']})")


if __name__ == "__main__":
    main()