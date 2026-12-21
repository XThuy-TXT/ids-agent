"""Chấm tạm kết quả agent trên dữ liệu lab, trong lúc chờ app/evaluate.py của TV3.

Đáp án lấy từ data/sample/matched_lab.json (TV1 ghép sự cố với attack_log.md theo cặp IP và thời gian).
Sự cố khớp một đợt trong attack_log có đáp án; sự cố không khớp đợt nào có đáp án null
(nhiễu, cảnh báo giao thức, lưu lượng không ghi trong log) và được thống kê riêng, không tính điểm.

Cảnh báo giả: sự cố benign theo đáp án (đáp án benign, hoặc không khớp đợt tấn công nào trong attack_log)
mà cấu hình gán là tấn công. Sự cố lỗi cũng tính là cảnh báo giả (người vận hành vẫn thấy cảnh báo gốc).
Cấu hình "chỉ Suricata" bắn cảnh báo cho mọi sự cố, nên mọi sự cố benign đều là cảnh báo giả.
Mức giảm = (cảnh báo giả của chỉ Suricata - của agent) / của chỉ Suricata.
Sự cố còn chờ xác nhận đáp án có thể loại khỏi chỉ số này bằng --pending (mặc định không loại sự cố nào).

Cách chạy (từ thư mục gốc ids-agent/):
    python agent/score_lab.py data/results/lab_nolookup.json data/results/lab_lookup.json
    python agent/score_lab.py ... --pending 7,18    # loại các sự cố chờ xác nhận khỏi chỉ số cảnh báo giả
"""
import argparse
import json
from collections import Counter
from pathlib import Path


def base(code):
    """Mã kỹ thuật gốc: T1110.001 -> T1110."""
    return code.split(".")[0] if code else None


def load_results(path):
    """Trả về {incident_id: kết quả}. Sự cố nằm trong file .errors.json coi là lỗi."""
    results = {r["incident_id"]: r for r in json.loads(Path(path).read_text(encoding="utf-8"))}
    err_path = Path(path).with_suffix(".errors.json")
    errors = set()
    if err_path.exists():
        errors = {e["incident_id"] for e in json.loads(err_path.read_text(encoding="utf-8"))}
    return results, errors


def false_alarms(results, truth, pending):
    """Trả về (số cảnh báo giả của agent, số sự cố benign) trên tập sự cố benign."""
    benign = [t for t in truth
              if t["incident_id"] not in pending and t["ground_truth_attack_type"] in (None, "benign")]
    fa = sum(1 for t in benign
             if results.get(t["incident_id"], {}).get("attack_type", "lỗi") != "benign")
    return fa, len(benign)


def score(name, results, errors, truth, pending):
    labeled = [t for t in truth if t["ground_truth_attack_type"]]
    unlabeled = [t for t in truth if not t["ground_truth_attack_type"]]

    print(f"\n=== {name} ===")
    print("| Sự cố | Đáp án | Agent | Loại | Mã đáp án | Mã agent | Mã |")
    print("|---|---|---|---|---|---|---|")
    type_ok = tech_ok = tech_total = 0
    for t in labeled:
        iid = t["incident_id"]
        want_type, want_tech = t["ground_truth_attack_type"], t["ground_truth_technique"]
        r = results.get(iid)
        if r is None:
            got_type = got_tech = "lỗi" if iid in errors else "thiếu"
            type_mark = tech_mark = "sai"
        else:
            got_type, got_tech = r["attack_type"], r["attack_technique"] or "-"
            type_mark = "đúng" if got_type == want_type else "sai"
            tech_mark = "đúng" if want_tech and base(r["attack_technique"]) == base(want_tech) else "sai"
        type_ok += type_mark == "đúng"
        if want_tech:
            tech_total += 1
            tech_ok += tech_mark == "đúng"
        else:
            tech_mark = "không chấm"
        print(f"| {iid} | {want_type} | {got_type} | {type_mark} | {want_tech or '-'} | {got_tech} | {tech_mark} |")

    times = [r["processing_ms"] for r in results.values() if r.get("processing_ms") is not None]
    print(f"\nCó đáp án ({len(labeled)} sự cố):")
    print(f"- Loại tấn công đúng: {type_ok}/{len(labeled)} (sự cố lỗi tính là sai)")
    print(f"- Mã ATT&CK đúng (theo kỹ thuật gốc): {tech_ok}/{tech_total}")
    print(f"- Sự cố lỗi: {len(errors)}")
    if times:
        print(f"- Thời gian TB: {sum(times) / len(times) / 1000:.1f} giây/sự cố (trên {len(times)} sự cố hợp lệ)")

    got = Counter(results[t["incident_id"]]["attack_type"] if t["incident_id"] in results else "lỗi"
                  for t in unlabeled)
    print(f"\nKhông có đáp án ({len(unlabeled)} sự cố), agent gán: "
          + ", ".join(f"{k} {v}" for k, v in got.most_common()))

    fa, n_benign = false_alarms(results, truth, pending)
    if n_benign:
        reduction = (n_benign - fa) / n_benign * 100
        print(f"\nCảnh báo giả trên {n_benign} sự cố benign"
              + (f" (không tính sự cố chờ xác nhận {sorted(pending)})" if pending else "") + ":")
        print(f"- Chỉ Suricata: {n_benign}/{n_benign} · Agent: {fa}/{n_benign} · Mức giảm: {reduction:.0f}%")


def main():
    parser = argparse.ArgumentParser(description="Chấm tạm kết quả agent trên dữ liệu lab")
    parser.add_argument("results", nargs="+", help="các file kết quả của analyze_batch.py")
    parser.add_argument("--truth", default="data/sample/matched_lab.json", help="file đáp án đã ghép")
    parser.add_argument("--pending", default="",
                        help="sự cố chờ xác nhận đáp án, không tính vào cảnh báo giả (ví dụ 7,18)")
    args = parser.parse_args()
    pending = {int(x) for x in args.pending.split(",") if x.strip()}

    truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    if any(t["ground_truth_attack_type"] == "dos" and base(t["ground_truth_technique"]) == "T1498"
           for t in truth):
        print("Lưu ý: đáp án dos đang là T1498. Nếu agent chọn T1499.001 cho SYN flood sẽ bị tính sai "
              "cho tới khi TV1 sửa đáp án.")
    for path in args.results:
        results, errors = load_results(path)
        score(Path(path).name, results, errors, truth, pending)


if __name__ == "__main__":
    main()
