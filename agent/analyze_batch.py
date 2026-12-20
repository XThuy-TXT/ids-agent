"""Chạy agent trên cả file sự cố, xuất analyses.json cho CSDL, dashboard và evaluate.

Hai chế độ (2 cấu hình trong bảng đánh giá của đề cương):
    --lookup off : agent không tra cứu (analyze_one.py, LLM tự đoán mã)
    --lookup on  : agent có tra cứu ATT&CK (analyze_tool.py, tool calling)

Cách chạy (từ thư mục gốc ids-agent/, venv đang bật):
    python agent/analyze_batch.py data/sample/incidents_fake.json --lookup off -o data/results/agent_nolookup.json
    python agent/analyze_batch.py data/sample/incidents_fake.json --lookup on  -o data/results/agent_lookup.json

Kết quả hợp lệ ghi vào file -o (định dạng analyses trong docs/schema.md).
Sự cố bị lỗi ghi riêng vào <tên file>.errors.json, không làm dừng cả lượt chạy.
"""
import argparse
import json
import time
from pathlib import Path

import groq

import analyze_one
import analyze_tool


def analyze_without_lookup(incident):
    """Cấu hình "agent không tra cứu". Trả về (kết quả, lỗi, vết)."""
    start = time.perf_counter()
    try:
        raw = analyze_one.call_llm(incident)
    except groq.APIError as e:
        return None, f"Groq từ chối: {e}", {"raw": ""}
    elapsed = round((time.perf_counter() - start) * 1000)
    trace = {"raw": raw, "lookups": [], "llm_calls": 1}
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, f"JSON sai cú pháp: {e}", trace
    if not isinstance(result, dict):
        return None, "JSON không phải một đối tượng", trace

    # benign không có mã kỹ thuật: tạm điền để dùng chung validate của analyze_one
    benign_no_code = result.get("attack_type") == "benign" and not result.get("attack_technique")
    if benign_no_code:
        result["attack_technique"] = "T0000"
    errors = analyze_one.validate(result, incident["incident_id"])
    if benign_no_code:
        result["attack_technique"] = None
    if errors:
        return None, "; ".join(errors), trace

    analyze_one.add_severity(result)
    result["mitigation_ids"] = []  # cấu hình này không có mã biện pháp từ ATT&CK
    result["model"] = analyze_one.MODEL
    result["processing_ms"] = elapsed
    return result, None, trace


def analyze_with_lookup(incident):
    """Cấu hình "agent có tra cứu". Trả về (kết quả, lỗi, vết)."""
    try:
        return analyze_tool.analyze(incident)
    except groq.APIError as e:
        return None, f"Groq từ chối: {e}", {"raw": ""}


FIELDS = ["incident_id", "attack_type", "severity", "attack_technique", "mitigation_ids",
          "mitigation", "explanation", "model", "processing_ms"]


def main():
    parser = argparse.ArgumentParser(description="Chạy agent trên cả file sự cố")
    parser.add_argument("incidents", help="file JSON danh sách sự cố")
    parser.add_argument("--lookup", choices=["on", "off"], required=True,
                        help="on: có tra cứu ATT&CK; off: không tra cứu")
    parser.add_argument("-o", "--output", required=True, help="file analyses.json đầu ra")
    parser.add_argument("--sleep", type=float, default=2.0,
                        help="số giây nghỉ giữa hai sự cố, để không vượt hạn mức Groq (mặc định 2)")
    parser.add_argument("--limit", type=int, help="chỉ chạy N sự cố đầu, để thử nhanh")
    args = parser.parse_args()

    incidents = json.loads(Path(args.incidents).read_text(encoding="utf-8"))
    if args.limit:
        incidents = incidents[:args.limit]
    analyze = analyze_with_lookup if args.lookup == "on" else analyze_without_lookup

    results, errors = [], []
    for i, incident in enumerate(incidents, start=1):
        iid = incident["incident_id"]
        result, error, trace = analyze(incident)
        if error:
            errors.append({"incident_id": iid, "error": error, "raw": trace.get("raw", "")})
            print(f"[{i}/{len(incidents)}] sự cố {iid}: LỖI – {error}")
        else:
            results.append({k: result.get(k) for k in FIELDS})
            lookups = trace.get("lookups") or []
            print(f"[{i}/{len(incidents)}] sự cố {iid}: {result['attack_type']} · "
                  f"{result['attack_technique'] or '-'} · {result['processing_ms']} ms"
                  + (f" · đã tra {lookups}" if args.lookup == "on" else ""))
        if i < len(incidents):
            time.sleep(args.sleep)

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    err_path = out.with_suffix(".errors.json")
    if errors:
        err_path.write_text(json.dumps(errors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    elif err_path.exists():
        err_path.unlink()

    times = [r["processing_ms"] for r in results]
    avg = round(sum(times) / len(times)) if times else 0
    print(f"\nXong: {len(results)} hợp lệ, {len(errors)} lỗi, thời gian TB {avg} ms/sự cố")
    print(f"Kết quả: {out}" + (f"\nLỗi: {err_path}" if errors else ""))


if __name__ == "__main__":
    main()
