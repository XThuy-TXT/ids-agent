"""Chạy agent trên cả file sự cố, xuất analyses.json cho CSDL, dashboard và evaluate.

Hai chế độ (2 cấu hình trong bảng đánh giá của đề cương):
    --lookup off : agent không tra cứu (analyze_one.py, LLM tự đoán mã)
    --lookup on  : agent có tra cứu ATT&CK (analyze_tool.py, tool calling)

Cách chạy (từ thư mục gốc ids-agent/, venv đang bật):
    python agent/analyze_batch.py data/sample/incidents_fake.json --lookup off -o data/results/agent_nolookup.json
    python agent/analyze_batch.py data/sample/incidents_fake.json --lookup on  -o data/results/agent_lookup.json

Kết quả hợp lệ ghi vào file -o (định dạng analyses trong docs/schema.md).
Sự cố bị lỗi ghi riêng vào <tên file>.errors.json, không làm dừng cả lượt chạy.

Hết hạn mức (lỗi 429): dừng ngay, lưu phần đã xong. Chạy lại đúng lệnh đó (sau khi hạn mức hồi)
thì bỏ qua các sự cố đã có kết quả trong file -o và chạy tiếp phần còn lại. Thêm --fresh để chạy lại từ đầu.
Chỉ chạy một số sự cố: --ids 7,8,9 (tiết kiệm hạn mức khi đang sửa prompt).
Nhà cung cấp LLM (groq / cloudflare) chọn bằng LLM_PROVIDER trong .env, xem agent/llm_provider.py.
"""
import argparse
import json
import time
from pathlib import Path

import analyze_one
import analyze_tool
import llm_provider


class QuotaExceeded(Exception):
    """Nhà cung cấp LLM báo hết hạn mức (429): dừng lượt chạy, không ghi thành lỗi của agent."""


def analyze_without_lookup(incident):
    """Cấu hình "agent không tra cứu". Trả về (kết quả, lỗi, vết)."""
    start = time.perf_counter()
    try:
        raw = analyze_one.call_llm(incident)
    except llm_provider.RATE_LIMIT_ERRORS as e:
        raise QuotaExceeded(str(e)) from e
    except llm_provider.API_ERRORS as e:
        return None, f"{llm_provider.PROVIDER} từ chối: {e}", {"raw": ""}
    elapsed = round((time.perf_counter() - start) * 1000)
    trace = {"raw": raw, "lookups": [], "llm_calls": 1}
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, f"JSON sai cú pháp: {e}", trace
    if not isinstance(result, dict):
        return None, "JSON không phải một đối tượng", trace

    errors = analyze_one.validate(result, incident["incident_id"])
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
    except llm_provider.RATE_LIMIT_ERRORS as e:
        raise QuotaExceeded(str(e)) from e
    except llm_provider.API_ERRORS as e:
        return None, f"{llm_provider.PROVIDER} từ chối: {e}", {"raw": ""}


FIELDS = ["incident_id", "attack_type", "severity", "attack_technique", "mitigation_ids",
          "mitigation", "explanation", "model", "processing_ms"]


def main():
    parser = argparse.ArgumentParser(description="Chạy agent trên cả file sự cố")
    parser.add_argument("incidents", help="file JSON danh sách sự cố")
    parser.add_argument("--lookup", choices=["on", "off"], required=True,
                        help="on: có tra cứu ATT&CK; off: không tra cứu")
    parser.add_argument("-o", "--output", required=True, help="file analyses.json đầu ra")
    parser.add_argument("--sleep", type=float, default=2.0,
                        help="số giây nghỉ giữa hai sự cố, để không vượt hạn mức (mặc định 2)")
    parser.add_argument("--limit", type=int, help="chỉ chạy N sự cố đầu, để thử nhanh")
    parser.add_argument("--ids", help="chỉ chạy các sự cố này, ví dụ 7,8,9,15")
    parser.add_argument("--fresh", action="store_true",
                        help="bỏ kết quả cũ trong file -o, chạy lại từ đầu")
    args = parser.parse_args()

    incidents = json.loads(Path(args.incidents).read_text(encoding="utf-8"))
    if args.ids:
        wanted = {int(x) for x in args.ids.split(",") if x.strip()}
        incidents = [inc for inc in incidents if inc["incident_id"] in wanted]
    if args.limit:
        incidents = incidents[:args.limit]
    analyze = analyze_with_lookup if args.lookup == "on" else analyze_without_lookup

    out = Path(args.output)
    err_path = out.with_suffix(".errors.json")
    results = []
    if out.exists() and not args.fresh:
        results = json.loads(out.read_text(encoding="utf-8"))
    done = {r["incident_id"] for r in results}
    todo = [inc for inc in incidents if inc["incident_id"] not in done]
    if done:
        print(f"Đã có kết quả cho {len(done)} sự cố trong {out}, chạy tiếp {len(todo)} sự cố "
              "(thêm --fresh để chạy lại từ đầu).")
    print(f"Nhà cung cấp: {llm_provider.PROVIDER} · model {llm_provider.MODEL}")

    errors, stopped = [], None
    for i, incident in enumerate(todo, start=1):
        iid = incident["incident_id"]
        try:
            result, error, trace = analyze(incident)
        except QuotaExceeded as e:
            stopped = str(e)
            print(f"[{i}/{len(todo)}] sự cố {iid}: HẾT HẠN MỨC – dừng lượt chạy.")
            break
        if error:
            errors.append({"incident_id": iid, "error": error, "raw": trace.get("raw", "")})
            print(f"[{i}/{len(todo)}] sự cố {iid}: LỖI – {error}")
        else:
            results.append({k: result.get(k) for k in FIELDS})
            lookups = trace.get("lookups") or []
            print(f"[{i}/{len(todo)}] sự cố {iid}: {result['attack_type']} · "
                  f"{result['attack_technique'] or '-'} · {result['processing_ms']} ms"
                  + (f" · đã tra {lookups}" if args.lookup == "on" else ""))
        if i < len(todo):
            time.sleep(args.sleep)

    results.sort(key=lambda r: r["incident_id"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if errors:
        err_path.write_text(json.dumps(errors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    elif err_path.exists() and not stopped:
        err_path.unlink()

    times = [r["processing_ms"] for r in results]
    avg = round(sum(times) / len(times)) if times else 0
    remaining = len(incidents) - len(results) - len(errors)
    print(f"\nĐã có: {len(results)} hợp lệ, {len(errors)} lỗi (lượt này), thời gian TB {avg} ms/sự cố")
    print(f"Kết quả: {out}" + (f"\nLỗi: {err_path}" if errors else ""))
    if stopped:
        print(f"\nDỪNG VÌ HẾT HẠN MỨC, còn {remaining} sự cố chưa chạy. Thông báo của nhà cung cấp:\n{stopped}")
        print("Chờ hạn mức hồi rồi chạy lại đúng lệnh này để tiếp tục, "
              "hoặc đổi LLM_PROVIDER trong .env (nhưng so sánh hai cấu hình phải cùng nhà cung cấp).")
        raise SystemExit(2)


if __name__ == "__main__":
    main()
