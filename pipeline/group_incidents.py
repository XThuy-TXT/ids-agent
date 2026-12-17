
import argparse
import json
from pathlib import Path

import pandas as pd


def group_incidents(input_file, gap_minutes=5):

    # 1. Doc file CSV
    df = pd.read_csv(input_file)

    # 2. Kiem tra cac cot bat buoc
    required = {
        "timestamp", "src_ip", "dest_ip",
        "signature", "dest_port", "proto"
    }

    missing = required - set(df.columns)

    if missing:
        raise ValueError(f"Thieu cac cot: {missing}")

    # 3. Chuyen doi thoi gian
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="mixed",
        utc=True,
        errors="coerce"
    ).dt.tz_convert("Asia/Ho_Chi_Minh")

    # 4. Loai bo du lieu khong hop le
    before = len(df)

    df = df.dropna(
        subset=["timestamp", "src_ip", "dest_ip"]
    ).copy()

    print(f"So dong bi bo qua: {before - len(df)}")

    # 5. Sap xep theo cap IP va thoi gian
    df = df.sort_values(
        ["src_ip", "dest_ip", "timestamp"]
    )

    incidents = []

    # 6. Gom theo cap IP nguon va IP dich
    for (src_ip, dst_ip), group in df.groupby(
        ["src_ip", "dest_ip"]
    ):

        group = group.copy()

        # Tinh khoang cach giua hai canh bao
        group["gap"] = group["timestamp"].diff()

        # Tach su co neu cach nhau qua 5 phut
        group["batch"] = (
            group["gap"] >
            pd.Timedelta(minutes=gap_minutes)
        ).cumsum()

        # 7. Xu ly tung dot su co
        for _, batch in group.groupby("batch"):

            signatures = sorted(
                batch["signature"]
                .dropna()
                .unique()
                .tolist()
            )

            # Chi lay cong dich TCP va UDP
            port_rows = batch[
                batch["proto"].str.upper().isin(
                    ["TCP", "UDP"]
                )
            ]

            ports = pd.to_numeric(
                port_rows["dest_port"],
                errors="coerce"
            ).dropna()

            dest_ports = sorted({
                int(port) for port in ports
                if 0 <= port <= 65535
                and port == int(port)
            })

            start = batch["timestamp"].min()
            end = batch["timestamp"].max()

            incident = {
                "src_ip": str(src_ip),
                "dst_ip": str(dst_ip),
                "start": start.tz_localize(None).isoformat(),
                "end": end.tz_localize(None).isoformat(),
                "alert_count": int(len(batch)),
                "signatures": signatures,
                "dest_ports": dest_ports
            }

            incidents.append(incident)

    # 8. Sap xep cac su co theo thoi gian
    incidents.sort(
        key=lambda item: item["start"]
    )

    # 9. Gan ID cho tung su co
    for i, incident in enumerate(incidents, start=1):
        incident["incident_id"] = i

    return incidents


def main():

    parser = argparse.ArgumentParser(
        description="Gom canh bao thanh su co"
    )

    parser.add_argument("input")

    parser.add_argument(
        "-o", "--output",
        default="incidents_lab.json"
    )

    parser.add_argument(
        "--gap",
        type=int,
        default=5
    )

    args = parser.parse_args()

    if args.gap <= 0:
        parser.error("--gap phai lon hon 0")

    incidents = group_incidents(
        args.input,
        args.gap
    )

    output = Path(args.output)

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # 10. Xuat danh sach su co ra JSON
    with output.open("w", encoding="utf-8") as f:
        json.dump(
            incidents,
            f,
            ensure_ascii=False,
            indent=2
        )

    total = sum(
        item["alert_count"]
        for item in incidents
    )

    print("Gom su co thanh cong!")
    print(f"So su co: {len(incidents)}")
    print(f"Tong canh bao: {total}")
    print(f"File ket qua: {output}")


if __name__ == "__main__":
    main()
