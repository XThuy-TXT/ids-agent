
import argparse
import json
import pandas as pd


COLUMNS = [
    'timestamp',
    'src_ip',
    'src_port',
    'dest_ip',
    'dest_port',
    'proto',
    'signature_id',
    'signature',
    'category',
    'severity'
]


# Doc file JSON va loc cac canh bao
def read_alerts(path):
    rows = []

    with open(path, encoding='utf-8') as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f'Bo qua dong {line_no}: JSON khong hop le')
                continue

            if event.get('event_type') != 'alert':
                continue

            alert = event.get('alert', {})

            rows.append({
                'timestamp': event.get('timestamp'),
                'src_ip': event.get('src_ip'),
                'src_port': event.get('src_port'),
                'dest_ip': event.get('dest_ip'),
                'dest_port': event.get('dest_port'),
                'proto': event.get('proto'),
                'signature_id': alert.get('signature_id'),
                'signature': alert.get('signature'),
                'category': alert.get('category'),
                'severity': alert.get('severity')
            })

    df = pd.DataFrame(rows, columns=COLUMNS)

    # Chuyen thoi gian sang gio Viet Nam
    df['timestamp'] = pd.to_datetime(
        df['timestamp'],
        utc=True,
        errors='coerce'
    )

    df['timestamp'] = df['timestamp'].dt.tz_convert(
        'Asia/Ho_Chi_Minh'
    )

    return df


# Ham main
def main():
    parser = argparse.ArgumentParser(
        description='Loc canh bao tu eve.json'
    )

    parser.add_argument(
        'input',
        help='Duong dan toi file eve.json'
    )

    parser.add_argument(
        '-o',
        '--output',
        default='alerts.csv',
        help='File CSV dau ra'
    )

    args = parser.parse_args()

    df = read_alerts(args.input)

    if df.empty:
        print('Khong co canh bao nao trong file.')
        return

    # Xuat file CSV
    df.to_csv(args.output, index=False)

    print(f'Da ghi {len(df)} canh bao vao {args.output}')
    print()

    # Thong ke theo ten luat
    print('So canh bao theo ten luat:')
    print(df['signature'].value_counts().to_string())
    print()

    # Thong ke theo IP nguon
    print('So canh bao theo IP nguon:')
    print(df['src_ip'].value_counts().to_string())


if __name__ == '__main__':
    main()
