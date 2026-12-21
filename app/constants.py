"""Gia tri da chot cho ca nhom (ke hoach tuan 2, dong #2).

Agent (TV2), CSDL, dashboard, baseline va evaluate (TV3) deu dung file nay
de khong lech nhau. Doi gia tri o day thi phai sua ca app/schema.sql
(rang buoc CHECK) va docs/schema.md.
"""

ATTACK_TYPES = ["port_scan", "ssh_bruteforce", "web_attack", "dos", "benign"]
SEVERITIES = ["low", "medium", "high"]
STATUSES = ["pending", "confirmed", "rejected"]

# Ten cu con gap trong code/du lieu truoc khi chot -> ten da chot.
# evaluate.py tu doi va in canh bao de nhom biet ma sua.
ATTACK_TYPE_ALIASES = {
    "brute_force": "ssh_bruteforce",
    "bruteforce": "ssh_bruteforce",
    "other": "benign",
    "normal": "benign",
    "web_scan": "benign",
}
