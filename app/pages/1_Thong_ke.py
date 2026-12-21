"""Trang Thong ke (ke hoach tuan 3, TV3).

So su co theo loai, theo muc do, ty le xac nhan / bac bo cua nguoi van hanh.
Streamlit tu nhan file trong app/pages/ thanh mot trang rieng cua dashboard.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from constants import ATTACK_TYPES, SEVERITIES  # noqa: E402
from db import DB_PATH, get_connection, init_db  # noqa: E402

st.set_page_config(page_title="Thống kê sự cố IDS", page_icon="📊", layout="wide",
                   initial_sidebar_state="collapsed")

ATTACK_VI = {
    "port_scan": "Quét cổng",
    "ssh_bruteforce": "Dò mật khẩu SSH",
    "web_attack": "Tấn công web",
    "dos": "Từ chối dịch vụ",
    "benign": "Bình thường",
}
SEVERITY_VI = {"low": "Thấp", "medium": "Trung bình", "high": "Cao"}
STATUS_VI = {"pending": "Chờ duyệt", "confirmed": "Đã xác nhận", "rejected": "Đã bác bỏ"}

st.page_link("dashboard.py", label="Quay lại trang duyệt sự cố", icon=":material/arrow_back:")
st.title("Thống kê sự cố")

if not DB_PATH.exists():
    st.error("Chưa có CSDL. Chạy `python app/load_incidents.py --reset` và `python app/load_analyses.py`.")
    st.stop()


@st.cache_data(ttl=5)
def load() -> pd.DataFrame:
    conn = get_connection()
    try:
        init_db(conn)
        return pd.read_sql_query(
            """
            SELECT i.incident_id, i.src_ip, i.start_time, i.alert_count,
                   a.attack_type, a.severity, a.status, a.model, a.processing_ms
            FROM incidents i
            LEFT JOIN analyses a ON a.incident_id = i.incident_id
            """,
            conn,
        )
    finally:
        conn.close()


df = load()
an = df[df["attack_type"].notna()].copy()

if df.empty:
    st.info("CSDL chưa có sự cố nào.")
    st.stop()

# ---------------- Chi so tong quan
n_conf = int((an["status"] == "confirmed").sum())
n_rej = int((an["status"] == "rejected").sum())
n_rev = n_conf + n_rej
ms = an["processing_ms"].dropna()

c = st.columns(5)
c[0].metric("Tổng sự cố", len(df))
c[1].metric("Đã phân tích", len(an), help="Số sự cố đã có kết quả của agent/baseline")
c[2].metric("Tỷ lệ xác nhận", f"{100 * n_conf / n_rev:.0f}%" if n_rev else "–",
            help=f"{n_conf} xác nhận / {n_rev} đã duyệt")
c[3].metric("Tỷ lệ bác bỏ", f"{100 * n_rej / n_rev:.0f}%" if n_rev else "–",
            help=f"{n_rej} bác bỏ / {n_rev} đã duyệt. Bác bỏ = người vận hành cho rằng AI kết luận sai.")
c[4].metric("Thời gian xử lý TB", f"{ms.mean():.0f} ms" if len(ms) else "–",
            help="Trung bình trường processing_ms của các kết quả có ghi thời gian")

if an.empty:
    st.info("Chưa có kết quả phân tích nào. Chạy `python app/load_analyses.py`.")
    st.stop()

st.divider()

# ---------------- Theo loai va theo muc do
left, right = st.columns(2)

with left:
    st.subheader("Số sự cố theo loại tấn công")
    by_type = (an.assign(loai=an["attack_type"].map(lambda t: ATTACK_VI.get(t, t)),
                         trang_thai=an["status"].map(lambda s: STATUS_VI.get(s, s)))
                 .groupby(["loai", "trang_thai"]).size().reset_index(name="so_su_co"))
    st.bar_chart(by_type, x="loai", y="so_su_co", color="trang_thai",
                 x_label="Loại tấn công", y_label="Số sự cố", horizontal=True)
    st.caption("Mỗi thanh chia theo trạng thái duyệt.")

with right:
    st.subheader("Số sự cố theo mức độ")
    sev = (an["severity"].value_counts()
             .reindex([s for s in SEVERITIES], fill_value=0)
             .rename(index=SEVERITY_VI).rename("Số sự cố"))
    st.bar_chart(sev, x_label="Mức độ", y_label="Số sự cố")

st.divider()

# ---------------- Bang ty le xac nhan theo loai
st.subheader("Tỷ lệ xác nhận / bác bỏ theo loại")
tbl = (an.pivot_table(index="attack_type", columns="status", values="incident_id",
                      aggfunc="count", fill_value=0)
         .reindex(columns=["pending", "confirmed", "rejected"], fill_value=0))
tbl = tbl.reindex([t for t in ATTACK_TYPES if t in tbl.index])
tbl["tong"] = tbl.sum(axis=1)
reviewed = tbl["confirmed"] + tbl["rejected"]
tbl["ty_le_xac_nhan"] = 100 * tbl["confirmed"] / reviewed.where(reviewed > 0)  # NaN = chua duyet
tbl = tbl.reset_index()
tbl["attack_type"] = tbl["attack_type"].map(lambda t: ATTACK_VI.get(t, t))
st.dataframe(
    tbl[["attack_type", "tong", "pending", "confirmed", "rejected", "ty_le_xac_nhan"]],
    hide_index=True,
    use_container_width=True,
    column_config={
        "attack_type": "Loại tấn công",
        "tong": "Tổng",
        "pending": "Chờ duyệt",
        "confirmed": "Đã xác nhận",
        "rejected": "Đã bác bỏ",
        "ty_le_xac_nhan": st.column_config.ProgressColumn(
            "Tỷ lệ xác nhận", help="Xác nhận / đã duyệt. Trống = chưa duyệt sự cố nào",
            min_value=0, max_value=100, format="%.0f%%"),
    },
)

# ---------------- Theo thoi gian
st.subheader("Số sự cố theo giờ")
t = pd.to_datetime(df["start_time"], errors="coerce").dropna()
if len(t):
    per_hour = t.dt.floor("h").value_counts().sort_index().rename("Số sự cố")
    per_hour.index = per_hour.index.strftime("%d/%m %H:00")
    st.bar_chart(per_hour, x_label="Giờ bắt đầu", y_label="Số sự cố")

# ---------------- Theo model / cau hinh
if an["model"].notna().any():
    st.subheader("Theo model / cấu hình")
    by_model = (an.assign(model=an["model"].fillna("không rõ"))
                  .groupby("model")
                  .agg(so_su_co=("incident_id", "count"),
                       xac_nhan=("status", lambda s: int((s == "confirmed").sum())),
                       bac_bo=("status", lambda s: int((s == "rejected").sum())),
                       ms_tb=("processing_ms", "mean"))
                  .reset_index())
    st.dataframe(by_model, hide_index=True, use_container_width=True,
                 column_config={"model": "Model", "so_su_co": "Số sự cố", "xac_nhan": "Xác nhận",
                                "bac_bo": "Bác bỏ",
                                "ms_tb": st.column_config.NumberColumn("Thời gian TB (ms)", format="%.0f")})
