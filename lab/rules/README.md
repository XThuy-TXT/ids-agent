# Bộ luật Suricata dùng trong đề tài
- local.rules: luật tự viết của nhóm (SYN flood, sid 9000001).
- suricata.rules.gz: ET Open, snapshot 14/11/2026 (nén từ bản gốc 45MB).
  Cách dùng: gunzip -k suricata.rules.gz, rồi đặt cả hai file vào
  /var/lib/suricata/rules/ và khởi động lại Suricata.
