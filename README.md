# MITRE ATT&CK Credential Access Lab

Phân tích 16 sự kiện mẫu từ hai môi trường SSH và Active Directory. Python ghép sự kiện theo thời gian trong log. Wazuh Manager 4.14.2 chạy bộ quy tắc XML trên dữ liệu đã ghép bằng `wazuh-logtest`. Trình kiểm tra so khớp từng bản ghi và tạo trang HTML có 13 hình.

![Kiến trúc tham chiếu của hai cụm lab](docs/architecture.png)

## Chạy lại

Cần Python 3.10 trở lên, Docker và Compose v2. Kiểm thử trên macOS ARM64 với image Linux AMD64 qua Docker Desktop. Lần đầu cần tải image Wazuh. Chạy tại thư mục gốc.

```sh
python3 -m unittest discover -s tests -v
sh run.sh
```

Mở `output/index.html` bằng trình duyệt. Các tệp khác gồm dữ liệu đã chuẩn hóa `events.ndjson`, bản ghi đầy đủ `wazuh.txt` và kết quả từng dòng `verified.json`. Lệnh trả lỗi nếu thiếu bản ghi, kết quả không đúng thứ tự, Wazuh không trả rule mong đợi hoặc cảnh báo xuất hiện ngoài dự kiến. Container tạm không có mạng và không xuất cổng. Các tệp đầu vào được mount chỉ đọc.

Nếu chưa có Docker, có thể xem [kết quả đã chạy](docs/results.json), [bản ghi wazuh-logtest](docs/wazuh.txt) và tải [trang kết quả HTML](docs/index.html) về mở ngoại tuyến. `python3 replay.py` chỉ tạo đầu vào, không kiểm chứng Wazuh.

## Kết quả trên bộ mẫu

| Mẫu | MITRE ATT&CK | Rule | Dấu hiệu cần đối chiếu |
|---|---|---|---|
| 05 | [T1110](https://attack.mitre.org/techniques/T1110/) | 110501 | Lần thất bại thứ năm trong 60 giây, cùng IP, máy và tài khoản |
| 06 | [T1078](https://attack.mitre.org/techniques/T1078/) | 110502 | Đăng nhập thành công sau ít nhất năm lần thất bại còn trong cửa sổ |
| 07 | [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | 110503 | Mở phiên khớp máy, PID và tài khoản đã xác thực |
| 13 | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | 110504 | Ba dịch vụ khác nhau trong 60 giây với cùng tài khoản và IP trên DC |
| 16 | [T1003](https://attack.mitre.org/techniques/T1003/) | 110505 | Truy cập tiến trình nhạy cảm sau sự kiện tạo tiến trình liên quan |

![Kết quả 5 rule trên 16 sự kiện mẫu](docs/matches.png)

11 bản ghi còn lại khớp rule nền 110500, mức 0. Đây là kiểm thử cố định với dữ liệu tổng hợp. Ngưỡng được chọn để dạy cách điều tra, chưa đo độ chính xác ngoài tập mẫu. Một lượt đăng nhập SSH hoặc một sự kiện truy cập tiến trình không đủ để kết luận tài khoản bị chiếm hay có dữ liệu bị lấy.

## Hai lớp hạ tầng

- [Kiến trúc máy ảo và cấu hình thu thập](infra/README.md) mô tả các vai trò trong báo cáo, địa chỉ minh họa, kênh sự kiện và bước nghiệm thu.
- [Compose](compose.yaml) chạy Wazuh DB và analysisd cục bộ trong container. [Python](replay.py) xử lý bản ghi tổng hợp trước khi chuyển tới [quy tắc Wazuh](rules/soc.xml). [Kiểm tra](verify.py) đọc lại kết quả Phase 3, đối chiếu với bộ ca chuẩn rồi mới dựng [các hình](views.py).

Bài chạy này không khởi tạo domain, không đăng nhập SSH, không thu thập mật khẩu và không yêu cầu dữ liệu thật. Môi trường VM đầy đủ, agent, indexer, dashboard cùng độ trễ thu thập cần được nghiệm thu riêng.

## Tài liệu kỹ thuật

- [Wazuh – Kiểm thử quy tắc](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html) và [quy tắc tùy chỉnh](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html).
- [Microsoft – Security Event 4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) và [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
