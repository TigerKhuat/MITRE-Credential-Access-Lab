# Kiến trúc thu thập

## Phạm vi đã kiểm thử

```mermaid
flowchart LR
  L[SSH log mẫu] --> P[Python · cửa sổ theo thời gian log]
  W[4769 và Sysmon mẫu] --> P
  P --> J[JSON có nhãn soc-v1]
  J --> D[Docker · wazuh-logtest]
  R[soc.xml] --> D
  D --> C[Đối chiếu từng sự kiện]
  C --> V[JSON và HTML]
```

`compose.yaml` tắt mạng và chỉ gắn ba tệp đầu vào dạng chỉ đọc. Wazuh dùng DB cùng analysisd nội bộ. Không cần thông tin đăng nhập hay mở cổng ra mạng. `wazuh-logtest` kiểm tra cách áp quy tắc. Không có sự kiện được đẩy lên Dashboard thật trong bước này.

## Sơ đồ triển khai máy ảo

[Thông số tham chiếu](topology.json) dùng dải địa chỉ dành cho tài liệu. Chọn mạng host-only riêng trong VMware, không đặt gateway cho mạng này. Kiểm tra địa chỉ thực tế và đồng bộ giờ trước khi so khớp. Không ghi đè các cấu hình agent hiện có.

| Vai trò | Đầu vào | Cần xác nhận khi nối VM |
|---|---|---|
| source | Máy khách thử nghiệm | Tên máy và thời gian của phiên đã được phép |
| ssh01 | [auth.log](agents/ssh01.xml) | sshd có bản ghi trong tệp. Nếu dùng journald, điều chỉnh nguồn và tránh thu trùng |
| dc01 | [Security](agents/dc01.xml) | Máy chủ thực sự là KDC. Kiểm tra Security 4769 và chính sách audit tương ứng |
| ws01 | [Sysmon Operational](agents/ws01.xml) | Sysmon ghi Process Create và Process Access. Chỉ dùng tệp đã ẩn danh khi chia sẻ |
| soc01 | Wazuh Manager, Indexer, Dashboard | Agent kết nối, nguồn log đúng máy, thời gian UTC đúng và có sự kiện mới |

Các XML trong `agents/` là mẫu cho Wazuh Agent. Với từng máy đã cài agent, đối chiếu các khối `localfile` của nó với `ossec.conf` hiện hữu. Chỉ bổ sung nguồn chưa thu, đặt bên trong `ossec_config` rồi kiểm tra cấu hình trước khi khởi động lại agent. Máy DC và máy trạm có vai trò khác nhau, không dùng log của máy trạm để thay cho log KDC.

## Ánh xạ và nghiệm thu

| Nguồn | Trường cần đối chiếu | Khóa dùng ở bản chạy mẫu |
|---|---|---|
| sshd | Thời gian, máy, tài khoản, IP, PID | Máy + IP + tài khoản. Ghép tiếp PID khi mở phiên |
| Security 4769 | TargetUserName, ServiceName, IpAddress, Status, TicketEncryptionType | Máy + tài khoản + IP. Chỉ đếm dịch vụ khác nhau khi Status thành công |
| Sysmon 1/10 | ProcessGuid, SourceProcessGuid, Image, SourceImage, TargetImage | Máy + GUID + tên tiến trình. Cửa sổ 60 giây |

Các tệp mẫu đã rút gọn dữ liệu. Trong môi trường thật phải kiểm tra các trường và định dạng thời gian trên agent trước. Quy tắc XML của repo chỉ khớp JSON do `replay.py` tạo với nhãn `soc-v1`. Đừng áp kết quả trên bộ mẫu cho dữ liệu thô từ agent. Đối chiếu từng trường, mức độ, rule ID và thời gian trước khi báo cáo. Tách mốc thời gian của sự kiện, lúc manager nhận và lúc hiển thị để đo độ trễ.

## Giới hạn

Chưa triển khai DC, đưa máy vào miền, hay xác minh các XML trên Windows thật trong lần chạy Docker. Sysmon 10 không thể tự xác nhận đã đọc được thông tin xác thực. Không có sự kiện tương ứng có thể do thiếu audit, bộ lọc hoặc agent ngoại tuyến. Các tệp log thật, dấu định danh cá nhân và khóa phải được giữ ngoài repo.
