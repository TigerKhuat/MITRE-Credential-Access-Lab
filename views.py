"""Render offline evidence views exclusively from verified synthetic replay output."""
from html import escape
import json
from replay import OUT, ROOT

report = json.loads((OUT / "verified.json").read_text())
events = report["events"]
topology = json.loads((ROOT / "infra/topology.json").read_text())
nodes = topology["nodes"]
views = []


def event(n):
    return events[n-1]


def view(title, label, body, note):
    n = len(views) + 1
    views.append(f'<section id="fig{n:02}"><header><b>{n:02} / {label}</b>'
                 f'<span>{"THIẾT KẾ" if n in (1, 8) else "LOG MÔ PHỎNG"} · SOC LAB</span></header>'
                 f'<h2>{title}</h2>{body}<footer>{note}</footer></section>')


def grid(headers, rows):
    head = "".join(f"<th>{escape(s)}</th>" for s in headers.split("|"))
    parts = []
    for row in rows:
        cells = "".join(f"<td>{escape(str(s))}</td>" for s in row)
        parts.append(f"<tr>{cells}</tr>")
    return f'<table><thead><tr>{head}</tr></thead><tbody>{"".join(parts)}</tbody></table>'


def detail(n, fields):
    r = event(n)
    return grid("Trường|Giá trị", [(k, r[k]) for k in fields.split()])


def line(n):
    r = event(n)
    return [r["utc"][11:19], r["host"], r["lab_action"], r.get("account","—"),
            r["rule"] if r["alert"] else "—"]


def node(key):
    system, ip = nodes[key]
    return f"<article><strong>{key}</strong><br>{system}<br>{ip}</article>"


view("Hai nguồn log, một điểm phân tích", "HẠ TẦNG",
     f'<div class="map"><div>{node("source")}<b>↓ SSH</b>{node("ssh01")}</div>'
     f'<div><b>auth.log →</b>{node("soc01")}<b>← 4769 · 1 · 10</b></div>'
     f'<div>{node("dc01")}<b>↑ Kerberos</b>{node("ws01")}</div></div>',
     f'{topology["mode"]} · {topology["network"]} · Địa chỉ minh họa, chưa cấp cho VM.')
view("Năm lần xác thực thất bại", "T1110",
     grid("UTC|Máy|Tài khoản|IP nguồn|Số lần / 60 s",
          [(r["utc"][11:19],r["host"],r["account"],r["ip"],r["failures60"]) for r in events[:5]]),
     "Khóa đối chiếu gồm máy đích, tài khoản và IP nguồn. Thời gian tính theo log.")
view("Wazuh nhận diện lần thất bại thứ năm", "T1110",
     detail(5,"utc ip failures60 rule level technique"),
     "Mẫu #09 chỉ có một lần thất bại của visitor. Wazuh trả rule nền 110500.")
view("Máy chủ chấp nhận khóa công khai", "T1078",
     detail(6,"utc account method ip pid failures60"),
     "Phương thức đăng nhập đã thay đổi. Cần xác minh người dùng và nguồn kết nối.")
view("Đăng nhập sau chuỗi thất bại", "T1078",
     grid("UTC|Máy|Sự kiện|Tài khoản|Rule", [line(n) for n in (4,5,6,7,8)]),
     "Từ lần thất bại cuối đến khi đăng nhập thành công là 9 giây.")
view("Vòng đời phiên SSH", "T1021.004",
     grid("UTC|Tiến trình|Sự kiện|IP đã ghép", [
         (r["utc"][11:19],"sshd["+r["pid"]+"]",r["lab_action"],r.get("client",r.get("ip")))
         for r in events[5:8]]),
     "Mở lúc 08:00:38 UTC, đóng lúc 08:00:55 UTC. Hai mốc cách nhau 17 giây.")
view("Ghép phiên theo máy, tài khoản và PID", "T1021.004",
     detail(7,"host account pid client rule level"),
     "Rule mức 3 ghi nhận một phiên có nguồn xác định. Cần đối chiếu lịch quản trị.")
view("Danh mục dịch vụ trong miền soc.test", "T1558.003",
     grid("Tài khoản dịch vụ|SPN minh họa",topology["services"].items()),
     "Tên dịch vụ lấy từ infra/topology.json. Đây là danh mục giả lập cho dc01.")
view("Yêu cầu vé dịch vụ trên dc01", "T1558.003",
     detail(13,"utc eid account ip service etype"),
     "Trích trường của sự kiện 4769 mẫu. Giá trị etype riêng lẻ chưa đủ để kết luận.")
view("Ba dịch vụ khác nhau trong 24 giây", "T1558.003",
     grid("UTC|Tài khoản|Dịch vụ|etype|Số dịch vụ", [
         (r["utc"][11:19],r["account"],r["service"],r["etype"],r["distinct60"])
         for r in events if r.get("eid")==4769]),
     "Tài khoản ops có một dịch vụ. Tài khoản demo đạt ngưỡng tại 08:10:24 UTC.")
view("Đối chiếu sự kiện tiến trình trên ws01", "T1003",
     grid("UTC|ID|Tiến trình|Đích|GUID mẫu", [
         (r["utc"][11:19], r["eid"],r["process"],r.get("target","—"),r["guid"])
         for r in events if r["host"]=="ws01"]),
     "Mẫu #14 là đối chứng. Mẫu #15 và #16 có cùng mã tiến trình trong dữ liệu rút gọn.")
view("Sysmon Event 10 và ngữ cảnh tạo tiến trình", "T1003",
     detail(16,"utc eid process target guid created"),
     "created = yes khi có Event 1 cùng máy, GUID và tiến trình trong 60 giây trước.")
view("Năm kết quả khớp quy tắc", "WAZUH-LOGTEST",
     grid("UTC|Nguồn|ATT&CK|Rule|Mức", [
         (r["utc"][11:19],r["host"],r["technique"],r["rule"],r["level"])
         for r in events if r["alert"]]),
     f'Wazuh {report["version"]} · 16 sự kiện mẫu · 5 kết quả khớp · 11 bản ghi mức 0.')
css = """
*{box-sizing:border-box}body{margin:0;background:#e8eff2;color:#12314a;font-family:Arial,sans-serif}
main{max-width:1040px;margin:auto;padding:20px}section{background:white;margin:0 0 22px;padding:28px 34px;
border-left:9px solid #087f80;break-inside:avoid}header{display:flex;justify-content:space-between;
font-size:19px;letter-spacing:1.2px;font-weight:bold;color:#006968}h2{font-size:32px;margin:13px 0 19px}
table{width:100%;border-collapse:collapse;font:21px Arial}td,th{text-align:left;padding:8px 14px}
th{background:#153752;color:#fff;font-size:20px}tr:nth-child(odd){background:#edf5f6}
td:last-child{color:#006260;font-weight:bold}footer{padding-top:16px;font-size:19px;line-height:1.3;color:#345365}
.map{display:grid;grid-template-columns:1fr 1fr 1fr;gap:15px;text-align:center;font-size:21px}
.map>div{display:flex;flex-direction:column;justify-content:center;gap:9px;color:#006969}
article{background:#e9f4f4;color:#163653;padding:12px;line-height:1.25}
.map>div:nth-child(2) article{background:#153752;color:white}
@media(max-width:720px){main{padding:4px}section{padding:12px;overflow:auto}td,th,.map,header,footer{font-size:15px}h2{font-size:22px}}
"""
(OUT / "index.html").write_text('<!doctype html><html lang="vi"><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC Lab · Wazuh</title>'
    f'<style>{css}</style><main>{"".join(views)}</main></html>', encoding="utf-8")
