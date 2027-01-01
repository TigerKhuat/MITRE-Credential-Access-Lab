"""Offline lab. Parse the bundled sample formats and correlate by event time."""
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "output"


def read_events():
    rows = []
    for line in (ROOT / "fixtures/ssh.log").read_text().splitlines():
        stamp, host, tag, text = line.split(" ", 3)
        pid = re.fullmatch(r"sshd\[(\d+)\]:", tag)[1]
        auth = re.fullmatch(r"(Failed|Accepted) (\w+) for (\w+) from ([\d.]+) port \d+ ssh2", text)
        if auth:
            action, method, user, ip = auth.groups()
            row = dict(lab_action=action.lower(), method=method, account=user, ip=ip)
        else:
            session = re.fullmatch(r"pam_unix\(sshd:session\): session (opened|closed) for user (\w+)", text)
            if not session:
                raise ValueError("Unrecognized SSH sample")
            row = dict(lab_action=session[1], account=session[2])
        rows.append(dict(row, utc=stamp, host=host, pid=pid))
    for line in (ROOT / "fixtures/windows.ndjson").read_text().splitlines():
        row = json.loads(line)
        row["lab_action"] = {4769: "ticket", 1: "create", 10: "access"}[row["eid"]]
        rows.append(row)
    return sorted(rows, key=lambda row: row["utc"])


def correlate(rows):
    failures, tickets = defaultdict(deque), defaultdict(deque)
    sessions, processes = {}, {}
    for i, raw in enumerate(rows, 1):
        r = dict(raw, sample="soc-v1", seq=i)
        now = datetime.strptime(r["utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        action, host = r["lab_action"], r["host"]
        who = (host, r.get("account"), r.get("ip"))
        session = (host, r.get("pid"), r.get("account"))
        if action in ("failed", "accepted"):
            q = failures[who]
            while q and now - q[0] > 60:
                q.popleft()
            if action == "failed":
                q.append(now)
            r["failures60"] = len(q)
            if action == "accepted":
                sessions[session] = (r["ip"], now)
                q.clear()
        elif action in ("opened", "closed"):
            if session in sessions:
                ip, start = sessions[session]
                if 0 <= now - start <= 60 or action == "closed":
                    r["client"] = ip
                if action == "closed":
                    del sessions[session]
        elif action == "ticket" and r["status"] == "0x0":
            q = tickets[who]
            while q and now - q[0][0] > 60:
                q.popleft()
            q.append((now, r["service"]))
            r["distinct60"] = len({service for _, service in q})
        elif action == "create":
            processes[host, r["guid"]] = (now, r["process"])
        elif action == "access":
            ref = processes.get((host, r["guid"]))
            if ref and ref[1] == r["process"] and 0 <= now - ref[0] <= 60:
                r["created"] = "yes"
        yield r


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    records = list(correlate(read_events()))
    (OUT / "events.ndjson").write_text("".join(json.dumps(r) + "\n" for r in records))
    print(f"Normalized {len(records)} synthetic records.")
