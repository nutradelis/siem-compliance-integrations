#!/usr/bin/env python3
"""Forward Microsoft 365 / Entra ID audit logs to a syslog receiver (e.g. SIEM Compliance).

Uses the Office 365 Management Activity API with an Entra ID app registration
(application permission: Office 365 Management APIs > ActivityFeed.Read, admin consent).
Each audit record is sent as one syslog line (RFC 5424) whose message is the record as JSON.

Standard library only. Run it every 5-15 minutes from cron or a systemd timer.
Configuration comes from environment variables; never write the secret in this file:

  M365_TENANT_ID      directory (tenant) ID
  M365_CLIENT_ID      application (client) ID
  M365_CLIENT_SECRET  client secret
  SYSLOG_HOST         syslog receiver, e.g. siem.example.local
  SYSLOG_PORT         default 514
  SYSLOG_PROTO        tcp (default) or udp
  M365_CONTENT_TYPES  default "Audit.AzureActiveDirectory,Audit.Exchange,Audit.SharePoint,Audit.General"
  M365_STATE_FILE     default /var/lib/m365-to-syslog/state.json
"""
import datetime as dt
import json
import os
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://manage.office.com/api/v1.0/{tenant}/activity/feed"
MAX_WINDOW = dt.timedelta(hours=24)  # the API accepts at most 24 hours per query
FIRST_RUN_LOOKBACK = dt.timedelta(hours=1)
MAX_IDS_KEPT = 20000


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit(f"missing environment variable {name}")
    return value


def http(method, url, token=None, data=None, headers=None):
    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read()
        return resp.headers, (json.loads(body) if body else None)


def get_token(tenant, client_id, secret):
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": secret,
        "scope": "https://manage.office.com/.default",
    }).encode()
    _, body = http("POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", data=data,
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
    return body["access_token"]


def ensure_subscription(base, token, content_type):
    try:
        http("POST", f"{base}/subscriptions/start?contentType={content_type}", token=token, data=b"",
             headers={"Content-Type": "application/json"})
    except urllib.error.HTTPError as e:
        # 400 with AF20024 means the subscription is already enabled
        if e.code != 400:
            raise


def list_content(base, token, content_type, start, end):
    fmt = "%Y-%m-%dT%H:%M:%S"
    url = (f"{base}/subscriptions/content?contentType={content_type}"
           f"&startTime={start.strftime(fmt)}&endTime={end.strftime(fmt)}")
    while url:
        headers, blobs = http("GET", url, token=token)
        for blob in blobs or []:
            yield blob["contentUri"]
        url = headers.get("NextPageUri")


class Syslog:
    def __init__(self, host, port, proto):
        self.host, self.port, self.proto = host, port, proto
        family = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
        self.sock = socket.socket(socket.AF_INET, family)
        if proto == "tcp":
            self.sock.connect((host, port))
        self.hostname = socket.gethostname()

    def send(self, record):
        ts = record.get("CreationTime", "")
        ts = ts + "Z" if ts and not ts.endswith("Z") else ts
        msg = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
        # <134> = facility local0, severity informational
        line = f"<134>1 {ts or '-'} {self.hostname} m365 - {record.get('Workload', '-')} - {msg}"
        data = line.encode("utf-8")
        if self.proto == "tcp":
            self.sock.sendall(data + b"\n")
        else:
            self.sock.sendto(data, (self.host, self.port))


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"last_end": {}, "seen_ids": []}


def save_state(path, state):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def main():
    tenant = env("M365_TENANT_ID", required=True)
    client_id = env("M365_CLIENT_ID", required=True)
    secret = env("M365_CLIENT_SECRET", required=True)
    syslog = Syslog(env("SYSLOG_HOST", required=True), int(env("SYSLOG_PORT", "514")),
                    env("SYSLOG_PROTO", "tcp").lower())
    types = [t.strip() for t in env("M365_CONTENT_TYPES",
             "Audit.AzureActiveDirectory,Audit.Exchange,Audit.SharePoint,Audit.General").split(",") if t.strip()]
    state_file = env("M365_STATE_FILE", "/var/lib/m365-to-syslog/state.json")

    state = load_state(state_file)
    seen_list = list(state.get("seen_ids", []))
    seen = set(seen_list)
    token = get_token(tenant, client_id, secret)
    base = API.format(tenant=tenant)
    now = dt.datetime.utcnow().replace(microsecond=0)
    sent = 0

    for ctype in types:
        ensure_subscription(base, token, ctype)
        last = state["last_end"].get(ctype)
        start = dt.datetime.strptime(last, "%Y-%m-%dT%H:%M:%S") if last else now - FIRST_RUN_LOOKBACK
        start = max(start, now - dt.timedelta(days=7))  # content is kept for 7 days
        while start < now:
            end = min(start + MAX_WINDOW, now)
            for uri in list_content(base, token, ctype, start, end):
                _, records = http("GET", uri, token=token)
                for rec in records or []:
                    rid = rec.get("Id")
                    if rid in seen:
                        continue
                    syslog.send(rec)
                    seen.add(rid)
                    seen_list.append(rid)
                    sent += 1
            start = end
        # Records can appear late; re-read the last 30 minutes next time (duplicates are skipped by Id).
        state["last_end"][ctype] = (now - dt.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S")

    state["seen_ids"] = seen_list[-MAX_IDS_KEPT:]
    save_state(state_file, state)
    print(f"sent {sent} records")


if __name__ == "__main__":
    main()
