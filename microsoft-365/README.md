# Microsoft 365 and Entra ID audit logs to syslog

`m365_to_syslog.py` reads the Microsoft 365 unified audit log (sign-ins and directory changes in Entra ID, Exchange, SharePoint/OneDrive and general workloads) through the **Office 365 Management Activity API** and sends each record as a JSON syslog line to your SIEM. Standard library only, no agents.

This is an example integration script, not a native connector. Test it in your tenant before relying on it.

## 1. Register an app in Entra ID
1. Entra admin center → App registrations → New registration (single tenant).
2. API permissions → Add → **Office 365 Management APIs** → Application permissions → `ActivityFeed.Read` → Grant admin consent.
3. Certificates & secrets → New client secret. Note the tenant ID, client ID and secret.
4. Make sure auditing is on: Microsoft Purview → Audit (it is on by default in most tenants).

## 2. Run it
```sh
sudo install -d -m 700 /var/lib/m365-to-syslog
sudo tee /etc/m365-to-syslog.env >/dev/null <<'ENV'
M365_TENANT_ID=00000000-0000-0000-0000-000000000000
M365_CLIENT_ID=00000000-0000-0000-0000-000000000000
M365_CLIENT_SECRET=<your secret>
SYSLOG_HOST=siem.example.local
SYSLOG_PORT=514
SYSLOG_PROTO=tcp
ENV
sudo chmod 600 /etc/m365-to-syslog.env
set -a; . /etc/m365-to-syslog.env; set +a
python3 m365_to_syslog.py
```

Then schedule it every 10 minutes (cron or a systemd timer). The first run reads the last hour; later runs continue where the previous one stopped and skip duplicates by record `Id`. Microsoft keeps the content available for 7 days, and new records can take from minutes to hours to appear.

## 3. In SIEM Compliance
Records arrive with app-name `m365` and the workload (for example `AzureActiveDirectory` or `Exchange`) as message ID. Useful fields in the JSON: `Operation`, `UserId`, `ClientIP`, `ResultStatus`, `Workload`, `CreationTime`.

Content types read by default: `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, `Audit.General` (change them with `M365_CONTENT_TYPES`).
