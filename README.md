# SIEM Compliance — integrations and examples

Configuration examples and small scripts to send logs to [SIEM Compliance](https://www.siemcompliance.com/), the free on-premises SIEM with audit evidence for NIS2, DORA, ISO 27001 and the Spanish ENS. Everything here is MIT-licensed and comes from the guides on our website; no product code.

| Folder | What it contains |
|---|---|
| `rsyslog/` | Central syslog server, client forwarding and relay to the SIEM |
| `network/` | Syslog from FortiGate and VMware ESXi |
| `linux-audit/` | auditd rule to record commands run as root and quick checks with journalctl |
| `microsoft-365/` | Script that forwards Microsoft 365 / Entra ID audit logs to syslog |
| `mcp/` | Connecting an AI assistant to the SIEM through MCP |

Guides: [central syslog server](https://www.siemcompliance.com/recursos/servidor-syslog-centralizado/?lang=en) · [sending firewall logs](https://www.siemcompliance.com/recursos/enviar-logs-firewall-siem-syslog/?lang=en) · [auditing root and sudo](https://www.siemcompliance.com/recursos/) · [MCP](https://www.siemcompliance.com/siem-mcp/)

Questions or a new integration you would like to see: open an issue.
