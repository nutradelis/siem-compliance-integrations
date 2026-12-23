# Connecting an AI assistant to SIEM Compliance (MCP)

1. On the SIEM server, create a read-only token:

```sh
sudo siem-cli mcp-token create --label "Claude" --role viewer --days 365
sudo siem-cli mcp-token list
```

2. Claude Code:

```sh
claude mcp add --transport http siem https://<host>:8516/mcp \
  --header "Authorization: Bearer siemmcp_xxxxxxxx"
```

3. Clients that use a JSON configuration: see `mcp-config.json`.

Full guide: https://www.siemcompliance.com/siem-mcp/
