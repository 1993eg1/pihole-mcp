# pihole-mcp

A small, **read-only** [MCP](https://modelcontextprotocol.io) server for Pi-hole v6. It lets Claude Desktop (or any MCP client) read one or more Pi-holes: query totals, which domains a device contacts, devices seen, local DNS records, groups, clients and blocklists.

It can't change anything. It only sends `GET` requests to a fixed list of paths, plus the login and logout calls.

Full walkthrough: **[velabs.co/pihole-mcp-read-only-claude](https://velabs.co/pihole-mcp-read-only-claude/)**

> **A Pi-hole app password is not read-only.** Even with `webserver.api.app_sudo` off, Pi-hole lets an app password switch blocking off, edit lists and domains, and flush logs (tested on FTL v6.9.1). The read-only limit is in this server's code, not in the password. Treat the config file like an admin password.

## Tools

| Tool | What it returns |
|---|---|
| `pihole_list` | Names of your configured Pi-holes |
| `pihole_summary` | Totals, percent blocked, top clients, top domains, top blocked |
| `pihole_client_domains` | Every domain one device looked up, how often, and how many were blocked |
| `pihole_devices` | Devices seen: MAC, IPs, names, last query |
| `pihole_setup` | Upstreams, local DNS records, groups, clients, lists, versions |
| `pihole_get` | Any other path on the read-only list, for anything the tools above don't cover |

## 1. Create an app password on each Pi-hole

1. Go to **Settings → Web interface / API** and switch **Basic** to **Expert**.
2. Click **Configure app password** and copy the password. It's shown once.
3. Click **Enable new app password**. If the button says **Replace app password**, another app already uses one and will stop working.

Leave `webserver.api.app_sudo` off. That keeps the app password from changing settings or exporting a backup.

## 2. Install (the PC that runs Claude Desktop; Python 3.11+)

```bash
git clone https://github.com/1993eg1/pihole-mcp.git && cd pihole-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
mkdir -p ~/.config/pihole-mcp
cp config.example.toml ~/.config/pihole-mcp/config.toml
chmod 600 ~/.config/pihole-mcp/config.toml
nano ~/.config/pihole-mcp/config.toml          # one [pihole.NAME] block per Pi-hole
.venv/bin/python pihole_mcp.py --check
```

## 3. Add it to Claude Desktop

Quit Claude Desktop completely first, because it can rewrite its config file when it closes. Then run this from the repo folder:

```bash
CFG=~/.config/Claude/claude_desktop_config.json   # macOS: ~/Library/Application Support/Claude/  Windows: %APPDATA%\Claude\
cp "$CFG" "$CFG.bak" 2>/dev/null || echo '{}' > "$CFG"
python3 - "$CFG" "$PWD" <<'EOF'
import json, sys, pathlib
cfg, repo = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
d = json.loads(cfg.read_text() or "{}")
d.setdefault("mcpServers", {})["pihole"] = {
    "command": str(repo / ".venv/bin/python"), "args": [str(repo / "pihole_mcp.py")]}
cfg.write_text(json.dumps(d, indent=2) + "\n")
print("MCP servers:", ", ".join(d["mcpServers"]))
EOF
```

Open Claude Desktop and start a **new chat**.

## Gotchas

- **"Wrong app password".** Each Pi-hole has one app password. Creating a new one replaces the old one.
- **429, "too many logins or open sessions".** Pi-hole allows 16 sessions by default (`webserver.api.max_sessions`). Wait for old ones to expire.
- **Connection refused over a VPN or from another VLAN.** Allow TCP 443 from the PC running Claude to the Pi-hole in your firewall.
- **More than 24 hours of history** comes from Pi-hole's long-term database, so it can lag a minute or so and only goes back as far as you keep it (`database.maxDBdays`).
- **Pi-hole v5** isn't supported. Its API was completely different.

## Security notes

- The path list leaves out `/auth` (makes passwords and 2FA secrets), `/teleporter` (full backup) and `/action`. Password hashes and 2FA secrets are also removed from results.
- The config file is mode 600 and lives outside the repo (`.gitignore` also blocks `config.toml`).
- DNS history is private: it shows what everyone in the house looks up. Whatever Claude reads becomes part of that chat.
- Results are labelled as untrusted data, because hostnames and domains come from devices on your network.
- To revoke access: **Configure app password → Remove currently set app password**.

MIT licensed.
