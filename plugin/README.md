# Rust Suite Cross-Agent Plugin

Attach **Rust Suite** (HTTP/2 & WebSocket MITM proxy, Attack Surface Intelligence, Non-HTTP TCP/SOCKS5/gRPC/MQTT Auto-Decrypt Codec, and proxied Chromium CDP) to any AI coding or authorized security testing agent with **one click**.

> **Authorized Use Only:** Intended strictly for authorized security assessments, protocol debugging, and research on systems you own or have explicit written permission to test.

## What Gets Installed

When you click **Connect** in **Rust Suite > AI > MCP & Skills**, Rust Suite automatically installs and keeps in sync:

1. **Live MCP Endpoint (`Streamable HTTP`, `?profile=core`)** — auto-synced immediately whenever you change host, port, profile, or Bearer token in **Advanced**.
2. **3 Bundled Agent Skills (`agentskills.io`)** — installed into your agent's native `skills/` directory so the model knows the token-efficient triage, TCP/SOCKS5/codec, and proxied browser workflows:
   - `rust-suite-triage`
   - `rust-suite-tcp-codec`
   - `rust-suite-browser-verify`
3. **4 Built-in MCP Prompts (`prompts/list`)** — ready-to-run workflows (`triage_captured_traffic`, `hunt_auth_idor`, `analyze_tcp_protocol`, `capture_and_verify`).

## Structure

```text
plugin/
├── plugin.json                     # agent-plugins.org v1.0.0 manifest (Cursor, Codex, Copilot, Antigravity)
├── mcp.json                        # Streamable HTTP MCP endpoint (?profile=core)
├── .claude-plugin/
│   ├── plugin.json                 # Claude Code native plugin manifest
│   └── marketplace.json            # Claude Code marketplace catalog
├── .mcp.json                       # Claude Code MCP config (?profile=core)
├── dsh/
│   ├── package.json                # 0-JS declarative DeepSeek Harness (DSH) bundle
│   └── cordis.patch.yml            # DSH MCP client patch (streamable-http + on-demand)
└── skills/                         # Shared Agent Skills (embedded & installed automatically)
    ├── rust-suite-triage/SKILL.md
    ├── rust-suite-tcp-codec/SKILL.md
    └── rust-suite-browser-verify/SKILL.md
```

## Quick Setup (Zero Manual JSON)

1. Open **Rust Suite** and go to **AI > MCP & Skills**.
2. Click **Connect** next to your detected tool (**Antigravity**, **OpenCode**, **DSH (DeepSeek)**, **Claude Code**, **Gemini CLI**, **Cursor**, **Codex CLI**, or **Windsurf**).
   - Rust Suite starts the local MCP server automatically, merges the MCP entry safely, and installs all 3 Agent Skills.
3. Use the bottom status bar **Capture** popover (Clean Home — never mutates `~/.zshenv` or `~/.curlrc`):
   - Toggle **System Proxy** *(zero-sudo OS HTTP/HTTPS/SOCKS5 capture on unified `:8080`)*, launch a pre-configured **Proxy Terminal** / **Proxied Browser**, or opt in to **Transparent TUN** *(captures every OS app, DB client, and non-HTTP TCP protocol transparently with PID attribution and LLM API bypass)*.
   - Non-HTTP TCP/MQTT/Redis/Postgres/gRPC/Protobuf traffic on unified `127.0.0.1:8080` (SOCKS5 or TUN) or port-forward listeners is classified automatically in the **TCP** tab.

## Profiles (`?profile=...`)

- `?profile=core` *(recommended default)* — lean high-signal triage, history, and `discover_tools`
- `?profile=surface` — read-only Attack Surface & Auth Matrix tools
- `?profile=web` — HTTP/WS/Repeater/Decoder tools
- `?profile=tcp` — Non-HTTP TCP/SOCKS5/MQTT/Protobuf/Codec tools (including `manage_tcp_listener`)
- `?profile=browser` — proxied Chromium CDP tools
- `?profile=full` — all enabled tools
