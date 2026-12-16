# Rust Suite Cross-Agent Plugin

Attach **Rust Suite** (HTTP/2 & WebSocket MITM proxy, Attack Surface Intelligence, Non-HTTP TCP/SOCKS5/gRPC/MQTT Auto-Decrypt Codec, and proxied Chromium CDP) to any AI coding or authorized security testing agent with **one click**.

> **Authorized Use Only:** Intended strictly for authorized security assessments, protocol debugging, and research on systems you own or have explicit written permission to test.

## What Gets Installed

When you click **Install plugin** in **Rust Suite > AI > Plugins**, Rust Suite automatically installs and keeps in sync:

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

1. Open **Rust Suite** and go to **AI > Plugins**.
2. Click **Install plugin** next to your detected tool (**Claude Code**, **DSH**, **Gemini / Antigravity**, **Cursor**, **Codex CLI**, or **Windsurf**).
   - Rust Suite starts the local MCP server automatically, merges the MCP entry safely, and installs all 3 Agent Skills.
3. Go to **AI > Agent Capture** (or use the top bar capture pill):
   - Choose **Terminal · AI** *(recommended — routes `curl`, Python, Node, Go, and running AI agents without restarting them, with LLM API bypass and crash-safe auto-restore)* or **System + Terminal** *(captures browsers and OS apps too)*.
   - For non-HTTP TCP/MQTT/gRPC/Protobuf/DB traffic, enable **TCP (SOCKS5) capture** (`127.0.0.1:1080`) or open the **TCP** tab for 1-click SOCKS5 / 1-line port forwarding.

## Profiles (`?profile=...`)

- `?profile=core` *(recommended default)* — lean high-signal triage, history, and `discover_tools`
- `?profile=surface` — read-only Attack Surface & Auth Matrix tools
- `?profile=web` — HTTP/WS/Repeater/Decoder tools
- `?profile=tcp` — Non-HTTP TCP/SOCKS5/MQTT/Protobuf/Codec tools (including `manage_tcp_listener`)
- `?profile=browser` — proxied Chromium CDP tools
- `?profile=full` — all enabled tools
