# Rust Suite Cross-Agent Plugin

Attach **Rust Suite** (HTTP/2 & WebSocket MITM proxy, Attack Surface Intelligence, Non-HTTP TCP/gRPC/MQTT Auto-Decrypt Codec, and proxied Chromium CDP) to any AI coding or authorized security testing agent without duplicating configuration.

> **Authorized Use Only:** Intended strictly for authorized security assessments, protocol debugging, and research on systems you own or have explicit written permission to test.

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
└── skills/                         # Shared Agent Skills (agentskills.io)
    ├── rust-suite-triage/SKILL.md
    ├── rust-suite-tcp-codec/SKILL.md
    └── rust-suite-browser-verify/SKILL.md
```

## Quick Setup

1. Open **Rust Suite** and go to the **AI** tab.
2. Start the local MCP server (`127.0.0.1:9877/mcp`).
3. *(Optional, zero agent restart)* Toggle **Live Agent Proxy** (and/or **OS System Proxy**) **ON** in the **AI** tab:
   - Rust Suite writes `~/.rustsuite/proxy-active.env` with loopback proxy URL, public CA bundle (`~/.rustsuite/ca/public/ca-bundle.pem`), and LLM API bypass (`NO_PROXY`).
   - Already-running agents automatically pick up proxy ON/OFF changes on their next shell command when sourcing:
     ```sh
     [ -f "$HOME/.rustsuite/proxy-active.env" ] && . "$HOME/.rustsuite/proxy-active.env"
     ```
4. Connect your agent:
   - **Cursor / Codex / Copilot / Antigravity (`agent-plugins.org`)**: Point to `plugin/` or copy the snippet from **AI > Connection**.
   - **Claude Code**: Register `plugin/` as a local marketplace/plugin or run the `claude mcp add` command from **AI > Connection**.
   - **DeepSeek Harness (DSH)**: Install `plugin/dsh` via `dsh plugin add ./plugin/dsh` and link `plugin/skills` into `.agents/skills` or `~/.dsh/skills`.

## Profiles (`?profile=...`)

To keep token overhead low (especially on open-weight / DeepSeek models), connect with a scoped profile:

- `?profile=core` *(recommended default)* — 12 high-signal triage & history tools + `discover_tools`
- `?profile=surface` — 9 read-only Attack Surface & Auth Matrix tools
- `?profile=web` — 18 HTTP/WS/Repeater/Decoder tools
- `?profile=tcp` — 13 Non-HTTP TCP/MQTT/Protobuf/Codec tools
- `?profile=browser` — 13 proxied Chromium CDP tools
- `?profile=full` — all enabled tools
