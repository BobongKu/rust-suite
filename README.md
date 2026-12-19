<div align="center">

<img src="desktop/src-tauri/icons/128x128@2x.png" alt="Rust Suite" width="84" height="84" />

# Rust Suite

**Native Rust + Tauri v2 intercepting proxy workbench with system-wide TUN capture, HTTP/2 & WebSocket MITM, Non-HTTP TCP dissectors, and AI Agent MCP integration.**

**English** | [한국어](README.ko.md)

[![Release](https://img.shields.io/github/v/release/BobongKu/rust-suite?style=flat-square&color=1f2937)](https://github.com/BobongKu/rust-suite/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20Windows%20x64%20%7C%20Linux%20x64-1f2937?style=flat-square)](#download)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-v0.4.0%20reports-1f2937?style=flat-square)](#download)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-1f2937?style=flat-square)](#build-from-source)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-1f2937?style=flat-square)](LICENSE)

[Download](#download) · [Architecture](#architecture) · [In Action](#in-action) · [Capabilities](#capabilities) · [AI & MCP](#ai--mcp-integration) · [Build](#build-from-source)

</div>

<br />

<p align="center">
  <a href="docs/assets/demo.webp"><img src="docs/assets/demo.webp" alt="Rust Suite Workbench Walkthrough" width="100%" /></a>
  <br />
  <sub>Workbench walkthrough: Attack Surface Overview -> Sitemap Board & Endpoint Dossier -> Auth Matrix -> HTTP/2 Proxy (Dark & Light) -> Repeater -> Encrypted TCP Auto-Decrypt & gRPC Dissection -> Multi-Step Decoder -> MCP Activity History.</sub>
</p>

---

## Download

Choose a package from the [v0.4.0 release](https://github.com/BobongKu/rust-suite/releases/tag/v0.4.0). The Windows MSI includes the TUN connection fix from [`90917ea`](https://github.com/BobongKu/rust-suite/commit/90917eac8514fb8d7f63321849f88fe499a309a0).

| Platform | Download | Size | VirusTotal detections (2026-12-19 UTC) |
|---|---|---:|---|
| macOS (Apple Silicon) | [DMG](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_aarch64.dmg) | 13.58 MiB | No public report |
| Windows x64 | [MSI](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_x64_en-US.msi) | 12.95 MiB | [0 of 62 vendors](https://www.virustotal.com/gui/file/0c9b7de26f3030b3e1dd6473ba3b491b81123aff6b5d057d7f060fe19736408c/detection) |
| Linux x64 | [DEB](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_0.4.0_amd64.deb) | 14.43 MiB | [0 of 61 vendors](https://www.virustotal.com/gui/file/1715e5e04a2155f02129d428bc561a35d2dfe30196df1a53739ab8e270f9ad37/detection) |
| macOS (Apple Silicon) | [App bundle (.tar.gz)](https://github.com/BobongKu/rust-suite/releases/download/v0.4.0/Rust.Suite_aarch64.app.tar.gz) | 13.11 MiB | No public report |

<details>
<summary>Verify the SHA-256 checksums for v0.4.0</summary>

| File | SHA-256 |
|---|---|
| `Rust.Suite_0.4.0_aarch64.dmg` | `1d4c231c7af66d5e06273ebbc191211cfa697d1c62a87815b0ce729621c9eedb` |
| `Rust.Suite_0.4.0_x64_en-US.msi` | `0c9b7de26f3030b3e1dd6473ba3b491b81123aff6b5d057d7f060fe19736408c` |
| `Rust.Suite_0.4.0_amd64.deb` | `1715e5e04a2155f02129d428bc561a35d2dfe30196df1a53739ab8e270f9ad37` |
| `Rust.Suite_aarch64.app.tar.gz` | `f2b0f10dfb110fe78bdca228aeeaf9343d072e88910914134f0a637d2f49d1e7` |

```sh
# macOS
shasum -a 256 Rust.Suite_0.4.0_aarch64.dmg

# Linux
sha256sum Rust.Suite_0.4.0_amd64.deb
```

```powershell
# Windows
Get-FileHash Rust.Suite_0.4.0_x64_en-US.msi -Algorithm SHA256
```

</details>

> **Why Gatekeeper / SmartScreen warns (unnotarized open-source build):** Early releases are ad-hoc signed without a paid Apple Developer ID or EV code-signing certificate, so OS warnings may appear.
> - **macOS (Apple Silicon `arm64`):** Drag `Rust Suite.app` to `/Applications`, then clear the browser quarantine attribute once:
>   ```sh
>   xattr -cr "/Applications/Rust Suite.app"
>   ```
> - **Windows (`x64`):** Click **More info -> Run anyway** on the SmartScreen prompt.
> - **System-Wide TUN Capture:** Transparent capture uses macOS `utun` (native admin prompt) and Windows `Wintun 0.14.1` (UAC elevation) for IPv4 TCP and UDP. IPv6 follows the existing OS routing table. An IPv4 Echo Request routed into TUN receives a local ICMP rejection.

### Quick Start
1. **Launch & open a session**: Start a Temporary session or create a single-file `.rsuite` v2 disk project (`redb` + LZ4).
2. **Capture traffic**: Launch the built-in **Proxied Browser** or **Proxy Terminal**, or enable **System-Wide TUN Capture** from the bottom status pill to capture OS-wide HTTP/HTTPS and Non-HTTP TCP traffic with PID attribution.
3. **Optional AI integration**: Open the **AI** tab to connect Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, or DSH in one click.

---

## Key Highlights

- **Native Rust, Zero JVM**: Single desktop binary powered by Rust + Tauri v2 + system WebView with instant cold start and low memory footprint (~150 MB RAM).
- **System-Wide Transparent Capture (TUN)**: Native macOS (`utun`) and Windows (`Wintun 0.14.1`) transparent capture via a userspace `smoltcp` TCP/IP stack — processes IPv4 TCP and UDP with per-connection Process (PID) attribution, UDP port 443 forwarding, live `Bypass LLM APIs` toggle without restarting TUN, visible `TlsPassThrough` flows in TCP History, and cleanup of app-created `/1` split routes on normal exit.
- **Beyond HTTP (Unified `:8080` & 20+ Protocol Dissectors)**: Unified ingress handles HTTP/1.1, HTTP/2, WebSocket, SOCKS5, SOCKS4, RS-TUN/1, and direct-TLS alongside automatic wire-signature DPI for MQTT (v3.1.1/v5.0), schema-less gRPC/Protobuf, PostgreSQL, MySQL, MongoDB, Redis (RESP), Memcached, AMQP, STOMP, SMB, SSH, DNS/TCP, LDAP, SMTP/IMAP/POP3/FTP, STUN, MessagePack, and JSON-RPC — plus per-listener automatic payload decryption/re-encryption.
- **Single-File `redb` + LZ4 `.rsuite` v2 Projects**: Incremental background persistence with 64-byte trigram Bloom filters, instant zero-RAM project opening, on-demand lazy body hydration, automatic memory-limit body offloading, virtualized history tables, and zero cloud sync or telemetry.
- **One-Click AI Agent Plugin Bridge & Native MCP (48 Tools)**: Loopback Streamable HTTP / SSE MCP server (`127.0.0.1:9877`, 48 tools across 6 profiles including Attack Surface Intelligence and proxied Chromium CDP, off by default) with one-click config sync + 3 bundled Agent Skills (`plugin/`) across Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, and DSH without mutating user shell dotfiles — plus Bearer auth, secret redaction, IPI sanitization, Read-Only guard, and Activity History auditing.

---

## Architecture

Rust Suite sits **underneath your AI agents at the OS TUN layer** (`macOS utun` / `Windows Wintun`). IPv4 TCP connections routed through TUN are captured with per-connection Process (PID) attribution — even when binaries ignore `HTTP_PROXY` — while **Live `Bypass LLM APIs`** keeps AI control-plane streams unbroken and **Local MCP (`:9877`)** feeds structured intelligence right back to the agent.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ai-tun-architecture.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ai-tun-architecture-light.png" />
  <img src="docs/assets/ai-tun-architecture.png" alt="Rust Suite Full-Stack TCP and HTTP Capture Underneath Every AI Agent" width="100%" />
</picture>

---

## In Action

### Attack Surface Intelligence & Sitemap Board
Dual-projection attack surface engine that normalizes HTTP, WebSocket, GraphQL, MQTT, and gRPC traffic into canonical endpoints, parameter schemas, tech stack fingerprints, principal auth matrices, and cross-endpoint data flows — structured for both visual review and token-efficient MCP AI queries.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/attack-surface.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/attack-surface-light.png" />
  <img src="docs/assets/attack-surface.png" alt="Rust Suite Attack Surface Overview" width="100%" />
</picture>

### HTTP/2 Proxy History & Inspector
Monochrome-first dark/light workbench with integrated native window chrome capturing live HTTP/1.1, HTTP/2, and WebSocket traffic alongside Pretty/Raw/Hex/Render viewers and structured Inspector panes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/proxy.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/proxy-light.png" />
  <img src="docs/assets/proxy.png" alt="Rust Suite Proxy HTTP History and Inspector" width="100%" />
</picture>

### Non-HTTP TCP Proxy with Live Auto-Decryption
MQTT, gRPC, and encrypted binary traffic (`hts.finance.internal:9100`) captured in one stream view. Packet `#4` is automatically unwrapped (2-byte length prefix + XOR) into readable JSON alongside its Hex view and re-encrypted with exact wire framing on edit.

<a href="docs/assets/tcp-stream.png"><img src="docs/assets/tcp-stream.png" alt="Non-HTTP TCP Proxy with Live Auto-Decryption" width="100%" /></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/attack-surface-board.png"><img src="docs/assets/attack-surface-board.png" alt="Attack Surface Sitemap Board and Endpoint Dossier" width="100%" /></a>
      <br />
      <strong>Sitemap Board & Endpoint Dossier</strong><br />
      <sub>Zoomable multi-domain path-cluster board paired with a slide-over Endpoint Dossier detailing observed parameters, response fields, principal responses, and Repeater/Intruder handoff.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/tcp-grpc.png"><img src="docs/assets/tcp-grpc.png" alt="gRPC and Protobuf Wire-Format Dissection" width="100%" /></a>
      <br />
      <strong>gRPC / Protobuf Wire Dissection</strong><br />
      <sub>Live 5-byte gRPC frame (<code>grpc.openbank.test:443</code>) parsed into structured Protobuf fields (<code>length_delimited</code>, <code>varint</code>, <code>zigzag</code>) without requiring <code>.proto</code> files.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/decoder.png"><img src="docs/assets/decoder.png" alt="Multi-Step Decoder Recipe" width="100%" /></a>
      <br />
      <strong>Multi-Step Decoder (62 Operations)</strong><br />
      <sub>Chaining <code>URL Decode -> JWT Decode</code> on a URL-encoded session token to extract formatted Header, Payload claims, and Signature in one recipe.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/mcp-history.png"><img src="docs/assets/mcp-history.png" alt="Native MCP Server Activity History" width="100%" /></a>
      <br />
      <strong>Native MCP Server & Activity History</strong><br />
      <sub>Real-time audit log of AI tool calls (<code>list_proxy_history</code>, <code>send_to_repeater</code>), with active <code>send_http_request</code> calls blocked under Read-Only policy.</sub>
    </td>
  </tr>
</table>

---

## Capabilities

| Area | Included Capabilities |
|---|---|
| **System-Wide TUN Capture** | macOS (`utun`) & Windows (`Wintun 0.14.1`) transparent capture via userspace `smoltcp` stack, per-connection Process (PID) attribution, LUID / interface-scoped `/1` split routes + Pipe-EOF watchdog, UDP port 443 forwarding, live `Bypass LLM APIs` toggle (RFC 793 RST), visible `TlsPassThrough` flows in TCP History, one-click Proxy Terminal & Proxied Browser launchers |
| **HTTP / WebSocket Proxy** | Unified `:8080` ingress for HTTP/1.1, HTTP/2, WebSocket MITM, SOCKS5/4 & direct-TLS, dynamic per-host TLS CA (`~/.rustsuite/`), OS CA trust helper, TLS pass-through, Upstream Proxy / SOCKS / DNS overrides, Match & Replace, Pretty/Raw/Hex/Render viewers, Inspector, Chrome/Chromium/Edge/Brave launcher + Browser Noise Filter |
| **Non-HTTP TCP & 20+ DPI** | Raw TCP Forward, TLS MITM, SOCKS5 listeners, live Stream History (with PID & `TlsPassThrough` badges), TCP Repeater, automatic wire-signature DPI across MQTT (v3.1.1/v5.0), schema-less gRPC/Protobuf, PostgreSQL, MySQL, MongoDB, Redis (RESP), Memcached, AMQP, STOMP, SMB, SSH, DNS/TCP, LDAP, SMTP/IMAP/POP3/FTP, STUN, MessagePack, and JSON-RPC |
| **TCP Auto-Decrypt Codec** | Multi-stage ordered pipelines (`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), C->S/S->C split configs, Byte Map visualizer, automatic length/CRC32/HMAC recalculation, stateful streams, dynamic handshake keys, Rhai script hooks |
| **Workbench Tools** | Target (Attack Surface Overview + Zoomable Sitemap Board + Canonical Endpoints + Auth Matrix & Data Flows), Repeater (SNI override, send options, history), Intruder (4 modes, payload rules, grep), Decoder (62 ops + Smart Decode + entropy), Comparer (Words/Bytes/Semantic HTTP), Sequencer (FIPS), Collaborator (OAST), Logger, Organizer |
| **`.rsuite` v2 Storage & UX** | Single-file `redb` + LZ4 `.rsuite` v2 disk projects (incremental background persistence, 64-byte trigram Bloom search, zero-RAM open, lazy body hydration, automatic memory-limit offloading, virtualized tables), 8 light/dark themes, native window chrome, project save status, English & Korean UI |

<details>
<summary>Deep dive: TCP Auto-Decrypt & Re-Encrypt Codec pipeline details</summary>

- **Ordered Crypto / Compression / Encoding**: Chain arbitrary stages per listener (unified or separate `C->S` and `S->C` pipelines).
- **Packet Byte Map & Round-Trip Check**: Highlights exact wire offsets (prefix header, length field, IV/Nonce, ciphertext, auth tag/trailer) on captured traffic and verifies exact round-trip re-encryption before saving.
- **Framing & Integrity**: Recomputes `u16`/`u32` (BE/LE) length prefixes, `CRC32`, and `HMAC-SHA256` trailers automatically whenever a decrypted packet is edited.
- **Advanced Protocol Handling**: Per-packet IV/Nonce extraction (`prepend`, `append`, `offset`, `fixed`), stateful stream ciphers (`RC4`, `CTR`, `CFB`), dynamic session key extraction from handshake frames, per-connection key overrides, JSON-field and MQTT-payload scoping, retroactive re-decryption of captured history, saved profiles, and custom **Rhai** scripts.

</details>

---

## AI & MCP Integration

Open the **AI** tab in Rust Suite to connect your AI agent in one click — automatically starting the loopback MCP server (`127.0.0.1:9877/mcp`, legacy SSE at `/sse`) and syncing Streamable HTTP endpoints, Bearer tokens, and 3 bundled Agent Skills (`rust-suite-triage`, `rust-suite-tcp-codec`, `rust-suite-browser-verify`) across **Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, and DSH** without touching your shell dotfiles (`~/.zshenv`, `~/.curlrc`, `~/.bashrc`).

Scoped profiles (`?profile=core|surface|web|tcp|browser|full`), unified secret redaction (`redact_secrets`), untrusted-text prompt-injection (IPI) sanitization, and a Read-Only safety guard keep AI sessions token-efficient and safe. See [`plugin/README.md`](plugin/README.md) for cross-agent plugin manifests.

```json
{
  "mcpServers": {
    "rust-suite": {
      "url": "http://127.0.0.1:9877/mcp?profile=core",
      "headers": {
        "Authorization": "Bearer <token-from-ai-tab>"
      }
    }
  }
}
```
*(Omit `headers` if Bearer token authentication is disabled in the AI tab.)*

<details>
<summary>Complete MCP tool reference (48 tools: 31 Read / 11 Write / 6 Active)</summary>

| Risk Tier | Count | Tools |
|---|---|---|
| **Read** | 31 | `get_proxy_status`, `list_proxy_history`, `get_http_message`, `search_http_traffic`, `get_site_map`, `list_scope_rules`, `list_ws_history`, `list_organizer_items`, `list_issues`, `decoder_transform`, `decoder_smart_decode`, `decoder_recipe`, `decoder_analyze`, `list_tcp_history`, `get_tcp_packet`, `inspect_binary_payload`, `list_tcp_listeners`, `build_protocol_packet`, `get_tcp_codec`, `decrypt_tcp_payload`, `browser_status`, `browser_list_tabs`, `browser_get_page_info`, `browser_screenshot`, `browser_get_storage`, `get_attack_surface_overview`, `query_attack_surface`, `get_endpoint_dossier`, `get_auth_matrix`, `get_data_flows`, `discover_tools` |
| **Write** | 11 | `update_entry_note`, `add_organizer_item`, `delete_organizer_item`, `set_scope_rules`, `send_to_repeater`, `send_to_intruder`, `save_project`, `manage_tcp_listener`, `browser_launch`, `browser_manage_tabs`, `annotate_attack_surface` |
| **Active** | 6 | `send_http_request`, `tcp_send_packet`, `set_intercept`, `browser_navigate`, `browser_interact`, `browser_eval_js` *(disabled by default)* |

</details>

---

## Build from Source

Requires **Rust 1.95+**, **Node.js 22+**, **Tauri CLI v2** (`cargo install tauri-cli --version "^2"`), and platform build tools (Xcode Command Line Tools on macOS; Visual Studio C++ Build Tools + WebView2 on Windows).

```sh
# 1. Build frontend assets
cd desktop/web && npm ci && npm run build

# 2. Run in development mode
cd ../src-tauri && cargo tauri dev

# 3. Build native installer (.dmg/.app on macOS, .exe/.msi on Windows)
cargo tauri build
```

Run tests:

```sh
cargo test --manifest-path desktop/src-tauri/Cargo.toml
cargo test --manifest-path core/Cargo.toml
```

---

## License & Legal Notice

- **License**: **GNU AGPL-3.0-or-later**. See [LICENSE](LICENSE).
- **Attribution & Trademarks**: Core networking library modules (`core/`) include components derived from [Open Suite](https://github.com/open-web-security/open-suite) (`AGPL-3.0`). See [NOTICE](NOTICE) for attribution, third-party licenses, and trademark non-affiliation statements.
- **Authorized Use Only**: Intended strictly for authorized security assessment, protocol debugging, and research on systems you own or have explicit written permission to test. See [SECURITY.md](SECURITY.md).
- **Contributing & Releases**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
