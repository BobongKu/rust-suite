<div align="center">

<img src="desktop/src-tauri/icons/128x128@2x.png" alt="Rust Suite" width="84" height="84" />

# Rust Suite

**Native Rust + Tauri v2 intercepting proxy workbench for HTTP, WebSocket, and Non-HTTP TCP protocols.**

**English** | [한국어](README.ko.md)

[![Platform](https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20Windows%20x64%20%7C%20Linux%20x64-1f2937?style=flat-square)](#download)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-1f2937?style=flat-square)](#build-from-source)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-1f2937?style=flat-square)](LICENSE)

[Download](#download) · [In Action](#in-action) · [Architecture](#architecture) · [Capabilities](#capabilities) · [MCP](#mcp-integration) · [Build](#build-from-source)

</div>

<br />

<p align="center">
  <a href="docs/assets/demo.webp"><img src="docs/assets/demo.webp" alt="Rust Suite Workbench Walkthrough" width="100%" /></a>
  <br />
  <sub>Workbench walkthrough: Attack Surface Overview -> Sitemap Board & Endpoint Dossier -> Auth Matrix -> HTTP/2 Proxy (Dark & Light) -> Repeater -> Encrypted TCP Auto-Decrypt & gRPC Dissection -> Multi-Step Decoder -> MCP Activity History.</sub>
</p>

---

## Download

Prebuilt desktop installers are published on [GitHub Releases](../../releases):

| Platform | Architecture | Installer |
|---|---|---|
| **macOS** | Apple Silicon (`arm64`) | `Rust Suite_<version>_aarch64.dmg` / `Rust Suite.app` |
| **Windows** | 64-bit (`x64`) | `Rust.Suite_<version>_x64_en-US.msi` |
| **Linux** | 64-bit (`x64`) | `Rust Suite_<version>_amd64.AppImage` / `.deb` |

> **macOS first-launch note (unnotarized open-source build):** Early releases are ad-hoc signed without a paid Apple Developer ID notarization ticket, so macOS Gatekeeper on Apple Silicon may show *"Rust Suite.app is damaged and can't be opened"* when downloaded via a browser. After dragging `Rust Suite.app` to `/Applications`, clear the quarantine attribute once:
> ```sh
> xattr -cr "/Applications/Rust Suite.app"
> ```
> **Windows:** If SmartScreen prompts, click **More info -> Run anyway**.

---

## Key Highlights

- **Native Rust, Zero JVM**: Single ~31 MB desktop binary powered by Rust + Tauri v2 + system WebView with instant cold start and low memory footprint.
- **Beyond HTTP**: Intercept and inspect Raw TCP, TLS MITM, and SOCKS5 streams alongside built-in MQTT (v3.1.1/v5.0), schema-less gRPC/Protobuf wire dissectors, and per-listener automatic payload decryption/re-encryption.
- **Local-First & Private**: `.rsuite` disk projects store HTTP, WebSocket, and TCP sessions locally with zero cloud sync or telemetry; built-in Browser Noise Filter keeps Chromium background chatter out of your proxy log.
- **AI-Ready via Native MCP**: Built-in loopback Streamable HTTP / SSE MCP server (`127.0.0.1:9877`, 46 tools including Attack Surface Intelligence and pure-Rust proxied Chromium CDP control, off by default) with Bearer auth, Read-Only safety guard, and live Activity History auditing with inline screenshot previews.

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

## Architecture

```mermaid
flowchart LR
  WebClient["Browser / HTTP / WS Client"] -->|"HTTP/1.1, HTTP/2, WS"| HttpCore["HTTP/TLS MITM Core"]
  TcpClient["TCP / MQTT / gRPC Client"] -->|"Raw TCP / TLS / SOCKS5"| TcpEngine["TCP Proxy & Wire Dissectors"]
  TcpEngine <-->|"Decrypt / Frame / Re-encrypt"| Codec["Per-Listener Codec & Rhai Hooks"]
  HttpCore --> Store[("Session Store & .rsuite")]
  TcpEngine --> Store
  Store <--> Desktop["Tauri v2 + React Workbench"]
  Store <--> McpSrv["Local MCP Server :9877 (46 Tools)"]
  McpSrv <-->|"Streamable HTTP / SSE"| Agent["MCP Client / AI Agent"]
```

---

## Capabilities

| Area | Included Capabilities |
|---|---|
| **HTTP / WebSocket Proxy** | HTTP/1.1, HTTP/2, WebSocket MITM, dynamic per-host TLS CA (`~/.rustsuite/`), TLS pass-through, Match & Replace, Pretty/Raw/Hex/Render viewers, Inspector, Chrome/Chromium/Edge/Brave launcher + Browser Noise Filter |
| **Non-HTTP TCP Proxy** | Raw TCP Forward, TLS MITM, SOCKS5 listeners, live Stream History, Intercept (hold/modify/forward/drop), TCP Repeater, MQTT v3.1.1/v5.0 and schema-less gRPC/Protobuf dissectors + live re-encoders |
| **TCP Auto-Decrypt Codec** | Multi-stage ordered pipelines (`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), C->S/S->C split configs, Byte Map visualizer, automatic length/CRC32/HMAC recalculation, stateful streams, dynamic handshake keys, Rhai script hooks |
| **Workbench Tools** | Target (Attack Surface Overview + Zoomable Sitemap Board + Canonical Endpoints + Auth Matrix & Data Flows), Repeater (SNI override, send options, history), Intruder (4 modes, payload rules, grep), Decoder (62 ops + Smart Decode + entropy), Comparer (Words/Bytes/Semantic HTTP), Sequencer (FIPS), Collaborator (OAST), Logger, Organizer |
| **Sessions & UX** | Temporary in-memory sessions or `.rsuite` disk files (HTTP/WS/TCP + Scope + Organizer + tabs), 8 light/dark themes, `Cmd+K` / `Ctrl+K` command palette, English & Korean UI |

<details>
<summary>Deep dive: TCP Auto-Decrypt & Re-Encrypt Codec pipeline details</summary>

- **Ordered Crypto / Compression / Encoding**: Chain arbitrary stages per listener (unified or separate `C->S` and `S->C` pipelines).
- **Packet Byte Map & Round-Trip Check**: Highlights exact wire offsets (prefix header, length field, IV/Nonce, ciphertext, auth tag/trailer) on captured traffic and verifies exact round-trip re-encryption before saving.
- **Framing & Integrity**: Recomputes `u16`/`u32` (BE/LE) length prefixes, `CRC32`, and `HMAC-SHA256` trailers automatically whenever a decrypted packet is edited.
- **Advanced Protocol Handling**: Per-packet IV/Nonce extraction (`prepend`, `append`, `offset`, `fixed`), stateful stream ciphers (`RC4`, `CTR`, `CFB`), dynamic session key extraction from handshake frames, per-connection key overrides, JSON-field and MQTT-payload scoping, retroactive re-decryption of captured history, saved profiles, and custom **Rhai** scripts.

</details>

---

## MCP Integration

Start the built-in MCP server from the **MCP** tab (`auto_start` is off by default), then point any MCP-compatible client to `http://127.0.0.1:9877/mcp` (legacy SSE also available at `/sse`).

```json
{
  "mcpServers": {
    "rust-suite": {
      "url": "http://127.0.0.1:9877/mcp",
      "headers": {
        "Authorization": "Bearer <token-from-mcp-tab>"
      }
    }
  }
}
```
*(Omit `headers` if Bearer token authentication is disabled in the MCP tab.)*

<details>
<summary>Complete MCP tool reference (46 tools: 30 Read / 10 Write / 6 Active)</summary>

| Risk Tier | Count | Tools |
|---|---|---|
| **Read** | 30 | `get_proxy_status`, `list_proxy_history`, `get_http_message`, `search_http_traffic`, `get_site_map`, `list_scope_rules`, `list_ws_history`, `list_organizer_items`, `list_issues`, `decoder_transform`, `decoder_smart_decode`, `decoder_recipe`, `decoder_analyze`, `list_tcp_history`, `get_tcp_packet`, `inspect_binary_payload`, `list_tcp_listeners`, `build_protocol_packet`, `get_tcp_codec`, `decrypt_tcp_payload`, `browser_status`, `browser_list_tabs`, `browser_get_page_info`, `browser_screenshot`, `browser_get_storage`, `get_attack_surface_overview`, `query_attack_surface`, `get_endpoint_dossier`, `get_auth_matrix`, `get_data_flows` |
| **Write** | 10 | `update_entry_note`, `add_organizer_item`, `delete_organizer_item`, `set_scope_rules`, `send_to_repeater`, `send_to_intruder`, `save_project`, `browser_launch`, `browser_manage_tabs`, `annotate_attack_surface` |
| **Active** | 6 | `send_http_request`, `tcp_send_packet`, `set_intercept`, `browser_navigate`, `browser_interact`, `browser_eval_js` *(disabled by default)* |

</details>

---

## Build from Source

Requires **Rust 1.80+**, **Node.js 22+**, **Tauri CLI v2** (`cargo install tauri-cli --version "^2"`), and platform build tools (Xcode Command Line Tools on macOS; Visual Studio C++ Build Tools + WebView2 on Windows).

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
