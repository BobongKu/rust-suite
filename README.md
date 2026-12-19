<div align="center">

<img src="desktop/src-tauri/icons/128x128@2x.png" alt="" width="64" height="64" />

# Rust Suite

**What did your app send when you clicked that button?**

Rust Suite is an open-source proxy for macOS, Windows, and Linux. Inspect HTTP requests, WebSocket messages, TCP streams, and UDP datagrams from your desktop.

**[Download v0.4.0](#download)** · [Send your first packet](#quick-start) · [AI & MCP](#ai--mcp-integration) · [한국어](README.ko.md)

</div>

[![HTTP history in Rust Suite. Checkout returned 201, and the selected receipt request returned 409 with a JSON response.](docs/assets/readme-http-en.png)](docs/assets/readme-http-en.png)

In this local demo, checkout succeeded (`201 Created`). So why didn’t the receipt open? Select the receipt request to see its `409 Conflict` response. The body says `receipt_pending` and asks the client to retry in five seconds.

## Quick Start

Try a round trip on your own machine. The built-in UDP demo runs entirely on loopback.

1. Open Rust Suite and choose **Start temporary project**.
2. Open **UDP → Datagram history** and select **Send 1 test packet**.
3. Look for **Sent** and **Received**. Select either row to inspect the 19-byte message `Rust Suite UDP demo` that went to `127.0.0.1` and came back.

To inspect your own web app, choose **Open browser** in the toolbar, open your app there, and perform one action. In **Proxy → HTTP history**, select the matching request to read its response.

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

The macOS app is ad-hoc signed and the Windows installer may show a publisher warning. Platform-specific installation notes are on the [v0.4.0 release page](https://github.com/BobongKu/rust-suite/releases/tag/v0.4.0#installation-notes).

## In Action

| What you see in your app | Where to look in Rust Suite |
|---|---|
| The API works, but the page stops updating | Open **Proxy → WebSockets history**. Check the last incoming message and the message your client sent just before it. |
| A desktop client times out waiting for a reply | Open **TCP** for a stream or **UDP** for individual datagrams. With TUN active, the history shows direction, peer, and the owning process when it can be identified. |
| The same endpoint behaves differently after a release | Send the two responses to **Comparer**. Use the semantic view to compare HTTP structure or the byte view to pinpoint a payload change. |

Choose **Save to file** to keep HTTP and WebSocket history, notes, and comparison tabs together in a local `.rsuite` project.

<details>
<summary>Watch the workbench walkthrough</summary>

![Animated tour of the Rust Suite workbench](docs/assets/demo.webp)

</details>

## AI & MCP Integration

With a read-only MCP connection, your AI assistant can answer questions about traffic already recorded in a project. For the order example above, try asking, “Which request returned 409, and what did the response body say?”

The **AI** tab manages the connection and shows a history of tool calls. [Supported clients and configuration](plugin/README.md).

## Architecture

TUN routes IPv4 traffic from desktop apps into the workbench. Rust Suite handles TCP streams and UDP datagrams separately. IPv6 follows the operating system’s existing routes.

<details>
<summary>View the TUN architecture diagram</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ai-tun-architecture.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ai-tun-architecture-light.png" />
  <img src="docs/assets/ai-tun-architecture.png" alt="Rust Suite Full-Stack TCP and HTTP Capture Underneath Every AI Agent" width="100%" />
</picture>

</details>

## Capabilities

<details>
<summary>Browse the protocol and tool reference</summary>

| Area | Included Capabilities |
|---|---|
| **System-wide TUN capture** | IPv4 TCP and UDP traffic on macOS, Windows, and Linux, process attribution, UDP 443 forwarding, and interface route cleanup |
| **HTTP / WebSocket Proxy** | Unified `:8080` ingress for HTTP/1.1, HTTP/2, WebSocket MITM, SOCKS5/4 & direct-TLS, dynamic per-host TLS CA (`~/.rustsuite/`), OS CA trust helper, TLS pass-through, Upstream Proxy / SOCKS / DNS overrides, Match & Replace, Pretty/Raw/Hex/Render viewers, Inspector, Chrome/Chromium/Edge/Brave launcher + Browser Noise Filter |
| **Non-HTTP TCP & 20+ DPI** | Raw TCP Forward, TLS MITM, SOCKS5 listeners, live Stream History (with PID & `TlsPassThrough` badges), TCP Repeater, automatic wire-signature DPI across MQTT (v3.1.1/v5.0), schema-less gRPC/Protobuf, PostgreSQL, MySQL, MongoDB, Redis (RESP), Memcached, AMQP, STOMP, SMB, SSH, DNS/TCP, LDAP, SMTP/IMAP/POP3/FTP, STUN, MessagePack, and JSON-RPC |
| **TCP Auto-Decrypt Codec** | Multi-stage ordered pipelines (`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), C->S/S->C split configs, Byte Map visualizer, automatic length/CRC32/HMAC recalculation, stateful streams, dynamic handshake keys, Rhai script hooks |
| **Workbench Tools** | Target (Attack Surface Overview + Zoomable Sitemap Board + Canonical Endpoints + Auth Matrix & Data Flows), Repeater (SNI override, send options, history), Intruder (4 modes, payload rules, grep), Decoder (62 ops + Smart Decode + entropy), Comparer (Words/Bytes/Semantic HTTP), Sequencer (FIPS), Collaborator (OAST), Logger, Organizer |
| **`.rsuite` v2 Storage & UX** | Single-file `redb` + LZ4 `.rsuite` v2 disk projects (incremental background persistence, 64-byte trigram Bloom search, zero-RAM open, lazy body hydration, automatic memory-limit offloading, virtualized tables), light and dark themes, native window chrome, project save status, English & Korean UI |

</details>

<details>
<summary>Deep dive: TCP Auto-Decrypt & Re-Encrypt Codec pipeline details</summary>

- **Ordered Crypto / Compression / Encoding**: Chain arbitrary stages per listener (unified or separate `C->S` and `S->C` pipelines).
- **Packet Byte Map & Round-Trip Check**: Highlights exact wire offsets (prefix header, length field, IV/Nonce, ciphertext, auth tag/trailer) on captured traffic and verifies exact round-trip re-encryption before saving.
- **Framing & Integrity**: Recomputes `u16`/`u32` (BE/LE) length prefixes, `CRC32`, and `HMAC-SHA256` trailers automatically whenever a decrypted packet is edited.
- **Advanced Protocol Handling**: Per-packet IV/Nonce extraction (`prepend`, `append`, `offset`, `fixed`), stateful stream ciphers (`RC4`, `CTR`, `CFB`), dynamic session key extraction from handshake frames, per-connection key overrides, JSON-field and MQTT-payload scoping, retroactive re-decryption of captured history, saved profiles, and custom **Rhai** scripts.

</details>

## Build from Source

Building the desktop app requires Rust 1.95+, Node.js 22+, and the native build tools for your platform. From the repository root, build the web interface and then the release binary.

```sh
cd desktop/web
npm ci
npm run build
cd ../src-tauri
cargo build --locked --release --features custom-protocol
```

For platform dependencies and packaged installers, see the [release workflow](.github/workflows/release.yml). Run the Rust tests from the repository root.

```sh
cargo test --manifest-path desktop/src-tauri/Cargo.toml
cargo test --manifest-path core/Cargo.toml
```

## License & Legal Notice

- **License**: **GNU AGPL-3.0-or-later**. See [LICENSE](LICENSE).
- **Attribution & Trademarks**: Core networking library modules (`core/`) include components derived from [Open Suite](https://github.com/open-web-security/open-suite) (`AGPL-3.0`). See [NOTICE](NOTICE) for attribution, third-party licenses, and trademark non-affiliation statements.
- **Authorized Use Only**: Intended strictly for authorized security assessment, protocol debugging, and research on systems you own or have explicit written permission to test. See [SECURITY.md](SECURITY.md).
- **Contributing & Releases**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
