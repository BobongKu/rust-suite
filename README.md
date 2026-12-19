<a name="rust-suite"></a>

![Rust Suite](docs/assets/rust-suite-wordmark.svg)

# See what your AI agent sends

Rust Suite brings a familiar Burp Suite workflow to agent-driven development. Select a request and read the server’s reply beside it. A virtual network interface (TUN) brings in IPv4 traffic from CLI tools and desktop apps, even those with no proxy setting. Open source for Windows, macOS, and Linux.

[First capture](#quick-start) · [How TUN works](#architecture) · [AI & MCP](#ai--mcp-integration) · [Installers](#download) · [한국어](README.ko.md)

[![Rust Suite in its light theme, with the receipt request selected in HTTP history and its JSON response visible alongside.](docs/assets/readme-http-en.png)](docs/assets/readme-http-en.png)

**The order went through. The receipt wasn’t ready.** In this local API capture, checkout returned `201 Created`. The selected receipt request returned `409 Conflict`, and the body tells the client to retry in five seconds.

<a name="architecture"></a>

## Beneath an agent run

![Agents and the test server sit above Rust Suite. Below them, TUN capture shows the receipt lookup and the server’s 409 reply.](docs/assets/packet-paths.svg)

When an agent hands work to a CLI tool or browser, you can still open that tool’s exchanges with your test server if they’re routed through TUN. HTTP, WebSocket, and other TCP streams go through the local proxy. UDP datagrams take a separate relay.

<details>
<summary><strong>HTTP · Read the two calls behind one checkout</strong></summary>

| Request in the local demo | What the server returned |
| --- | --- |
| `POST /api/checkout` | `201 Created` — the order exists. |
| `GET /api/orders/42/receipt` | `409 Conflict` — the body contains `receipt_pending` and `retryAfterSeconds: 5`. |

</details>

<details>
<summary><strong>TCP · Follow both ends of an MQTT conversation</strong></summary>

In **TCP → Stream history**, the built-in demo client publishes to `rustsuite/demo/ping`. The local server replies on `rustsuite/demo/ack` with `"status":"captured"`. Both messages belong to the same TCP connection. This example uses the local SOCKS5 listener.

</details>

<details>
<summary><strong>UDP · See the outgoing datagram and its reply</strong></summary>

The **Sent** row records what left the demo client. The **Received** row contains the same 19-byte payload from the loopback echo socket. Select either row to read it.

[![Rust Suite UDP history in the light theme. The received datagram is selected and its 19-byte payload is visible.](docs/assets/readme-udp-en.png)](docs/assets/readme-udp-en.png)

</details>

IPv6 follows the operating system’s existing routes. Connections matched by **Bypass LLM & IDE APIs** can go directly to their destination, outside the proxy history.

## Quick Start

1. **Start a temporary project** and turn on TUN.
2. Have your agent call a known HTTP endpoint on your test server once.
3. Open **Proxy → HTTP history** and select that host and path. Read the status and body alongside the request, then compare them with the agent’s report.

**Try it with no test server.** Open **UDP → Datagram history → Send 1 test packet**. Two local sockets exchange `Rust Suite UDP demo`. You’ll see 19 bytes sent and 19 bytes received. This demo works with TUN off.

## In Action

- **You want to follow a click in your own web app.** Choose **Open browser** in the toolbar, perform the action, then find its request in **Proxy → HTTP history**.
- **A live page stops updating.** In **Proxy → WebSockets history**, read the last incoming message alongside the one the client sent just before it.
- **An API changes after a release.** Send the two responses to **Comparer** to see which header, field, or byte changed.
- **You need the evidence tomorrow.** Choose **Save to file** to keep HTTP and WebSocket history, notes, and comparison tabs together in a local `.rsuite` project.

## AI & MCP Integration

Ask a connected assistant, *“Which request returned 409, and how long did the server say to wait?”* With a read-only MCP connection, it can look up that answer in the same captured history you see. The **AI** tab shows which tools it called. [Supported clients and setup](plugin/README.md).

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
