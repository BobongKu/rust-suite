# Rust Suite

[한국어](README.ko.md)

**Your agent says the test passed. What did the server say?**

If you’ve used Burp Suite to trace a browser request, bring that same habit to your agent’s work. Rust Suite is an open-source desktop proxy for macOS, Windows, and Linux. Its virtual network interface (TUN) can pick up IPv4 traffic from a CLI or desktop app without per-app proxy setup.

[![Rust Suite’s HTTP history shows the checkout and receipt requests above the selected receipt request and its server response.](docs/assets/readme-http-en.png)](docs/assets/readme-http-en.png)

In this recording of a local order API, checkout returned **201** and the receipt request returned **409**. The selected response explains why the receipt didn’t open. It’s still being prepared, and the server asks the client to try again in five seconds.

## Architecture

![IPv4 traffic from an agent enters TUN. HTTP and other TCP connections use the local proxy, while UDP datagrams take the relay to the test server.](docs/assets/packet-paths.svg)

HTTP and other TCP connections share the local proxy. UDP datagrams take a separate relay. Expand a route below to read an example exchange in both directions.

<details>
<summary><strong>HTTP · Did the order go through?</strong></summary>

In the screenshot above, checkout and receipt lookup occupy different rows in **Proxy → HTTP history**. Which one explains the missing receipt?

<details>
<summary>Inspect the checkout request</summary>

`POST /api/checkout` returned **201 Created**. The API accepted the order. The receipt is a separate request.

</details>
<details>
<summary>Inspect the receipt request</summary>

`GET /api/orders/42/receipt` returned **409 Conflict**. The body reports `receipt_pending` and asks the client to retry in five seconds.

</details>
</details>

<details>
<summary><strong>TCP · Who sent the reply on this connection?</strong></summary>

For a captured non-HTTP connection, TUN hands the stream to the local proxy. In **TCP → Stream history**, you can follow the bytes in both directions. The built-in MQTT demo gives you a local example via the proxy’s SOCKS5 listener.

<details>
<summary>Read client → server</summary>

The demo client publishes to `rustsuite/demo/ping`. The topic and payload travel together in an MQTT PUBLISH message.

</details>
<details>
<summary>Read server → client</summary>

The local server publishes back on `rustsuite/demo/ack`. Its JSON body contains `"status":"captured"`. That reply is visible on the same connection.

</details>
</details>

<details>
<summary><strong>UDP · Did anything come back?</strong></summary>

TUN forwards datagrams through a UDP relay. A reply from the peer travels back through the relay to the app. **UDP → Datagram history** records each direction separately.

<details>
<summary>Inspect an outgoing datagram</summary>

In the built-in loopback example, **Sent** shows the 19-byte message `Rust Suite UDP demo`. This row tells you what left the client.

</details>
<details>
<summary>Inspect the return datagram</summary>

**Received** shows the same 19 bytes coming back from the local echo socket. The two rows together show a round trip. You can try this example with TUN off.

</details>
</details>

The diagram follows traffic routed through TUN for capture. IPv6 uses the operating system’s existing routes. The **Bypass LLM & IDE APIs** setting can send matching connections directly, outside the proxy history.

## Quick Start

To follow your agent, start a temporary project and turn on TUN. Have the agent request a known HTTP endpoint on your test server once. In **Proxy → HTTP history**, find the host and path, then compare the response body with what the agent reported.

For a first round trip entirely on your own machine, try the built-in UDP demo.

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
