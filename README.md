<a name="rust-suite"></a>

![Rust Suite](docs/assets/rust-suite-wordmark.svg)

# See what your AI agent sends

**[Website](https://bobongku.github.io/rust-suite/?lang=en) · [Try the interactive demo](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview)** · [한국어](README.ko.md)

Rust Suite brings a familiar Burp Suite workflow to agent-driven development. Select a request and read the server’s reply beside it. A virtual network interface (TUN) brings in IPv4 traffic from CLI tools and desktop apps, even those with no proxy setting. Open source for Windows, macOS, and Linux.

[First capture](#quick-start) · [How TUN works](#architecture) · [AI & MCP](#ai--mcp-integration) · [Menu guide](#workbench-menu-guide) · [Installers](#download)

[![Rust Suite in its light theme, with the receipt request selected in HTTP history and its JSON response visible alongside.](docs/assets/readme-http-en.png)](docs/assets/readme-http-en.png)

**The order went through. The receipt wasn’t ready.** In this local API capture, checkout returned `201 Created`. The selected receipt request returned `409 Conflict`, and the body tells the client to retry in five seconds.

<a name="architecture"></a>

## Beneath an agent run

![Rust Suite architecture. TUN captures IPv4 traffic between AI agents, apps, and servers. Agents can query the saved records through a read-only MCP connection.](docs/assets/rust-suite-architecture.jpg)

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

TUN captures traffic from an app. MCP (Model Context Protocol) lets an assistant look up records in the open Rust Suite project. With the order example captured, ask *“Which request returned 409, and how long did the server say to wait?”*

### Connect an assistant and check its first lookup

1. In **AI → Advanced → Engine & security**, turn on **Read-only safety mode** and set **Default tool profile** to `core` for this walkthrough.
2. Open **AI → MCP & Skills** and choose **Connect** beside your client. Rust Suite starts its local server and registers the connection and bundled skills. The eight client entries are **Antigravity, OpenCode, DSH (DeepSeek), Claude Code, Gemini CLI, Cursor, Codex CLI, and Windsurf**.
3. Open a new session in that client. With the order example captured, ask the question above. The assistant can use `list_proxy_history` to find the 409 row and `get_http_message` to read that entry by ID. In the example, the body says `retryAfterSeconds: 5`.
4. Open **AI → Activity** and select the message lookup. The row shows the tool, outcome, and duration. The detail pane shows the arguments and returned data. Choose **Open in Proxy** to read the same exchange yourself.

<details>
<summary>See the two read-only calls in the desktop app</summary>

![Rust Suite Light activity history shows the history lookup and the selected HTTP message lookup for the local receipt example.](docs/assets/readme-mcp-en.png)

</details>

<details>
<summary>Choose an MCP profile and see which tools it exposes</summary>

A profile controls the tool list advertised to the client. The read-only setting and individual tool permissions also apply. New installations default to `full`; `core` gives the assistant a shorter list for the first lookup.

| Profile | When to choose it | Example lookup |
| --- | --- | --- |
| `core` | Find a request in a capture and read its response | `list_proxy_history`, `get_http_message` |
| `surface` | Review hosts and paths already present in the project | `get_site_map` |
| `web` | Read HTTP exchanges and WebSocket messages | `list_ws_history` |
| `tcp` | Inspect a recorded TCP conversation | `list_tcp_history`, `get_tcp_packet` |
| `browser` | See which tabs are open in the browser connected to Rust Suite | `browser_list_tabs` |
| `full` | See the full catalog available under the current permissions | `list_organizer_items` |

For UDP datagrams, open **UDP → Datagram history** in the desktop app. In clients that expose MCP **resources**, `rustsuite://proxy/history/recent` returns up to 25 recent HTTP history entries. **Tools** take arguments, such as a history entry ID. **Prompts** are reusable templates the client can list separately.

</details>

<details>
<summary>Connect another client or troubleshoot an empty tool list</summary>

- **Manual setup.** In **AI → MCP & Skills**, expand **Manual setup for other tools (MCP JSON · CLI)**. Choose the format your client accepts. The standard local transport is Streamable HTTP at `/mcp`. Legacy SSE clients use `/sse`. The generated configuration uses your current address and authentication settings.
- **Connected, but no tools appear.** Check the server’s **Ready** indicator. If the client entry shows a port or token mismatch, choose **Sync** and open a new client session. In **AI → Activity**, enable **Show protocol events** to see whether the client sent `tools/list`.
- **A specific tool is missing.** Check the client’s selected profile and **Advanced → Tool permissions**. In read-only mode the server lists tools classified as reads. [Client setup reference](plugin/README.md).

</details>

## Workbench menu guide

The sidebar follows the order below. For a first session, **Proxy**, **TCP**, and **UDP** show the traffic itself. **AI → Activity** shows what an assistant asked Rust Suite to do with it.

<details>
<summary>Target through Repeater · find an exchange and inspect its response</summary>

| Menu | What to do there |
| --- | --- |
| **Target** | Browse hosts and paths in the site map. Select a recorded endpoint to see the requests associated with it. Scope settings define which URLs belong to your project. |
| **Intruder** | Review a completed run in **Results**. Sort the rows by status code or response length to compare the responses recorded in that run. |
| **Proxy** | Use **HTTP history** for request/response pairs and **WebSockets history** for individual messages. Select a row to read its contents in the lower pane. |
| **TCP** | **Stream history** shows both directions on a connection. Select an entry to inspect its bytes. **TCP Repeater** holds a message to send manually, and **Listeners** shows the configured listeners. |
| **UDP** | **Datagram history** shows one row per datagram with direction, peer, outcome, and size. **UDP Repeater** works with individual datagrams. **Listeners** lists local forwarding rules. |
| **Mobile** | Choose **Add Device** to find an Android device connected over USB or create a virtual device (AVD) from an installed system image. Check the Android API and CPU architecture in **Devices** before launching. |
| **Repeater** | Send a captured HTTP request to a tab. For example, resend the receipt lookup to your test API after the retry interval and compare the new response with the previous one. |

</details>

<details>
<summary>Collaborator through AI · compare, organize, and review recorded activity</summary>

| Menu | What to do there |
| --- | --- |
| **Collaborator** | Review recorded callback interactions. Select a row to inspect its time, protocol, and available request details. |
| **Sequencer** | View sample-set statistics. **Manual load** accepts an existing sample list and displays its analysis in the same view. |
| **Decoder** | Inspect a value as text or bytes. For example, decode a URL-encoded query value or a Base64 field from your own API response. |
| **Comparer** | Select two items and switch between **Words**, **Bytes**, and **Semantic** to compare text, exact bytes, or HTTP structure. |
| **Logger** | Trace HTTP activity across tools by time, tool, host, path, and status. Select a row to read the underlying exchange. |
| **Organizer** | Bookmark an exchange, add a note, and group related items into a collection so you can return to them later. |
| **AI** | **MCP & Skills** manages client connections. **Activity** shows tool calls. **Advanced** manages the server, profiles, and permissions. |

</details>

<details>
<summary>Troubleshoot Android devices on Windows and Linux</summary>

- Open **Mobile → Add Device → Create Virtual Device (AVD) → Download system images**. Choose an API version and image, check the installation folder and click **Download and install**. Review any license prompt before continuing. Once installed, the image is selected in the creation form.
- Downloads use [sdkmanager](https://developer.android.com/tools/sdkmanager) from Android SDK Command-line Tools and require Java. If no SDK directory is writable, Rust Suite installs into <code>.rustsuite/mobile/android-sdk</code> in your home directory. You can still create an AVD from installed images without Java.
- For a physical device, install Android SDK Platform-Tools, review the USB debugging prompt on the device, then refresh **Mobile → Devices**. On Linux, check Android udev rules and user group permissions if ADB reports access denied.
- To launch an AVD, install Android Emulator and a system image that matches your CPU. Rust Suite checks <code>%LOCALAPPDATA%\Android\Sdk</code> on Windows and <code>~/Android/Sdk</code>, <code>/opt/android-sdk</code> and <code>/usr/lib/android-sdk</code> on Linux. For a custom installation, set <code>ANDROID_HOME</code> to the SDK directory and reopen the app.
- On x86_64 Linux without <code>/dev/kvm</code>, select a stopped x86 or x86_64 AVD in **Devices**, check **Use software CPU emulation**, then click **Launch**. This mode uses more CPU and can take several minutes to boot.

</details>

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
