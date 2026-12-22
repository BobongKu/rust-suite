# Rust Suite

**Did your AI pentest agent stay in scope?**

Rust Suite is an open-source desktop proxy that shows **where your agent’s tools connected, what they sent, and what came back**. Turn on TUN to follow local CLI tools and browsers without setting a proxy in each one or installing an agent plugin.

**Running Docker under WSL 2? Testing in an Android virtual device (AVD)?** Review [traffic that crosses the host TUN](#what-can-you-see) in the same workspace. When the OS identifies the process, you can follow the agent and its children.

[**Try the web demo**](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview) · [**Download v0.5.0**](#download) · [Quick start](#quick-start) · [Website](https://bobongku.github.io/rust-suite/?lang=en) · [한국어](README.ko.md)

Rust + Tauri · Windows, macOS, Linux · 13.74–15.24 MiB installers · [AGPL-3.0-or-later](LICENSE)

## “Just check the receipt.” So who placed the order?

Suppose the only action in scope is **reading the receipt for order 42**. Your agent reports that the receipt is still pending. Open **HTTP history** in the [sample workspace](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview) and search for `/api/`. Two of the 24 requests match.

```text
#322  node 24500  POST  /api/checkout           201 Created
#323  node 24500  GET   /api/orders/42/receipt  409 Conflict
```

[![Rust Suite shows two requests from the same node process. The response to #323 contains receipt_pending and retryAfterSeconds.](docs/assets/readme-http-en.png)](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview)

**#323** says to retry in five seconds. Now open **#322**. The response contains `"orderId": 42`. The same `node` process that checked the receipt, PID `24500`, also created the order.

This example uses synthetic data. During an assessment, match the PID and timestamps to the agent’s run log. Multiple tasks can share a process.

## What can you see?

When you use a pentesting tool such as ARTEX or Xint, start with **where the requests originate**. Traffic that passes through your local TUN is visible even if the agent has no MCP integration. Requests sent directly from a vendor’s remote infrastructure to a target never cross your PC.

| Where the work runs | What to look for in Rust Suite |
| --- | --- |
| **Local CLI or browser** | Choose **TUN → PC** to see hosts, paths and responses. When the OS identifies the process, filter by the agent’s PID and include its child processes. |
| **WSL 2 or Docker Desktop** | Inspect IPv4 traffic that crosses the host TUN. Depending on the [WSL network mode](https://learn.microsoft.com/windows/wsl/networking) and [Docker’s network path](https://docs.docker.com/desktop/features/networking/), you may see a host process or no PID for a connection from the guest. [WSL 2 test notes in Korean](docs/tun-audit.ko.md) |
| **Android virtual device (AVD)** | [Create and launch an AVD in Mobile](#android), then choose **Devices → Start Capture**. Choose **Mobile** to isolate device traffic or **All** to review it alongside PC traffic. App attribution and HTTPS visibility depend on device permissions and certificate trust. |
| **AI client connected over MCP** | [AI → Activity](#ai--mcp-integration) records tools called through Rust Suite, their arguments and their results. Open the HTTP entry the assistant used to answer your question. |

## Quick Start

1. [Download Rust Suite](#download), **Start a temporary project** and select **TUN → PC** in the top bar. The OS may ask you to approve the initial network setup.
2. Send one HTTP request to a test server you control from the same environment as the agent. If it runs in WSL or a container, send the request from there. Confirm the host and path in **Proxy → HTTP history**.
3. Start the authorized run. To narrow the view, choose the agent’s PID under **All PC apps** and enable **Include child PIDs**. When the PID is unavailable, compare hosts and timestamps with your run log.
4. Add notes to the requests you want to review. **Save to file** keeps HTTP and WebSocket history, notes and comparison tabs in a local `.rsuite` project. When you reopen it, Rust Suite reads message bodies from disk on demand.

**Missing traffic?** Check the route first. TUN handles IPv4 traffic routed through it. IPv6 and connections covered by **Bypass LLM & IDE APIs** can stay outside the history. Reading HTTPS bodies through the standard proxy requires the test client to trust the Rust Suite CA.

[Traffic flow](#architecture) · [AI & MCP](#ai--mcp-integration) · [Android setup](#android) · [Menu guide](#workbench-menu-guide) · [Build from source](#build-from-source)

## AI & MCP Integration

**What did the agent read before it answered?** In the [AI activity demo](https://bobongku.github.io/rust-suite/?lang=en&view=mcp#workspace-preview), select the `get_http_message` call for **#323**. Choose **Open in Proxy**, then select the same ID in HTTP history to compare the result with the receipt response.

MCP (Model Context Protocol) lets a connected assistant query your current project. Read-only mode applies to Rust Suite’s MCP tools. An agent can still make its own requests through a separate browser or CLI.

### Connect an assistant and check its first lookup

1. In **AI → Advanced → Engine & security**, turn on **Read-only safety mode** and set **Default tool profile** to `core` for this walkthrough.
2. Open **AI → MCP & Skills** and choose **Connect** beside your client. Rust Suite starts its local server and registers the connection and bundled skills. The eight client entries are **Antigravity, OpenCode, DSH (DeepSeek), Claude Code, Gemini CLI, Cursor, Codex CLI, and Windsurf**.
3. Start a new session in that client. Ask *“Did this run create an order? Show me the request ID and response code.”* The assistant can use `list_proxy_history` to find the request and `get_http_message` to read it. For the example above, the answer is **#322 · 201 Created**.
4. Open **AI → Activity** and select the message lookup. The row shows the tool, outcome, and duration. The detail pane shows the arguments and returned data. Match the request ID to the original exchange in HTTP history.

<details>
<summary>See the read-only lookups in the sample workspace</summary>

![AI activity shows the selected get_http_message call for receipt request #323.](docs/assets/readme-mcp-en.png)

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
| `mobile` | List Android devices and virtual devices available to Rust Suite | `mobile_list_devices` |
| `full` | See the full catalog available under the current permissions | `list_organizer_items` |

For UDP datagrams, open **UDP → Datagram history** in the desktop app. In clients that expose MCP **resources**, `rustsuite://proxy/history/recent` returns up to 25 recent HTTP history entries. **Tools** take arguments, such as a history entry ID. **Prompts** are reusable templates the client can list separately.

</details>

<details>
<summary>Connect another client or troubleshoot an empty tool list</summary>

- **Manual setup.** In **AI → MCP & Skills**, expand **Manual setup for other tools (MCP JSON · CLI)**. Choose the format your client accepts. The standard local transport is Streamable HTTP at `/mcp`. Legacy SSE clients use `/sse`. The generated configuration uses your current address and authentication settings.
- **Connected, but no tools appear.** Check the server’s **Ready** indicator. If the client entry shows a port or token mismatch, choose **Sync** and open a new client session. In **AI → Activity**, enable **Show protocol events** to see whether the client sent `tools/list`.
- **A specific tool is missing.** Check the client’s selected profile and **Advanced → Tool permissions**. In read-only mode the server lists tools classified as reads. [Client setup reference](plugin/README.md).

</details>

## Android

[Try creating an AVD](https://bobongku.github.io/rust-suite/?lang=en&view=avd#workspace-preview) with a sample Pixel 8. The web demo uses sample images. It never contacts your phone or installs an SDK. Use the desktop app for the steps below.

### Create a virtual device

1. Install Android Emulator. Open **Mobile → Add Device → Create Virtual Device (AVD)** and choose a device model.
2. Select an installed image, or open **Download system images**. Choose an API level and image, check the destination and select **Download and install**. Review any license prompt. You can cancel while the download runs.
3. The new image is selected automatically. Check the device name, choose **Launch after creating** if you want to start it now, then click **Create AVD**. **Devices** shows the Android API, CPU architecture and current state.

<img src="docs/assets/readme-mobile-en.png" width="480" alt="Create Virtual Device with Pixel 8, API 36 and the Download system images button">

Image downloads require Java and [sdkmanager](https://developer.android.com/tools/sdkmanager) from Android SDK Command-line Tools. Creating an AVD from an installed image also works offline without Java.

### Connect a phone over USB

Install Android SDK Platform-Tools, enable USB debugging on your test device and connect it to the computer. Open **Mobile → Add Device → Connect Android Device**. Review the prompt on the phone and refresh **Devices**. Select the device to see its apps and logs.

<details>
<summary>SDK paths, USB permissions and Linux without KVM</summary>

- Rust Suite looks in <code>%LOCALAPPDATA%\Android\Sdk</code> on Windows, <code>~/Library/Android/sdk</code> on macOS, and <code>~/Android/Sdk</code>, <code>/opt/android-sdk</code> and <code>/usr/lib/android-sdk</code> on Linux. For custom locations, set <code>ANDROID_HOME</code> and reopen Rust Suite.
- If no SDK directory is writable, images go to <code>~/.rustsuite/mobile/android-sdk</code>. Launching a virtual device requires a system image compatible with your CPU.
- If ADB reports access denied on Linux, check the Android udev rules and your group permissions.
- On x86_64 Linux without <code>/dev/kvm</code>, select a stopped x86 or x86_64 AVD in **Devices**, check **Use software CPU emulation**, then click **Launch**. This mode uses more CPU and can take several minutes to boot.

</details>

<a name="architecture"></a>

## How the traffic reaches Rust Suite

![Rust Suite architecture. TUN captures IPv4 traffic between AI agents, apps, and servers. Agents can query the saved records through a read-only MCP connection.](docs/assets/rust-suite-architecture.jpg)

When an agent hands work to a CLI tool or browser, you can still open that tool’s exchanges with your test server if they’re routed through TUN. HTTP, WebSocket, and other TCP streams go through the local proxy. UDP datagrams take a separate relay.

**Try it with no test server.** Open **UDP → Datagram history → Send 1 test packet**. Two local sockets exchange `Rust Suite UDP demo`. You’ll see 19 bytes sent and 19 bytes received. This demo works with TUN off.

<details>
<summary><strong>TCP · Follow both ends of an MQTT conversation</strong></summary>

In **TCP → Stream history**, the built-in demo client publishes to `rustsuite/demo/ping`. The local server replies on `rustsuite/demo/ack` with `"status":"captured"`. Both messages belong to the same TCP connection. This example uses the local SOCKS5 listener.

</details>

<details>
<summary><strong>UDP · See the outgoing datagram and its reply</strong></summary>

The **Sent** row records what left the demo client. The **Received** row contains the same 19-byte payload from the loopback echo socket. Select either row to read it.

[![Rust Suite UDP history in the light theme. The received datagram is selected and its 19-byte payload is visible.](docs/assets/readme-udp-en.png)](docs/assets/readme-udp-en.png)

</details>

## In Action

- **You want to follow a click in your own web app.** Choose **Open browser** in the toolbar, perform the action, then find its request in **Proxy → HTTP history**.
- **A live page stops updating.** In **Proxy → WebSockets history**, read the last incoming message alongside the one the client sent just before it.
- **An API changes after a release.** Send the two responses to **Comparer** to see which header, field, or byte changed.
- **You need the evidence tomorrow.** Choose **Save to file** to keep HTTP and WebSocket history, notes, and comparison tabs together in a local `.rsuite` project.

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
| **Mobile** | [Connect a phone or create an AVD](#android). **Devices** shows running and stopped devices. **Logs** shows messages from the selected device. |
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

## Download

Choose a package from the [v0.5.0 release](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.0).

| Platform | Download | Size |
|---|---|---:|
| macOS (Apple Silicon) | [DMG](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_aarch64.dmg) | 14.33 MiB |
| Windows x64 | [MSI](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_x64_en-US.msi) | 13.74 MiB |
| Linux x64 | [DEB](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_amd64.deb) | 15.24 MiB |
| macOS (Apple Silicon) | [App bundle (.tar.gz)](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_aarch64.app.tar.gz) | 13.87 MiB |

<details>
<summary>Verify the SHA-256 checksums for v0.5.0</summary>

| File | SHA-256 |
|---|---|
| `Rust.Suite_0.5.0_aarch64.dmg` | `43e447895eb1ae4b654b0e0387be9383421cbf4044ccceab0530aed373f7c564` |
| `Rust.Suite_0.5.0_x64_en-US.msi` | `95e6524188c9450df01d8a773e1e51065682c337aef851a00454715a3720d6eb` |
| `Rust.Suite_0.5.0_amd64.deb` | `f5ccaddaa8dd6f0e7fc436fcc451b6b28cb47884054c4b12fe5ca6b4baf9852b` |
| `Rust.Suite_aarch64.app.tar.gz` | `39adc04a8c16fe3186a15024babf60975f8e728c223676c600f72878e378068c` |

```sh
# macOS
shasum -a 256 Rust.Suite_0.5.0_aarch64.dmg

# Linux
sha256sum Rust.Suite_0.5.0_amd64.deb
```

```powershell
# Windows
Get-FileHash Rust.Suite_0.5.0_x64_en-US.msi -Algorithm SHA256
```

</details>

The macOS app is ad-hoc signed and the Windows installer may show a publisher warning. Platform-specific installation notes are on the [v0.5.0 release page](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.0#installation-notes).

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
