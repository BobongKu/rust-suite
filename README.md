<h1 align="center">Who’s watching your pentest agent?</h1>

<p align="center">
  <a name="rust-suite"></a>
  <strong>See where your AI agent sends requests in real time with Rust Suite.</strong><br>
  Turn on PC TUN capture once. Skip per-tool proxy setup.
</p>

<p align="center">
  <a href="docs/guide.md#what-can-you-see"><img src="docs/assets/capture-paths-en.svg" width="100%" alt="Rust Suite combines IPv4 traffic crossing the PC TUN from agent tools, WSL 2 and Docker with separate Android AVD captures. The example HTTP history shows PC and mobile requests together."></a>
</p>

<p align="center">
  <a href="https://bobongku.github.io/rust-suite/?lang=en#workspace-preview"><strong>Try in browser</strong></a> ·
  <a href="#download"><strong>Download v0.5.0</strong></a> ·
  <a href="docs/guide.md">User guide</a> ·
  <a href="https://bobongku.github.io/rust-suite/?lang=en">Website</a> ·
  <a href="README.ko.md">한국어</a>
</p>

## One host in scope. Three hosts contacted.

Search HTTP history for PID `24503` in the [demo](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview). The same Python process that contacted the search server also reached the catalog and dashboard. Open `#311` to read the dashboard’s `503` response.

[![HTTP history filtered to five requests from PID 24503, with a 503 from the dashboard selected. Click to open the sample workspace.](docs/assets/agent-pid-en.png)](https://bobongku.github.io/rust-suite/?lang=en#workspace-preview)

## Follow a run

| Track | Where to look |
| --- | --- |
| <a name="quick-start"></a><a name="architecture"></a>**PC processes** | Turn on [TUN → PC](docs/guide.md#quick-start) and select a PID under **All PC apps**. Enable **Include child PIDs** to follow tools your agent launches. |
| **WSL 2 · Docker** | Inspect [IPv4 traffic crossing the host TUN](docs/guide.md#what-can-you-see). When the guest PID is unavailable, compare destinations and timestamps with your run log. |
| <a name="android"></a>**Android AVDs** | [Download a system image and create an AVD](docs/guide.md#android) in Rust Suite. Start capture and switch between PC and mobile traffic. [Try the AVD setup](https://bobongku.github.io/rust-suite/?lang=en&view=avd#workspace-preview) |
| <a name="ai--mcp-integration"></a>**AI evidence** | [Connect over MCP](docs/guide.md#ai--mcp-integration) to see tool calls and results in **AI → Activity**. Match the ID the agent read to the original request. [Explore activity](https://bobongku.github.io/rust-suite/?lang=en&view=mcp#workspace-preview) |

With tools such as ARTEX or Xint, **where the requests originate matters**. Traffic sent directly from a remote server to a target never crosses your PC. Reading HTTPS bodies through the proxy requires the client to trust the Rust Suite CA. [See the traffic flow](docs/guide.md#architecture)

## Download

Rust Suite is an open-source desktop proxy built with Rust and Tauri. Save a run to a local `.rsuite` file and reopen it with message bodies loaded from disk on demand.

| [Windows x64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_x64_en-US.msi) | [macOS arm64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_aarch64.dmg) | [Linux x64](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_0.5.0_amd64.deb) |
|:---:|:---:|:---:|
| MSI · 13.74 MiB | DMG · 14.33 MiB | DEB · 15.24 MiB |

[Installation and SHA-256 checksums](docs/guide.md#download) · [macOS app bundle](https://github.com/BobongKu/rust-suite/releases/download/v0.5.0/Rust.Suite_aarch64.app.tar.gz) · [Release notes](https://github.com/BobongKu/rust-suite/releases/tag/v0.5.0) · [Build from source](docs/guide.md#build-from-source)

---

<a name="workbench-menu-guide"></a><a name="build-from-source"></a>[Menu guide](docs/guide.md#workbench-menu-guide) · [Protocol reference](docs/guide.md#capabilities) · [Contribute](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [AGPL-3.0-or-later](LICENSE) · [Attribution](NOTICE)

Use only on systems you own or have explicit written permission to test. [Security policy](SECURITY.md)
