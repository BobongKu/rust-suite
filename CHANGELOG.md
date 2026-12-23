# Changelog

All notable changes to Rust Suite are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - 2026-12-23

### Added
- **Zero-Java In-App Android Environment Setup & Direct Image Installer**:
  - Install **Platform-Tools (ADB)** and **Android Emulator** directly inside Rust Suite (**Mobile → Add Device → Set up Android environment**) from Google's official SDK Repository v2-3 manifests (`dl.google.com`) with AOSP license review, SHA-1 checksum verification, progress tracking, cancellation, and atomic extraction — no Java, `sdkmanager`, or Android Studio required.
  - Replaced external `sdkmanager`/Java subprocess execution in **Download system images** with the same pure-Rust repository client across macOS, Windows x64, and Linux x64.

### Fixed
- Eliminated Windows mixed path separators in discovered SDK roots, added Windows directory-rename retries during atomic ZIP extraction to tolerate transient antivirus locks, removed an `Instant` subtraction underflow risk in download progress throttling, and cleared a Windows unused-variable compiler warning.
- Fixed the **Set up Android environment → Download system images → Create AVD** flow so hardware profiles stay loaded and the AVD creation form can be submitted immediately after installation.

## [0.5.0] - 2026-12-22

### Added
- **Android Non-Frida Mobile Workbench**:
  - Create and delete Android virtual devices (AVDs) offline using installed system images. Rust Suite detects SDK installations across macOS, Windows and Linux and offers hardware profiles and a USB device connection dialog.
  - Download compatible Android system images from **Mobile → Add Device → Create Virtual Device (AVD)**. Choose the API level and image, review any required license, and track or cancel the installation. Downloads require Android SDK Command-line Tools and Java.
  - On Linux x86_64 hosts without KVM, launch x86 and x86_64 AVDs with optional software CPU emulation. Booting in this mode can take several minutes.
  - Zero-MITM eBPF TLS plaintext capture (`ecapture`) with automatic Proxy History correlation, plus LLDB and `android_trace` probes.
  - Pure-Rust JDWP ART tracing and live method return-value override (`return_override`) via DEX return-site breakpoints and `StackFrame.SetValues`, working on non-debuggable apps without Frida.
  - Compact Devices, Probes, Events, and Logs tabs with `Apps` launcher/APK installer, collapsible screen preview, symbol picker, removable app filter badge, and 22-tool `mobile` MCP profile.
- **Dynamic Morphing Header Capture Island**:
  - Unified header control switching seamlessly between Proxy mode (collapsed `0fr`) and TUN mode (`All` / `PC` / `Mobile`) with hover preview, protocol status indicators, and per-mode process/PID tree tracking.
- **Whole-App UI/UX Overhaul**:
  - Unified 3-tier tonal hierarchy, control geometry, HTTP indicators, shared history filter/menu components, 17 theme presets (including GitHub Dark, Solarized Dark, and Monokai), split locale chunks, and matching Korean and English translations.

### Changed
- Managed mobile capture session uses dedicated IPv4/IPv6 `RUSTSUITE_OUT` firewall chains with separate `QUIC → TCP` and `IPv6 TCP` block toggles and honest 3-store + zygote CA trust verification.
- Removed the redundant local mobile-only toggle from Proxy History in favor of the unified header capture filter.

### Fixed
- Eliminated mobile state refresh loops, correlator false deduplication and cross-project leaks, stale entry detail cache on eBPF response updates, and blocking probe detach hangs.
- Fixed macOS browser TLS trust reapply flow and `MobileView` height clipping inside the main workbench container.

## [0.4.0] - 2026-12-19

### Added
- UDP History, Repeater and Listeners tabs. History shows TUN datagrams in both directions.
- Six desktop theme presets and a save prompt when closing a project with unsaved changes on Windows.
- A shared TCP and UDP workbench layout, with UDP process names and PIDs on macOS, Windows and Linux when the socket has a unique owner.

### Fixed
- UDP history refreshes during active capture and flushes pending records on normal shutdown.
- TUN follows the active TCP listener and preserves the original destination IP when forwarding connections.
- On Windows, TUN detects conflicting split routes and stops when the default network interface changes.
- Linux detects missing or changed split routes during capture and restores its interface routes when the TUN closes.

## [0.3.0] - 2026-12-17

### Added
- **System-Wide Transparent Capture (TUN) for macOS & Windows**:
  - **macOS (`utun`) & Windows (`Wintun 0.14.1`)**: Captures system-wide HTTP/HTTPS and non-HTTP TCP traffic transparently with per-connection Process (PID) attribution using crash-safe LUID / interface-scoped `/1` split routes that restore internet connectivity immediately on exit or crash, plus automatic QUIC (`UDP:443`) ICMP fallback.
  - **Live `Bypass LLM APIs` Toggle**: Toggle LLM/AI control-plane bypass live while TUN is running (cleanly resetting only flipped flows via `smoltcp` TCP RST without restarting TUN), with instant RFC 793 RST recovery for pre-existing sockets.
  - **Visible `TlsPassThrough` Flows in TCP History**: Pinned and TLS pass-through hosts stay routed through unified `:8080` without MITM and appear in TCP History with highlighted `TlsPassThrough` badges and clean hex-dump inspection.
- **20+ Automatic Non-HTTP Wire-Signature DPI Dissectors**:
  - Automatic wire-signature detection and structured field dissection across HTTP/2, HTTP/1, WebSocket, TLS records, MQTT (v3.1.1/v5.0), schema-less gRPC/Protobuf, PostgreSQL, MySQL, MongoDB, Redis (RESP), Memcached, AMQP, STOMP, SMB, SSH, DNS/TCP, LDAP, SMTP/IMAP/POP3/FTP, STUN, SOCKS, MessagePack, and JSON-RPC.
- **Single-File `redb` + LZ4 `.rsuite` v2 Projects & Lossless Offloading**:
  - Incremental background persistence with 64-byte trigram Bloom filters, zero-RAM project opening, on-demand lazy body hydration (`entryDetailCache`), and automatic memory-limit body offloading.
- **One-Click AI Agent Plugin Bridge & Clean Home Capture**:
  - Syncs Streamable HTTP MCP endpoints (48 tools, 6 profiles), Bearer authentication, and 3 Agent Skills (`rust-suite-triage`, `rust-suite-tcp-codec`, `rust-suite-browser-verify`) across Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Windsurf, and DSH without mutating user shell dotfiles (`~/.zshenv`, `~/.curlrc`, `~/.bashrc`).

### Changed
- **Release Targets (`macOS` & `Windows`)**: Release builds now target Apple Silicon macOS (`.dmg`/`.app`) and Windows x64 (`.msi`) with pre-publish draft release staging, idempotent stale-asset cleanup on re-runs, macOS `codesign`/`spctl` verification gating before publish, and full `core` + desktop test execution in CI/Release.
- **Hardened IPC Surface**: Removed 7 orphaned Tauri IPC handlers (including legacy OS system-proxy mutators) and updated Windows TUN install dialogs, `get_proxy_status` TUN telemetry, and plugin manifests/docs for v0.3.0.

### Fixed
- **Security & Proxy Hardening**:
  - Fixed Windows elevated Wintun DLL loader against NTFS directory junction TOCTOU swaps using `GetFinalPathNameByHandleW` on a `FILE_SHARE_READ` handle with `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.
  - Unified MCP `redact_secrets` (URL query/path tokens, request lines, headers, JWTs, and inline JSON secrets) and untrusted-text IPI sanitization across HTTP, Organizer, Browser CDP, and Attack Surface tools.
  - Added `is_own_bound_target` self-loop guards across SOCKS5, SOCKS4, RS-TUN/1, and direct-TLS ingress, and routed `TlsPassThrough` and non-web tunnels through configured Upstream Proxies, SOCKS proxies, and DNS overrides.
  - Fixed Windows WSS / tunneled WebSocket 120s idle disconnects by sharing `Arc<TcpStream>` across `SplitServerTlsReader/Writer`, hardened `peek_tls_client_hello_full` for `<5`-byte split segments, and eliminated CA persistence races using unique per-write atomic temp filenames and Windows rename retries.
- **macOS & Windows TUN Reliability & Hardware Compatibility**:
  - Fixed macOS `/sbin/route` exit-code-0 handling (`File exists` / `not in table`) so TUN stop never removes the OS-owned `-ifscope` default route and stale `/1` routes refresh cleanly, and expanded macOS TUN physical NIC fallback discovery (`en0..en15`) for USB-C / Thunderbolt Ethernet adapters under active VPNs.
  - Eliminated `Instant::now() - Duration` panics when OS uptime is under 10 minutes, replaced blocking 500ms loopback `:8080` connects with non-blocking connect state machines, eliminated 1kHz spin-writes on dead backend sockets, and stopped startup TLS pass-through rule poisoning across restarts and `.rsuite` loads.
- **Project DB, Search, Logger, Test Isolation & Native UX**:
  - Wired all MCP write tools (`update_entry_note`, `add_organizer_item`, `delete_organizer_item`, `send_http_request`) into `project_db`, converted `project_pick_file` to async `spawn_blocking` so native file dialogs never block Tauri's main UI thread, unified temp DB storage under `~/.rustsuite/tmp-projects`, fixed Save As mid-export delta preservation, active-DB overwrite on Windows, failed-reopen recovery, temporary `.rsuite` cleanup on exit, Windows `\\?\` verbatim path normalization, non-ASCII/EUC-KR `TrigramBloom` search accuracy, cross-project `entryDetailCache` isolation, `LoggerView` state synchronization, Capture Diagnostics intercept detection, UTF-8 BOM for Windows PowerShell 5.1 Proxy Terminal scripts, and parallel test isolation (`Settings::new_isolated()` / `SuiteContext::new_isolated()`).

## [0.2.1] - 2026-12-15

### Added
- **Integrated Native OS Titlebar (`WindowControls`, macOS Overlay + Windows/Linux Frameless)**:
  - **macOS (`titleBarStyle: "Overlay"`, `hiddenTitle: true`)**: Seamlessly blends native macOS traffic-light buttons into Rust Suite's 40px top outer-shell header (`bg-sidebar`) with automatic fullscreen-aware left inset (`useMacTrafficLightInset`) and native window theme synchronization (`setTheme`).
  - **Windows & Linux (Frameless Caption Controls)**: Disables the redundant OS titlebar before first paint (`visible: false` -> `set_decorations(false)` + `set_shadow(true)` -> `show()`) and renders theme-matched Minimize, Maximize/Restore, and Close controls flush to the top-right edge alongside full `data-tauri-drag-region` window dragging on both the main workbench and the Project Startup Launcher.

### Changed
- **Refreshed Documentation & Real-UI Showcase (`README.md`, `README.ko.md`, `docs/assets/`)**:
  - Replaced all legacy screenshots with fresh `1440×900` monochrome Light/Dark captures featuring the new Attack Surface Overview, Sitemap Board & Endpoint Dossier, HTTP/2 Proxy History, TCP Auto-Decrypt (`XOR +2B`), gRPC/Protobuf wire dissection, Multi-Step Decoder, and MCP Activity History.
  - Replaced the outdated top demo link with a clean, pure real-UI walkthrough animation (`docs/assets/demo.webp`) and added Linux (`AppImage` / `.deb`) entries to the download table.

## [0.2.0] - 2026-12-15

### Added
- **Dual-Projection Attack Surface Intelligence Engine (`attack_surface.rs`)**:
  - **Pure-Factual Structural Modeling**: Automatically normalizes HTTP/1.1, HTTP/2, WebSocket, GraphQL (`#query`/`#mutation`), MQTT, and gRPC/Protobuf traffic into canonical endpoints (`{int}`, `{uuid}`, `{hex_id}`, `{date}`, `{email}`, `{token}`), parameter schemas with inferred types and sample values, technology stack fingerprints, passive JavaScript route/endpoint discovery, principal/auth response matrices, and cross-endpoint data flows (JWTs, cookies, CSRF tokens, entity IDs) — with zero speculative vulnerability scores or fabricated risk heuristics.
  - **4-Lens Target Workbench (`AttackSurfaceView`)**: Replaced legacy Site map / Mind map / Scope / All issues tabs with a unified Attack Surface workspace featuring **Overview** (4-segment proportional vertical tick-strip, primary domain surfaces, radial coverage gauge, tech stack breakdown, host directory), **Sitemap Board** (multi-domain horizontal path-cluster board with quick-jump domain pills and right-side zoom rail), **Endpoints** (searchable canonical endpoint table), **Auth & Flows** (principal response matrix with inline principal renaming + token/cookie/ID lineage), slide-over **Endpoint Dossier** with human/AI notes & hypotheses, and one-click **Copy AI JSON** brief export.
  - **Persistent Human + AI Annotations**: Coverage status, starred focus flags, notes, custom tags, principal labels, and hypotheses persist cleanly inside `.rsuite` project files.
- **6 New MCP Attack Surface Tools & 4 Resources (46 Tools / 9 Resources Total)**:
  - **Read Tools (30 total)**: `get_attack_surface_overview`, `query_attack_surface`, `get_endpoint_dossier`, `get_auth_matrix`, and `get_data_flows` for compact, token-efficient AI reasoning over normalized endpoints, parameters, auth diffs, and data flows.
  - **Write Tool (10 total)**: `annotate_attack_surface` allowing AI agents to attach coverage statuses, tags, hypotheses, notes, and principal labels back into the live workbench.
  - **MCP Resources**: `rustsuite://surface/overview`, `rustsuite://surface/endpoints`, `rustsuite://surface/auth-matrix`, and `rustsuite://surface/flows` (enforcing per-tool disable policy on `resources/list` and `resources/read`).

### Changed
- **Full-App Monochrome-First UI/UX Overhaul & WCAG 2.2 AA Accessibility (`DESIGN.md`)**:
  - **Monochrome-First Workbench Aesthetic**: Toned down all 8 light/dark palettes (`Rust Suite Light/Dark`, `GitHub Light`, `Solarized Light`, `VS Code Dark+`, `Catppuccin Mocha`, `Tokyo Night`, `Nord`) and every tool view to a restrained, low-saturation monochrome hierarchy — neutral high-contrast primary buttons/switches, slate/graphite table selections, typography-first HTTP methods, calm `.rs-status-pill` dot indicators, and quiet syntax highlighting while preserving each theme's surface atmosphere.
  - **Unified Workbench Chrome & Responsive Layout**: Standardized 40px `ToolHeader`/`SubTabStrip`/`DynamicTabStrip` bars, non-clipping `flex-wrap` filter toolbars down to 1120px, shared `<ConfirmDialog>` safety guards for destructive bulk actions, OS-aware shortcut rendering (`Cmd`/`Opt` on macOS, `Ctrl`/`Alt` on Windows/Linux), and full 1:1 EN/KO localization parity (1,006 keys).
  - **Keyboard-First Accessibility**: Full APG roving `tabIndex` + arrow-key navigation across all tablists, keyboard-navigable selectable table rows (`Enter`/`Space`/`ArrowUp`/`ArrowDown`), accessible labels for all 112 Settings switches, and polite `aria-live` status announcements.

### Fixed
- **Performance, Security & Stability Audit Fixes**:
  - Added cached incremental Attack Surface snapshots, off-main-thread async Tauri command execution (`spawn_blocking`), O(N) pre-indexed host/flow aggregates, and memoized UI rendering to eliminate lag on large multi-domain captures.
  - Hardened MCP server enforcement (per-tool disable gates on `resources/list` & `resources/read`, `host` validation on loopback bindings, safe IPv6 host/port parsing), resolved dead code and React state/cleanup edge cases across backend and frontend, and tuned Rust dev-profile optimization for hot regex/JSON/crypto crates.

## [0.1.4] - 2026-12-15

### Added
- **MCP Organizer Cleanup (`delete_organizer_item`, 40 Tools Total)**: Delete a single Organizer item by `id` or wipe all items in a specific `collection` (with `remove_empty_collection` option to also remove temporary collections), plus `update_entry_note` `clear: true` / empty-string reset that fully removes notes and highlights.
- **Browser Shutdown Action (`browser_manage_tabs` -> `close_browser`)**: Cleanly shuts down the proxied Chromium instance via browser-level CDP `Browser.close` and clears the tracked CDP port.

### Fixed
- **Non-ASCII / Korean UTF-8 Smart Decode**: Replaced ASCII-only printable checks in `decoder_analyze` (Base32, Base64/Base64URL, ASCII Hex, Base58) with UTF-8 Unicode printability checks (`is_printable_utf8_text`), added unpadded Base64/Base64URL support, prevented speculative corruption of plain words (e.g. `test`), and increased MCP `decoder_smart_decode` recursion depth to 8 layers with cycle protection.
- **Chromium Last-Tab Close Recovery (macOS HTTP 500 Fix)**: When closing the final tab leaves Chromium running in 0-window mode on macOS and `/json/new` returns HTTP 500, `open_new_tab` now automatically falls back to browser-level CDP `Target.createTarget({ url, newWindow: true })` to open a fresh window without restarting Chrome. `browser_manage_tabs(action="close")` also distinguishes `windowClosed` from `browserClosed`.
- **`browser_launch(url=...)` Premature `about:blank` Race**: Waits for the initial Chromium tab to leave `about:blank` and finish loading (`readyState === "complete"`, or explicitly navigates if still blank) so `browser_launch(url=...)` returns the final loaded page URL (including redirect chains) and `capturedRequests`.
- **Plaintext `ws://` WebSocket Tunneling over HTTP `CONNECT`**: Added a 1-byte TLS ClientHello (`0x16`) peek after `200 Connection established` in `ProxyServer::handle_connect` so browsers tunneling plaintext `ws://` WebSockets over HTTP `CONNECT` (RFC 6455) relay cleanly (`101 Switching Protocols`) and capture full bidirectional frames in WebSocket History instead of failing TLS negotiation.

## [0.1.3] - 2026-12-15

### Added
- **Native Proxied Chromium Control via MCP (10 New Browser Tools + 1 Resource, 39 Tools Total)**:
  - **Pure-Rust Loopback CDP Controller**: Built a zero-dependency HTTP/1.1 + RFC 6455 WebSocket Chrome DevTools Protocol client (`browser_cdp.rs`) that binds only an ephemeral `127.0.0.1` debugging port (`--remote-debugging-address=127.0.0.1`, never `0.0.0.0`, never `--remote-allow-origins=*`, never `--enable-automation`), connects on demand per call with polite close frames, and avoids `Runtime.enable` to preserve anti-bot stealth.
  - **Read Tools (Allowed in Read-Only Mode)**: `browser_status`, `browser_list_tabs`, `browser_get_page_info` (unique CSS selector generation, headings, links, forms, inputs including `contenteditable`, buttons, and iframe summary), `browser_screenshot` (MCP 2025-03-26 native `image` content blocks with 8000px full-page safety cap), and `browser_get_storage` (CDP `Network.getCookies` exposing `HttpOnly`/`Secure`/`SameSite` cookies + `cookieSummary` + `localStorage`/`sessionStorage`).
  - **Write & Active Tools**: `browser_launch` (reuses running proxied Chromium or spawns a new CDP-enabled instance), `browser_manage_tabs` (`new`/`activate`/`close`), `browser_navigate` (`goto`/`reload`/`back`/`forward` with `wait_until` modes and same-document `#hash` detection), `browser_interact` (`click` with `target="_blank"` new-tab auto-switching, `fill` vs `type`, `press` with modifier chords such as `Control+a`/`Meta+a`/`Shift+Enter`, `select`, `scroll`, `accept_dialog`, `dismiss_dialog`), and `browser_eval_js` (opt-in, **disabled by default** in MCP Permissions with one-time safe migration).
  - **Automatic Proxy HTTP History Correlation**: `browser_navigate` and `browser_interact` automatically correlate and return newly captured Proxy HTTP History entries (`capturedRequests`) so AI clients can jump directly to `get_http_message(id)`.
  - **New MCP Resource**: `rustsuite://browser/tabs` (5 MCP resources total).
- **Inline Screenshot Previews, Dialog/Intercept Alerts & Browser CDP Setting**:
  - **MCP Activity History**: Renders inline screenshot previews in the Summary pane, highlights Proxy Intercept warnings and JavaScript dialog events, and redacts huge inline Base64 image blobs in the Raw JSON tab to keep UI rendering smooth at 60fps.
  - **Settings > Tools > Browser**: Added `Enable MCP Browser Control (loopback CDP)` (`browser.cdpEnabled`, enabled by default) with full English and Korean i18n coverage.

### Hardened & Fixed
- **JavaScript Modal Dialog Deadlock Prevention**: Detects `Page.javascriptDialogOpening` (`alert`/`confirm`/`prompt`/`beforeunload`) during navigation and input events and resolves dialogs inline on the active CDP session (`alert` accepted, `confirm`/`prompt`/`beforeunload` dismissed by default, or submitted with `prompt_text`), reporting exact dialog metadata (`type`, `message`, `url`, `handled`) without ever freezing the browser renderer.
- **Proxy Intercept Deadlock Guard & Stale Port Self-Healing**: Caps navigation wait and surfaces clear warnings (`interceptEnabled`, `pendingInterceptCount`) when Proxy Intercept is ON; serializes concurrent CDP operations via an internal lock; automatically clears stale CDP ports when Chromium exits externally; validates URL schemes (`http://`, `https://`, `about:blank` only) and `tab_id` syntax; and uses proper HTTP/1.1 `Content-Length`/chunked framing to prevent keep-alive timeouts against Chromium's CDP server.
- **Windows Release Packaging**: Switched Windows CI releases to MSI-only (`Rust.Suite_<ver>_x64_en-US.msi`) for cleaner installer distribution.

## [0.1.2] - 2026-12-15

### Added
- **Full JSON & HTTP Body Syntax Highlighting**: Replaced the basic body regex with a single-pass character scanner across Request, Response, Repeater overlay editors, Decoder Pretty view, Inspector JWT previews, and Settings previews. Distinctly highlights JSON keys, strings, escape sequences (`\"`, `\n`, `\uXXXX`), negative/decimal/scientific numbers (`-19.95`, `1.5e-10`), booleans (`true`/`false`), `null`, structural punctuation (`{ } [ ] : ,`), HTTP status codes (`2xx`/`3xx`/`4xx`/`5xx`), `x-www-form-urlencoded` bodies, and XML/HTML tags across all 8 light/dark themes without affecting overlay caret alignment.
- **Response Body Parameters, Response Cookies & Nested JSON Inspector**: Added `Response body parameters` and `Response cookies` (`Set-Cookie`) sections to the Inspector panel (read-only drill-down with Copy, URL/Base64/JWT auto-decode, and Send to Decoder) plus `Body params`, `Cookies`, and `Attributes` structured table tabs in Response Message Editor settings (auto-migrated into existing user preferences). Both Request and Response JSON parsers recursively flatten nested objects and arrays (`data.user.email`, `items[0].price`) as well as `multipart/form-data`, and Repeater Request Inspector supports live editing of nested JSON fields with automatic `Content-Length` recalculation.
- **Resizable & Horizontally Reorderable History/Packet DataGrids**: Added pointer-event column width resizing (with double-click width reset), horizontal drag-and-drop column reordering (compatible with macOS WKWebView and Windows WebView2 without conflicting with sort clicks), smooth horizontal overflow scrolling without squishing neighboring columns, per-table `localStorage` persistence, and right-click header reset menus across all 10 traffic/history tables (Proxy HTTP History, Intercept Queue, WebSockets History, TCP Stream History, Logger, Target Site Map Contents, Intruder Attack Results, Organizer, MCP Activity History, and Collaborator Interactions).
- **Large-Payload Zero-Lag Virtualization (25MB+ JS & Large JSON)**: Added a 256 KB UTF-8-safe backend preview cap on `HttpEntryDto` (preserving 100% of raw bytes in Rust `LogEntry`), zero-clone `decode_entry_bytes` chunked loading, a typed-array (`Int32Array`) + `@tanstack/react-virtual` large-text engine in `MessageViewer` (rendering 25.3 MB single-line minified JS and 330k-line bundles in ~26 ms even on "Show all"), visible-row syntax highlighting and up-to-512 KB auto-beautify for large minified JSON responses (including UTF-8 BOM and XSSI-prefixed payloads), progressive `+512 KB` / `Show all` / `Save full` banner controls, Render tab size guards, and O(1) header-only parsing in `InspectorPanel` and `HttpFilterDialog`.

### Fixed
- **macOS `.app` Bundle Code Signature Integrity**: Configured Tauri macOS CI bundling to run proper full-bundle ad-hoc signing (`APPLE_SIGNING_IDENTITY="-"` by default, with automatic Apple Developer ID signing and notarization when repository secrets are configured) and added strict `codesign --verify --deep --strict` verification in CI, fixing the broken linker-only signature (`Info.plist=not bound`, `Sealed Resources=none`) that prevented macOS from validating `Rust Suite.app`.
- **Live Message Editor Settings Sync in Repeater & Editable Editors**: Enabled editable Pretty mode in `MessageViewer` via a pixel-aligned syntax-highlighted overlay editor so all `Settings > User interface > Message editor` preferences (Pretty-by-default, request/response syntax highlighting, font family/size/line-height, line numbers, global and per-view word wrap, zero-width `\r\n` non-printable markers, JSON/XML auto-beautify, tab width, search defaults, hover-decode toggle, hidden request/response headers with transparent restoration on edit, and global character set defaults) apply live across both Repeater Request and Response panes as well as `HexEditor`.
- **Restored Missing Theme Syntax Highlight CSS Classes**: Defined `.syn-m`, `.syn-h`, `.syn-k`, `.syn-s`, `.syn-n`, `.syn-b`, `.syn-z`, `.syn-e`, `.syn-p`, `.syn-t`, and `.syn-d` bound to all 8 light/dark theme variables so HTTP/JSON syntax highlighting renders across every tool and settings preview.
- **Sleek Cross-Platform Scrollbars (Windows WebView2 + macOS)**: Replaced clunky default Win32 classic scrollbars and bright corner squares on Windows with subtle theme-tinted 9px inset pill scrollbars (`::-webkit-scrollbar`, hidden arrows, transparent tracks/corners, `color-scheme: light/dark`) plus 4px slim horizontal scrollbars for single-row tab strips.

## [0.1.1] - 2026-12-14

### Added
- **Zero-Traffic Built-In Browser Start Page (`rustsuite:start`)**: Self-contained local HTML start page rendered inside the proxied Chromium browser with a 60fps WebGL 4x4 ordered Bayer dither topographic shader (2D Bayer fallback + `prefers-reduced-motion` support), Swiss grid frame, strict `default-src 'none'` CSP (0 startup HTTP requests), one-click proxy address copy (`[COPY PROXY]` / `Alt+C`), offline `rust-suite-ca.pem` download, and `TARGET://` quick URL launcher (`/` hotkey).
- **Hardened Pentest Browser Controls**:
  - **`ungoogled-chromium` Auto-Detection & Selector**: Automatically prioritizes `Ungoogled Chromium` / `Chromium` over stock Google Chrome on macOS, Windows, and Linux, with a dedicated Settings > Tools > Browser engine switcher and custom binary path override (`browser.binaryPath`).
  - **Stealth Launch Flags (`browser.stealthMode`, on by default)**: Removes classic automation fingerprint tells (`--deny-permission-prompts`, `--disable-extensions`, blanket `--ignore-certificate-errors`) while pinning only the Rust Suite CA SPKI.
  - **Guest Mode (`browser.guestMode`, `--guest`)**: Launches Chromium in official Guest Mode with zero Google sign-in/sync UI and automatic cookie/storage wipe on close.
  - **Sign-In, FedCM, and Crash-Restore Suppression**: Disables `AccountConsistency`, `FedCm`, `UnoDesktop`, `SignInProfileCreation`, and `PasswordLeakDetection`, adds `--hide-crash-restore-bubble`, resets `Default/Preferences` crash state, and filters Chrome account-sync background endpoints without affecting target OAuth logins.

### Fixed
- **Windows Font Discovery & Inheritance**: Added pure-Rust OpenType/TrueType `name` and `post.isFixedPitch` font scanning across Windows system and per-user font directories, added Windows UI/monospace fallback stacks (`Segoe UI Variable Text`, `Segoe UI`, `Malgun Gothic`, `Cascadia Mono`, `Consolas`), and unified root `rem` UI font scaling across modals, Target Mind Map, TCP views, and MCP panels.

## [0.1.0] - 2026-12-14

### Added
- **HTTP / WebSocket MITM Proxy**: Native Rust + Tauri v2 desktop workbench (~31 MB, no JVM) with HTTP/1.1, HTTP/2, WebSocket interception, per-host dynamic TLS CA (`~/.rustsuite/`), TLS pass-through, Match & Replace, Pretty/Raw/Hex/Render viewers, Inspector editing, and Chrome/Chromium/Edge/Brave launcher with built-in Browser Noise Filter.
- **Non-HTTP TCP / TLS / SOCKS5 Proxy**: Raw TCP Forward, TLS MITM, and SOCKS5 listeners with Stream History, Intercept (hold/edit/forward/drop), TCP Repeater, and built-in MQTT (v3.1.1/v5.0) and schema-less gRPC/Protobuf wire-format dissectors + live re-encoders.
- **Per-Listener TCP Auto-Decrypt & Re-Encrypt Codec**: Ordered multi-stage pipelines (`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), unified or split `C->S` / `S->C` configs, live Packet Byte Map offset visualizer with round-trip verification, automatic `u16`/`u32` length + `CRC32` + `HMAC-SHA256` recalculation, stateful streams, dynamic handshake key extraction, per-connection key overrides, JSON-field and MQTT-payload scoping, retroactive history decryption, saved profiles, and custom Rhai script hooks.
- **Native MCP Server (29 Tools)**: Pure-Rust local loopback Streamable HTTP (`/mcp`) and legacy SSE (`/sse`) server (`127.0.0.1:9877`, disabled by default) with optional Bearer token auth, Read-Only safety toggle, per-tool switches, and real-time Activity History audit view.
- **Workbench & `.rsuite` Projects**: Target Site Map + interactive Mind Map (Horizontal/Radial + SVG export), Repeater, Intruder, Multi-Step Decoder (62 operations + Smart Decode + Shannon entropy), Comparer, Sequencer, Collaborator, Logger, Organizer, persistent `.rsuite` disk projects (including TCP sessions), 8 light/dark editor themes, and live English/Korean UI switching.
- **Cross-Platform Packaging**: GitHub Actions release pipeline building macOS Apple Silicon (`arm64` `.dmg`/`.app`) and Windows (`x64` NSIS `.exe`/`.msi`) installers.
