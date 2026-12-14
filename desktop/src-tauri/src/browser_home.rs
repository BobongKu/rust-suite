use std::fs;
use std::path::Path;

pub const BUILTIN_START_PAGE_TOKEN: &str = "rustsuite:start";

#[derive(Clone, Debug)]
pub struct BrowserHomeContext {
    pub proxy_host: String,
    pub proxy_port: i32,
    pub intercept_enabled: bool,
    pub noise_filter_enabled: bool,
    pub noise_host_count: usize,
    pub relax_security: bool,
    pub persistent_profile: bool,
    pub project_name: String,
    pub project_mode: String,
    pub http_count: usize,
    pub tcp_count: usize,
    pub mcp_running: bool,
    pub mcp_endpoint: String,
    pub ca_fingerprint_short: String,
    pub ca_pem: String,
    pub quick_targets: Vec<QuickTargetLink>,
}

#[derive(Clone, Debug)]
pub struct QuickTargetLink {
    pub label: String,
    pub url: String,
    pub tag: String, // "scope" | "recent" | "local"
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn json_for_script<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "null".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Convert a local filesystem path into a standards-compliant `file:///` URL
/// on both macOS/Unix (`/tmp/a b/start.html`) and Windows (`C:\Users\a b\start.html`).
pub fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let mut encoded = String::with_capacity(stripped.len() + 16);
    for (idx, b) in stripped.bytes().enumerate() {
        let is_drive_colon = b == b':' && idx == 1 && stripped.as_bytes()[0].is_ascii_alphabetic();
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') || is_drive_colon {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{:02X}", b));
        }
    }
    if encoded.starts_with('/') {
        format!("file://{}", encoded)
    } else {
        format!("file:///{}", encoded)
    }
}

pub fn render_browser_home_html(ctx: &BrowserHomeContext) -> String {
    let proxy_addr = format!("{}:{}", ctx.proxy_host, ctx.proxy_port);
    let proxy_addr_html = html_escape(&proxy_addr);
    let project_name_html = html_escape(&ctx.project_name);
    let fp_html = html_escape(&ctx.ca_fingerprint_short);
    let mcp_endpoint_html = html_escape(&ctx.mcp_endpoint);

    let targets_json = json_for_script(
        &ctx.quick_targets
            .iter()
            .take(8)
            .map(|t| {
                serde_json::json!({
                    "label": t.label,
                    "url": t.url,
                    "tag": t.tag,
                })
            })
            .collect::<Vec<_>>(),
    );

    let ca_pem_json = json_for_script(&ctx.ca_pem);
    let proxy_addr_json = json_for_script(&proxy_addr);
    let fp_json = json_for_script(&ctx.ca_fingerprint_short);
    let mcp_url_json = json_for_script(&ctx.mcp_endpoint);

    let intercept_cls = if ctx.intercept_enabled { "pill warn" } else { "pill ok" };
    let intercept_en = if ctx.intercept_enabled { "Intercept ON" } else { "Pass-through" };
    let intercept_ko = if ctx.intercept_enabled { "인터셉트 켜짐" } else { "자동 전달" };

    let noise_cls = if ctx.noise_filter_enabled { "pill ok" } else { "pill muted" };
    let noise_en = if ctx.noise_filter_enabled {
        format!("Active ({} hosts)", ctx.noise_host_count)
    } else {
        "Disabled".to_string()
    };
    let noise_ko = if ctx.noise_filter_enabled {
        format!("활성 ({}개 호스트)", ctx.noise_host_count)
    } else {
        "비활성".to_string()
    };

    let relax_en = if ctx.relax_security { "Relaxed (CORS/Mixed)" } else { "Standard" };
    let relax_ko = if ctx.relax_security { "완화됨 (CORS/Mixed)" } else { "표준" };

    let profile_en = if ctx.persistent_profile { "Persistent" } else { "Ephemeral" };
    let profile_ko = if ctx.persistent_profile { "유지 프로필" } else { "임시 격리" };

    let mode_en = if ctx.project_mode == "disk" { "Disk (.rsuite)" } else { "In-memory" };
    let mode_ko = if ctx.project_mode == "disk" { "디스크 (.rsuite)" } else { "임시 세션" };

    let mcp_cls = if ctx.mcp_running { "pill ok" } else { "pill muted" };
    let mcp_en = if ctx.mcp_running { "Listening" } else { "Stopped" };
    let mcp_ko = if ctx.mcp_running { "실행 중" } else { "중지됨" };

    format!(
        r##"<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='22' fill='%2312141b'/%3E%3Ctext x='50' y='61' text-anchor='middle' font-family='sans-serif' font-size='43' font-weight='800' letter-spacing='-2.6' fill='%23f8fafc'%3ERS%3C/text%3E%3Crect x='26' y='74' width='48' height='6' rx='3' fill='%23f97316'/%3E%3C/svg%3E" />
  <title>Rust Suite Browser</title>
  <style>
    :root, html[data-theme="dark"] {{
      --bg: #090b10;
      --bg-glow: rgba(249, 115, 22, 0.11);
      --dot: rgba(255, 255, 255, 0.055);
      --surface: #11141c;
      --surface-2: #161a24;
      --surface-hover: #1c212e;
      --border: rgba(255, 255, 255, 0.09);
      --border-strong: rgba(255, 255, 255, 0.16);
      --fg: #f1f5f9;
      --fg-muted: #94a3b8;
      --fg-dim: #94a3b8;
      --accent: #f97316;
      --accent-hover: #ea580c;
      --accent-fg: #0b0d12;
      --accent-soft: rgba(249, 115, 22, 0.14);
      --accent-border: rgba(249, 115, 22, 0.36);
      --ok: #34d399;
      --ok-bg: rgba(16, 185, 129, 0.12);
      --ok-border: rgba(16, 185, 129, 0.32);
      --warn: #fbbf24;
      --warn-bg: rgba(245, 158, 11, 0.13);
      --warn-border: rgba(245, 158, 11, 0.36);
      --info: #60a5fa;
      --info-bg: rgba(59, 130, 246, 0.12);
      --info-border: rgba(59, 130, 246, 0.30);
      --shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
      --ui-font: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", sans-serif;
      --mono-font: "SF Mono", "Cascadia Mono", "Cascadia Code", "JetBrains Mono", "D2Coding", Menlo, Consolas, "Apple SD Gothic Neo", "Malgun Gothic", ui-monospace, monospace;
    }}
    html[data-theme="light"] {{
      --bg: #f6f8fb;
      --bg-glow: rgba(249, 115, 22, 0.08);
      --dot: rgba(15, 23, 42, 0.075);
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --surface-hover: #e2e8f0;
      --border: rgba(15, 23, 42, 0.10);
      --border-strong: rgba(15, 23, 42, 0.18);
      --fg: #0f172a;
      --fg-muted: #475569;
      --fg-dim: #475569;
      --accent: #c2410c;
      --accent-hover: #9a3412;
      --accent-fg: #ffffff;
      --accent-soft: rgba(194, 65, 12, 0.10);
      --accent-border: rgba(194, 65, 12, 0.30);
      --ok: #047857;
      --ok-bg: rgba(5, 150, 105, 0.10);
      --ok-border: rgba(5, 150, 105, 0.28);
      --warn: #b45309;
      --warn-bg: rgba(217, 119, 6, 0.10);
      --warn-border: rgba(217, 119, 6, 0.30);
      --info: #1d4ed8;
      --info-bg: rgba(37, 99, 235, 0.09);
      --info-border: rgba(37, 99, 235, 0.26);
      --shadow: 0 18px 44px rgba(15, 23, 42, 0.08);
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html, body {{
      height: 100%;
      font-family: var(--ui-font);
      background-color: var(--bg);
      color: var(--fg);
      -webkit-font-smoothing: antialiased;
    }}
    body {{
      display: flex;
      flex-direction: column;
      background-image:
        radial-gradient(640px 300px at 50% 0%, var(--bg-glow), transparent 72%),
        radial-gradient(var(--dot) 1px, transparent 1px);
      background-size: 100% 100%, 24px 24px;
      overflow-x: hidden;
    }}
    button, input {{
      font-family: inherit;
      color: inherit;
    }}
    code, .mono {{
      font-family: var(--mono-font);
    }}
    .topbar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 24px;
      border-bottom: 1px solid var(--border);
      background: color-mix(in srgb, var(--surface) 78%, transparent);
      backdrop-filter: blur(10px);
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }}
    .brand-mark {{
      width: 28px;
      height: 28px;
      flex-shrink: 0;
    }}
    .brand-title {{
      font-size: 14px;
      font-weight: 650;
      letter-spacing: -0.015em;
    }}
    .brand-sub {{
      font-size: 11px;
      color: var(--fg-muted);
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface-2);
    }}
    .topbar-right {{
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .proxy-chip {{
      display: inline-flex;
      align-items: center;
      gap: 7px;
      height: 28px;
      padding: 0 10px;
      border-radius: 6px;
      border: 1px solid var(--ok-border);
      background: var(--ok-bg);
      color: var(--ok);
      font-family: var(--mono-font);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: filter 120ms ease;
    }}
    .proxy-chip:hover {{ filter: brightness(1.08); }}
    .dot {{
      width: 7px;
      height: 7px;
      border-radius: 999px;
      background: currentColor;
      box-shadow: 0 0 8px currentColor;
    }}
    .icon-btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 28px;
      padding: 0 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--fg-muted);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }}
    .icon-btn:hover {{
      background: var(--surface-hover);
      color: var(--fg);
      border-color: var(--border-strong);
    }}
    .icon-btn:focus-visible, .proxy-chip:focus-visible, .go-btn:focus-visible, .target-chip:focus-visible, .card-btn:focus-visible {{
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }}
    main {{
      flex: 1;
      width: 100%;
      max-width: 960px;
      margin: 0 auto;
      padding: 44px 24px 32px;
      display: flex;
      flex-direction: column;
      justify-content: center;
      gap: 28px;
    }}
    .hero {{
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      gap: 12px;
    }}
    .hero-kicker {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--accent-border);
      background: var(--accent-soft);
      color: var(--accent);
      font-family: var(--mono-font);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.02em;
    }}
    .hero h1 {{
      font-size: clamp(24px, 3.2vw, 34px);
      font-weight: 700;
      letter-spacing: -0.03em;
      line-height: 1.18;
    }}
    .hero p {{
      max-width: 600px;
      font-size: 13.5px;
      line-height: 1.6;
      color: var(--fg-muted);
      word-break: keep-all;
    }}
    .launcher-shell {{
      width: 100%;
      max-width: 720px;
      margin: 6px auto 0;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .url-form {{
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 6px 6px 6px 14px;
      border-radius: 12px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      box-shadow: var(--shadow);
      transition: border-color 140ms ease;
    }}
    .url-form:focus-within {{
      border-color: var(--accent);
      box-shadow: 0 0 0 3px var(--accent-soft), var(--shadow);
    }}
    .url-prefix {{
      font-family: var(--mono-font);
      font-size: 12px;
      color: var(--fg-dim);
      user-select: none;
    }}
    .url-input {{
      flex: 1;
      min-width: 0;
      height: 36px;
      border: none;
      background: transparent;
      font-family: var(--mono-font);
      font-size: 13.5px;
      color: var(--fg);
      outline: none;
    }}
    .url-input::placeholder {{
      color: var(--fg-dim);
    }}
    .kbd-hint {{
      padding: 2px 6px;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      font-family: var(--mono-font);
      font-size: 11px;
      color: var(--fg-muted);
      user-select: none;
    }}
    .go-btn {{
      height: 36px;
      padding: 0 18px;
      border: none;
      border-radius: 8px;
      background: var(--accent);
      color: var(--accent-fg);
      font-size: 13px;
      font-weight: 650;
      cursor: pointer;
      white-space: nowrap;
      transition: background 120ms ease;
    }}
    .go-btn:hover {{ background: var(--accent-hover); }}
    .targets-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 8px;
    }}
    .targets-label {{
      font-size: 11.5px;
      font-weight: 500;
      color: var(--fg-dim);
      margin-right: 2px;
    }}
    .target-chip {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 28px;
      padding: 0 10px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--fg);
      font-family: var(--mono-font);
      font-size: 12px;
      text-decoration: none;
      cursor: pointer;
      transition: border-color 120ms ease, background 120ms ease;
    }}
    .target-chip:hover {{
      border-color: var(--accent-border);
      background: var(--surface-hover);
    }}
    .tag-dot {{
      width: 6px;
      height: 6px;
      border-radius: 999px;
      flex-shrink: 0;
    }}
    .tag-scope {{ background: var(--ok); }}
    .tag-recent {{ background: var(--accent); }}
    .tag-local {{ background: var(--info); }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 14px;
    }}
    @media (max-width: 820px) {{
      .cards {{ grid-template-columns: 1fr; }}
    }}
    .card {{
      display: flex;
      flex-direction: column;
      gap: 12px;
      padding: 16px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--surface);
    }}
    .card-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }}
    .card-title {{
      font-size: 12px;
      font-weight: 650;
      letter-spacing: 0.02em;
      text-transform: uppercase;
      color: var(--fg-muted);
    }}
    .pill {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-family: var(--mono-font);
      font-size: 11px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--fg-muted);
      white-space: nowrap;
    }}
    .pill.ok {{
      color: var(--ok);
      background: var(--ok-bg);
      border-color: var(--ok-border);
    }}
    .pill.warn {{
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }}
    .kv-list {{
      display: flex;
      flex-direction: column;
      gap: 7px;
    }}
    .kv {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 12.5px;
    }}
    .kv-k {{
      color: var(--fg-muted);
      white-space: nowrap;
    }}
    .kv-v {{
      font-family: var(--mono-font);
      font-size: 12px;
      color: var(--fg);
      text-align: right;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .card-actions {{
      margin-top: auto;
      padding-top: 4px;
      display: flex;
      gap: 8px;
    }}
    .card-btn {{
      flex: 1;
      height: 30px;
      padding: 0 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--fg);
      font-size: 12px;
      font-weight: 550;
      cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease;
    }}
    .card-btn:hover {{
      background: var(--surface-hover);
      border-color: var(--border-strong);
    }}
    .footer {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 24px;
      border-top: 1px solid var(--border);
      font-size: 11.5px;
      color: var(--fg-dim);
    }}
    .footer-right {{
      display: flex;
      align-items: center;
      gap: 14px;
      font-family: var(--mono-font);
    }}
    .toast {{
      position: fixed;
      right: 20px;
      bottom: 20px;
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--ok-border);
      background: var(--surface);
      color: var(--ok);
      font-family: var(--mono-font);
      font-size: 12px;
      box-shadow: var(--shadow);
      opacity: 0;
      transform: translateY(8px);
      pointer-events: none;
      transition: opacity 150ms ease, transform 150ms ease;
    }}
    .toast.show {{
      opacity: 1;
      transform: translateY(0);
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <svg class="brand-mark" viewBox="0 0 100 100" fill="none" aria-hidden="true">
        <rect width="100" height="100" rx="22" fill="#12141b" />
        <rect x="2" y="2" width="96" height="96" rx="20" stroke="rgba(255,255,255,0.22)" stroke-width="2.5" />
        <text x="50" y="61" text-anchor="middle" font-family="'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', sans-serif" font-size="43" font-weight="800" letter-spacing="-2.6" fill="#f8fafc">RS</text>
        <rect x="26" y="74" width="48" height="6" rx="3" fill="#f97316" />
      </svg>
      <span class="brand-title">Rust Suite Browser</span>
      <span class="brand-sub" data-en="Zero-Traffic Start Page" data-ko="무트래픽 시작 페이지">Zero-Traffic Start Page</span>
    </div>
    <div class="topbar-right">
      <button type="button" class="proxy-chip" id="copy-proxy-btn" title="Copy proxy address">
        <span class="dot" aria-hidden="true"></span>
        <span>{proxy_addr_html}</span>
      </button>
      <button type="button" class="icon-btn mono" id="lang-btn" title="Switch language">EN</button>
      <button type="button" class="icon-btn" id="theme-btn" title="Toggle theme" data-en="Light" data-ko="라이트">Light</button>
    </div>
  </header>

  <main>
    <section class="hero">
      <div class="hero-kicker">
        <span data-en="INTERCEPTING BROWSER SESSION" data-ko="격리 프록시 브라우저 세션">INTERCEPTING BROWSER SESSION</span>
      </div>
      <h1 data-en="Ready to inspect traffic." data-ko="트래픽 분석 준비됨.">Ready to inspect traffic.</h1>
      <p data-en="Traffic from this isolated browser routes through Rust Suite with automatic TLS CA trust and zero startup telemetry." data-ko="이 격리 브라우저의 모든 요청은 Rust Suite 프록시를 경유하며 TLS CA 자동 신뢰와 초기 노이즈 차단이 적용되어 있습니다.">Traffic from this isolated browser routes through Rust Suite with automatic TLS CA trust and zero startup telemetry.</p>

      <div class="launcher-shell">
        <form class="url-form" id="url-form" autocomplete="off">
          <span class="url-prefix" aria-hidden="true">URL</span>
          <input
            type="text"
            id="url-input"
            class="url-input"
            autofocus
            spellcheck="false"
            aria-label="Target URL"
            placeholder="https://target.example or localhost:3000"
            data-ph-en="https://target.example or localhost:3000"
            data-ph-ko="https://target.example 또는 localhost:3000"
          />
          <span class="kbd-hint" aria-hidden="true">/</span>
          <button type="submit" class="go-btn" data-en="Open Target" data-ko="이동">Open Target</button>
        </form>
        <div class="targets-row" id="targets-row" aria-label="Quick targets"></div>
      </div>
    </section>

    <section class="cards" aria-label="Session diagnostics">
      <article class="card">
        <div class="card-head">
          <h2 class="card-title" data-en="Proxy &amp; TLS CA" data-ko="프록시 및 TLS CA">Proxy &amp; TLS CA</h2>
          <span class="{intercept_cls}" data-en="{intercept_en}" data-ko="{intercept_ko}">{intercept_en}</span>
        </div>
        <div class="kv-list">
          <div class="kv">
            <span class="kv-k" data-en="Listener" data-ko="리스너">Listener</span>
            <span class="kv-v">{proxy_addr_html}</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="SPKI Trust" data-ko="SPKI 신뢰">SPKI Trust</span>
            <span class="kv-v" data-en="Pre-trusted" data-ko="자동 신뢰">Pre-trusted</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="CA Fingerprint" data-ko="CA 지문">CA Fingerprint</span>
            <span class="kv-v" title="{fp_html}">{fp_html}</span>
          </div>
        </div>
        <div class="card-actions">
          <button type="button" class="card-btn" id="download-ca-btn" data-en="Download Root CA (.pem)" data-ko="루트 CA 다운로드 (.pem)">Download Root CA (.pem)</button>
        </div>
      </article>

      <article class="card">
        <div class="card-head">
          <h2 class="card-title" data-en="Noise Filter" data-ko="노이즈 필터">Noise Filter</h2>
          <span class="{noise_cls}" data-en="{noise_en}" data-ko="{noise_ko}">{noise_en}</span>
        </div>
        <div class="kv-list">
          <div class="kv">
            <span class="kv-k" data-en="Profile" data-ko="프로필">Profile</span>
            <span class="kv-v" data-en="{profile_en}" data-ko="{profile_ko}">{profile_en}</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="Web Security" data-ko="웹 보안 정책">Web Security</span>
            <span class="kv-v" data-en="{relax_en}" data-ko="{relax_ko}">{relax_en}</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="Startup Traffic" data-ko="초기 패킷">Startup Traffic</span>
            <span class="kv-v" data-en="0 requests (local)" data-ko="0건 (로컬 페이지)">0 requests (local)</span>
          </div>
        </div>
        <div class="card-actions">
          <button type="button" class="card-btn" id="copy-fp-btn" data-en="Copy CA Fingerprint" data-ko="CA 지문 복사">Copy CA Fingerprint</button>
        </div>
      </article>

      <article class="card">
        <div class="card-head">
          <h2 class="card-title" data-en="Workspace &amp; MCP" data-ko="워크스페이스 및 MCP">Workspace &amp; MCP</h2>
          <span class="{mcp_cls}" data-en="{mcp_en}" data-ko="{mcp_ko}">{mcp_en}</span>
        </div>
        <div class="kv-list">
          <div class="kv">
            <span class="kv-k" data-en="Project" data-ko="프로젝트">Project</span>
            <span class="kv-v" title="{project_name_html}">{project_name_html}</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="Storage" data-ko="세션 모드">Storage</span>
            <span class="kv-v" data-en="{mode_en}" data-ko="{mode_ko}">{mode_en}</span>
          </div>
          <div class="kv">
            <span class="kv-k" data-en="Captured" data-ko="캡처 현황">Captured</span>
            <span class="kv-v">HTTP {http_count} / TCP {tcp_count}</span>
          </div>
        </div>
        <div class="card-actions">
          <button type="button" class="card-btn" id="copy-mcp-btn" data-en="Copy MCP Endpoint" data-ko="MCP 주소 복사" title="{mcp_endpoint_html}">Copy MCP Endpoint</button>
        </div>
      </article>
    </section>
  </main>

  <footer class="footer">
    <span data-en="Authorized security assessment and protocol debugging only." data-ko="사전 승인을 받은 합법적 보안 점검 및 프로토콜 디버깅 전용입니다.">Authorized security assessment and protocol debugging only.</span>
    <div class="footer-right">
      <span>[ / ] URL</span>
      <span>[ Alt+C ] Proxy</span>
    </div>
  </footer>

  <div class="toast" id="toast" role="status" aria-live="polite"></div>

  <script>
    (function () {{
      var TARGETS = {targets_json};
      var CA_PEM = {ca_pem_json};
      var PROXY_ADDR = {proxy_addr_json};
      var CA_FP = {fp_json};
      var MCP_URL = {mcp_url_json};

      var lang = (navigator.language || "en").toLowerCase().indexOf("ko") === 0 ? "ko" : "en";
      var theme = "dark";
      try {{
        var savedLang = localStorage.getItem("rs.home.lang");
        if (savedLang === "ko" || savedLang === "en") lang = savedLang;
        var savedTheme = localStorage.getItem("rs.home.theme");
        if (savedTheme === "dark" || savedTheme === "light") theme = savedTheme;
      }} catch (e) {{}}

      var toastTimer = null;
      function showToast(msg) {{
        var el = document.getElementById("toast");
        el.textContent = msg;
        el.classList.add("show");
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {{ el.classList.remove("show"); }}, 1800);
      }}

      function copyText(text, labelEn, labelKo) {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(text).then(function () {{
            showToast(lang === "ko" ? labelKo : labelEn);
          }}).catch(function () {{
            showToast(text);
          }});
        }} else {{
          showToast(text);
        }}
      }}

      function applyLang() {{
        document.documentElement.lang = lang;
        document.getElementById("lang-btn").textContent = lang.toUpperCase();
        var nodes = document.querySelectorAll("[data-en]");
        for (var i = 0; i < nodes.length; i++) {{
          var node = nodes[i];
          var val = node.getAttribute(lang === "ko" ? "data-ko" : "data-en");
          if (val !== null) node.textContent = val;
        }}
        var input = document.getElementById("url-input");
        input.placeholder = input.getAttribute(lang === "ko" ? "data-ph-ko" : "data-ph-en") || "";
        var themeBtn = document.getElementById("theme-btn");
        if (theme === "dark") {{
          themeBtn.textContent = lang === "ko" ? "라이트" : "Light";
        }} else {{
          themeBtn.textContent = lang === "ko" ? "다크" : "Dark";
        }}
        renderTargets();
      }}

      function applyTheme() {{
        document.documentElement.setAttribute("data-theme", theme);
        applyLang();
      }}

      function normalizeTargetUrl(raw) {{
        var v = (raw || "").trim();
        if (!v) return "";
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(v)) return v;
        if (/^(localhost|127\.0\.0\.1|\[::1\]|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(v)) {{
          return "http://" + v;
        }}
        return "https://" + v;
      }}

      function renderTargets() {{
        var row = document.getElementById("targets-row");
        row.innerHTML = "";
        if (!TARGETS || !TARGETS.length) return;
        var label = document.createElement("span");
        label.className = "targets-label";
        label.textContent = lang === "ko" ? "빠른 이동:" : "Quick targets:";
        row.appendChild(label);
        for (var i = 0; i < TARGETS.length; i++) {{
          var item = TARGETS[i];
          var a = document.createElement("a");
          a.className = "target-chip";
          a.href = item.url;
          var dot = document.createElement("span");
          dot.className = "tag-dot tag-" + (item.tag || "local");
          dot.setAttribute("aria-hidden", "true");
          a.appendChild(dot);
          var span = document.createElement("span");
          span.textContent = item.label;
          a.appendChild(span);
          row.appendChild(a);
        }}
      }}

      document.getElementById("url-form").addEventListener("submit", function (e) {{
        e.preventDefault();
        var next = normalizeTargetUrl(document.getElementById("url-input").value);
        if (next) window.location.href = next;
      }});

      document.getElementById("lang-btn").addEventListener("click", function () {{
        lang = lang === "ko" ? "en" : "ko";
        try {{ localStorage.setItem("rs.home.lang", lang); }} catch (e) {{}}
        applyLang();
      }});

      document.getElementById("theme-btn").addEventListener("click", function () {{
        theme = theme === "dark" ? "light" : "dark";
        try {{ localStorage.setItem("rs.home.theme", theme); }} catch (e) {{}}
        applyTheme();
      }});

      document.getElementById("copy-proxy-btn").addEventListener("click", function () {{
        copyText(PROXY_ADDR, "Copied proxy: " + PROXY_ADDR, "프록시 주소 복사됨: " + PROXY_ADDR);
      }});

      document.getElementById("copy-fp-btn").addEventListener("click", function () {{
        copyText(CA_FP, "Copied CA fingerprint", "CA 지문 복사됨");
      }});

      document.getElementById("copy-mcp-btn").addEventListener("click", function () {{
        copyText(MCP_URL, "Copied MCP URL: " + MCP_URL, "MCP 주소 복사됨: " + MCP_URL);
      }});

      document.getElementById("download-ca-btn").addEventListener("click", function () {{
        if (!CA_PEM) {{
          showToast(lang === "ko" ? "CA 인증서 없음" : "CA certificate unavailable");
          return;
        }}
        var a = document.createElement("a");
        a.href = "data:application/x-pem-file;charset=utf-8," + encodeURIComponent(CA_PEM);
        a.download = "rust-suite-ca.pem";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        showToast(lang === "ko" ? "rust-suite-ca.pem 저장됨" : "Saved rust-suite-ca.pem");
      }});

      document.addEventListener("keydown", function (e) {{
        var input = document.getElementById("url-input");
        if (e.key === "/" && document.activeElement !== input) {{
          e.preventDefault();
          input.focus();
          input.select();
        }} else if (e.altKey && (e.key === "c" || e.key === "C")) {{
          e.preventDefault();
          copyText(PROXY_ADDR, "Copied proxy: " + PROXY_ADDR, "프록시 주소 복사됨: " + PROXY_ADDR);
        }}
      }});

      applyTheme();
    }})();
  </script>
</body>
</html>
"##,
        proxy_addr_html = proxy_addr_html,
        intercept_cls = intercept_cls,
        intercept_en = html_escape(intercept_en),
        intercept_ko = html_escape(intercept_ko),
        fp_html = fp_html,
        noise_cls = noise_cls,
        noise_en = html_escape(&noise_en),
        noise_ko = html_escape(&noise_ko),
        profile_en = profile_en,
        profile_ko = profile_ko,
        relax_en = relax_en,
        relax_ko = relax_ko,
        mcp_cls = mcp_cls,
        mcp_en = mcp_en,
        mcp_ko = mcp_ko,
        project_name_html = project_name_html,
        mode_en = mode_en,
        mode_ko = mode_ko,
        http_count = ctx.http_count,
        tcp_count = ctx.tcp_count,
        mcp_endpoint_html = mcp_endpoint_html,
        targets_json = targets_json,
        ca_pem_json = ca_pem_json,
        proxy_addr_json = proxy_addr_json,
        fp_json = fp_json,
        mcp_url_json = mcp_url_json,
    )
}

/// Write `rust-suite-start.html` into the browser profile directory and return its `file:///` URL.
pub fn write_browser_home_page(profile_dir: &Path, ctx: &BrowserHomeContext) -> Result<String, String> {
    let page_path = profile_dir.join("rust-suite-start.html");
    let html = render_browser_home_html(ctx);
    fs::write(&page_path, html).map_err(|e| format!("Failed to write browser start page: {}", e))?;
    Ok(path_to_file_url(&page_path))
}

#[cfg(test)]
mod browser_home_tests {
    use super::*;

    #[test]
    fn file_url_handles_unix_and_windows_paths_with_spaces() {
        assert_eq!(
            path_to_file_url(Path::new("/tmp/rust suite/start.html")),
            "file:///tmp/rust%20suite/start.html"
        );
        assert_eq!(
            path_to_file_url(Path::new(r"C:\Users\Bo User\AppData\Local\Temp\rust-suite-start.html")),
            "file:///C:/Users/Bo%20User/AppData/Local/Temp/rust-suite-start.html"
        );
    }

    #[test]
    fn start_page_html_has_strict_csp_zero_external_assets_and_escapes_fields() {
        let ctx = BrowserHomeContext {
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: 8080,
            intercept_enabled: false,
            noise_filter_enabled: true,
            noise_host_count: 14,
            relax_security: false,
            persistent_profile: false,
            project_name: "Test <script>alert(1)</script>".to_string(),
            project_mode: "temporary".to_string(),
            http_count: 42,
            tcp_count: 5,
            mcp_running: true,
            mcp_endpoint: "http://127.0.0.1:9877/mcp".to_string(),
            ca_fingerprint_short: "AA:BB:CC:DD".to_string(),
            ca_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string(),
            quick_targets: vec![QuickTargetLink {
                label: "api.openbank.test".to_string(),
                url: "https://api.openbank.test/".to_string(),
                tag: "scope".to_string(),
            }],
        };
        let html = render_browser_home_html(&ctx);
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("127.0.0.1:8080"));
        assert!(html.contains("HTTP 42 / TCP 5"));
        assert!(html.contains("Test &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("Test <script>alert(1)</script>"));
        assert!(!html.contains("fonts.googleapis.com"));
        assert!(!html.contains("cdn."));
    }
}
