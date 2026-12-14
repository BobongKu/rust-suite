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
    pub project_name: String,
    pub mcp_running: bool,
    pub ca_pem: String,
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
        let is_drive_colon =
            b == b':' && idx == 1 && stripped.as_bytes()[0].is_ascii_alphabetic();
        if b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~')
            || is_drive_colon
        {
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
    let proxy_addr_json = json_for_script(&proxy_addr);
    let project_name_html = html_escape(&ctx.project_name);
    let ca_pem_json = json_for_script(&ctx.ca_pem);

    let mode_label = if ctx.intercept_enabled {
        "INTERCEPT: ON"
    } else {
        "TLS SPKI: OK"
    };
    let noise_label = if ctx.noise_filter_enabled {
        format!("{} HOSTS", ctx.noise_host_count)
    } else {
        "OFF".to_string()
    };
    let mcp_label = if ctx.mcp_running { "LIVE" } else { "STANDBY" };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='22' fill='%2312141b'/%3E%3Ctext x='50' y='61' text-anchor='middle' font-family='sans-serif' font-size='43' font-weight='800' letter-spacing='-2.6' fill='%23f8fafc'%3ERS%3C/text%3E%3Crect x='26' y='74' width='48' height='6' rx='3' fill='%23ff4d00'/%3E%3C/svg%3E" />
  <title>Rust Suite</title>
  <style>
    :root {{
      --bg: #0a0a0b;
      --panel: rgba(10, 10, 11, 0.86);
      --ink: #ecebe6;
      --dim: #a1a09a;
      --line: rgba(236, 235, 230, 0.16);
      --line-strong: rgba(236, 235, 230, 0.42);
      --accent: #ff4d00;
      --accent-ink: #ff6a2b;
      --ui: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI Variable Display", "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", sans-serif;
      --mono: "SF Mono", "Cascadia Mono", "Cascadia Code", "JetBrains Mono", "D2Coding", Menlo, Consolas, "Malgun Gothic", ui-monospace, monospace;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html, body {{
      width: 100%;
      height: 100%;
      overflow: hidden;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--ui);
      -webkit-font-smoothing: antialiased;
    }}
    button, input {{
      font-family: inherit;
      color: inherit;
    }}
    #gl {{
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      display: block;
      z-index: 0;
    }}
    .grid-frame {{
      position: fixed;
      inset: 20px;
      z-index: 2;
      border: 1px solid var(--line);
      pointer-events: none;
      display: grid;
      grid-template-rows: auto 1fr auto;
    }}
    .top-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 13px 20px;
      border-bottom: 1px solid var(--line);
      font-family: var(--mono);
      font-size: 11.5px;
      letter-spacing: 0.08em;
      pointer-events: auto;
      background: var(--panel);
    }}
    .meta-group {{
      display: flex;
      align-items: center;
      gap: 18px;
      min-width: 0;
    }}
    .tag-idx {{
      color: var(--accent-ink);
      font-weight: 700;
      white-space: nowrap;
    }}
    .dim {{
      color: var(--dim);
      white-space: nowrap;
    }}
    .live-dot {{
      display: inline-block;
      width: 6px;
      height: 6px;
      background: var(--accent);
      margin-right: 7px;
      vertical-align: 1px;
    }}
    .raw-btn {{
      background: transparent;
      border: none;
      color: var(--ink);
      font-family: var(--mono);
      font-size: 11.5px;
      letter-spacing: 0.08em;
      cursor: pointer;
      padding: 2px 0;
      border-bottom: 1px solid transparent;
      white-space: nowrap;
      transition: color 120ms ease, border-color 120ms ease;
    }}
    .raw-btn:hover {{
      color: var(--accent-ink);
      border-bottom-color: var(--accent);
    }}
    .raw-btn:focus-visible, .exec-btn:focus-visible {{
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }}
    .mid {{
      position: relative;
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      padding: 36px 28px;
    }}
    .corner-mark {{
      position: absolute;
      top: 18px;
      right: 20px;
      padding: 10px 14px;
      border: 1px solid var(--line);
      background: var(--panel);
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--dim);
      text-align: right;
      line-height: 1.75;
      letter-spacing: 0.09em;
      pointer-events: auto;
    }}
    .corner-mark strong {{
      color: var(--ink);
      font-weight: 600;
    }}
    .hero-block {{
      pointer-events: auto;
      max-width: 640px;
      width: 100%;
    }}
    .title {{
      font-size: clamp(44px, 7.2vw, 96px);
      font-weight: 800;
      letter-spacing: -0.055em;
      line-height: 0.90;
      color: var(--ink);
      margin-bottom: 22px;
      user-select: none;
      text-shadow: 0 2px 24px rgba(10, 10, 11, 0.92);
    }}
    .title span {{
      color: var(--accent);
      animation: blinkCursor 1.25s steps(1, end) infinite;
    }}
    @keyframes blinkCursor {{
      0%, 55% {{ opacity: 1; }}
      56%, 100% {{ opacity: 0.15; }}
    }}
    .cli-form {{
      display: flex;
      align-items: center;
      gap: 12px;
      max-width: 560px;
      padding: 10px 12px;
      border: 1px solid var(--line);
      border-bottom: 1px solid var(--line-strong);
      background: var(--panel);
      transition: border-color 140ms ease;
    }}
    .cli-form:focus-within {{
      border-color: var(--line-strong);
      border-bottom-color: var(--accent);
    }}
    .prompt {{
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: var(--accent-ink);
      user-select: none;
      white-space: nowrap;
    }}
    .cli-input {{
      flex: 1;
      min-width: 0;
      background: transparent;
      border: none;
      outline: none;
      color: var(--ink);
      font-family: var(--mono);
      font-size: 13.5px;
      caret-color: var(--accent);
    }}
    .cli-input::placeholder {{
      color: var(--dim);
    }}
    .exec-btn {{
      background: var(--ink);
      color: #0a0a0b;
      border: none;
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.1em;
      padding: 7px 14px;
      cursor: pointer;
      white-space: nowrap;
      transition: background 120ms ease;
    }}
    .exec-btn:hover {{
      background: var(--accent);
      color: #0a0a0b;
    }}
    .bottom-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 11px 20px;
      border-top: 1px solid var(--line);
      font-family: var(--mono);
      font-size: 10.5px;
      letter-spacing: 0.08em;
      color: var(--dim);
      background: var(--panel);
    }}
    .toast {{
      position: fixed;
      right: 36px;
      bottom: 72px;
      z-index: 20;
      padding: 8px 14px;
      border: 1px solid var(--accent);
      background: #0a0a0b;
      color: var(--ink);
      font-family: var(--mono);
      font-size: 11.5px;
      letter-spacing: 0.06em;
      opacity: 0;
      transform: translateY(6px);
      pointer-events: none;
      transition: opacity 150ms ease, transform 150ms ease;
    }}
    .toast.show {{
      opacity: 1;
      transform: translateY(0);
    }}
    @media (max-width: 720px) {{
      .grid-frame {{ inset: 10px; }}
      .corner-mark {{ display: none; }}
      .mid {{ padding: 20px 16px; }}
      .top-bar, .bottom-bar {{ padding: 10px 14px; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .title span {{ animation: none; }}
    }}
  </style>
</head>
<body>
  <canvas id="gl" aria-hidden="true"></canvas>

  <div class="grid-frame">
    <header class="top-bar">
      <div class="meta-group">
        <span class="tag-idx">01 // RUST.SUITE</span>
        <span><span class="live-dot" aria-hidden="true"></span>{proxy_addr_html}</span>
        <span class="dim">{mode_label}</span>
      </div>
      <div class="meta-group">
        <button class="raw-btn" id="copy-proxy-btn" type="button">[COPY PROXY]</button>
        <button class="raw-btn" id="ca-btn" type="button">[CA.PEM]</button>
        <span id="clock" class="dim">--:--:--</span>
      </div>
    </header>

    <main class="mid">
      <aside class="corner-mark" aria-label="Session telemetry">
        NOISE_FILTER: <strong>{noise_label}</strong><br />
        MCP_SERVER: <strong>{mcp_label}</strong><br />
        STARTUP_PKT: <strong>0</strong>
      </aside>

      <div class="hero-block">
        <h1 class="title" title="{project_name_html}">RUST<br />SUITE<span>_</span></h1>
        <form class="cli-form" id="url-form" autocomplete="off">
          <span class="prompt" aria-hidden="true">TARGET://</span>
          <input
            class="cli-input"
            id="url-input"
            type="text"
            autofocus
            spellcheck="false"
            aria-label="Target URL"
            placeholder="localhost:3000 or https://target.example"
          />
          <button class="exec-btn" type="submit">OPEN</button>
        </form>
      </div>
    </main>

    <footer class="bottom-bar">
      <span>HTTP/2 · WEBSOCKET · NON-HTTP TCP · ZERO TELEMETRY</span>
      <span>[ / ] FOCUS · [ ALT+C ] PROXY</span>
    </footer>
  </div>

  <div class="toast" id="toast" role="status" aria-live="polite"></div>

  <script>
    (function () {{
      var PROXY_ADDR = {proxy_addr_json};
      var CA_PEM = {ca_pem_json};
      var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

      var clk = document.getElementById("clock");
      function tick() {{
        var d = new Date();
        clk.textContent = d.toTimeString().slice(0, 8);
      }}
      tick();
      setInterval(tick, 1000);

      var toastTimer = null;
      function showToast(msg) {{
        var el = document.getElementById("toast");
        el.textContent = msg;
        el.classList.add("show");
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {{ el.classList.remove("show"); }}, 1700);
      }}

      function copyProxy() {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(PROXY_ADDR).then(function () {{
            showToast("COPIED // " + PROXY_ADDR);
          }}).catch(function () {{ showToast(PROXY_ADDR); }});
        }} else {{
          showToast(PROXY_ADDR);
        }}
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

      document.getElementById("url-form").addEventListener("submit", function (e) {{
        e.preventDefault();
        var next = normalizeTargetUrl(document.getElementById("url-input").value);
        if (next) window.location.href = next;
      }});

      document.getElementById("copy-proxy-btn").addEventListener("click", copyProxy);

      document.getElementById("ca-btn").addEventListener("click", function () {{
        if (!CA_PEM) {{
          showToast("CA UNAVAILABLE");
          return;
        }}
        var a = document.createElement("a");
        a.href = "data:application/x-pem-file;charset=utf-8," + encodeURIComponent(CA_PEM);
        a.download = "rust-suite-ca.pem";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        showToast("SAVED // rust-suite-ca.pem");
      }});

      document.addEventListener("keydown", function (e) {{
        var input = document.getElementById("url-input");
        if (e.key === "/" && document.activeElement !== input) {{
          e.preventDefault();
          input.focus();
          input.select();
        }} else if (e.altKey && (e.key === "c" || e.key === "C")) {{
          e.preventDefault();
          copyProxy();
        }}
      }});

      // ---- WebGL 4x4 Bayer Dithered Topographic Shader ----
      var canvas = document.getElementById("gl");
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");

      if (!gl) {{
        // Lightweight 2D Bayer dot fallback when WebGL is disabled
        var c2 = canvas.getContext("2d");
        if (!c2) return;
        function draw2d() {{
          canvas.width = window.innerWidth;
          canvas.height = window.innerHeight;
          c2.fillStyle = "#0a0a0b";
          c2.fillRect(0, 0, canvas.width, canvas.height);
          for (var y = 0; y < canvas.height; y += 8) {{
            for (var x = 0; x < canvas.width; x += 8) {{
              var v = Math.sin(x * 0.008) * Math.cos(y * 0.008);
              if (v > 0.25) {{
                c2.fillStyle = v > 0.72 ? "rgba(255,77,0,0.65)" : "rgba(236,235,230,0.16)";
                c2.fillRect(x, y, 2, 2);
              }}
            }}
          }}
        }}
        window.addEventListener("resize", draw2d);
        draw2d();
        return;
      }}

      var vs = "attribute vec2 p; void main(){{ gl_Position = vec4(p, 0.0, 1.0); }}";
      var fs = [
        "precision highp float;",
        "uniform vec2 u_res;",
        "uniform float u_time;",
        "uniform vec2 u_mouse;",
        "float hash(vec2 p){{ return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123); }}",
        "float noise(vec2 p){{",
        "  vec2 i = floor(p); vec2 f = fract(p);",
        "  vec2 u = f*f*(3.0-2.0*f);",
        "  return mix(mix(hash(i), hash(i+vec2(1.0,0.0)), u.x), mix(hash(i+vec2(0.0,1.0)), hash(i+vec2(1.0,1.0)), u.x), u.y);",
        "}}",
        "float fbm(vec2 p){{",
        "  float v = 0.0, a = 0.5;",
        "  mat2 m = mat2(0.8, 0.6, -0.6, 0.8);",
        "  for(int i=0;i<5;i++){{ v += a*noise(p); p = m*p*2.02; a *= 0.5; }}",
        "  return v;",
        "}}",
        "float bayer4(vec2 c){{",
        "  vec2 p = mod(floor(c), 4.0);",
        "  int x = int(p.x); int y = int(p.y);",
        "  int idx = y * 4 + x;",
        "  if(idx==0) return 0.0/16.0; if(idx==1) return 8.0/16.0; if(idx==2) return 2.0/16.0; if(idx==3) return 10.0/16.0;",
        "  if(idx==4) return 12.0/16.0; if(idx==5) return 4.0/16.0; if(idx==6) return 14.0/16.0; if(idx==7) return 6.0/16.0;",
        "  if(idx==8) return 3.0/16.0; if(idx==9) return 11.0/16.0; if(idx==10) return 1.0/16.0; if(idx==11) return 9.0/16.0;",
        "  if(idx==12) return 15.0/16.0; if(idx==13) return 7.0/16.0; if(idx==14) return 13.0/16.0; return 5.0/16.0;",
        "}}",
        "void main(){{",
        "  float px = 3.0;",
        "  vec2 cell = floor(gl_FragCoord.xy / px);",
        "  vec2 uv = (cell * px) / u_res;",
        "  vec2 asp = vec2(u_res.x / u_res.y, 1.0);",
        "  vec2 p = (uv - 0.5) * asp * 2.4;",
        "  vec2 m = (u_mouse - 0.5) * asp * 2.4;",
        "  float t = u_time * 0.14;",
        "  vec2 q = vec2(fbm(p + vec2(t, -t*0.7)), fbm(p + vec2(-t*0.6, t*0.9) + 4.2));",
        "  float h = fbm(p + 1.8 * q);",
        "  float md = length(p - m);",
        "  h += 0.28 * exp(-md * md * 2.2);",
        "  float contour = abs(fract(h * 7.5) - 0.5);",
        "  float isoLine = smoothstep(0.05, 0.0, contour);",
        "  float lum = clamp((h - 0.24) * 1.38, 0.0, 1.0);",
        "  float mask = smoothstep(0.06, 0.56, length((uv - vec2(0.18, 0.22)) * vec2(1.1, 1.6)));",
        "  lum *= mix(0.24, 1.0, mask);",
        "  float thresh = bayer4(cell);",
        "  float lit = step(thresh, lum * 0.72);",
        "  vec3 bg = vec3(0.039, 0.039, 0.043);",
        "  vec3 bone = vec3(0.76, 0.75, 0.72);",
        "  vec3 ember = vec3(1.0, 0.30, 0.0);",
        "  vec3 col = mix(bg, bone * 0.42, lit);",
        "  float hotBand = step(thresh, smoothstep(0.68, 0.92, h)) * mask;",
        "  col = mix(col, ember, max(hotBand * 0.92, isoLine * step(0.56, h) * 0.85 * mask));",
        "  gl_FragColor = vec4(col, 1.0);",
        "}}"
      ].join("\n");

      function compile(type, src) {{
        var s = gl.createShader(type);
        gl.shaderSource(s, src);
        gl.compileShader(s);
        return s;
      }}
      var prog = gl.createProgram();
      gl.attachShader(prog, compile(gl.VERTEX_SHADER, vs));
      gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fs));
      gl.linkProgram(prog);
      gl.useProgram(prog);

      var buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, 1,1]), gl.STATIC_DRAW);
      var loc = gl.getAttribLocation(prog, "p");
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

      var uRes = gl.getUniformLocation(prog, "u_res");
      var uTime = gl.getUniformLocation(prog, "u_time");
      var uMouse = gl.getUniformLocation(prog, "u_mouse");
      var mx = 0.68, my = 0.58, tx = 0.68, ty = 0.58;

      function resize() {{
        var dpr = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.floor(window.innerWidth * dpr);
        canvas.height = Math.floor(window.innerHeight * dpr);
        gl.viewport(0, 0, canvas.width, canvas.height);
      }}
      window.addEventListener("resize", resize);
      window.addEventListener("pointermove", function (e) {{
        tx = e.clientX / window.innerWidth;
        ty = 1.0 - e.clientY / window.innerHeight;
      }});
      resize();

      var start = performance.now();
      function loop(now) {{
        mx += (tx - mx) * 0.06;
        my += (ty - my) * 0.06;
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform1f(uTime, reducedMotion ? 1.8 : (now - start) * 0.001);
        gl.uniform2f(uMouse, mx, my);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        if (!reducedMotion) {{
          requestAnimationFrame(loop);
        }}
      }}
      requestAnimationFrame(loop);
    }})();
  </script>
</body>
</html>
"##,
        proxy_addr_html = proxy_addr_html,
        mode_label = mode_label,
        noise_label = html_escape(&noise_label),
        mcp_label = mcp_label,
        project_name_html = project_name_html,
        proxy_addr_json = proxy_addr_json,
        ca_pem_json = ca_pem_json,
    )
}

/// Write `rust-suite-start.html` into the browser profile directory and return its `file:///` URL.
pub fn write_browser_home_page(
    profile_dir: &Path,
    ctx: &BrowserHomeContext,
) -> Result<String, String> {
    let page_path = profile_dir.join("rust-suite-start.html");
    let html = render_browser_home_html(ctx);
    fs::write(&page_path, html)
        .map_err(|e| format!("Failed to write browser start page: {}", e))?;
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
            path_to_file_url(Path::new(
                r"C:\Users\Bo User\AppData\Local\Temp\rust-suite-start.html"
            )),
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
            project_name: "Test <script>alert(1)</script>".to_string(),
            mcp_running: true,
            ca_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string(),
        };
        let html = render_browser_home_html(&ctx);
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("127.0.0.1:8080"));
        assert!(html.contains("14 HOSTS"));
        assert!(html.contains("Test &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("Test <script>alert(1)</script>"));
        assert!(!html.contains("fonts.googleapis.com"));
        assert!(!html.contains("cdn."));
    }
}
