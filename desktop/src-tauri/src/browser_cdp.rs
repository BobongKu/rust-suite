//! Pure-Rust loopback-only Chrome DevTools Protocol (CDP) controller for Rust Suite's
//! proxied Chromium browser.
//!
//! Security & stealth properties:
//! - Strictly binds and connects to `127.0.0.1` ephemeral ports only (never `0.0.0.0`).
//! - Never sets `--enable-automation` or `--remote-allow-origins=*`; native TCP WebSocket
//!   connections omit the `Origin` header so local Rust control works while web pages are
//!   blocked from hijacking the CDP socket.
//! - Connects on demand per MCP tool call and closes immediately afterward; avoids calling
//!   `Runtime.enable` to minimize bot-detection side effects.

use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_CDP_TIMEOUT_SECS: u64 = 15;
const MAX_FULL_PAGE_SCREENSHOT_HEIGHT: f64 = 8000.0;
const MAX_FULL_PAGE_SCREENSHOT_WIDTH: f64 = 4096.0;

#[derive(Default)]
pub struct BrowserCdpState {
    cdp_port: RwLock<Option<u16>>,
    active_tab_id: RwLock<Option<String>>,
    op_lock: Mutex<()>,
}

impl BrowserCdpState {
    pub fn set_port(&self, port: Option<u16>) {
        *self.cdp_port.write().unwrap_or_else(|e| e.into_inner()) = port;
        if port.is_none() {
            *self.active_tab_id.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    pub fn port(&self) -> Option<u16> {
        *self.cdp_port.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_active_tab(&self, tab_id: Option<String>) {
        *self.active_tab_id.write().unwrap_or_else(|e| e.into_inner()) = tab_id;
    }

    pub fn active_tab(&self) -> Option<String> {
        self.active_tab_id.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn lock_op(&self) -> MutexGuard<'_, ()> {
        self.op_lock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserVersionInfo {
    pub browser: String,
    pub protocol_version: String,
    pub user_agent: String,
    pub web_socket_debugger_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTabDto {
    pub id: String,
    pub title: String,
    pub url: String,
    pub active: bool,
    #[serde(skip_serializing)]
    pub ws_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserScreenshotResult {
    pub tab_id: String,
    pub url: String,
    pub title: String,
    pub mime_type: String,
    pub base64_data: String,
    pub byte_len: usize,
    pub full_page: bool,
    pub viewport_width: u64,
    pub viewport_height: u64,
}

pub fn pick_ephemeral_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to reserve loopback CDP port: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read reserved CDP port: {}", e))?
        .port();
    drop(listener);
    Ok(port)
}

pub fn validate_navigable_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty.".to_string());
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok("about:blank".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    Err(format!(
        "Unsupported URL scheme in '{}'. Only http://, https://, and about:blank are allowed via MCP.",
        trimmed
    ))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':' | b'/' | b'?' | b'&' | b'=' | b'#' | b'%');
        if safe {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn cdp_http_request(port: u16, method: &str, path: &str, timeout_secs: u64) -> Result<(u16, String), String> {
    let addr: SocketAddr = format!("127.0.0.1:{}", port)
        .parse()
        .map_err(|e| format!("Invalid CDP address: {}", e))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(timeout_secs.min(5)))
        .map_err(|e| format!("Cannot connect to Chromium CDP on 127.0.0.1:{}: {}", port, e))?;
    let timeout = Duration::from_secs(timeout_secs);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = if method.eq_ignore_ascii_case("GET") {
        format!(
            "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            method, path, port
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            method, path, port
        )
    };
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("CDP HTTP write failed: {}", e))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, 8192, "CDP HTTP status")?;
    if n == 0 {
        return Err("Empty HTTP response from Chromium CDP.".to_string());
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        let r = read_bounded_line(&mut reader, &mut line, 16 * 1024, "CDP HTTP header")?;
        if r == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > 128 {
            return Err("CDP HTTP response exceeded maximum header count.".to_string());
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body_bytes = if is_chunked {
        read_chunked_body(&mut reader, MAX_WS_MESSAGE_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_WS_MESSAGE_BYTES {
            return Err(format!(
                "CDP HTTP response Content-Length {} exceeds {} byte limit.",
                len, MAX_WS_MESSAGE_BYTES
            ));
        }
        let mut out = Vec::with_capacity(len.min(64 * 1024));
        let mut remaining = len;
        let mut buf = [0u8; 8192];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            reader
                .read_exact(&mut buf[..to_read])
                .map_err(|e| format!("CDP HTTP body read failed: {}", e))?;
            out.extend_from_slice(&buf[..to_read]);
            remaining -= to_read;
        }
        out
    } else {
        let mut raw = Vec::new();
        reader
            .by_ref()
            .take((MAX_WS_MESSAGE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("CDP HTTP body read failed: {}", e))?;
        if raw.len() > MAX_WS_MESSAGE_BYTES {
            return Err(format!(
                "CDP HTTP response exceeded {} byte limit.",
                MAX_WS_MESSAGE_BYTES
            ));
        }
        raw
    };

    let body_text = String::from_utf8_lossy(&body_bytes).to_string();
    Ok((status_code, body_text))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
    label: &str,
) -> Result<usize, String> {
    out.clear();
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes as u64).saturating_add(1));
    let n = limited
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("{} read failed: {}", label, e))?;
    if n > max_bytes {
        return Err(format!("{} exceeded {} byte limit.", label, max_bytes));
    }
    *out = String::from_utf8_lossy(&buf).into_owned();
    Ok(n)
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let r = read_bounded_line(reader, &mut size_line, 4096, "CDP HTTP chunk size")?;
        if r == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("Invalid CDP HTTP chunk size: '{}'", hex))?;
        if len == 0 {
            for _ in 0..64 {
                let mut trailer = String::new();
                let tr = read_bounded_line(reader, &mut trailer, 8192, "CDP HTTP chunk trailer")?;
                if tr == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if len > max_bytes || out.len().saturating_add(len) > max_bytes {
            return Err(format!(
                "CDP HTTP chunked response exceeded {} byte limit.",
                max_bytes
            ));
        }
        let mut remaining = len;
        let mut buf = [0u8; 8192];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            reader
                .read_exact(&mut buf[..to_read])
                .map_err(|e| format!("CDP HTTP chunk body read failed: {}", e))?;
            out.extend_from_slice(&buf[..to_read]);
            remaining -= to_read;
        }
        let mut crlf = String::new();
        let _ = read_bounded_line(reader, &mut crlf, 64, "CDP HTTP chunk terminator")?;
    }
    Ok(out)
}

pub fn get_version(port: u16) -> Result<BrowserVersionInfo, String> {
    let (status, body) = cdp_http_request(port, "GET", "/json/version", 4)?;
    if status != 200 {
        return Err(format!("CDP /json/version returned HTTP {}: {}", status, body));
    }
    let val: Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid /json/version JSON: {}", e))?;
    Ok(BrowserVersionInfo {
        browser: val
            .get("Browser")
            .and_then(|v| v.as_str())
            .unwrap_or("Chromium")
            .to_string(),
        protocol_version: val
            .get("Protocol-Version")
            .and_then(|v| v.as_str())
            .unwrap_or("1.3")
            .to_string(),
        user_agent: val
            .get("User-Agent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        web_socket_debugger_url: val
            .get("webSocketDebuggerUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

pub fn wait_until_cdp_ready(port: u16, timeout_ms: u64) -> Result<BrowserVersionInfo, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(500, 15_000));
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match get_version(port) {
            Ok(info) => return Ok(info),
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(120));
            }
        }
    }
    Err(format!(
        "Timed out waiting for Chromium CDP on 127.0.0.1:{} ({})",
        port, last_err
    ))
}

pub fn list_tabs(port: u16, active_tab_id: Option<&str>) -> Result<Vec<BrowserTabDto>, String> {
    let (status, body) = cdp_http_request(port, "GET", "/json/list", 5)?;
    if status != 200 {
        return Err(format!("CDP /json/list returned HTTP {}: {}", status, body));
    }
    let arr: Vec<Value> =
        serde_json::from_str(&body).map_err(|e| format!("Invalid /json/list JSON: {}", e))?;

    let mut tabs: Vec<BrowserTabDto> = arr
        .into_iter()
        .filter_map(|item| {
            let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if kind != "page" {
                return None;
            }
            let url = item.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if url.starts_with("devtools://") || url.starts_with("chrome-extension://") {
                return None;
            }
            let id = item.get("id").and_then(|v| v.as_str())?.to_string();
            let ws_url = item
                .get("webSocketDebuggerUrl")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if ws_url.is_empty() {
                return None;
            }
            let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
            Some(BrowserTabDto {
                active: active_tab_id.map(|a| a == id).unwrap_or(false),
                id,
                title,
                url,
                ws_url,
            })
        })
        .collect();

    if !tabs.is_empty() && !tabs.iter().any(|t| t.active) {
        tabs[0].active = true;
    }
    Ok(tabs)
}

fn create_target_via_browser_ws(port: u16, target_url: &str) -> Result<BrowserTabDto, String> {
    let ver = get_version(port)?;
    if ver.web_socket_debugger_url.trim().is_empty() {
        return Err("Browser-level webSocketDebuggerUrl missing from CDP /json/version.".to_string());
    }
    let mut sess = CdpSession::connect(&ver.web_socket_debugger_url, 10)?;
    let res = sess
        .call(
            "Target.createTarget",
            json!({ "url": target_url, "newWindow": true }),
        )
        .or_else(|_| sess.call("Target.createTarget", json!({ "url": target_url })))?;
    let target_id = res
        .get("targetId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CDP Target.createTarget response missing targetId.".to_string())?
        .to_string();

    for _ in 0..15 {
        if let Ok(tabs) = list_tabs(port, Some(&target_id)) {
            if let Some(found) = tabs.into_iter().find(|t| t.id == target_id) {
                return Ok(found);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(BrowserTabDto {
        id: target_id.clone(),
        title: String::new(),
        url: target_url.to_string(),
        active: true,
        ws_url: format!("ws://127.0.0.1:{}/devtools/page/{}", port, target_id),
    })
}

pub fn open_new_tab(port: u16, url: Option<&str>) -> Result<BrowserTabDto, String> {
    let target_url = match url {
        Some(u) if !u.trim().is_empty() => validate_navigable_url(u)?,
        _ => "about:blank".to_string(),
    };
    let path = format!("/json/new?{}", percent_encode_query(&target_url));
    let (status, body) = match cdp_http_request(port, "PUT", &path, 6)? {
        (405, _) => cdp_http_request(port, "GET", &path, 6)?,
        other => other,
    };
    if status != 200 {
        // On macOS, closing the last tab leaves Chromium running with 0 windows so /json/new
        // returns HTTP 500. Recover seamlessly via Browser-level Target.createTarget(newWindow=true).
        if let Ok(tab) = create_target_via_browser_ws(port, &target_url) {
            return Ok(tab);
        }
        return Err(format!("CDP /json/new returned HTTP {}: {}", status, body));
    }
    let item: Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid /json/new JSON: {}", e))?;
    let id = item
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CDP /json/new response missing tab id.".to_string())?
        .to_string();
    let ws_url = item
        .get("webSocketDebuggerUrl")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(BrowserTabDto {
        id,
        title: item.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        url: item
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(&target_url)
            .to_string(),
        active: true,
        ws_url,
    })
}

pub fn close_browser(port: u16) -> Result<(), String> {
    let ver = get_version(port)?;
    if ver.web_socket_debugger_url.trim().is_empty() {
        return Err("Browser-level webSocketDebuggerUrl missing from CDP /json/version.".to_string());
    }
    let mut sess = CdpSession::connect(&ver.web_socket_debugger_url, 6)?;
    let _ = sess.call("Browser.close", json!({}))?;
    Ok(())
}

pub fn validate_tab_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid tab_id: must be 1..128 safe ASCII characters.".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "Invalid tab_id '{}': only ASCII letters, digits, '-' and '_' are allowed.",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn activate_tab(port: u16, tab_id: &str) -> Result<(), String> {
    let safe_id = validate_tab_id(tab_id)?;
    let path = format!("/json/activate/{}", safe_id);
    let (status, body) = cdp_http_request(port, "GET", &path, 5)?;
    if status != 200 {
        return Err(format!("Failed to activate tab '{}': HTTP {} {}", safe_id, status, body));
    }
    Ok(())
}

pub fn close_tab(port: u16, tab_id: &str) -> Result<(), String> {
    let safe_id = validate_tab_id(tab_id)?;
    let path = format!("/json/close/{}", safe_id);
    let (status, body) = cdp_http_request(port, "GET", &path, 5)?;
    if status != 200 {
        return Err(format!("Failed to close tab '{}': HTTP {} {}", safe_id, status, body));
    }
    Ok(())
}

pub fn resolve_target_tab(
    port: u16,
    requested_tab_id: Option<&str>,
    active_tab_id: Option<&str>,
) -> Result<BrowserTabDto, String> {
    let tabs = list_tabs(port, active_tab_id)?;
    if tabs.is_empty() {
        return Err("No open page tabs found in Chromium. Use browser_manage_tabs(action='new') first.".to_string());
    }
    if let Some(req_id) = requested_tab_id.map(str::trim).filter(|s| !s.is_empty()) {
        return tabs
            .into_iter()
            .find(|t| t.id == req_id)
            .ok_or_else(|| format!("Tab '{}' not found. Call browser_list_tabs to inspect open tabs.", req_id));
    }
    if let Some(act_id) = active_tab_id {
        if let Some(found) = tabs.iter().find(|t| t.id == act_id) {
            return Ok(found.clone());
        }
    }
    if let Some(web_tab) = tabs
        .iter()
        .find(|t| t.url.starts_with("http://") || t.url.starts_with("https://"))
    {
        return Ok(web_tab.clone());
    }
    Ok(tabs[0].clone())
}

// ---- Pure-Rust RFC 6455 WebSocket Client for loopback CDP ----

fn parse_loopback_ws_url(ws_url: &str) -> Result<(u16, String), String> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("Unsupported CDP WebSocket URL '{}': must be ws://", ws_url))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port_str) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("Missing port in CDP WebSocket URL '{}'", ws_url))?;
    if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
        return Err(format!(
            "Refusing non-loopback CDP WebSocket host '{}' for security.",
            host
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("Invalid port '{}' in CDP WebSocket URL.", port_str))?;
    Ok((port, path.to_string()))
}

fn compute_ws_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    let digest = hasher.finalize();
    base64::engine::general_purpose::STANDARD.encode(digest)
}

#[derive(Clone, Debug)]
enum DialogPolicy {
    /// Accepts `alert`, dismisses `confirm`/`prompt`/`beforeunload` safely on the same CDP session.
    AutoSafe,
    Accept(Option<String>),
}

pub struct CdpSession {
    reader: BufReader<TcpStream>,
    next_id: u64,
    timeout_secs: u64,
    last_dialog: Option<Value>,
    dialog_policy: DialogPolicy,
}

impl Drop for CdpSession {
    fn drop(&mut self) {
        // Politely send an RFC 6455 Close frame so Chromium releases the DevTools session cleanly
        let _ = self.write_frame(0x8, &[]);
    }
}

pub struct NavWaitOutcome {
    pub load_event_fired: bool,
    pub dom_content_loaded: bool,
    pub dialog: Option<Value>,
}

fn extract_dialog_event(msg: &Value) -> Option<Value> {
    if msg.get("method").and_then(|v| v.as_str()) != Some("Page.javascriptDialogOpening") {
        return None;
    }
    let p = msg.get("params")?;
    Some(json!({
        "type": p.get("type").and_then(|v| v.as_str()).unwrap_or("alert"),
        "message": p.get("message").and_then(|v| v.as_str()).unwrap_or(""),
        "url": p.get("url").and_then(|v| v.as_str()).unwrap_or(""),
        "defaultPrompt": p.get("defaultPrompt").and_then(|v| v.as_str()).unwrap_or("")
    }))
}

impl CdpSession {
    pub fn connect(ws_url: &str, timeout_secs: u64) -> Result<Self, String> {
        let (port, path) = parse_loopback_ws_url(ws_url)?;
        let addr: SocketAddr = format!("127.0.0.1:{}", port)
            .parse()
            .map_err(|e| format!("Invalid CDP socket address: {}", e))?;
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("Failed to connect CDP WebSocket on 127.0.0.1:{}: {}", port, e))?;
        let clamped_secs = timeout_secs.clamp(2, 30);
        let timeout = Duration::from_secs(clamped_secs);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);
        let expected_accept = compute_ws_accept(&ws_key);

        let upgrade = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            path, port, ws_key
        );
        stream
            .write_all(upgrade.as_bytes())
            .map_err(|e| format!("CDP WebSocket handshake write failed: {}", e))?;
        let _ = stream.flush();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| format!("CDP WebSocket handshake read failed: {}", e))?;
        if !status_line.contains("101") {
            return Err(format!(
                "CDP WebSocket upgrade rejected: {}",
                status_line.trim()
            ));
        }
        let mut accept_ok = false;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("CDP handshake header read failed: {}", e))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                    && v.trim() == expected_accept
                {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return Err("Invalid Sec-WebSocket-Accept from Chromium CDP.".to_string());
        }

        Ok(Self {
            reader,
            next_id: 1,
            timeout_secs: clamped_secs,
            last_dialog: None,
            dialog_policy: DialogPolicy::AutoSafe,
        })
    }

    fn set_dialog_policy(&mut self, policy: DialogPolicy) {
        self.dialog_policy = policy;
    }

    pub fn take_dialog(&mut self) -> Option<Value> {
        self.last_dialog.take()
    }

    /// Handles a just-opened JS modal dialog on THIS SAME CDP session so Chrome never leaves
    /// the renderer frozen when our short-lived WebSocket disconnects.
    fn resolve_opened_dialog_inline(&mut self, mut dialog: Value) -> Value {
        let dtype = dialog
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("alert")
            .to_string();
        let (accept, prompt_text) = match &self.dialog_policy {
            DialogPolicy::AutoSafe => (dtype == "alert", None),
            DialogPolicy::Accept(pt) => (true, pt.clone()),
        };
        let mut params = json!({ "accept": accept });
        if accept {
            if let Some(pt) = prompt_text {
                params["promptText"] = json!(pt);
            }
        }
        let handle_id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "id": handle_id,
            "method": "Page.handleJavaScriptDialog",
            "params": params
        });
        let mut handled_ok = false;
        if let Ok(raw) = serde_json::to_string(&req) {
            if self.write_frame(0x1, raw.as_bytes()).is_ok() {
                let wait_until = Instant::now() + Duration::from_secs(3);
                while Instant::now() < wait_until {
                    let rem = wait_until.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match self.read_text_message_opt(Some(rem.min(Duration::from_millis(300)))) {
                        Ok(Some(txt)) => {
                            if let Ok(m) = serde_json::from_str::<Value>(&txt) {
                                if m.get("id").and_then(|v| v.as_u64()) == Some(handle_id) {
                                    handled_ok = m.get("error").is_none();
                                    break;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        if let Some(obj) = dialog.as_object_mut() {
            obj.insert(
                "handled".to_string(),
                json!(if !handled_ok {
                    "attempted"
                } else if accept {
                    "accepted"
                } else {
                    "dismissed"
                }),
            );
        }
        dialog
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut header = Vec::with_capacity(14);
        header.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            header.push(0x80 | (len as u8));
        } else if len <= 65535 {
            header.push(0x80 | 126);
            header.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            header.push(0x80 | 127);
            header.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        header.extend_from_slice(&mask);

        let mut masked = vec![0u8; len];
        for (i, b) in payload.iter().enumerate() {
            masked[i] = b ^ mask[i & 3];
        }

        let stream = self.reader.get_mut();
        stream
            .write_all(&header)
            .map_err(|e| format!("CDP WebSocket frame header write failed: {}", e))?;
        stream
            .write_all(&masked)
            .map_err(|e| format!("CDP WebSocket frame payload write failed: {}", e))?;
        let _ = stream.flush();
        Ok(())
    }

    /// Reads a complete WebSocket text message. When `initial_wait` is provided, the short
    /// timeout applies ONLY before the first byte of the message arrives so multi-KB frames
    /// are never split or corrupted mid-frame.
    fn read_text_message_opt(&mut self, initial_wait: Option<Duration>) -> Result<Option<String>, String> {
        let full_timeout = Duration::from_secs(self.timeout_secs);
        let mut message = Vec::new();
        let mut is_first_frame = true;
        loop {
            if is_first_frame {
                if let Some(w) = initial_wait {
                    let _ = self.reader.get_ref().set_read_timeout(Some(w));
                } else {
                    let _ = self.reader.get_ref().set_read_timeout(Some(full_timeout));
                }
            }

            let mut b0 = [0u8; 1];
            match self.reader.read(&mut b0) {
                Ok(0) => {
                    let _ = self.reader.get_ref().set_read_timeout(Some(full_timeout));
                    return Err("CDP WebSocket closed by Chromium.".to_string());
                }
                Ok(_) => {
                    // Frame started arriving: immediately restore full read timeout for the rest of the frame
                    let _ = self.reader.get_ref().set_read_timeout(Some(full_timeout));
                }
                Err(ref e)
                    if is_first_frame
                        && initial_wait.is_some()
                        && matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    let _ = self.reader.get_ref().set_read_timeout(Some(full_timeout));
                    return Ok(None);
                }
                Err(e) => {
                    let _ = self.reader.get_ref().set_read_timeout(Some(full_timeout));
                    return Err(format!("CDP WebSocket read failed: {}", e));
                }
            }

            let mut b1 = [0u8; 1];
            self.reader
                .read_exact(&mut b1)
                .map_err(|e| format!("CDP WebSocket header read failed: {}", e))?;
            let h2 = [b0[0], b1[0]];
            let fin = (h2[0] & 0x80) != 0;
            let opcode = h2[0] & 0x0f;
            let masked = (h2[1] & 0x80) != 0;
            let len7 = (h2[1] & 0x7f) as u64;

            let payload_len: usize = if len7 < 126 {
                len7 as usize
            } else if len7 == 126 {
                let mut ext = [0u8; 2];
                self.reader
                    .read_exact(&mut ext)
                    .map_err(|e| format!("CDP WebSocket 16-bit len read failed: {}", e))?;
                u16::from_be_bytes(ext) as usize
            } else {
                let mut ext = [0u8; 8];
                self.reader
                    .read_exact(&mut ext)
                    .map_err(|e| format!("CDP WebSocket 64-bit len read failed: {}", e))?;
                u64::from_be_bytes(ext) as usize
            };

            if message.len().saturating_add(payload_len) > MAX_WS_MESSAGE_BYTES {
                return Err("CDP WebSocket message exceeded 32 MB safety limit.".to_string());
            }

            let mask_key = if masked {
                let mut m = [0u8; 4];
                self.reader
                    .read_exact(&mut m)
                    .map_err(|e| format!("CDP WebSocket mask read failed: {}", e))?;
                Some(m)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.reader
                    .read_exact(&mut payload)
                    .map_err(|e| format!("CDP WebSocket payload read failed: {}", e))?;
            }
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }

            match opcode {
                0x9 => {
                    // Ping -> reply with Pong
                    let _ = self.write_frame(0xA, &payload);
                }
                0xA => {
                    // Pong -> ignore
                }
                0x8 => {
                    return Err("CDP WebSocket closed by Chromium.".to_string());
                }
                0x1 | 0x2 | 0x0 => {
                    is_first_frame = false;
                    message.extend_from_slice(&payload);
                    if fin {
                        let txt = String::from_utf8(message)
                            .map_err(|e| format!("Non-UTF8 CDP WebSocket payload: {}", e))?;
                        return Ok(Some(txt));
                    }
                }
                _ => {}
            }
        }
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "id": id,
            "method": method,
            "params": params
        });
        let raw = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        self.write_frame(0x1, raw.as_bytes())?;

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "CDP {} timed out after {}s (a JavaScript dialog or Proxy Intercept may be blocking the tab).",
                    method, self.timeout_secs
                ));
            }
            let Some(txt) = self.read_text_message_opt(Some(rem))? else {
                return Err(format!(
                    "CDP {} timed out after {}s (a JavaScript dialog or Proxy Intercept may be blocking the tab).",
                    method, self.timeout_secs
                ));
            };
            let msg: Value = match serde_json::from_str(&txt) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if msg.get("id").and_then(|v| v.as_u64()) != Some(id) {
                if let Some(dialog) = extract_dialog_event(&msg) {
                    if method != "Page.handleJavaScriptDialog" {
                        let resolved = self.resolve_opened_dialog_inline(dialog);
                        self.last_dialog = Some(resolved);
                        // Keep reading briefly for the now-unblocked response to `id`, or finish cleanly for input/nav events
                        if matches!(
                            method,
                            "Input.dispatchMouseEvent"
                                | "Input.dispatchKeyEvent"
                                | "Page.navigate"
                                | "Page.reload"
                        ) {
                            return Ok(json!({}));
                        }
                    }
                }
                continue;
            }
            if let Some(err) = msg.get("error") {
                let err_msg = err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown CDP error");
                let err_data = err.get("data").and_then(|v| v.as_str()).unwrap_or("");
                if err_data.is_empty() {
                    return Err(format!("CDP {} error: {}", method, err_msg));
                }
                return Err(format!("CDP {} error: {} ({})", method, err_msg, err_data));
            }
            return Ok(msg.get("result").cloned().unwrap_or_else(|| json!({})));
        }
    }

    pub fn wait_for_navigation_settled(&mut self, wait_until: &str, timeout_ms: u64) -> NavWaitOutcome {
        let mode = wait_until.trim().to_ascii_lowercase();
        if mode == "none" {
            return NavWaitOutcome {
                load_event_fired: false,
                dom_content_loaded: false,
                dialog: None,
            };
        }

        let mut deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(300, 25_000));
        let mut load_event_fired = false;
        let mut dom_content_loaded = false;
        let mut dialog = None;

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match self.read_text_message_opt(Some(rem.min(Duration::from_millis(500)))) {
                Ok(Some(txt)) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&txt) {
                        if let Some(d) = extract_dialog_event(&msg) {
                            dialog = Some(self.resolve_opened_dialog_inline(d));
                            break;
                        }
                        match msg.get("method").and_then(|v| v.as_str()) {
                            Some("Page.domContentEventFired") => {
                                dom_content_loaded = true;
                                if mode == "domcontentloaded" {
                                    break;
                                }
                                // Avoid stalling 15s on slow third-party ad trackers once DOM is ready
                                let grace_deadline = Instant::now() + Duration::from_millis(3000);
                                if grace_deadline < deadline {
                                    deadline = grace_deadline;
                                }
                            }
                            Some("Page.loadEventFired") => {
                                load_event_fired = true;
                                dom_content_loaded = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }

        NavWaitOutcome {
            load_event_fired,
            dom_content_loaded,
            dialog,
        }
    }

    pub fn poll_dialog_event(&mut self, wait_ms: u64) -> Option<Value> {
        let deadline = Instant::now() + Duration::from_millis(wait_ms.clamp(50, 2000));
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match self.read_text_message_opt(Some(rem.min(Duration::from_millis(200)))) {
                Ok(Some(txt)) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&txt) {
                        if let Some(d) = extract_dialog_event(&msg) {
                            return Some(self.resolve_opened_dialog_inline(d));
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
        None
    }

    pub fn eval_value(&mut self, expression: &str, await_promise: bool) -> Result<Value, String> {
        let res = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": await_promise,
                "userGesture": true
            }),
        )?;
        if let Some(exc) = res.get("exceptionDetails") {
            let desc = exc
                .get("exception")
                .and_then(|e| e.get("description").or_else(|| e.get("value")))
                .and_then(|v| v.as_str())
                .or_else(|| exc.get("text").and_then(|v| v.as_str()))
                .unwrap_or("JavaScript evaluation exception");
            return Err(desc.to_string());
        }
        let obj = res.get("result").cloned().unwrap_or_else(|| json!({}));
        if let Some(v) = obj.get("value") {
            Ok(v.clone())
        } else if obj.get("type").and_then(|t| t.as_str()) == Some("undefined") {
            Ok(Value::Null)
        } else {
            Ok(json!({
                "type": obj.get("type").and_then(|v| v.as_str()).unwrap_or("object"),
                "description": obj.get("description").and_then(|v| v.as_str()).unwrap_or("")
            }))
        }
    }
}

// ---- High-level Browser Operations ----

pub fn get_page_info(tab: &BrowserTabDto, max_text_chars: usize) -> Result<Value, String> {
    let mut sess = CdpSession::connect(&tab.ws_url, DEFAULT_CDP_TIMEOUT_SECS)?;
    let max_chars = max_text_chars.clamp(256, 32_768);
    let script = format!(
        r#"(() => {{
  const isUnique = (sel) => {{
    try {{ return document.querySelectorAll(sel).length === 1; }} catch {{ return false; }}
  }};
  const localPart = (el) => {{
    const tag = el.tagName.toLowerCase();
    if (el.id) {{
      const s = '#' + CSS.escape(el.id);
      if (isUnique(s)) return s;
    }}
    for (const attr of ['data-testid', 'name', 'aria-label', 'placeholder']) {{
      const val = el.getAttribute(attr);
      if (val && val.length <= 80) {{
        const s = tag + '[' + attr + '=' + JSON.stringify(val) + ']';
        if (isUnique(s)) return s;
      }}
    }}
    const parent = el.parentElement;
    if (!parent) return tag;
    const same = Array.from(parent.children).filter(c => c.tagName === el.tagName);
    const idx = same.indexOf(el) + 1;
    return same.length > 1 ? tag + ':nth-of-type(' + idx + ')' : tag;
  }};
  const cssSel = (el) => {{
    if (!el || el.nodeType !== 1) return '';
    const direct = localPart(el);
    if (isUnique(direct)) return direct;
    const parts = [direct];
    let cur = el.parentElement;
    let depth = 0;
    while (cur && cur.nodeType === 1 && cur.tagName !== 'HTML' && depth < 6) {{
      const p = localPart(cur);
      parts.unshift(p);
      const joined = parts.join(' > ');
      if (isUnique(joined)) return joined;
      if (p.startsWith('#')) break;
      cur = cur.parentElement;
      depth++;
    }}
    return parts.join(' > ');
  }};
  const isVisible = (el) => {{
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none' && parseFloat(s.opacity || '1') > 0;
  }};
  const rawText = (document.body && document.body.innerText ? document.body.innerText : '')
    .replace(/\n{{3,}}/g, '\n\n')
    .trim();
  const headings = Array.from(document.querySelectorAll('h1,h2,h3'))
    .filter(isVisible)
    .slice(0, 20)
    .map(h => ({{
      level: h.tagName.toLowerCase(),
      text: (h.innerText || '').trim().slice(0, 140)
    }}))
    .filter(h => h.text.length > 0);
  const links = Array.from(document.querySelectorAll('a[href]'))
    .filter(isVisible)
    .slice(0, 40)
    .map(a => ({{
      selector: cssSel(a),
      text: (a.innerText || a.getAttribute('aria-label') || '').trim().slice(0, 120),
      href: a.href
    }}));
  const forms = Array.from(document.querySelectorAll('form'))
    .slice(0, 15)
    .map(f => ({{
      selector: cssSel(f),
      id: f.id || '',
      action: f.action || '',
      method: (f.method || 'GET').toUpperCase(),
      inputCount: f.querySelectorAll('input,textarea,select').length
    }}));
  const inputs = Array.from(document.querySelectorAll('input,textarea,select,[contenteditable="true"]'))
    .filter(isVisible)
    .slice(0, 40)
    .map(el => {{
      const tag = el.tagName.toLowerCase();
      const type = el.isContentEditable ? 'contenteditable' : (tag === 'input' ? (el.type || 'text') : tag);
      const val = type === 'password'
        ? (el.value ? '[redacted]' : '')
        : String(el.isContentEditable ? (el.innerText || '') : (el.value || '')).slice(0, 120);
      return {{
        selector: cssSel(el),
        tag,
        type,
        name: el.getAttribute('name') || '',
        id: el.id || '',
        placeholder: el.getAttribute('placeholder') || '',
        ariaLabel: el.getAttribute('aria-label') || '',
        value: val,
        disabled: Boolean(el.disabled)
      }};
    }});
  const buttons = Array.from(document.querySelectorAll('button,[role="button"],input[type="submit"],input[type="button"]'))
    .filter(isVisible)
    .slice(0, 30)
    .map(el => ({{
      selector: cssSel(el),
      text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 100),
      type: el.getAttribute('type') || '',
      disabled: Boolean(el.disabled)
    }}));
  const allIframes = Array.from(document.querySelectorAll('iframe'));
  const iframes = allIframes.slice(0, 10).map(f => ({{
    id: f.id || '',
    name: f.getAttribute('name') || '',
    src: f.getAttribute('src') || ''
  }}));
  return {{
    url: location.href,
    origin: location.origin,
    title: document.title || '',
    readyState: document.readyState || '',
    viewport: {{
      width: window.innerWidth,
      height: window.innerHeight,
      scrollX: Math.round(window.scrollX),
      scrollY: Math.round(window.scrollY),
      scrollHeight: document.documentElement ? document.documentElement.scrollHeight : 0
    }},
    textLength: rawText.length,
    textExcerpt: rawText.slice(0, {}),
    headings,
    iframeCount: allIframes.length,
    iframes,
    links,
    forms,
    inputs,
    buttons
  }};
}})()"#,
        max_chars
    );
    let mut info = sess.eval_value(&script, false)?;
    if let Some(obj) = info.as_object_mut() {
        obj.insert("tabId".to_string(), json!(tab.id));
    }
    Ok(info)
}

pub fn validate_screenshot_format(format: &str) -> Result<&'static str, String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "" | "png" => Ok("png"),
        "jpeg" | "jpg" => Ok("jpeg"),
        other => Err(format!(
            "Unsupported screenshot format '{}'. Expected 'png' or 'jpeg'.",
            other
        )),
    }
}

pub fn capture_screenshot(
    tab: &BrowserTabDto,
    format: &str,
    quality: Option<u8>,
    full_page: bool,
) -> Result<BrowserScreenshotResult, String> {
    let fmt = validate_screenshot_format(format)?;
    let mut sess = CdpSession::connect(&tab.ws_url, 20)?;
    let mut params = json!({
        "format": fmt,
        "fromSurface": true,
        "captureBeyondViewport": full_page
    });
    if fmt == "jpeg" {
        params["quality"] = json!(quality.unwrap_or(82).clamp(20, 100));
    }

    let metrics = sess.call("Page.getLayoutMetrics", json!({})).ok();
    let (vw, vh) = metrics
        .as_ref()
        .and_then(|m| m.get("cssLayoutViewport").or_else(|| m.get("layoutViewport")))
        .map(|v| {
            (
                v.get("clientWidth").and_then(|n| n.as_u64()).unwrap_or(0),
                v.get("clientHeight").and_then(|n| n.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0));

    // Cap full-page screenshots safely so infinite-scroll pages cannot produce huge OOM blobs
    if full_page {
        if let Some(cs) = metrics
            .as_ref()
            .and_then(|m| m.get("cssContentSize").or_else(|| m.get("contentSize")))
        {
            let cw = cs
                .get("width")
                .and_then(|v| v.as_f64())
                .unwrap_or(vw as f64)
                .clamp(1.0, MAX_FULL_PAGE_SCREENSHOT_WIDTH);
            let ch = cs
                .get("height")
                .and_then(|v| v.as_f64())
                .unwrap_or(vh as f64)
                .clamp(1.0, MAX_FULL_PAGE_SCREENSHOT_HEIGHT);
            params["clip"] = json!({
                "x": 0,
                "y": 0,
                "width": cw,
                "height": ch,
                "scale": 1
            });
        }
    }

    let res = sess.call("Page.captureScreenshot", params)?;
    let base64_data = res
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CDP Page.captureScreenshot returned no image data.".to_string())?
        .to_string();
    let byte_len = base64_data.len() * 3 / 4;
    let meta = sess
        .eval_value("({ url: location.href, title: document.title || '' })", false)
        .unwrap_or_else(|_| json!({ "url": tab.url, "title": tab.title }));

    Ok(BrowserScreenshotResult {
        tab_id: tab.id.clone(),
        url: meta
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(&tab.url)
            .to_string(),
        title: meta
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(&tab.title)
            .to_string(),
        mime_type: if fmt == "jpeg" {
            "image/jpeg".to_string()
        } else {
            "image/png".to_string()
        },
        base64_data,
        byte_len,
        full_page,
        viewport_width: vw,
        viewport_height: vh,
    })
}

pub fn get_storage(tab: &BrowserTabDto, include_all_cookies: bool) -> Result<Value, String> {
    let mut sess = CdpSession::connect(&tab.ws_url, DEFAULT_CDP_TIMEOUT_SECS)?;
    let lower_url = tab.url.trim().to_ascii_lowercase();
    let is_http_tab = lower_url.starts_with("http://") || lower_url.starts_with("https://");
    let cookies = if include_all_cookies {
        let cookies_res = sess
            .call("Storage.getCookies", json!({}))
            .or_else(|_| sess.call("Network.getAllCookies", json!({})))?;
        cookies_res
            .get("cookies")
            .cloned()
            .unwrap_or_else(|| json!([]))
    } else if !is_http_tab {
        json!([])
    } else {
        let cookies_res = sess.call("Network.getCookies", json!({ "urls": [tab.url] }))?;
        cookies_res
            .get("cookies")
            .cloned()
            .unwrap_or_else(|| json!([]))
    };

    let (total_cookies, http_only_count, secure_count, session_count) = cookies
        .as_array()
        .map(|arr| {
            let mut ho = 0usize;
            let mut sec = 0usize;
            let mut ses = 0usize;
            for c in arr {
                if c.get("httpOnly").and_then(|v| v.as_bool()).unwrap_or(false) {
                    ho += 1;
                }
                if c.get("secure").and_then(|v| v.as_bool()).unwrap_or(false) {
                    sec += 1;
                }
                if c.get("session").and_then(|v| v.as_bool()).unwrap_or(false) {
                    ses += 1;
                }
            }
            (arr.len(), ho, sec, ses)
        })
        .unwrap_or((0, 0, 0, 0));

    let storage_script = r#"(() => {
  const dump = (st) => {
    const out = {};
    try {
      const n = Math.min(st.length, 100);
      for (let i = 0; i < n; i++) {
        const k = st.key(i);
        if (k !== null) out[k] = String(st.getItem(k) || '').slice(0, 2048);
      }
    } catch (e) {
      out._error = String(e);
    }
    return out;
  };
  return {
    origin: location.origin,
    url: location.href,
    localStorage: dump(window.localStorage),
    sessionStorage: dump(window.sessionStorage)
  };
})()"#;
    let storage = sess
        .eval_value(storage_script, false)
        .unwrap_or_else(|e| json!({ "origin": "", "url": tab.url, "error": e }));

    Ok(json!({
        "tabId": tab.id,
        "url": storage.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url),
        "origin": storage.get("origin").and_then(|v| v.as_str()).unwrap_or(""),
        "cookieCount": total_cookies,
        "cookieSummary": {
            "total": total_cookies,
            "httpOnly": http_only_count,
            "secure": secure_count,
            "session": session_count
        },
        "cookies": cookies,
        "localStorage": storage.get("localStorage").cloned().unwrap_or_else(|| json!({})),
        "sessionStorage": storage.get("sessionStorage").cloned().unwrap_or_else(|| json!({}))
    }))
}

pub fn navigate_tab(
    tab: &BrowserTabDto,
    action: &str,
    url: Option<&str>,
    wait_ms: u64,
    wait_until: &str,
) -> Result<Value, String> {
    let mut sess = CdpSession::connect(&tab.ws_url, 25)?;
    let _ = sess.call("Page.enable", json!({}));

    let act = action.trim().to_ascii_lowercase();
    let mut same_document = false;
    match act.as_str() {
        "reload" => {
            let _ = sess.call("Page.reload", json!({ "ignoreCache": false }))?;
        }
        "back" | "forward" => {
            let hist = sess.call("Page.getNavigationHistory", json!({}))?;
            let idx = hist
                .get("currentIndex")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let entries = hist
                .get("entries")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Navigation history unavailable.".to_string())?;
            let target_idx = if act == "back" { idx - 1 } else { idx + 1 };
            if target_idx < 0 || (target_idx as usize) >= entries.len() {
                return Err(format!("Cannot navigate {}: at history boundary.", act));
            }
            let entry_id = entries[target_idx as usize]
                .get("id")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "Missing navigation history entry id.".to_string())?;
            let _ = sess.call("Page.navigateToHistoryEntry", json!({ "entryId": entry_id }))?;
        }
        "" | "goto" => {
            let target = validate_navigable_url(
                url.ok_or_else(|| "Missing required parameter 'url' for navigation.".to_string())?,
            )?;
            let nav_res = sess.call("Page.navigate", json!({ "url": target }))?;
            if let Some(err_text) = nav_res.get("errorText").and_then(|v| v.as_str()) {
                if !err_text.is_empty() {
                    return Err(format!("Navigation failed: {}", err_text));
                }
            }
            // Chrome omits `loaderId` on same-document #hash fragment navigations (no loadEventFired)
            if nav_res.get("loaderId").and_then(|v| v.as_str()).is_none() {
                same_document = true;
            }
        }
        other => {
            return Err(format!(
                "Unsupported browser_navigate action '{}'. Expected: goto | reload | back | forward.",
                other
            ));
        }
    }

    let outcome = if let Some(d) = sess.take_dialog() {
        NavWaitOutcome {
            load_event_fired: false,
            dom_content_loaded: false,
            dialog: Some(d),
        }
    } else if same_document {
        std::thread::sleep(Duration::from_millis(180));
        NavWaitOutcome {
            load_event_fired: true,
            dom_content_loaded: true,
            dialog: sess.poll_dialog_event(120),
        }
    } else {
        let out = sess.wait_for_navigation_settled(wait_until, wait_ms);
        if out.dialog.is_none() {
            std::thread::sleep(Duration::from_millis(220));
        }
        out
    };

    if let Some(dialog) = outcome.dialog {
        return Ok(json!({
            "tabId": tab.id,
            "action": if act.is_empty() { "goto" } else { act.as_str() },
            "loadEventFired": outcome.load_event_fired,
            "domContentLoaded": outcome.dom_content_loaded,
            "sameDocument": same_document,
            "url": dialog.get("url").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(&tab.url),
            "title": tab.title,
            "readyState": "dialog_open",
            "dialog": dialog
        }));
    }

    let meta = sess
        .eval_value(
            "({ url: location.href, title: document.title || '', readyState: document.readyState || '' })",
            false,
        )
        .unwrap_or_else(|_| json!({ "url": tab.url, "title": tab.title, "readyState": "" }));

    Ok(json!({
        "tabId": tab.id,
        "action": if act.is_empty() { "goto" } else { act.as_str() },
        "loadEventFired": outcome.load_event_fired,
        "domContentLoaded": outcome.dom_content_loaded,
        "sameDocument": same_document,
        "url": meta.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url),
        "title": meta.get("title").and_then(|v| v.as_str()).unwrap_or(""),
        "readyState": meta.get("readyState").and_then(|v| v.as_str()).unwrap_or("")
    }))
}

fn dispatch_cdp_click(sess: &mut CdpSession, x: f64, y: f64) -> Result<(), String> {
    let _ = sess.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseMoved", "x": x, "y": y, "button": "none", "clickCount": 0 }),
    )?;
    let _ = sess.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1 }),
    )?;
    let _ = sess.call(
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1 }),
    )?;
    Ok(())
}

/// Parses key chords such as `Enter`, `Control+a`, `Meta+a`, `Shift+Enter`, `Alt+ArrowLeft`.
/// Returns `(modifiers_bitmask, base_key)` where CDP modifiers are Alt=1, Ctrl=2, Meta=4, Shift=8.
pub fn parse_key_chord(raw: &str) -> (u8, String) {
    let trimmed = raw.trim();
    if trimmed == "+" {
        return (0, "+".to_string());
    }
    let parts: Vec<&str> = trimmed.split('+').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return (0, trimmed.to_string());
    }
    let mut mods: u8 = 0;
    let base = parts.last().copied().unwrap_or(trimmed);
    for &part in &parts[..parts.len() - 1] {
        match part.to_ascii_lowercase().as_str() {
            "alt" | "option" => mods |= 1,
            "ctrl" | "control" => mods |= 2,
            "meta" | "cmd" | "command" | "super" => mods |= 4,
            "shift" => mods |= 8,
            _ => {}
        }
    }
    (mods, base.to_string())
}

fn dispatch_cdp_key(sess: &mut CdpSession, raw_key: &str) -> Result<(), String> {
    let (modifiers, base_key) = parse_key_chord(raw_key);
    let key = base_key.as_str();
    let (key_name, code, vk, text) = match key {
        "Enter" | "Return" => ("Enter", "Enter", 13, if modifiers == 0 { Some("\r") } else { None }),
        "Tab" => ("Tab", "Tab", 9, None),
        "Escape" | "Esc" => ("Escape", "Escape", 27, None),
        "Backspace" => ("Backspace", "Backspace", 8, None),
        "Delete" => ("Delete", "Delete", 46, None),
        "Space" | " " => (" ", "Space", 32, if modifiers == 0 { Some(" ") } else { None }),
        "ArrowDown" => ("ArrowDown", "ArrowDown", 40, None),
        "ArrowUp" => ("ArrowUp", "ArrowUp", 38, None),
        "ArrowLeft" => ("ArrowLeft", "ArrowLeft", 37, None),
        "ArrowRight" => ("ArrowRight", "ArrowRight", 39, None),
        "Home" => ("Home", "Home", 36, None),
        "End" => ("End", "End", 35, None),
        "PageUp" => ("PageUp", "PageUp", 33, None),
        "PageDown" => ("PageDown", "PageDown", 34, None),
        other if other.len() == 1 => {
            let b = other.as_bytes()[0];
            let vk_code = if b.is_ascii_alphabetic() {
                b.to_ascii_uppercase() as i64
            } else if b.is_ascii_digit() {
                b as i64
            } else {
                0
            };
            let send_text = if (modifiers & (1 | 2 | 4)) == 0 {
                Some(other)
            } else {
                None
            };
            (other, other, vk_code, send_text)
        }
        other => (other, other, 0, None),
    };

    let mut down = json!({
        "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
        "key": key_name,
        "code": code,
        "modifiers": modifiers,
        "windowsVirtualKeyCode": vk,
        "nativeVirtualKeyCode": vk
    });
    if let Some(t) = text {
        down["text"] = json!(t);
        down["unmodifiedText"] = json!(t);
    }
    let _ = sess.call("Input.dispatchKeyEvent", down)?;
    let _ = sess.call(
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyUp",
            "key": key_name,
            "code": code,
            "modifiers": modifiers,
            "windowsVirtualKeyCode": vk,
            "nativeVirtualKeyCode": vk
        }),
    )?;
    Ok(())
}

pub struct InteractArgs<'a> {
    pub action: &'a str,
    pub selector: Option<&'a str>,
    pub text: Option<&'a str>,
    pub value: Option<&'a str>,
    pub key: Option<&'a str>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub delta_y: Option<f64>,
    pub submit: bool,
    pub clear: Option<bool>,
    pub prompt_text: Option<&'a str>,
}

pub fn interact_tab(tab: &BrowserTabDto, args: &InteractArgs<'_>) -> Result<Value, String> {
    let mut sess = CdpSession::connect(&tab.ws_url, DEFAULT_CDP_TIMEOUT_SECS)?;
    if let Some(pt) = args.prompt_text {
        sess.set_dialog_policy(DialogPolicy::Accept(Some(pt.to_string())));
    }
    let act = args.action.trim().to_ascii_lowercase();

    match act.as_str() {
        "accept_dialog" | "dismiss_dialog" => {
            let _ = sess.call("Page.enable", json!({}));
            let accept = act == "accept_dialog";
            let mut params = json!({ "accept": accept });
            if accept {
                if let Some(pt) = args.prompt_text.or(args.value).or(args.text) {
                    params["promptText"] = json!(pt);
                }
            }
            let already_closed = match sess.call("Page.handleJavaScriptDialog", params) {
                Ok(_) => false,
                Err(e) if e.contains("No dialog is showing") => true,
                Err(e) => return Err(e),
            };
            std::thread::sleep(Duration::from_millis(150));
            let meta = sess
                .eval_value("({ url: location.href, title: document.title || '' })", false)
                .unwrap_or_else(|_| json!({ "url": tab.url, "title": tab.title }));
            Ok(json!({
                "tabId": tab.id,
                "action": act,
                "accepted": accept,
                "alreadyClosed": already_closed,
                "url": meta.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url),
                "title": meta.get("title").and_then(|v| v.as_str()).unwrap_or("")
            }))
        }

        "click" => {
            let _ = sess.call("Page.enable", json!({}));
            let (cx, cy, matched_desc) = if let (Some(x), Some(y)) = (args.x, args.y) {
                (x, y, format!("coordinates ({:.0}, {:.0})", x, y))
            } else {
                let sel_json = serde_json::to_string(&args.selector.unwrap_or("")).unwrap();
                let txt_json = serde_json::to_string(&args.text.unwrap_or("")).unwrap();
                let locate_script = format!(
                    r#"(() => {{
  const sel = {sel};
  const txt = {txt}.trim().toLowerCase();
  const isVisible = (e) => {{
    if (!e) return false;
    const r = e.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(e);
    return s.visibility !== 'hidden' && s.display !== 'none' && parseFloat(s.opacity || '1') > 0;
  }};
  let el = null;
  if (sel) {{
    el = document.querySelector(sel);
    if (!el) return {{ found: false, reason: 'not_found' }};
  }} else if (txt) {{
    const all = Array.from(document.querySelectorAll('a,button,[role="button"],input[type="submit"],input[type="button"],label,summary'))
      .filter(isVisible);
    const labelOf = (c) => (c.innerText || c.value || c.getAttribute('aria-label') || '').trim().toLowerCase();
    el = all.find(c => labelOf(c) === txt) || all.find(c => labelOf(c).includes(txt));
    if (!el) return {{ found: false, reason: 'not_found' }};
  }} else {{
    return {{ found: false, reason: 'missing_target' }};
  }}
  el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) {{
    return {{ found: false, reason: 'zero_size' }};
  }}
  return {{
    found: true,
    x: r.left + r.width / 2,
    y: r.top + r.height / 2,
    tag: el.tagName.toLowerCase(),
    label: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 80)
  }};
}})()"#,
                    sel = sel_json,
                    txt = txt_json
                );
                let loc = sess.eval_value(&locate_script, false)?;
                if !loc.get("found").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let reason = loc.get("reason").and_then(|v| v.as_str()).unwrap_or("not_found");
                    return Err(match reason {
                        "zero_size" => format!(
                            "Matched element for selector='{}' text='{}' is hidden or has zero size (0x0).",
                            args.selector.unwrap_or(""),
                            args.text.unwrap_or("")
                        ),
                        "missing_target" => {
                            "Click requires 'selector', 'text', or coordinates ('x' and 'y').".to_string()
                        }
                        _ => format!(
                            "No clickable visible element matched selector='{}' text='{}'.",
                            args.selector.unwrap_or(""),
                            args.text.unwrap_or("")
                        ),
                    });
                }
                let x = loc.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let y = loc.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let desc = format!(
                    "<{}> {}",
                    loc.get("tag").and_then(|v| v.as_str()).unwrap_or("el"),
                    loc.get("label").and_then(|v| v.as_str()).unwrap_or("")
                );
                (x, y, desc)
            };

            dispatch_cdp_click(&mut sess, cx, cy)?;
            if let Some(dialog) = sess.take_dialog().or_else(|| sess.poll_dialog_event(400)) {
                return Ok(json!({
                    "tabId": tab.id,
                    "action": "click",
                    "target": matched_desc.trim(),
                    "x": cx.round(),
                    "y": cy.round(),
                    "url": tab.url,
                    "title": tab.title,
                    "dialog": dialog
                }));
            }
            let meta = sess
                .eval_value("({ url: location.href, title: document.title || '' })", false)
                .unwrap_or_else(|_| json!({ "url": tab.url, "title": tab.title }));
            Ok(json!({
                "tabId": tab.id,
                "action": "click",
                "target": matched_desc.trim(),
                "x": cx.round(),
                "y": cy.round(),
                "url": meta.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url),
                "title": meta.get("title").and_then(|v| v.as_str()).unwrap_or("")
            }))
        }

        "fill" | "type" => {
            let selector = args
                .selector
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing required parameter 'selector' for fill/type.".to_string())?;
            let val = args.value.or(args.text).unwrap_or("");
            let should_clear = args.clear.unwrap_or(act == "fill");
            let sel_json = serde_json::to_string(selector).unwrap();
            let prep_script = format!(
                r#"(() => {{
  const el = document.querySelector({sel});
  if (!el) return {{ found: false, reason: 'not_found' }};
  el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) return {{ found: false, reason: 'zero_size' }};
  el.focus();
  if ({clear}) {{
    if (el.isContentEditable) {{
      el.textContent = '';
      el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    }} else if ('value' in el) {{
      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (setter) setter.call(el, '');
      else el.value = '';
      el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    }}
  }} else if ('setSelectionRange' in el && typeof el.value === 'string') {{
    const end = el.value.length;
    try {{ el.setSelectionRange(end, end); }} catch {{}}
  }}
  return {{ found: true, x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName.toLowerCase() }};
}})()"#,
                sel = sel_json,
                clear = if should_clear { "true" } else { "false" }
            );
            let loc = sess.eval_value(&prep_script, false)?;
            if !loc.get("found").and_then(|v| v.as_bool()).unwrap_or(false) {
                let reason = loc.get("reason").and_then(|v| v.as_str()).unwrap_or("not_found");
                return Err(if reason == "zero_size" {
                    format!("Input element '{}' is hidden or has zero size (0x0).", selector)
                } else {
                    format!("No input element matched selector '{}'.", selector)
                });
            }
            if should_clear {
                let cx = loc.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let cy = loc.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                dispatch_cdp_click(&mut sess, cx, cy)?;
            }
            if !val.is_empty() {
                let _ = sess.call("Input.insertText", json!({ "text": val }))?;
            }
            // Dispatch change event for listeners expecting blur/change
            let change_script = format!(
                "(() => {{ const el = document.querySelector({}); if (el) el.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()",
                sel_json
            );
            let _ = sess.eval_value(&change_script, false);
            if args.submit {
                let _ = sess.call("Page.enable", json!({}));
                dispatch_cdp_key(&mut sess, "Enter")?;
                if let Some(dialog) = sess.take_dialog().or_else(|| sess.poll_dialog_event(450)) {
                    return Ok(json!({
                        "tabId": tab.id,
                        "action": act,
                        "selector": selector,
                        "cleared": should_clear,
                        "charsInserted": val.chars().count(),
                        "submitted": true,
                        "url": tab.url,
                        "title": tab.title,
                        "dialog": dialog
                    }));
                }
            } else {
                std::thread::sleep(Duration::from_millis(150));
            }
            let meta = sess
                .eval_value("({ url: location.href, title: document.title || '' })", false)
                .unwrap_or_else(|_| json!({ "url": tab.url, "title": tab.title }));
            Ok(json!({
                "tabId": tab.id,
                "action": act,
                "selector": selector,
                "cleared": should_clear,
                "charsInserted": val.chars().count(),
                "submitted": args.submit,
                "url": meta.get("url").and_then(|v| v.as_str()).unwrap_or(&tab.url),
                "title": meta.get("title").and_then(|v| v.as_str()).unwrap_or("")
            }))
        }

        "press" => {
            let key = args
                .key
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing required parameter 'key' for press (e.g. Enter, Escape, Control+a, Meta+a).".to_string())?;
            if let Some(sel) = args.selector.map(str::trim).filter(|s| !s.is_empty()) {
                let focus_script = format!(
                    "(() => {{ const el = document.querySelector({}); if (el) el.focus(); }})()",
                    serde_json::to_string(sel).unwrap()
                );
                let _ = sess.eval_value(&focus_script, false);
            }
            let _ = sess.call("Page.enable", json!({}));
            dispatch_cdp_key(&mut sess, key)?;
            if let Some(dialog) = sess.take_dialog().or_else(|| sess.poll_dialog_event(280)) {
                return Ok(json!({
                    "tabId": tab.id,
                    "action": "press",
                    "key": key,
                    "dialog": dialog
                }));
            }
            Ok(json!({ "tabId": tab.id, "action": "press", "key": key }))
        }

        "select" => {
            let selector = args
                .selector
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing required parameter 'selector' for select.".to_string())?;
            let val = args
                .value
                .or(args.text)
                .ok_or_else(|| "Missing required parameter 'value' for select.".to_string())?;
            let sel_json = serde_json::to_string(selector).unwrap();
            let val_json = serde_json::to_string(val).unwrap();
            let script = format!(
                r#"(() => {{
  const el = document.querySelector({sel});
  if (!el || el.tagName !== 'SELECT') return {{ ok: false, error: 'Select element not found' }};
  const target = {val};
  const opt = Array.from(el.options).find(o => o.value === target || o.text.trim() === target);
  if (!opt) return {{ ok: false, error: 'Option not found' }};
  el.value = opt.value;
  el.dispatchEvent(new Event('input', {{ bubbles: true }}));
  el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  return {{ ok: true, value: opt.value, text: opt.text.trim() }};
}})()"#,
                sel = sel_json,
                val = val_json
            );
            let res = sess.eval_value(&script, false)?;
            if !res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Err(res
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Failed to select option.")
                    .to_string());
            }
            Ok(json!({
                "tabId": tab.id,
                "action": "select",
                "selector": selector,
                "selectedValue": res.get("value"),
                "selectedText": res.get("text")
            }))
        }

        "scroll" => {
            let dy = args.delta_y.unwrap_or(600.0);
            let script = if let Some(sel) = args.selector.map(str::trim).filter(|s| !s.is_empty()) {
                format!(
                    "(() => {{ const el = document.querySelector({}); if (!el) return {{ found: false }}; el.scrollIntoView({{ block: 'center', behavior: 'instant' }}); return {{ found: true, scrollY: Math.round(window.scrollY) }}; }})()",
                    serde_json::to_string(sel).unwrap()
                )
            } else {
                format!(
                    "(() => {{ window.scrollBy(0, {}); return {{ found: true, scrollY: Math.round(window.scrollY) }}; }})()",
                    dy
                )
            };
            let res = sess.eval_value(&script, false)?;
            if !res.get("found").and_then(|v| v.as_bool()).unwrap_or(true) {
                return Err(format!(
                    "No element matched selector '{}' for scroll.",
                    args.selector.unwrap_or("")
                ));
            }
            Ok(json!({
                "tabId": tab.id,
                "action": "scroll",
                "scrollY": res.get("scrollY").and_then(|v| v.as_i64()).unwrap_or(0)
            }))
        }

        _ => Err(format!(
            "Unsupported browser_interact action '{}'. Expected: click | fill | type | press | select | scroll | accept_dialog | dismiss_dialog.",
            args.action
        )),
    }
}

pub fn eval_js(tab: &BrowserTabDto, expression: &str, await_promise: bool) -> Result<Value, String> {
    if expression.trim().is_empty() {
        return Err("JavaScript expression cannot be empty.".to_string());
    }
    let mut sess = CdpSession::connect(&tab.ws_url, 20)?;
    let val = sess.eval_value(expression, await_promise)?;
    Ok(json!({
        "tabId": tab.id,
        "url": tab.url,
        "result": val
    }))
}

#[cfg(test)]
mod browser_cdp_tests {
    use super::*;

    #[test]
    fn validates_navigable_urls_and_blocks_dangerous_schemes() {
        assert_eq!(
            validate_navigable_url("https://example.com/login").unwrap(),
            "https://example.com/login"
        );
        assert_eq!(
            validate_navigable_url("http://127.0.0.1:8080/test").unwrap(),
            "http://127.0.0.1:8080/test"
        );
        assert_eq!(validate_navigable_url("about:blank").unwrap(), "about:blank");
        assert!(validate_navigable_url("file:///etc/passwd").is_err());
        assert!(validate_navigable_url("chrome://settings").is_err());
        assert!(validate_navigable_url("javascript:alert(1)").is_err());
        assert!(validate_navigable_url("").is_err());
    }

    #[test]
    fn refuses_non_loopback_cdp_websocket_hosts() {
        let (port, path) =
            parse_loopback_ws_url("ws://127.0.0.1:9222/devtools/page/ABC123").unwrap();
        assert_eq!(port, 9222);
        assert_eq!(path, "/devtools/page/ABC123");
        assert!(parse_loopback_ws_url("ws://192.168.1.50:9222/devtools/page/ABC").is_err());
        assert!(parse_loopback_ws_url("wss://evil.example/ws").is_err());
    }

    #[test]
    fn rfc6455_accept_key_matches_standard_test_vector() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn chunked_http_decoder_handles_multiple_chunks() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let decoded = read_chunked_body(&mut cursor, MAX_WS_MESSAGE_BYTES).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Wikipedia in\r\n\r\nchunks.");
    }

    #[test]
    fn chunked_http_decoder_rejects_oversized_chunk_before_allocation() {
        let raw = b"ffffffff\r\nabcd\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        assert!(read_chunked_body(&mut cursor, 1024).is_err());
    }

    #[test]
    fn pure_rust_cdp_websocket_client_roundtrips_with_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut key = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        key = v.trim().to_string();
                    }
                }
            }
            let accept = compute_ws_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept
            );
            stream.write_all(resp.as_bytes()).unwrap();

            // Read masked client text frame
            let mut h2 = [0u8; 2];
            reader.read_exact(&mut h2).unwrap();
            let len = (h2[1] & 0x7f) as usize;
            let mut mask = [0u8; 4];
            reader.read_exact(&mut mask).unwrap();
            let mut payload = vec![0u8; len];
            reader.read_exact(&mut payload).unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            let req: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(req["method"], "Page.getLayoutMetrics");
            let id = req["id"].as_u64().unwrap();

            // Send an unrelated CDP event first, then the matching response
            let evt = r#"{"method":"Page.frameNavigated","params":{}}"#;
            let mut evt_frame = vec![0x81, evt.len() as u8];
            evt_frame.extend_from_slice(evt.as_bytes());
            stream.write_all(&evt_frame).unwrap();

            let reply = format!(
                r#"{{"id":{},"result":{{"cssLayoutViewport":{{"clientWidth":1280,"clientHeight":720}}}}}}"#,
                id
            );
            let mut rep_frame = vec![0x81, reply.len() as u8];
            rep_frame.extend_from_slice(reply.as_bytes());
            stream.write_all(&rep_frame).unwrap();
        });

        let ws_url = format!("ws://127.0.0.1:{}/devtools/page/TEST1", port);
        let mut sess = CdpSession::connect(&ws_url, 5).unwrap();
        let res = sess.call("Page.getLayoutMetrics", json!({})).unwrap();
        assert_eq!(res["cssLayoutViewport"]["clientWidth"], 1280);
        assert_eq!(res["cssLayoutViewport"]["clientHeight"], 720);
        handle.join().unwrap();
    }

    #[test]
    fn validates_tab_ids_and_blocks_path_injection() {
        assert_eq!(validate_tab_id("AB12_cd-34").unwrap(), "AB12_cd-34");
        assert!(validate_tab_id("").is_err());
        assert!(validate_tab_id("../version").is_err());
        assert!(validate_tab_id("TAB1?foo=bar").is_err());
        assert!(validate_tab_id("TAB1\r\nX-Injected: 1").is_err());
    }

    #[test]
    fn parses_key_chords_and_screenshot_formats_strictly() {
        assert_eq!(parse_key_chord("Enter"), (0, "Enter".to_string()));
        assert_eq!(parse_key_chord("Control+a"), (2, "a".to_string()));
        assert_eq!(parse_key_chord("Meta+Shift+z"), (12, "z".to_string()));
        assert_eq!(parse_key_chord("Alt+ArrowLeft"), (1, "ArrowLeft".to_string()));
        assert_eq!(parse_key_chord("+"), (0, "+".to_string()));

        assert_eq!(validate_screenshot_format("png").unwrap(), "png");
        assert_eq!(validate_screenshot_format("JPG").unwrap(), "jpeg");
        assert!(validate_screenshot_format("webp").is_err());
    }

    #[test]
    fn cdp_navigation_wait_stops_immediately_on_javascript_dialog_event() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut key = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        key = v.trim().to_string();
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                compute_ws_accept(&key)
            );
            stream.write_all(resp.as_bytes()).unwrap();

            // Emit a JS alert dialog opening event without ever sending loadEventFired
            let evt = r#"{"method":"Page.javascriptDialogOpening","params":{"type":"alert","message":"XSS_1337","url":"https://target.test/"}}"#;
            let mut frame = vec![0x81, 126];
            frame.extend_from_slice(&(evt.len() as u16).to_be_bytes());
            frame.extend_from_slice(evt.as_bytes());
            stream.write_all(&frame).unwrap();
            let _ = stream.flush();

            // Read the client's automatic Page.handleJavaScriptDialog request and acknowledge it
            let mut h2 = [0u8; 2];
            if reader.read_exact(&mut h2).is_ok() {
                let len = (h2[1] & 0x7f) as usize;
                let mut mask = [0u8; 4];
                if reader.read_exact(&mut mask).is_ok() {
                    let mut payload = vec![0u8; len];
                    if reader.read_exact(&mut payload).is_ok() {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i & 3];
                        }
                        if let Ok(req) = serde_json::from_slice::<Value>(&payload) {
                            assert_eq!(req["method"], "Page.handleJavaScriptDialog");
                            assert_eq!(req["params"]["accept"], true);
                            let id = req["id"].as_u64().unwrap();
                            let rep = format!(r#"{{"id":{},"result":{{}}}}"#, id);
                            let mut rep_frame = vec![0x81, rep.len() as u8];
                            rep_frame.extend_from_slice(rep.as_bytes());
                            let _ = stream.write_all(&rep_frame);
                            let _ = stream.flush();
                        }
                    }
                }
            }
        });

        let ws_url = format!("ws://127.0.0.1:{}/devtools/page/DIALOG1", port);
        let mut sess = CdpSession::connect(&ws_url, 5).unwrap();
        let t0 = Instant::now();
        let outcome = sess.wait_for_navigation_settled("load", 10_000);
        assert!(t0.elapsed() < Duration::from_secs(2), "Must return immediately on JS dialog");
        let dlg = outcome.dialog.expect("expected dialog info");
        assert_eq!(dlg["type"], "alert");
        assert_eq!(dlg["message"], "XSS_1337");
        assert_eq!(dlg["handled"], "accepted");
        handle.join().unwrap();
    }
}
