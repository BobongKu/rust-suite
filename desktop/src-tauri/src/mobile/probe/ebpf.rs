//! Android eBPF (`uprobes`) engine for zero-injection TLS plaintext & native tracing.
//!
//! Supports:
//! - Official `ecapture` v2.x (`android-arm64` / `android-amd64`) using lossless JSON Lines
//!   over `adb reverse` + loopback TCP (`--output tcp://127.0.0.1:<ephemeral>`), with
//!   `--text-source hook` and non-CO-RE fallback (`-b 2`) when `/sys/kernel/btf/vmlinux` is absent.
//! - Custom `rustsuite-ebpf-<abi>` agents emitting structured NDJSON lines on stdout.

use super::{format_hex_preview, now_timestamp_pair, ActiveProbeHandle, EventCallback, EventSink, ProbeEngine};
use super::super::android::{adb, sdk};
use super::super::types::{
    ActiveProbeDto, DeclarativeProbeSpec, MobileDeviceCapabilitiesDto, ProbeBackendKind,
    ProbeStatusState, RuntimeProbeEventDto,
};
use base64::Engine as _;
use std::io::{BufRead, BufReader, ErrorKind};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEbpfEvent {
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub pname: Option<String>,
    pub symbol: String,
    pub direction: String,
    pub remote: Option<String>,
    pub payload_bytes: Vec<u8>,
}

fn extract_comm_from_header(hdr: &str) -> Option<String> {
    let idx = hdr
        .find("Comm:")
        .map(|i| i + 5)
        .or_else(|| hdr.find("comm=").map(|i| i + 5))?;
    let rest = &hdr[idx..];
    let end = [" FD:", " fd=", " TID:", " tid=", " Dst:", " dst=", " Type:", " UUID:", " READ", " WRITE", " Received", " Sent", ","]
        .iter()
        .filter_map(|marker| rest.find(marker))
        .min()
        .unwrap_or(rest.len());
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_u32_any(v: Option<&serde_json::Value>) -> Option<u32> {
    let val = v?;
    val.as_u64()
        .map(|n| n as u32)
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
}

/// Splits an `ecapture` v2.x decoded text payload into `(header_line, raw_tls_bytes)`.
fn split_ecapture_text_payload(raw: &[u8]) -> (Option<String>, &[u8]) {
    if let Some(pos) = raw.iter().position(|&b| b == b'\n') {
        let hdr = String::from_utf8_lossy(&raw[..pos]).trim().to_string();
        if hdr.contains("PID:")
            || hdr.contains("Comm:")
            || hdr.contains("READ")
            || hdr.contains("WRITE")
            || hdr.contains("client_to_server")
            || hdr.contains("server_to_client")
        {
            return (Some(hdr), &raw[pos + 1..]);
        }
    }
    (None, raw)
}

/// Parses either:
/// 1) `ecapture` v2.x JSONL envelope (`{"log_type":"LOG_TYPE_EVENT","event_payload":{"text":{...}}}`)
/// 2) Custom flat NDJSON (`{"pid":123,"symbol":"SSL_write","direction":"write","payload_b64":"..."}`)
/// 3) Single-line `ecapture` text header fallback.
pub fn parse_ebpf_event_line(line: &str, max_bytes: usize) -> Option<ParsedEbpfEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            // 1) eCapture v2.x JSONL envelope
            if let Some(log_type) = val.get("log_type").and_then(|v| v.as_str()) {
                if log_type == "LOG_TYPE_PROCESS_LOG" {
                    return None;
                }
                if log_type == "LOG_TYPE_EVENT" {
                    let text_obj = val
                        .get("event_payload")
                        .and_then(|ep| ep.get("text"))?;
                    let mut pid = parse_u32_any(text_obj.get("pid"));
                    let mut tid = parse_u32_any(text_obj.get("tid"));
                    let mut pname = text_obj
                        .get("pname")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let b64 = text_obj.get("payload").and_then(|v| v.as_str())?;
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .ok()?;
                    let (hdr_opt, body_slice) = split_ecapture_text_payload(&decoded);
                    let mut direction = "event".to_string();
                    let mut remote = None;
                    if let (Some(dst_ip), Some(dst_port)) = (
                        text_obj.get("dst_ip").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
                        parse_u32_any(text_obj.get("dst_port")),
                    ) {
                        remote = Some(format!("{dst_ip}:{dst_port}"));
                    }
                    if let Some(ref hdr) = hdr_opt {
                        if pname.is_none() {
                            pname = extract_comm_from_header(hdr);
                        }
                        let hlower = hdr.to_ascii_lowercase();
                        if hlower.contains("client_to_server") {
                            direction = "write".to_string();
                        } else if hlower.contains("server_to_client") {
                            direction = "read".to_string();
                        } else if let Some((hpid, htid, _, hdir, hrem)) = parse_ecapture_header_line(hdr) {
                            if pid.is_none() {
                                pid = hpid;
                            }
                            if tid.is_none() {
                                tid = htid;
                            }
                            direction = hdir;
                            if remote.is_none() {
                                remote = hrem;
                            }
                        }
                    }
                    let symbol = if direction == "read" {
                        "SSL_read"
                    } else if direction == "write" {
                        "SSL_write"
                    } else {
                        "SSL_event"
                    }
                    .to_string();
                    let mut payload_bytes = body_slice.to_vec();
                    payload_bytes.truncate(max_bytes);
                    return Some(ParsedEbpfEvent {
                        pid,
                        tid,
                        pname,
                        symbol,
                        direction,
                        remote,
                        payload_bytes,
                    });
                }
            }

            // 2) Flat NDJSON (custom rustsuite-ebpf agent)
            let pid = parse_u32_any(val.get("pid"));
            let tid = parse_u32_any(val.get("tid"));
            let pname = val
                .get("pname")
                .or_else(|| val.get("comm"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let symbol = val
                .get("symbol")
                .or_else(|| val.get("func"))
                .and_then(|v| v.as_str())
                .unwrap_or("SSL_write")
                .to_string();
            let direction = val
                .get("direction")
                .or_else(|| val.get("dir"))
                .and_then(|v| v.as_str())
                .unwrap_or(if symbol.to_ascii_lowercase().contains("read") {
                    "read"
                } else {
                    "write"
                })
                .to_string();
            let remote = val
                .get("remote")
                .or_else(|| val.get("tuple"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let mut payload_bytes = if let Some(b64) = val.get("payload_b64").and_then(|v| v.as_str()) {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .unwrap_or_default()
            } else if let Some(text) = val
                .get("payload")
                .or_else(|| val.get("data"))
                .and_then(|v| v.as_str())
            {
                text.as_bytes().to_vec()
            } else {
                Vec::new()
            };
            payload_bytes.truncate(max_bytes);
            return Some(ParsedEbpfEvent {
                pid,
                tid,
                pname,
                symbol,
                direction,
                remote,
                payload_bytes,
            });
        }
    }

    parse_ecapture_header_line(trimmed).map(|(pid, tid, symbol, direction, remote)| ParsedEbpfEvent {
        pid,
        tid,
        pname: extract_comm_from_header(trimmed),
        symbol,
        direction,
        remote,
        payload_bytes: {
            let mut b = trimmed.as_bytes().to_vec();
            b.truncate(max_bytes);
            b
        },
    })
}

/// Parses an `ecapture` header line (supporting v0/v1/v2 text output formats).
fn parse_ecapture_header_line(trimmed: &str) -> Option<(Option<u32>, Option<u32>, String, String, Option<String>)> {
    let is_ecapture_hdr = (trimmed.contains("PID:") || trimmed.contains("pid="))
        && (trimmed.contains("Comm:")
            || trimmed.contains("comm=")
            || trimmed.contains("UUID:")
            || trimmed.contains("Type:")
            || trimmed.contains("Received")
            || trimmed.contains("Sent")
            || trimmed.contains("READ")
            || trimmed.contains("WRITE")
            || trimmed.contains("bytes from")
            || trimmed.contains("bytes to"));
    if !is_ecapture_hdr {
        return None;
    }

    let mut pid = None;
    let mut tid = None;
    let mut remote = None;
    let lower = trimmed.to_ascii_lowercase();
    let direction = if lower.contains("received")
        || lower.contains(" read ")
        || lower.contains("bytes from")
    {
        "read".to_string()
    } else if lower.contains("sent")
        || lower.contains(" write ")
        || lower.contains("bytes to")
    {
        "write".to_string()
    } else {
        "event".to_string()
    };

    for tok in trimmed.split([',', ' ']) {
        let t = tok.trim();
        if let Some(v) = t.strip_prefix("PID:").or_else(|| t.strip_prefix("pid=")) {
            pid = v.trim_end_matches(',').parse().ok();
        } else if let Some(v) = t.strip_prefix("TID:").or_else(|| t.strip_prefix("tid=")) {
            tid = v.trim_end_matches(',').parse().ok();
        } else if let Some(v) = t
            .strip_prefix("DstIP:")
            .or_else(|| t.strip_prefix("Dst:"))
            .or_else(|| t.strip_prefix("dst="))
            .or_else(|| t.strip_prefix("Tuple:"))
        {
            let clean = v.trim_end_matches(',');
            if !clean.is_empty() {
                remote = Some(clean.to_string());
            }
        }
    }
    let symbol = if direction == "read" {
        "SSL_read"
    } else {
        "SSL_write"
    }
    .to_string();

    Some((pid, tid, symbol, direction, remote))
}

/// Extracts an error message if an `ecapture` `LOG_TYPE_PROCESS_LOG` line reports `"level":"error"`.
fn extract_ecapture_process_error(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.contains("LOG_TYPE_PROCESS_LOG") {
        return None;
    }
    let val = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    let run_log = val.get("run_log").and_then(|v| v.as_str())?;
    if run_log.contains("\"level\":\"error\"") || run_log.contains("\"level\":\"fatal\"") {
        Some(run_log.trim().to_string())
    } else {
        None
    }
}

/// Stateful accumulator combining multi-line `ecapture` stdout header + decrypted body lines.
#[allow(dead_code)]
#[derive(Default)]
pub struct EcaptureTextAccumulator {
    pending: Option<(Option<u32>, Option<u32>, String, String, Option<String>)>,
    body: String,
}

#[allow(dead_code)]
impl EcaptureTextAccumulator {
    pub fn push_line(&mut self, line: &str, max_bytes: usize) -> Option<ParsedEbpfEvent> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let stripped = trimmed.trim();

        if stripped.starts_with('{') && stripped.ends_with('}') {
            if let Some(ev) = parse_ebpf_event_line(stripped, max_bytes) {
                let _ = self.flush(max_bytes);
                return Some(ev);
            }
            return None;
        }

        if let Some(hdr) = parse_ecapture_header_line(stripped) {
            let flushed = self.flush(max_bytes);
            self.pending = Some(hdr);
            self.body.clear();
            return flushed;
        }

        if self.pending.is_some() && self.body.len() < max_bytes {
            if !self.body.is_empty() {
                self.body.push('\n');
            }
            let remaining = max_bytes.saturating_sub(self.body.len());
            let mut take = trimmed.len().min(remaining);
            while take > 0 && !trimmed.is_char_boundary(take) {
                take -= 1;
            }
            self.body.push_str(&trimmed[..take]);
        }
        None
    }

    pub fn flush(&mut self, max_bytes: usize) -> Option<ParsedEbpfEvent> {
        let (pid, tid, symbol, direction, remote) = self.pending.take()?;
        let mut payload_bytes = self.body.trim().as_bytes().to_vec();
        payload_bytes.truncate(max_bytes);
        self.body.clear();
        Some(ParsedEbpfEvent {
            pid,
            tid,
            pname: None,
            symbol,
            direction,
            remote,
            payload_bytes,
        })
    }
}

const MAX_EBPF_LINE_BYTES: usize = 256 * 1024;

fn read_line_bounded<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut raw = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            let room = max_bytes.saturating_sub(raw.len());
            if room > 0 {
                raw.extend_from_slice(&available[..take.min(room)]);
            }
            reader.consume(take);
            total += take;
            break;
        }
        let len = available.len();
        let room = max_bytes.saturating_sub(raw.len());
        if room > 0 {
            raw.extend_from_slice(&available[..len.min(room)]);
        }
        reader.consume(len);
        total += len;
        if total > max_bytes * 4 {
            break;
        }
    }
    if total > 0 {
        *buf = String::from_utf8_lossy(&raw).into_owned();
    }
    Ok(total)
}

fn find_local_agent(abi: Option<&str>) -> Option<(PathBuf, bool)> {
    sdk::find_ebpf_agent_for_abi(abi)
}

fn android_ssl_version_flag(api_level: Option<u32>) -> Option<&'static str> {
    match api_level {
        Some(33) => Some("boringssl_a_13"),
        Some(34) => Some("boringssl_a_14"),
        Some(35) => Some("boringssl_a_15"),
        Some(36..) => Some("boringssl_a_16"),
        _ => None,
    }
}

/// Resolves the target TLS `.so` path using explicit path, `/proc/<pid>/maps` auto-discovery
/// (supporting app-bundled Flutter/Cronet/BoringSSL), or Android Conscrypt default.
pub fn resolve_target_libssl(
    adb_bin: &str,
    serial: &str,
    spec: &DeclarativeProbeSpec,
) -> String {
    let raw = spec.module_filter.as_deref().unwrap_or("auto").trim();
    if raw.starts_with('/') {
        return raw.to_string();
    }
    if let Some(pid) = spec.pid {
        if let Ok(libs) = adb::discover_process_tls_libraries(adb_bin, serial, pid) {
            if !libs.is_empty() {
                if raw.is_empty() || raw.eq_ignore_ascii_case("auto") {
                    return libs[0].clone();
                }
                let suffix = format!("/{raw}");
                if let Some(found) = libs.iter().find(|p| p.ends_with(&suffix)) {
                    return found.clone();
                }
            }
        }
    }
    if raw.is_empty() || raw.eq_ignore_ascii_case("auto") || raw == "libssl.so" {
        "/apex/com.android.conscrypt/lib64/libssl.so".to_string()
    } else {
        format!("/system/lib64/{raw}")
    }
}

pub struct EbpfUprobeEngine;

impl ProbeEngine for EbpfUprobeEngine {
    fn kind(&self) -> ProbeBackendKind {
        ProbeBackendKind::EbpfUprobe
    }

    fn description(&self) -> &'static str {
        "Zero-injection Linux kernel eBPF uprobes (GKI 5.10+, CO-RE or non-CO-RE -b 2) for TLS plaintext and native symbols."
    }
}

fn emit_parsed_event(sink: &EventSink, parsed: ParsedEbpfEvent) {
    let (ts_ms, time) = now_timestamp_pair();
    let payload_utf8 = String::from_utf8_lossy(&parsed.payload_bytes).to_string();
    let payload_hex = format_hex_preview(&parsed.payload_bytes, 256);
    let first_line = payload_utf8
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let summary_text = if let Some(ref rem) = parsed.remote {
        format!("{} -> {} ({}B) {}", parsed.symbol, rem, parsed.payload_bytes.len(), first_line)
    } else {
        format!("{} ({}B) {}", parsed.symbol, parsed.payload_bytes.len(), first_line)
    };
    let mut args_map = serde_json::Map::new();
    if let Some(ref rem) = parsed.remote {
        args_map.insert("remote".to_string(), serde_json::json!(rem));
    }
    if let Some(ref pn) = parsed.pname {
        args_map.insert("pname".to_string(), serde_json::json!(pn));
    }
    let args_json = if args_map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(args_map))
    };
    sink.try_emit(RuntimeProbeEventDto {
        id: 0,
        timestamp_ms: ts_ms,
        time,
        device_id: String::new(),
        probe_id: String::new(),
        backend: ProbeBackendKind::EbpfUprobe,
        probe_type: super::super::types::ProbeType::TlsPlaintext,
        app_id: parsed.pname,
        pid: parsed.pid,
        tid: parsed.tid,
        symbol: parsed.symbol,
        direction: Some(parsed.direction),
        summary: summary_text.chars().take(180).collect(),
        args_json,
        payload_utf8: if payload_utf8.is_empty() { None } else { Some(payload_utf8) },
        payload_hex: if payload_hex.is_empty() { None } else { Some(payload_hex) },
        payload_bytes: parsed.payload_bytes.len(),
        backtrace: Vec::new(),
        correlated_http_ids: Vec::new(),
        correlated_tcp_ids: Vec::new(),
    });
}

pub fn attach_ebpf_probe(
    probe_id: String,
    adb_bin: String,
    serial: String,
    caps: &MobileDeviceCapabilitiesDto,
    spec: &DeclarativeProbeSpec,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    if !adb::kernel_at_least(caps.kernel_version.as_deref(), 5, 10) {
        return Err(format!(
            "eBPF uprobe requires Android GKI kernel >= 5.10 (detected kernel='{}'). Use backend='jdwp_art' for ART/Java tracing or 'android_trace' for built-in ftrace.",
            caps.kernel_version.as_deref().unwrap_or("unknown"),
        ));
    }
    if !caps.root_capable {
        return Err(
            "eBPF uprobe requires a root-capable Android build (userdebug/eng emulator).".to_string(),
        );
    }

    // eBPF syscalls require root (uid=0). Run BEFORE `adb reverse` because restarting adbd drops reverse rules!
    let rooted = adb::ensure_adb_root(&adb_bin, &serial)?;
    if !rooted {
        return Err("Failed to elevate adbd to root (uid=0) required for eBPF uprobes.".to_string());
    }

    let abi = caps.abi.as_deref().unwrap_or("arm64-v8a");
    let local = find_local_agent(Some(abi));
    let is_ecapture = local.as_ref().map(|(_, ec)| *ec).unwrap_or(false);
    let remote_agent_path = if is_ecapture {
        "/data/local/tmp/ecapture"
    } else {
        "/data/local/tmp/rustsuite-ebpf"
    };

    if let Some((ref agent_file, _)) = local {
        let already_on_device = adb::adb_shell(
            &adb_bin,
            &serial,
            &["test", "-x", remote_agent_path],
            Duration::from_secs(4),
        )
        .map(|o| o.success())
        .unwrap_or(false);
        if !already_on_device {
            let src = agent_file.to_string_lossy().to_string();
            let push = adb::adb_exec(&adb_bin, &["-s", &serial, "push", &src, remote_agent_path], Duration::from_secs(30))?;
            if !push.success() {
                return Err(format!("Failed pushing eBPF agent: {}", push.stderr_lossy().trim()));
            }
            let _ = adb::adb_shell(&adb_bin, &serial, &["chmod", "755", remote_agent_path], Duration::from_secs(5));
        }
    } else {
        let ec_exists = adb::adb_shell(&adb_bin, &serial, &["test", "-x", "/data/local/tmp/ecapture"], Duration::from_secs(4))
            .map(|o| o.success())
            .unwrap_or(false);
        let rs_exists = adb::adb_shell(&adb_bin, &serial, &["test", "-x", "/data/local/tmp/rustsuite-ebpf"], Duration::from_secs(4))
            .map(|o| o.success())
            .unwrap_or(false);
        if !ec_exists && !rs_exists {
            return Err(format!(
                "No eBPF agent binary found in {} (expected ecapture-{abi} or rustsuite-ebpf-{abi}) or under /data/local/tmp/.",
                sdk::ebpf_agent_dir().display()
            ));
        }
    }

    let remote_is_ecapture = is_ecapture
        || adb::adb_shell(&adb_bin, &serial, &["test", "-x", "/data/local/tmp/ecapture"], Duration::from_secs(4))
            .map(|o| o.success())
            .unwrap_or(false);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let event_count = Arc::new(AtomicU64::new(0));
    let dropped_count = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Mutex::new(ProbeStatusState::Running));
    let last_error = Arc::new(Mutex::new(None));

    let sink = EventSink::new(
        probe_id.clone(),
        spec,
        ProbeBackendKind::EbpfUprobe,
        Arc::clone(&event_count),
        Arc::clone(&dropped_count),
        Arc::clone(&state),
        Arc::clone(&last_error),
        emit,
    );

    let max_bytes = spec.max_bytes_per_event;
    let started_at = now_timestamp_pair().1;
    let mode_tag = if caps.btf_available { "CO-RE" } else { "non-CO-RE" };
    let capture_mode = spec
        .capture_mode
        .as_deref()
        .unwrap_or("hook")
        .trim()
        .to_ascii_lowercase();
    let use_pcapng = capture_mode == "pcapng";
    let resolved_lib = resolve_target_libssl(&adb_bin, &serial, spec);
    let summary = format!(
        "eBPF {} ({mode_tag}, {}) module={resolved_lib}",
        if remote_is_ecapture { "ecapture" } else { "agent" },
        if use_pcapng { "pcapng" } else { "hook" },
    );

    if remote_is_ecapture {
        // Bind loopback TCP JSONL receiver and expose it to Android via `adb reverse`.
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Failed binding loopback eBPF JSONL listener: {e}"))?;
        let jsonl_port = listener
            .local_addr()
            .map_err(|e| format!("Failed reading eBPF listener addr: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed configuring nonblocking eBPF listener: {e}"))?;
        adb::reverse_tcp(&adb_bin, &serial, jsonl_port, jsonl_port)?;

        let pid_file = format!("/data/local/tmp/rs-ecap-{}.pid", probe_id.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_', ""));
        let safe_lib = resolved_lib.trim().to_string();
        if safe_lib.is_empty() || safe_lib.chars().any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '\n' | '\r' | '\'' | '"' | '\\' | ' ')) {
            let _ = adb::adb_exec(
                &adb_bin,
                &["-s", &serial, "reverse", "--remove", &format!("tcp:{jsonl_port}")],
                Duration::from_secs(4),
            );
            return Err(format!("Unsafe resolved TLS library path '{resolved_lib}'."));
        }
        let mut remote_args = vec![
            "/data/local/tmp/ecapture".to_string(),
            "tls".to_string(),
            "-m".to_string(),
            "text".to_string(),
            "--text-source".to_string(),
            if use_pcapng { "pcapng".to_string() } else { "hook".to_string() },
            "--output".to_string(),
            format!("tcp://127.0.0.1:{jsonl_port}"),
        ];
        if use_pcapng {
            remote_args.push("--text-http-events".to_string());
            if let Some(iface) = adb::detect_active_net_interface(&adb_bin, &serial) {
                remote_args.push("-i".to_string());
                remote_args.push(iface);
            }
        }
        if !caps.btf_available {
            remote_args.push("-b".to_string());
            remote_args.push("2".to_string());
        }
        if let Some(pid) = spec.pid {
            remote_args.push("-p".to_string());
            remote_args.push(pid.to_string());
        }
        remote_args.push(format!("--libssl={safe_lib}"));
        if let Some(ver) = android_ssl_version_flag(caps.api_level) {
            remote_args.push(format!("--ssl_version={ver}"));
        }

        let shell_cmd = format!("echo $$ > {pid_file}; exec {}", remote_args.join(" "));
        let mut cmd = Command::new(&adb_bin);
        cmd.arg("-s").arg(&serial).arg("shell").arg(&shell_cmd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = adb::adb_exec(
                    &adb_bin,
                    &["-s", &serial, "reverse", "--remove", &format!("tcp:{jsonl_port}")],
                    Duration::from_secs(4),
                );
                return Err(format!("Failed launching ecapture via adb: {e}"));
            }
        };

        let child_slot = Arc::new(Mutex::new(Some(child)));
        let child_for_cancel = Arc::clone(&child_slot);
        let adb_for_cancel = adb_bin.clone();
        let serial_for_cancel = serial.clone();
        let pid_file_for_cancel = pid_file.clone();
        let cancel: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let kill_cmd = format!(
                "if test -f {pf}; then P=$(cat {pf} 2>/dev/null); case \"$P\" in [0-9]*) kill \"$P\" 2>/dev/null || true;; esac; rm -f {pf}; fi",
                pf = pid_file_for_cancel
            );
            let _ = adb::adb_exec(
                &adb_for_cancel,
                &["-s", &serial_for_cancel, "shell", &kill_cmd],
                Duration::from_secs(3),
            );
            if let Some(mut ch) = child_for_cancel.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = ch.kill();
            }
        });

        let stop_clone = Arc::clone(&stop_flag);
        let join = thread::Builder::new()
            .name(format!("rustsuite-ecapture-{probe_id}"))
            .spawn(move || {
                let mut stream_opt = None;
                let accept_deadline = std::time::Instant::now() + Duration::from_secs(8);
                while !stop_clone.load(Ordering::Relaxed) && std::time::Instant::now() < accept_deadline {
                    match listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                            stream_opt = Some(s);
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(e) => {
                            sink.set_error(format!("eBPF JSONL accept failed: {e}"));
                            break;
                        }
                    }
                }

                if let Some(stream) = stream_opt {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while !stop_clone.load(Ordering::Relaxed) {
                        match read_line_bounded(&mut reader, &mut line, MAX_EBPF_LINE_BYTES) {
                            Ok(0) => break,
                            Ok(_) => {
                                if let Some(err_msg) = extract_ecapture_process_error(&line) {
                                    sink.set_error(err_msg);
                                    if line.contains("\"level\":\"fatal\"") {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(parsed) = parse_ebpf_event_line(&line, max_bytes) {
                                    emit_parsed_event(&sink, parsed);
                                }
                            }
                            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                } else if !stop_clone.load(Ordering::Relaxed) {
                    sink.set_error("Timed out waiting for ecapture JSONL TCP connection.".to_string());
                }

                let kill_cmd = format!(
                    "if test -f {pf}; then P=$(cat {pf} 2>/dev/null); case \"$P\" in [0-9]*) kill \"$P\" 2>/dev/null || true;; esac; rm -f {pf}; fi",
                    pf = pid_file
                );
                let _ = adb::adb_exec(&adb_bin, &["-s", &serial, "shell", &kill_cmd], Duration::from_secs(4));
                if let Some(mut ch) = child_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
                let _ = adb::adb_exec(
                    &adb_bin,
                    &["-s", &serial, "reverse", "--remove", &format!("tcp:{jsonl_port}")],
                    Duration::from_secs(4),
                );
                sink.set_stopped();
            })
            .map_err(|e| format!("Failed spawning ecapture JSONL reader thread: {e}"))?;

        return Ok(ActiveProbeHandle {
            stop_flag,
            cancel: Some(cancel),
            join: Some(join),
            local_forward_port: Some(jsonl_port),
            event_count,
            dropped_count,
            state,
            last_error,
            initial_dto: ActiveProbeDto {
                id: probe_id,
                device_id: spec.device_id.clone(),
                app_id: spec.app_id.clone(),
                pid: spec.pid,
                backend: ProbeBackendKind::EbpfUprobe,
                probe_type: spec.probe_type,
                state: ProbeStatusState::Running,
                started_at,
                event_count: 0,
                dropped_count: 0,
                last_error: None,
                summary,
            },
        });
    }

    // Custom `rustsuite-ebpf` NDJSON stdout mode
    let mut remote_args = vec!["/data/local/tmp/rustsuite-ebpf".to_string()];
    if let Some(pid) = spec.pid {
        remote_args.push("--pid".to_string());
        remote_args.push(pid.to_string());
    }
    if let Some(ref module) = spec.module_filter {
        remote_args.push("--module".to_string());
        remote_args.push(module.clone());
    }
    for sym in &spec.symbols {
        remote_args.push("--symbol".to_string());
        remote_args.push(sym.clone());
    }

    let mut cmd = Command::new(&adb_bin);
    cmd.arg("-s").arg(&serial).arg("exec-out");
    for arg in &remote_args {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed launching eBPF agent via adb: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed capturing eBPF agent stdout.".to_string())?;
    let stderr = child.stderr.take();
    let child_slot = Arc::new(Mutex::new(Some(child)));
    let child_for_cancel = Arc::clone(&child_slot);
    let cancel: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(mut ch) = child_for_cancel.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = ch.kill();
        }
    });
    if let Some(err_stream) = stderr {
        let _ = thread::Builder::new()
            .name(format!("rustsuite-ebpf-err-{probe_id}"))
            .spawn(move || {
                for _ in BufReader::new(err_stream).lines().take(2048) {}
            });
    }
    let stop_clone = Arc::clone(&stop_flag);
    let join = thread::Builder::new()
        .name(format!("rustsuite-ebpf-{probe_id}"))
        .spawn(move || {
            let mut acc = EcaptureTextAccumulator::default();
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while !stop_clone.load(Ordering::Relaxed) {
                match read_line_bounded(&mut reader, &mut line, MAX_EBPF_LINE_BYTES) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(parsed) = acc.push_line(&line, max_bytes) {
                            emit_parsed_event(&sink, parsed);
                        }
                    }
                }
            }
            if let Some(parsed) = acc.flush(max_bytes) {
                emit_parsed_event(&sink, parsed);
            }
            if let Some(mut ch) = child_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            sink.set_stopped();
        })
        .map_err(|e| format!("Failed spawning eBPF reader thread: {e}"))?;

    Ok(ActiveProbeHandle {
        stop_flag,
        cancel: Some(cancel),
        join: Some(join),
        local_forward_port: None,
        event_count,
        dropped_count,
        state,
        last_error,
        initial_dto: ActiveProbeDto {
            id: probe_id,
            device_id: spec.device_id.clone(),
            app_id: spec.app_id.clone(),
            pid: spec.pid,
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: spec.probe_type,
            state: ProbeStatusState::Running,
            started_at,
            event_count: 0,
            dropped_count: 0,
            last_error: None,
            summary,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ecapture_v2_jsonl_envelope_and_custom_ndjson() {
        // Real eCapture v2.12.2 JSONL format captured live from Android 15 kernel 6.6.30
        let raw_text = "[2026-12-22 01:47:44.156] PID:1583 TID:1947 Comm:Blocking Thread FD:0 WRITE (39 bytes):\nGET /api/me HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(raw_text.as_bytes());
        let line = format!(
            r#"{{"log_type":"LOG_TYPE_EVENT","event_payload":{{"capture_format":"CAPTURE_FORMAT_TEXT","text":{{"timestamp":"1797904064","uuid":"1583_1947_1","pid":"1583","pname":"Blocking Thread","length":127,"payload":"{payload_b64}"}}}}}}"#
        );
        let ev = parse_ebpf_event_line(&line, 4096).expect("parse ecapture v2 jsonl");
        assert_eq!(ev.pid, Some(1583));
        assert_eq!(ev.tid, Some(1947));
        assert_eq!(ev.pname.as_deref(), Some("Blocking Thread"));
        assert_eq!(ev.symbol, "SSL_write");
        assert_eq!(ev.direction, "write");
        assert!(String::from_utf8_lossy(&ev.payload_bytes).starts_with("GET /api/me HTTP/1.1"));

        // Process log lines are ignored cleanly
        let proc_log = r#"{"log_type":"LOG_TYPE_PROCESS_LOG","run_log":"{\"level\":\"info\"}\n","module":"tls"}"#;
        assert!(parse_ebpf_event_line(proc_log, 4096).is_none());

        // Custom flat NDJSON
        let http_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"POST /v1/login HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
        let ndjson = format!(
            r#"{{"pid":4321,"tid":99,"symbol":"SSL_write","direction":"write","remote":"93.184.216.34:443","payload_b64":"{http_b64}"}}"#
        );
        let ev2 = parse_ebpf_event_line(&ndjson, 4096).expect("parse ndjson");
        assert_eq!(ev2.pid, Some(4321));
        assert_eq!(ev2.remote.as_deref(), Some("93.184.216.34:443"));
    }

    #[test]
    fn accumulates_multiline_ecapture_tls_text() {
        let mut acc = EcaptureTextAccumulator::default();
        assert!(acc.push_line("[2026-12-22 10:00:00.000] PID:7777 TID:7778 Comm:curl Dst:93.184.216.34:443 READ (42 bytes):", 4096).is_none());
        assert!(acc.push_line("HTTP/1.1 200 OK", 4096).is_none());
        assert!(acc.push_line("Content-Type: text/html", 4096).is_none());
        let ev = acc.flush(4096).expect("flushed multiline event");
        assert_eq!(ev.pid, Some(7777));
        assert_eq!(ev.direction, "read");
        assert_eq!(ev.remote.as_deref(), Some("93.184.216.34:443"));
        let body = String::from_utf8_lossy(&ev.payload_bytes);
        assert!(body.contains("HTTP/1.1 200 OK"));
        assert!(body.contains("Content-Type: text/html"));
    }
}
