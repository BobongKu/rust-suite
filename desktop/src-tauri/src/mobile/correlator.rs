//! Correlates mobile runtime probe events with Rust Suite HTTP Proxy and TCP Stream histories,
//! and reassembles Zero-MITM eBPF TLS plaintext HTTP requests/responses directly into Proxy History.

use super::types::{ProbeBackendKind, RuntimeProbeEventDto};
use crate::AppState;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::log_entry::LogEntry;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};

const CORRELATION_WINDOW_MS: i64 = 3_000;
const MAX_CORRELATED_IDS: usize = 10;
const MAX_PENDING_EBPF_HTTP: usize = 128;
const PENDING_EBPF_TTL_SECS: u64 = 15;

struct PendingEbpfExchange {
    entry_id: u64,
    project_generation: u64,
    device_id: String,
    probe_id: String,
    pid: Option<u32>,
    tid: Option<u32>,
    remote: Option<String>,
    created_at: Instant,
}

#[derive(Default)]
pub struct EbpfHttpReassembler {
    pending: VecDeque<PendingEbpfExchange>,
}

impl EbpfHttpReassembler {
    pub fn clear(&mut self) {
        self.pending.clear();
    }

    fn prune(&mut self) {
        self.pending
            .retain(|p| p.created_at.elapsed().as_secs() < PENDING_EBPF_TTL_SECS);
        while self.pending.len() >= MAX_PENDING_EBPF_HTTP {
            self.pending.pop_front();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request(
        &mut self,
        entry_id: u64,
        project_generation: u64,
        device_id: String,
        probe_id: String,
        pid: Option<u32>,
        tid: Option<u32>,
        remote: Option<String>,
    ) {
        self.prune();
        self.pending.push_back(PendingEbpfExchange {
            entry_id,
            project_generation,
            device_id,
            probe_id,
            pid,
            tid,
            remote,
            created_at: Instant::now(),
        });
    }

    pub fn take_matching_request(
        &mut self,
        project_generation: u64,
        device_id: &str,
        probe_id: &str,
        pid: Option<u32>,
        tid: Option<u32>,
        remote: Option<&str>,
    ) -> Option<u64> {
        self.prune();
        let same_scope = |e: &PendingEbpfExchange| {
            e.project_generation == project_generation
                && e.device_id == device_id
                && e.probe_id == probe_id
        };
        // 1) Exact (scope, pid, tid) match
        if let (Some(p), Some(t)) = (pid, tid) {
            if let Some(pos) = self
                .pending
                .iter()
                .rposition(|e| same_scope(e) && e.pid == Some(p) && e.tid == Some(t))
            {
                return self.pending.remove(pos).map(|e| e.entry_id);
            }
        }
        // 2) Exact (scope, pid, remote) match
        if let (Some(p), Some(r)) = (pid, remote) {
            if let Some(pos) = self
                .pending
                .iter()
                .rposition(|e| same_scope(e) && e.pid == Some(p) && e.remote.as_deref() == Some(r))
            {
                return self.pending.remove(pos).map(|e| e.entry_id);
            }
        }
        None
    }
}

fn extract_request_line(s: &str) -> Option<(String, String)> {
    let first = s.trim_start().lines().next()?.trim();
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    const METHODS: &[&str] = &[
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    ];
    if !METHODS.contains(&method.as_str()) {
        return None;
    }
    let path_only = target.split('?').next().unwrap_or(target).to_ascii_lowercase();
    Some((method, path_only))
}

fn is_http_response_start(s: &str) -> bool {
    let trimmed = s.trim_start();
    trimmed.starts_with("HTTP/1.") || trimmed.starts_with("HTTP/2 ")
}

fn extract_host_port(payload: &str, remote_hint: Option<&str>) -> (String, i32) {
    for line in payload.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(val) = lower
            .strip_prefix("host:")
            .or_else(|| lower.strip_prefix(":authority:"))
        {
            let raw_val = &trimmed[trimmed.len() - val.len()..].trim();
            if !raw_val.is_empty() {
                if let Some((h, p)) = raw_val.rsplit_once(':') {
                    if let Ok(port) = p.parse::<i32>() {
                        return (h.trim_matches(|c| c == '[' || c == ']').to_string(), port);
                    }
                }
                return ((*raw_val).to_string(), 443);
            }
        }
    }
    if let Some(rem) = remote_hint {
        if let Some((h, p)) = rem.rsplit_once(':') {
            if let Ok(port) = p.parse::<i32>() {
                return (h.trim_matches(|c| c == '[' || c == ']').to_string(), port);
            }
        }
        return (rem.to_string(), 443);
    }
    ("unknown-ebpf-host".to_string(), 443)
}

/// Returns exact MITM-duplicate HTTP entry IDs (requiring same mobile origin + host + method + path).
fn find_exact_mitm_matches(
    state: &AppState,
    event: &RuntimeProbeEventDto,
    req_method: Option<&str>,
    req_path_only: Option<&str>,
    req_host: Option<&str>,
) -> Vec<u64> {
    let mut exact = Vec::new();
    let (Some(method), Some(path_only), Some(host)) = (req_method, req_path_only, req_host) else {
        return exact;
    };
    let host_lower = host.to_ascii_lowercase();
    if let Ok(entries) = state.entry_index.try_lock() {
        for (id, entry) in entries.iter().rev().take(200) {
            if entry.tool() == "Mobile-eBPF" {
                continue;
            }
            let proc_name = entry.client_process();
            let is_mobile_origin = proc_name.is_empty()
                || proc_name.starts_with("Android · ")
                || super::android::socket_map::is_emulator_host_process(&proc_name);
            if !is_mobile_origin {
                continue;
            }
            let entry_ms = entry
                .time()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if entry_ms > 0 && (event.timestamp_ms - entry_ms).abs() > CORRELATION_WINDOW_MS {
                continue;
            }
            let e_host = entry.service().host().to_ascii_lowercase();
            let e_method = entry.method().to_ascii_uppercase();
            let e_path_full = entry.path_and_query().to_ascii_lowercase();
            let e_path = e_path_full.split('?').next().unwrap_or(&e_path_full);
            if e_host == host_lower && e_method == method && e_path == path_only {
                exact.push(*id);
                if exact.len() >= MAX_CORRELATED_IDS {
                    break;
                }
            }
        }
    }
    exact
}

pub fn correlate_event_with_state(state: &AppState, event: &mut RuntimeProbeEventDto) {
    let payload_raw = event.payload_utf8.as_deref().unwrap_or("");
    let payload_lower = payload_raw.to_ascii_lowercase();
    let remote_hint = event
        .args_json
        .as_ref()
        .and_then(|v| v.get("remote"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 1) Candidate correlation against Proxy HTTP entries (strictly never used to suppress new entries on its own).
    let req_line = extract_request_line(payload_raw);
    let req_host = if req_line.is_some() {
        let (h, _) = extract_host_port(payload_raw, if remote_hint.is_empty() { None } else { Some(&remote_hint) });
        if h == "unknown-ebpf-host" { None } else { Some(h) }
    } else {
        None
    };

    if let Ok(entries) = state.entry_index.try_lock() {
        for (id, entry) in entries.iter().rev().take(200) {
            let entry_ms = entry
                .time()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let delta = (event.timestamp_ms - entry_ms).abs();
            if entry_ms > 0 && delta > CORRELATION_WINDOW_MS {
                continue;
            }
            let host = entry.service().host().to_ascii_lowercase();
            let path = entry.path_and_query().to_ascii_lowercase();
            let path_only = path.split('?').next().unwrap_or(&path);

            let host_hit = !host.is_empty()
                && (payload_lower.contains(&host) || remote_hint.contains(&host));
            let path_hit = !path_only.is_empty()
                && path_only != "/"
                && payload_lower.contains(path_only);

            let is_strong_candidate = if let Some((ref method, ref p)) = req_line {
                let e_method = entry.method().to_ascii_uppercase();
                let same_host = req_host
                    .as_deref()
                    .is_some_and(|rh| rh.eq_ignore_ascii_case(&host));
                same_host && e_method == *method && path_only == *p
            } else {
                host_hit && path_hit
            };

            if is_strong_candidate && !event.correlated_http_ids.contains(id) {
                event.correlated_http_ids.push(*id);
                if event.correlated_http_ids.len() >= MAX_CORRELATED_IDS {
                    break;
                }
            }
        }
    }

    // 2) Correlate against TCP stream history
    if !remote_hint.is_empty() {
        if let Ok(pkts) = state.tcp.history.try_lock() {
            for pkt in pkts.iter().rev().take(200) {
                let target_lower = pkt.target.to_ascii_lowercase();
                if !target_lower.is_empty()
                    && (remote_hint.contains(&target_lower)
                        || target_lower.contains(&remote_hint))
                {
                    if !event.correlated_tcp_ids.contains(&pkt.id) {
                        event.correlated_tcp_ids.push(pkt.id);
                        if event.correlated_tcp_ids.len() >= MAX_CORRELATED_IDS {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Correlates an event with existing Proxy/TCP records, and for Zero-MITM eBPF TLS events
/// that have no matching MITM entry, automatically reassembles HTTP requests/responses as
/// `Mobile-eBPF` `LogEntry` items inside Rust Suite's main Proxy HTTP History.
pub fn ingest_ebpf_event(state: &Arc<AppState>, event: &mut RuntimeProbeEventDto) {
    correlate_event_with_state(state, event);
    if event.backend != ProbeBackendKind::EbpfUprobe {
        return;
    }
    let Some(ref payload) = event.payload_utf8 else {
        return;
    };
    let remote = event
        .args_json
        .as_ref()
        .and_then(|v| v.get("remote"))
        .and_then(|v| v.as_str());

    let raw_proc_name = event
        .app_id
        .as_deref()
        .or_else(|| {
            event
                .args_json
                .as_ref()
                .and_then(|v| v.get("pname"))
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(pid) = event.pid {
        state
            .mobile
            .socket_tracker
            .record_ebpf_hint(pid, raw_proc_name, remote);
    }

    let resolved_name = event
        .pid
        .and_then(|pid| state.mobile.socket_tracker.resolve_pid_name(pid))
        .or_else(|| raw_proc_name.map(str::to_string));

    let project_gen = state.mobile.project_generation();

    if let Some((method, path_only)) = extract_request_line(payload) {
        let (host, port) = extract_host_port(payload, remote);
        let exact_matches = find_exact_mitm_matches(
            state,
            event,
            Some(&method),
            Some(&path_only),
            if host == "unknown-ebpf-host" { None } else { Some(host.as_str()) },
        );
        if !exact_matches.is_empty() {
            // Backfill real Android PID/package ONLY onto exact matching mobile MITM entries.
            let backfill_label = match resolved_name.as_deref() {
                Some(n) => format!("Android · {n}"),
                None => "Android · eBPF".to_string(),
            };
            let mut updated_dtos = Vec::new();
            if state.mobile.project_generation() == project_gen {
                if let Ok(idx) = state.entry_index.lock() {
                    for &corr_id in &exact_matches {
                        if let Some((_, entry)) = idx.iter().find(|(id, _)| *id == corr_id) {
                            let cur = entry.client_process();
                            if cur.is_empty()
                                || super::android::socket_map::is_emulator_host_process(&cur)
                            {
                                entry.set_client_process(Some(backfill_label.clone()));
                                if event.pid.is_some() {
                                    entry.set_client_pid(event.pid);
                                }
                                updated_dtos.push(crate::entry_to_summary_dto(corr_id, state, entry));
                            }
                        }
                    }
                }
            }
            if !updated_dtos.is_empty() {
                if let Some(app) = state.mobile.app_handle() {
                    use tauri::Emitter;
                    for dto in updated_dtos {
                        let _ = app.emit("traffic-added", dto);
                    }
                }
            }
            for id in exact_matches {
                if !event.correlated_http_ids.contains(&id) {
                    event.correlated_http_ids.push(id);
                }
            }
            return;
        }
        // Discard stale write if project switched during processing.
        if state.mobile.project_generation() != project_gen {
            return;
        }
        let svc = HttpService::new(host, port, true);
        let req_msg = HttpMessage::new(payload.as_bytes().to_vec());
        let entry = LogEntry::new("Mobile-eBPF".to_string(), svc, Some(req_msg));
        let proc_label = match resolved_name.as_deref() {
            Some(n) => format!("Android · {n}"),
            None => "Android · eBPF".to_string(),
        };
        entry.set_client_process(Some(proc_label));
        entry.set_client_pid(event.pid);
        entry.set_notes(Some(format!("Mobile eBPF ({})", event.symbol)));
        let entry_id = crate::record_mobile_http_entry(state, entry);
        if entry_id == 0 {
            return;
        }
        event.correlated_http_ids.push(entry_id);
        state
            .mobile
            .ebpf_reassembler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_request(
                entry_id,
                project_gen,
                event.device_id.clone(),
                event.probe_id.clone(),
                event.pid,
                event.tid,
                remote.map(|s| s.to_string()),
            );
    } else if is_http_response_start(payload) {
        let matched_id = state
            .mobile
            .ebpf_reassembler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_matching_request(
                project_gen,
                &event.device_id,
                &event.probe_id,
                event.pid,
                event.tid,
                remote,
            );
        if let Some(entry_id) = matched_id {
            if state.mobile.project_generation() != project_gen {
                return;
            }
            let res_msg = HttpMessage::new(payload.as_bytes().to_vec());
            crate::update_mobile_http_response(state, entry_id, res_msg);
            if !event.correlated_http_ids.contains(&entry_id) {
                event.correlated_http_ids.push(entry_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::types::{ProbeBackendKind, ProbeType};
    use std::time::SystemTime;

    #[test]
    fn correlates_ebpf_http_payload_with_proxy_entry() {
        let state = crate::mcp::mcp_tests::make_mcp_test_state();
        let svc = HttpService::new("api.mobile.test".to_string(), 443, true);
        let req = HttpMessage::new(
            b"POST /v2/checkout HTTP/1.1\r\nHost: api.mobile.test\r\n\r\n{}".to_vec(),
        );
        let res = HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
        entry.set_response(Some(res));
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        state.entry_index.lock().unwrap().push((777, entry));

        let mut ev = RuntimeProbeEventDto {
            id: 1,
            timestamp_ms: now_ms,
            time: "10:00:00.000".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-1".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: Some("com.example.shop".to_string()),
            pid: Some(1234),
            tid: Some(1235),
            symbol: "SSL_write".to_string(),
            direction: Some("write".to_string()),
            summary: "POST /v2/checkout".to_string(),
            args_json: None,
            payload_utf8: Some("POST /v2/checkout HTTP/1.1\r\nHost: api.mobile.test\r\n\r\n".to_string()),
            payload_hex: None,
            payload_bytes: 55,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };

        ingest_ebpf_event(&state, &mut ev);
        assert_eq!(ev.correlated_http_ids, vec![777]);
        assert_eq!(state.entry_index.lock().unwrap().len(), 1, "must not duplicate MITM entry");
    }

    #[test]
    fn reassembles_zero_mitm_ebpf_request_and_response_into_proxy_history() {
        let state = crate::mcp::mcp_tests::make_mcp_test_state();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        let mut req_ev = RuntimeProbeEventDto {
            id: 1,
            timestamp_ms: now_ms,
            time: "10:00:01.000".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-ebpf".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: None,
            pid: Some(5555),
            tid: Some(5556),
            symbol: "SSL_write".to_string(),
            direction: Some("write".to_string()),
            summary: "GET /pinning-test".to_string(),
            args_json: Some(serde_json::json!({ "remote": "93.184.216.34:443" })),
            payload_utf8: Some("GET /pinning-test HTTP/1.1\r\nHost: pinned.example.com\r\n\r\n".to_string()),
            payload_hex: None,
            payload_bytes: 56,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };
        ingest_ebpf_event(&state, &mut req_ev);
        assert_eq!(req_ev.correlated_http_ids.len(), 1);
        let created_id = req_ev.correlated_http_ids[0];

        let mut res_ev = RuntimeProbeEventDto {
            id: 2,
            timestamp_ms: now_ms + 50,
            time: "10:00:01.050".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-ebpf".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: None,
            pid: Some(5555),
            tid: Some(5556),
            symbol: "SSL_read".to_string(),
            direction: Some("read".to_string()),
            summary: "HTTP/1.1 200 OK".to_string(),
            args_json: Some(serde_json::json!({ "remote": "93.184.216.34:443" })),
            payload_utf8: Some("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()),
            payload_hex: None,
            payload_bytes: 40,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };
        ingest_ebpf_event(&state, &mut res_ev);
        assert_eq!(res_ev.correlated_http_ids, vec![created_id]);

        let idx = state.entry_index.lock().unwrap();
        assert_eq!(idx.len(), 1);
        assert_eq!(idx[0].0, created_id);
        assert_eq!(idx[0].1.tool(), "Mobile-eBPF");
        assert!(idx[0].1.client_process().starts_with("Android · "));
        assert_eq!(idx[0].1.client_pid(), Some(5555));
        assert_eq!(idx[0].1.service().host(), "pinned.example.com");
        assert_eq!(idx[0].1.status(), 200);
    }

    #[test]
    fn does_not_collapse_distinct_requests_to_same_host() {
        let state = crate::mcp::mcp_tests::make_mcp_test_state();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let svc = HttpService::new("api.example.com".to_string(), 443, true);
        let req1 = HttpMessage::new(b"GET /profile HTTP/1.1\r\nHost: api.example.com\r\n\r\n".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req1));
        state.entry_index.lock().unwrap().push((100, entry));

        let mut ev = RuntimeProbeEventDto {
            id: 2,
            timestamp_ms: now_ms,
            time: "10:00:01.000".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-1".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: Some("com.example.shop".to_string()),
            pid: Some(1234),
            tid: Some(1235),
            symbol: "SSL_write".to_string(),
            direction: Some("write".to_string()),
            summary: "POST /payment".to_string(),
            args_json: None,
            payload_utf8: Some("POST /payment HTTP/1.1\r\nHost: api.example.com\r\n\r\n{}".to_string()),
            payload_hex: None,
            payload_bytes: 54,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };

        ingest_ebpf_event(&state, &mut ev);
        assert_eq!(state.entry_index.lock().unwrap().len(), 2, "distinct POST /payment must NOT collapse into GET /profile");
    }

    #[test]
    fn project_reset_discards_pending_response_cross_project_write() {
        let state = crate::mcp::mcp_tests::make_mcp_test_state();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let mut req_ev = RuntimeProbeEventDto {
            id: 1,
            timestamp_ms: now_ms,
            time: "10:00:01.000".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-a".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: None,
            pid: Some(2000),
            tid: Some(2001),
            symbol: "SSL_write".to_string(),
            direction: Some("write".to_string()),
            summary: "GET /old".to_string(),
            args_json: None,
            payload_utf8: Some("GET /old HTTP/1.1\r\nHost: old.example.com\r\n\r\n".to_string()),
            payload_hex: None,
            payload_bytes: 45,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };
        ingest_ebpf_event(&state, &mut req_ev);
        let old_id = req_ev.correlated_http_ids[0];

        // Simulate project switch: clears live store + bumps project generation.
        state.entry_index.lock().unwrap().clear();
        state.mobile.on_project_reset();
        let new_entry = LogEntry::new(
            "Proxy".to_string(),
            HttpService::new("new.example.com".to_string(), 443, true),
            Some(HttpMessage::new(b"GET /new HTTP/1.1\r\nHost: new.example.com\r\n\r\n".to_vec())),
        );
        state.entry_index.lock().unwrap().push((old_id, new_entry));

        let mut late_res = RuntimeProbeEventDto {
            id: 2,
            timestamp_ms: now_ms + 50,
            time: "10:00:01.050".to_string(),
            device_id: "adb:emulator-5554".to_string(),
            probe_id: "probe-a".to_string(),
            backend: ProbeBackendKind::EbpfUprobe,
            probe_type: ProbeType::TlsPlaintext,
            app_id: None,
            pid: Some(2000),
            tid: Some(2001),
            symbol: "SSL_read".to_string(),
            direction: Some("read".to_string()),
            summary: "HTTP/1.1 200 OK".to_string(),
            args_json: None,
            payload_utf8: Some("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold".to_string()),
            payload_hex: None,
            payload_bytes: 41,
            backtrace: Vec::new(),
            correlated_http_ids: Vec::new(),
            correlated_tcp_ids: Vec::new(),
        };
        ingest_ebpf_event(&state, &mut late_res);
        assert!(late_res.correlated_http_ids.is_empty(), "late response from old project must be discarded");
        assert_eq!(state.entry_index.lock().unwrap()[0].1.status(), 0, "new project entry must stay untouched");
    }

    #[test]
    fn isolates_pending_responses_by_device_and_probe() {
        let mut r = EbpfHttpReassembler::default();
        r.record_request(1, 7, "adb:emu-1".to_string(), "p1".to_string(), Some(100), Some(101), None);
        assert_eq!(r.take_matching_request(7, "adb:emu-2", "p1", Some(100), Some(101), None), None);
        assert_eq!(r.take_matching_request(7, "adb:emu-1", "p2", Some(100), Some(101), None), None);
        assert_eq!(r.take_matching_request(8, "adb:emu-1", "p1", Some(100), Some(101), None), None);
        assert_eq!(r.take_matching_request(7, "adb:emu-1", "p1", Some(100), Some(101), None), Some(1));
    }
}
