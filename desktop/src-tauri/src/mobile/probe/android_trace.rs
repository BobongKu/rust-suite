//! Built-in Android `atrace` (ftrace) engine requiring zero external agent binaries.

use super::{now_timestamp_pair, ActiveProbeHandle, EventCallback, EventSink, ProbeEngine};
use super::super::types::{
    ActiveProbeDto, DeclarativeProbeSpec, ProbeBackendKind, ProbeStatusState,
    ProbeType, RuntimeProbeEventDto,
};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

pub struct AndroidSystemTraceEngine;

impl ProbeEngine for AndroidSystemTraceEngine {
    fn kind(&self) -> ProbeBackendKind {
        ProbeBackendKind::AndroidTrace
    }

    fn description(&self) -> &'static str {
        "Built-in Android atrace/ftrace capture for network, binder, and Dalvik events."
    }
}

pub fn parse_ftrace_line(line: &str) -> Option<(Option<u32>, String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("TRACE:") {
        return None;
    }
    // Example: "com.example.app-1234  ( 1234) [001] ...1   123.456789: binder_transaction: ..."
    let colon_split = trimmed.split_once(": ")?;
    let meta = colon_split.0;
    let body = colon_split.1;
    let (event_name, detail) = match body.split_once(':') {
        Some((ev, rest)) => (ev.trim().to_string(), rest.trim().to_string()),
        None => (body.trim().to_string(), String::new()),
    };
    let pid = meta
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .and_then(|s| s.trim().parse::<u32>().ok());
    Some((pid, event_name, detail))
}

pub fn attach_atrace_probe(
    probe_id: String,
    adb_bin: String,
    serial: String,
    spec: &DeclarativeProbeSpec,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    let cats: Vec<String> = if spec.categories.is_empty() {
        vec!["network".to_string(), "binder_driver".to_string(), "dalvik".to_string()]
    } else {
        spec.categories.clone()
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    let event_count = Arc::new(AtomicU64::new(0));
    let dropped_count = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Mutex::new(ProbeStatusState::Running));
    let last_error = Arc::new(Mutex::new(None));

    let sink = EventSink::new(
        probe_id.clone(),
        spec,
        ProbeBackendKind::AndroidTrace,
        Arc::clone(&event_count),
        Arc::clone(&dropped_count),
        Arc::clone(&state),
        Arc::clone(&last_error),
        emit,
    );

    let stop_clone = Arc::clone(&stop_flag);
    let active_child: Arc<Mutex<Option<std::process::Child>>> = Arc::new(Mutex::new(None));
    let active_child_thread = Arc::clone(&active_child);
    let cancel: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(mut ch) = active_child.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = ch.kill();
        }
    });
    let pid_filter = spec.pid;
    let started_at = now_timestamp_pair().1;
    let summary = format!("atrace [{}]", cats.join(", "));

    let join = thread::Builder::new()
        .name(format!("rustsuite-atrace-{probe_id}"))
        .spawn(move || {
            let mut consecutive_failures = 0u32;
            while !stop_clone.load(Ordering::Relaxed) {
                let mut cmd = Command::new(&adb_bin);
                cmd.arg("-s")
                    .arg(&serial)
                    .arg("exec-out")
                    .arg("atrace")
                    .arg("-t")
                    .arg("2")
                    .arg("-b")
                    .arg("2048");
                for cat in &cats {
                    cmd.arg(cat);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        sink.set_error(format!("Failed launching atrace chunk: {e}"));
                        break;
                    }
                };
                let stdout_opt = child.stdout.take();
                *active_child_thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);

                let chunk_start = std::time::Instant::now();
                let mut saw_output = false;
                if let Some(stdout) = stdout_opt {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines() {
                        if stop_clone.load(Ordering::Relaxed) {
                            break;
                        }
                        let Ok(line) = line else {
                            break;
                        };
                        saw_output = true;
                        if let Some((pid, ev_name, detail)) = parse_ftrace_line(&line) {
                            if let Some(target_pid) = pid_filter {
                                if pid != Some(target_pid) {
                                    continue;
                                }
                            }
                            let (ts_ms, time) = now_timestamp_pair();
                            sink.try_emit(RuntimeProbeEventDto {
                                id: 0,
                                timestamp_ms: ts_ms,
                                time,
                                device_id: String::new(),
                                probe_id: String::new(),
                                backend: ProbeBackendKind::AndroidTrace,
                                probe_type: ProbeType::SystemTrace,
                                app_id: None,
                                pid,
                                tid: None,
                                symbol: ev_name.clone(),
                                direction: Some("event".to_string()),
                                summary: format!("{ev_name}: {detail}").chars().take(180).collect(),
                                args_json: None,
                                payload_utf8: if detail.is_empty() { None } else { Some(detail) },
                                payload_hex: None,
                                payload_bytes: line.len(),
                                backtrace: Vec::new(),
                                correlated_http_ids: Vec::new(),
                                correlated_tcp_ids: Vec::new(),
                            });
                        }
                    }
                }
                let exit_ok = if let Some(mut ch) = active_child_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = ch.kill();
                    ch.wait().map(|s| s.success()).unwrap_or(false)
                } else {
                    false
                };
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                if !exit_ok && !saw_output && chunk_start.elapsed() < std::time::Duration::from_millis(800) {
                    consecutive_failures += 1;
                    if consecutive_failures >= 3 {
                        sink.set_error("atrace exited repeatedly without producing trace data.".to_string());
                        break;
                    }
                    thread::sleep(std::time::Duration::from_millis(300));
                } else {
                    consecutive_failures = 0;
                }
            }
            sink.set_stopped();
        })
        .map_err(|e| format!("Failed spawning atrace reader thread: {e}"))?;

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
            backend: ProbeBackendKind::AndroidTrace,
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
