//! Host LLDB / `lldb-server` native breakpoint & opt-in debug evaluation backend.

use super::{now_timestamp_pair, ActiveProbeHandle, EventCallback, EventSink, ProbeEngine};
use super::super::android::{adb, sdk};
use super::super::types::{
    ActiveProbeDto, DeclarativeProbeSpec, ProbeBackendKind, ProbeStatusState,
    RuntimeProbeEventDto,
};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const DEFAULT_LLDB_SERVER_PATH: &str = "/data/local/tmp/lldb-server";
const DEFAULT_LLDB_REMOTE_PORT: u16 = 5039;

pub struct LldbNativeEngine;

impl ProbeEngine for LldbNativeEngine {
    fn kind(&self) -> ProbeBackendKind {
        ProbeBackendKind::LldbNative
    }

    fn description(&self) -> &'static str {
        "Out-of-process LLDB native symbol breakpoint & opt-in expression evaluation."
    }
}

pub fn attach_lldb_probe(
    probe_id: String,
    adb_bin: String,
    serial: String,
    pid: u32,
    spec: &DeclarativeProbeSpec,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    let host_lldb = sdk::discover_android_sdk()
        .lldb_path
        .ok_or_else(|| "Host 'lldb' binary was not found in PATH.".to_string())?;

    let server_exists = adb::adb_shell(
        &adb_bin,
        &serial,
        &["test", "-x", DEFAULT_LLDB_SERVER_PATH],
        Duration::from_secs(4),
    )
    .map(|o| o.success())
    .unwrap_or(false);
    if !server_exists {
        return Err(format!(
            "Guest lldb-server not found at {DEFAULT_LLDB_SERVER_PATH}. Push the matching Android NDK lldb-server binary to {DEFAULT_LLDB_SERVER_PATH} and chmod 755."
        ));
    }

    let local_port = crate::browser_cdp::pick_ephemeral_loopback_port()?;
    adb::forward_tcp(
        &adb_bin,
        &serial,
        local_port,
        &format!("tcp:{DEFAULT_LLDB_REMOTE_PORT}"),
    )?;

    let mut lldb_args = vec![
        "--batch".to_string(),
        "-o".to_string(),
        format!("platform select remote-android"),
        "-o".to_string(),
        format!("process connect connect://127.0.0.1:{local_port}"),
        "-o".to_string(),
        format!("process attach --pid {pid}"),
    ];
    for sym in &spec.symbols {
        let bp_cmd = if let Some(ref module) = spec.module_filter {
            format!("breakpoint set --shlib {module} --name {sym} --auto-continue true")
        } else {
            format!("breakpoint set --name {sym} --auto-continue true")
        };
        lldb_args.push("-o".to_string());
        lldb_args.push(bp_cmd);
    }
    lldb_args.push("-o".to_string());
    lldb_args.push("continue".to_string());

    let mut child = match Command::new(&host_lldb)
        .args(&lldb_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            adb::remove_forward(&adb_bin, &serial, local_port);
            return Err(format!("Failed spawning host lldb: {e}"));
        }
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed capturing lldb stdout.".to_string())?;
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
            .name(format!("rustsuite-lldb-err-{probe_id}"))
            .spawn(move || {
                for _ in BufReader::new(err_stream).lines().take(2048) {}
            });
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let event_count = Arc::new(AtomicU64::new(0));
    let dropped_count = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Mutex::new(ProbeStatusState::Running));
    let last_error = Arc::new(Mutex::new(None));

    let sink = EventSink::new(
        probe_id.clone(),
        spec,
        ProbeBackendKind::LldbNative,
        Arc::clone(&event_count),
        Arc::clone(&dropped_count),
        Arc::clone(&state),
        Arc::clone(&last_error),
        emit,
    );

    let stop_clone = Arc::clone(&stop_flag);
    let started_at = now_timestamp_pair().1;
    let summary = format!(
        "LLDB pid={} symbols={}",
        pid,
        if spec.symbols.is_empty() {
            "*".to_string()
        } else {
            spec.symbols.join(",")
        }
    );

    let join = thread::Builder::new()
        .name(format!("rustsuite-lldb-{probe_id}"))
        .spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(line) = line else {
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (ts_ms, time) = now_timestamp_pair();
                sink.try_emit(RuntimeProbeEventDto {
                    id: 0,
                    timestamp_ms: ts_ms,
                    time,
                    device_id: String::new(),
                    probe_id: String::new(),
                    backend: ProbeBackendKind::LldbNative,
                    probe_type: super::super::types::ProbeType::NativeBreakpoint,
                    app_id: None,
                    pid: Some(pid),
                    tid: None,
                    symbol: "lldb".to_string(),
                    direction: Some("event".to_string()),
                    summary: trimmed.chars().take(180).collect(),
                    args_json: None,
                    payload_utf8: Some(trimmed.to_string()),
                    payload_hex: None,
                    payload_bytes: trimmed.len(),
                    backtrace: Vec::new(),
                    correlated_http_ids: Vec::new(),
                    correlated_tcp_ids: Vec::new(),
                });
            }
            if let Some(mut ch) = child_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            adb::remove_forward(&adb_bin, &serial, local_port);
            sink.set_stopped();
        })
        .map_err(|e| format!("Failed spawning LLDB reader thread: {e}"))?;

    Ok(ActiveProbeHandle {
        stop_flag,
        cancel: Some(cancel),
        join: Some(join),
        local_forward_port: Some(local_port),
        event_count,
        dropped_count,
        state,
        last_error,
        initial_dto: ActiveProbeDto {
            id: probe_id,
            device_id: spec.device_id.clone(),
            app_id: spec.app_id.clone(),
            pid: spec.pid,
            backend: ProbeBackendKind::LldbNative,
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

pub fn eval_lldb_expression(
    adb_bin: &str,
    serial: &str,
    pid: u32,
    expression: &str,
) -> Result<String, String> {
    let trimmed = expression.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("Expression must be 1..=1024 bytes.".to_string());
    }
    let host_lldb = sdk::discover_android_sdk()
        .lldb_path
        .ok_or_else(|| "Host 'lldb' binary was not found in PATH.".to_string())?;
    let server_exists = adb::adb_shell(
        adb_bin,
        serial,
        &["test", "-x", DEFAULT_LLDB_SERVER_PATH],
        Duration::from_secs(4),
    )
    .map(|o| o.success())
    .unwrap_or(false);
    if !server_exists {
        return Err(format!(
            "Guest lldb-server not found at {DEFAULT_LLDB_SERVER_PATH}."
        ));
    }

    let local_port = crate::browser_cdp::pick_ephemeral_loopback_port()?;
    adb::forward_tcp(adb_bin, serial, local_port, &format!("tcp:{DEFAULT_LLDB_REMOTE_PORT}"))?;

    let expr_cmd = format!("expr -- {trimmed}");
    let out = adb::run_command_with_timeout(
        &host_lldb,
        &[
            "--batch",
            "-o",
            "platform select remote-android",
            "-o",
            &format!("process connect connect://127.0.0.1:{local_port}"),
            "-o",
            &format!("process attach --pid {pid}"),
            "-o",
            &expr_cmd,
            "-o",
            "detach",
        ],
        Duration::from_secs(15),
        256 * 1024,
    );
    adb::remove_forward(adb_bin, serial, local_port);
    let out = out?;
    if !out.success() {
        return Err(format!(
            "lldb evaluation failed: {} {}",
            out.stdout_lossy().trim(),
            out.stderr_lossy().trim()
        ));
    }
    Ok(out.stdout_lossy())
}
