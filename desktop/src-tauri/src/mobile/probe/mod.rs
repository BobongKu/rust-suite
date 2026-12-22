//! Non-Frida `ProbeEngine` trait, backend router, and rate-limited event sink.

pub mod android_trace;
pub mod ebpf;
pub mod jdwp;
pub mod lldb;

use super::types::{
    ActiveProbeDto, DeclarativeProbeSpec, MobileDeviceCapabilitiesDto, ProbeBackendKind,
    ProbeStatusState, ProbeType, RuntimeProbeEventDto,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub type EventCallback = Arc<dyn Fn(RuntimeProbeEventDto) + Send + Sync>;

pub struct ActiveProbeHandle {
    pub stop_flag: Arc<AtomicBool>,
    pub cancel: Option<Arc<dyn Fn() + Send + Sync>>,
    pub join: Option<thread::JoinHandle<()>>,
    #[allow(dead_code)]
    pub local_forward_port: Option<u16>,
    pub event_count: Arc<AtomicU64>,
    pub dropped_count: Arc<AtomicU64>,
    pub state: Arc<Mutex<ProbeStatusState>>,
    pub last_error: Arc<Mutex<Option<String>>>,
    pub initial_dto: ActiveProbeDto,
}

#[allow(dead_code)]
pub trait ProbeEngine: Send + Sync {
    fn kind(&self) -> ProbeBackendKind;
    fn description(&self) -> &'static str;
}

/// Token-bucket rate limiter enforced per probe to avoid flooding desktop memory or LLM context.
pub struct EventSink {
    pub probe_id: String,
    pub device_id: String,
    pub app_id: Option<String>,
    pub pid: Option<u32>,
    pub backend: ProbeBackendKind,
    pub probe_type: ProbeType,
    #[allow(dead_code)]
    pub max_bytes: usize,
    #[allow(dead_code)]
    pub correlate_with_proxy: bool,
    pub event_count: Arc<AtomicU64>,
    pub dropped_count: Arc<AtomicU64>,
    pub state: Arc<Mutex<ProbeStatusState>>,
    pub last_error: Arc<Mutex<Option<String>>>,
    rate_limit_per_sec: u32,
    bucket: Mutex<(Instant, u32)>,
    emit: EventCallback,
}

impl EventSink {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        probe_id: String,
        spec: &DeclarativeProbeSpec,
        backend: ProbeBackendKind,
        event_count: Arc<AtomicU64>,
        dropped_count: Arc<AtomicU64>,
        state: Arc<Mutex<ProbeStatusState>>,
        last_error: Arc<Mutex<Option<String>>>,
        emit: EventCallback,
    ) -> Self {
        Self {
            probe_id,
            device_id: spec.device_id.clone(),
            app_id: spec.app_id.clone(),
            pid: spec.pid,
            backend,
            probe_type: spec.probe_type,
            max_bytes: spec.max_bytes_per_event,
            correlate_with_proxy: spec.correlate_with_proxy,
            event_count,
            dropped_count,
            state,
            last_error,
            rate_limit_per_sec: spec.rate_limit_per_sec.max(1),
            bucket: Mutex::new((Instant::now(), 0)),
            emit,
        }
    }

    pub fn try_emit(&self, mut event: RuntimeProbeEventDto) -> bool {
        {
            let mut guard = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
            if guard.0.elapsed() >= Duration::from_secs(1) {
                guard.0 = Instant::now();
                guard.1 = 0;
            }
            if guard.1 >= self.rate_limit_per_sec {
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            guard.1 += 1;
        }
        event.probe_id = self.probe_id.clone();
        event.device_id = self.device_id.clone();
        event.backend = self.backend;
        event.probe_type = self.probe_type;
        if event.app_id.is_none() {
            event.app_id = self.app_id.clone();
        }
        if event.pid.is_none() {
            event.pid = self.pid;
        }
        self.event_count.fetch_add(1, Ordering::Relaxed);
        (self.emit)(event);
        true
    }

    pub fn set_error(&self, msg: String) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = ProbeStatusState::Error;
    }

    pub fn set_stopped(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *st == ProbeStatusState::Running {
            *st = ProbeStatusState::Stopped;
        }
    }
}

pub fn resolve_backend(
    spec: &DeclarativeProbeSpec,
    _caps: &MobileDeviceCapabilitiesDto,
) -> ProbeBackendKind {
    if spec.backend != ProbeBackendKind::Auto {
        return spec.backend;
    }
    match spec.probe_type {
        ProbeType::ArtMethodTrace | ProbeType::ArtClassLoad => ProbeBackendKind::JdwpArt,
        ProbeType::TlsPlaintext | ProbeType::NativeUprobe => ProbeBackendKind::EbpfUprobe,
        ProbeType::NativeBreakpoint => ProbeBackendKind::LldbNative,
        ProbeType::SystemTrace => ProbeBackendKind::AndroidTrace,
    }
}

pub fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let mut out = String::with_capacity(slice.len() * 3);
    for (i, b) in slice.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn now_timestamp_pair() -> (i64, String) {
    let now = chrono::Utc::now();
    (now.timestamp_millis(), now.format("%H:%M:%S%.3f").to_string())
}
