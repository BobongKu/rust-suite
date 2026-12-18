//! Small UDP repeater and fixed-target forwarding listeners.
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use rustsuite_core::core::outbound_bind;
use serde::Serialize;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpListenerDto {
    id: u64,
    name: String,
    active: bool,
    bind_addr: String,
    target_addr: String,
    relay_errors: u64,
    last_error: Option<String>,
}

struct Listener {
    info: Arc<Mutex<UdpListenerDto>>,
    bind: SocketAddr,
    target: SocketAddr,
    worker: Option<RelayWorker>,
}

struct RelayWorker {
    stop: Arc<AtomicBool>,
    worker: thread::JoinHandle<()>,
}

static LISTENERS: OnceLock<Mutex<HashMap<u64, Listener>>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
fn listeners() -> &'static Mutex<HashMap<u64, Listener>> {
    LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn address(host: &str, port: u16) -> Result<SocketAddr, String> {
    if port == 0 || host.trim().is_empty() { return Err("Host and port are required".into()); }
    (host, port).to_socket_addrs().map_err(|e| e.to_string())?
        .find(SocketAddr::is_ipv4).ok_or_else(|| "IPv4 address not found".into())
}

fn outbound_socket(target: SocketAddr) -> Result<UdpSocket, String> {
    let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
    if !target.ip().is_loopback() {
        if let Some(iface) = outbound_bind::outbound_interface() {
            return outbound_bind::bind_udp_via_interface(bind, &iface).map_err(|e| e.to_string());
        }
    }
    UdpSocket::bind(bind).map_err(|e| e.to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpSendResult {
    sent_bytes: usize,
    response_base64: Option<String>,
    response_bytes: usize,
    response_from: Option<String>,
}

#[tauri::command]
pub async fn udp_send(host: String, port: u16, payload_base64: String, timeout_ms: Option<u64>) -> Result<UdpSendResult, String> {
    tauri::async_runtime::spawn_blocking(move || udp_send_blocking(host, port, payload_base64, timeout_ms))
        .await.map_err(|e| e.to_string())?
}

fn udp_send_blocking(host: String, port: u16, payload_base64: String, timeout_ms: Option<u64>) -> Result<UdpSendResult, String> {
    let target = address(&host, port)?;
    let payload = base64::engine::general_purpose::STANDARD.decode(payload_base64).map_err(|e| e.to_string())?;
    if payload.len() > 65_507 { return Err("UDP payload exceeds 65507 bytes".into()); }
    let socket = outbound_socket(target)?;
    socket.set_read_timeout(Some(Duration::from_millis(timeout_ms.unwrap_or(1000).clamp(100, 10_000)))).map_err(|e| e.to_string())?;
    let sent = socket.send_to(&payload, target).map_err(|e| e.to_string())?;
    let mut reply = vec![0u8; 65_507];
    match socket.recv_from(&mut reply) {
        Ok((n, from)) => Ok(UdpSendResult {
            sent_bytes: sent, response_base64: Some(base64::engine::general_purpose::STANDARD.encode(&reply[..n])),
            response_bytes: n, response_from: Some(from.to_string()),
        }),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(UdpSendResult {
            sent_bytes: sent, response_base64: None, response_bytes: 0, response_from: None,
        }),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
pub fn udp_listeners_list() -> Vec<UdpListenerDto> {
    listeners().lock().unwrap().values().map(|v| v.info.lock().unwrap().clone()).collect()
}

fn relay_error(info: &Mutex<UdpListenerDto>, reason: &str, error: Option<&std::io::Error>) {
    let mut current = info.lock().unwrap();
    current.relay_errors = current.relay_errors.saturating_add(1);
    current.last_error = Some(match error {
        Some(err) => format!("{reason}: {err}"),
        None => reason.to_owned(),
    });
}

#[tauri::command]
pub fn udp_listener_add(
    bind_host: String,
    bind_port: u16,
    target_host: String,
    target_port: u16,
    name: Option<String>,
) -> Result<UdpListenerDto, String> {
    let bind = address(&bind_host, bind_port)?;
    let target = address(&target_host, target_port)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let info = UdpListenerDto {
        id,
        name: name.map(|name| name.trim().to_owned()).filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("UDP :{bind_port}")),
        active: false,
        bind_addr: bind.to_string(),
        target_addr: target.to_string(),
        relay_errors: 0,
        last_error: None,
    };
    let mut listener = Listener { info: Arc::new(Mutex::new(info)), bind, target, worker: None };
    let mut registry = listeners().lock().unwrap();
    let started = listener.set_active(true)?;
    registry.insert(id, listener);
    Ok(started)
}

fn start_relay(bind: SocketAddr, target: SocketAddr, diagnostics: Arc<Mutex<UdpListenerDto>>) -> Result<RelayWorker, String> {
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let id = diagnostics.lock().unwrap().id;
    let worker = thread::Builder::new().name(format!("rustsuite-udp-{id}")).spawn(move || {
        let mut clients: HashMap<SocketAddr, (UdpSocket, Instant)> = HashMap::new();
        let mut buf = vec![0u8; 65_507];
        while !worker_stop.load(Ordering::Relaxed) {
            for _ in 0..64 {
                match socket.recv_from(&mut buf) {
                    Ok((n, client)) => {
                        if !clients.contains_key(&client) {
                            if clients.len() >= 256 {
                                relay_error(&diagnostics, "Client limit reached", None);
                                continue;
                            }
                            let outbound = match outbound_socket(target) {
                                Ok(socket) => socket,
                                Err(reason) => {
                                    relay_error(&diagnostics, &reason, None);
                                    continue;
                                }
                            };
                            if let Err(err) = outbound.set_nonblocking(true) {
                                relay_error(&diagnostics, "Configure outbound socket", Some(&err));
                                continue;
                            }
                            clients.insert(client, (outbound, Instant::now()));
                        }
                        if let Some((outbound, last)) = clients.get_mut(&client) {
                            match outbound.send_to(&buf[..n], target) {
                                Ok(_) => *last = Instant::now(),
                                Err(err) => relay_error(&diagnostics, "Forward to target", Some(&err)),
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) => {
                        relay_error(&diagnostics, "Read listener", Some(&err));
                        break;
                    }
                }
            }
            for (client, (outbound, last)) in clients.iter_mut() {
                for _ in 0..8 {
                    match outbound.recv_from(&mut buf) {
                        Ok((n, remote)) if remote == target => match socket.send_to(&buf[..n], client) {
                            Ok(_) => *last = Instant::now(),
                            Err(err) => relay_error(&diagnostics, "Return reply", Some(&err)),
                        },
                        Ok(_) => {},
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => {
                            relay_error(&diagnostics, "Read target", Some(&err));
                            break;
                        }
                    }
                }
            }
            clients.retain(|_, (_, last)| last.elapsed() < Duration::from_secs(60));
            thread::sleep(Duration::from_millis(2));
        }
    }).map_err(|e| e.to_string())?;
    Ok(RelayWorker { stop, worker })
}

impl Listener {
    fn set_active(&mut self, active: bool) -> Result<UdpListenerDto, String> {
        if active && self.worker.is_none() {
            self.worker = Some(start_relay(self.bind, self.target, Arc::clone(&self.info))?);
        } else if !active {
            self.stop();
        }
        let mut info = self.info.lock().unwrap();
        info.active = self.worker.is_some();
        Ok(info.clone())
    }

    fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.stop.store(true, Ordering::Relaxed);
            let _ = worker.worker.join();
        }
    }
}

#[tauri::command]
pub fn udp_listener_set_active(id: u64, active: bool) -> Result<UdpListenerDto, String> {
    let mut registry = listeners().lock().unwrap();
    registry.get_mut(&id).ok_or("UDP listener not found")?.set_active(active)
}

#[tauri::command]
pub fn udp_listener_remove(id: u64) -> Result<(), String> {
    let mut registry = listeners().lock().unwrap();
    registry.remove(&id).ok_or("UDP listener not found")?.stop();
    Ok(())
}

pub fn stop_all() {
    for (_, mut listener) in listeners().lock().unwrap().drain() {
        listener.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeater_and_forward_listener_roundtrip_on_loopback() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let server_port = server.local_addr().unwrap().port();
        let worker = thread::spawn(move || {
            let mut buf = [0u8; 32];
            for _ in 0..2 {
                let (n, peer) = server.recv_from(&mut buf).unwrap();
                server.send_to(&buf[..n], peer).unwrap();
            }
        });
        let payload = base64::engine::general_purpose::STANDARD.encode(b"hello");
        let result = udp_send_blocking("127.0.0.1".into(), server_port, payload, Some(1000)).unwrap();
        assert_eq!(result.sent_bytes, 5);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(result.response_base64.unwrap()).unwrap(), b"hello");

        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);
        let listener = udp_listener_add(
            "127.0.0.1".into(), listen_port, "127.0.0.1".into(), server_port, Some("Local DNS".into()),
        ).unwrap();
        assert!(listener.active);
        let paused = udp_listener_set_active(listener.id, false).unwrap();
        assert!(!paused.active);
        assert_eq!(paused.name, "Local DNS");
        let occupied = UdpSocket::bind(("127.0.0.1", listen_port)).unwrap();
        assert!(udp_listener_set_active(listener.id, true).is_err());
        assert!(!udp_listeners_list().iter().find(|row| row.id == listener.id).unwrap().active);
        drop(occupied);
        let resumed = udp_listener_set_active(listener.id, true).unwrap();
        assert!(resumed.active);
        assert_eq!(resumed.id, listener.id);
        assert_eq!(resumed.bind_addr, listener.bind_addr);
        assert_eq!(resumed.target_addr, listener.target_addr);
        assert_eq!(resumed.name, listener.name);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.send_to(b"world", ("127.0.0.1", listen_port)).unwrap();
        let mut reply = [0u8; 32];
        let (n, _) = client.recv_from(&mut reply).unwrap();
        assert_eq!(&reply[..n], b"world");
        udp_listener_remove(listener.id).unwrap();
        worker.join().unwrap();
    }
}
