//! 100% OS-shared userspace TCP/IP engine (`smoltcp`) for Rust Suite Transparent TUN Capture.
//!
//! Responsibilities:
//! 1. UDP 443 (QUIC / HTTP3) -> instant drop + ICMPv4 Port Unreachable so Chrome/Safari fall back to TCP:443.
//! 2. UDP 53 (DNS) -> forward over physical NIC (`IP_BOUND_IF`) + snoop `A` records into `Ip -> Hostname` cache.
//! 3. Other UDP -> lightweight NAT relay over physical NIC so Zoom/Discord/NTP stay uninterrupted.
//! 4. TCP -> `smoltcp` accepts every SYN (`any_ip`), attributes `(PID, Process Name)` via `process_lookup`,
//!    bypasses LLM APIs directly over the physical NIC, and hands all other TCP flows to the unified
//!    `127.0.0.1:8080` proxy via authenticated `RS-TUN/1` so HTTP/WS land in Proxy and non-HTTP land in TCP!

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use base64::Engine as _;
use rustsuite_core::core::outbound_bind::{self, OutboundInterface};
use rustsuite_core::core::process_lookup;
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::driver::{TunDriver, TUN_LOCAL_IP, TUN_MTU, TUN_PEER_IP};

const MAX_ACTIVE_TCP_FLOWS: usize = 512;
const MAX_ACTIVE_UDP_NAT: usize = 256;
const TCP_SOCK_BUF: usize = 65_536;

#[derive(Clone, Debug, Default)]
pub struct TunStackStats {
    pub active_flows: usize,
    pub total_tcp_flows: u64,
    pub dropped_quic_packets: u64,
    pub dns_cached_hosts: usize,
    pub bypassed_llm_flows: u64,
}

#[derive(Clone, Debug)]
pub struct TunStackConfig {
    pub proxy_port: u16,
    pub handoff_token: String,
    pub outbound_iface: Option<OutboundInterface>,
    pub bypass_hosts: Vec<String>,
    pub drop_quic_udp_443: bool,
}

// ---------------- Virtual smoltcp phy::Device ----------------

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

struct VirtualTunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
            mtu,
        }
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------- TCP Flow & UDP NAT State ----------------

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct TcpFlowKey {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

struct ActiveTcpFlow {
    handle: SocketHandle,
    backend: TcpStream,
    to_backend: VecDeque<u8>,
    to_tun: VecDeque<u8>,
    backend_eof: bool,
    tun_eof: bool,
    last_activity: Instant,
}

struct UdpNatEntry {
    sock: UdpSocket,
    client_ip: Ipv4Addr,
    client_port: u16,
    last_activity: Instant,
}

pub struct TunStack {
    cfg: TunStackConfig,
    start_instant: Instant,
    vdev: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<TcpFlowKey, ActiveTcpFlow>,
    udp_nat: HashMap<(Ipv4Addr, u16), UdpNatEntry>,
    dns_cache: HashMap<Ipv4Addr, (String, Instant)>,
    stats: TunStackStats,
}

impl TunStack {
    pub fn new(cfg: TunStackConfig, mtu: usize) -> Self {
        let start_instant = Instant::now();
        let mut vdev = VirtualTunDevice::new(mtu);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut vdev, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from(TUN_LOCAL_IP)),
                24,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(TUN_PEER_IP));

        Self {
            cfg,
            start_instant,
            vdev,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            udp_nat: HashMap::new(),
            dns_cache: HashMap::new(),
            stats: TunStackStats::default(),
        }
    }

    pub fn stats(&self) -> TunStackStats {
        let mut s = self.stats.clone();
        s.active_flows = self.flows.len();
        s.dns_cached_hosts = self.dns_cache.len();
        s
    }

    fn smol_now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start_instant.elapsed().as_millis() as i64)
    }

    /// Runs one non-blocking tick: drains inbound TUN packets, polls smoltcp & UDP NAT,
    /// pumps bytes to/from `:8080` or direct bypass sockets, and writes outbound IP packets to `driver`.
    /// Returns `true` if any work occurred (so the caller can sleep 1ms only when idle).
    pub fn step(&mut self, driver: &mut dyn TunDriver) -> bool {
        let mut did_work = false;
        let mut pkt_buf = [0u8; TUN_MTU + 64];

        // 1. Drain up to 64 inbound IP packets from TUN
        for _ in 0..64 {
            match driver.try_read_packet(&mut pkt_buf) {
                Ok(Some(n)) if n >= 20 => {
                    did_work = true;
                    self.handle_inbound_ip_packet(&pkt_buf[..n], driver);
                }
                Ok(_) => break,
                Err(_) => break,
            }
        }

        // 2. Poll smoltcp TCP/IP stack
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.vdev, &mut self.sockets);

        // 3. Pump data between smoltcp TCP sockets and non-blocking loopback/bypass TcpStreams
        if self.pump_tcp_flows() {
            did_work = true;
            let now2 = self.smol_now();
            let _ = self.iface.poll(now2, &mut self.vdev, &mut self.sockets);
        }

        // 4. Drain outbound IP packets emitted by smoltcp back into OS TUN
        while let Some(out_pkt) = self.vdev.tx_queue.pop_front() {
            did_work = true;
            let _ = driver.write_packet(&out_pkt);
        }

        // 5. Drain UDP NAT replies (including DNS A-record snooping) back into OS TUN
        if self.pump_udp_nat(driver) {
            did_work = true;
        }

        did_work
    }

    fn handle_inbound_ip_packet(&mut self, pkt: &[u8], driver: &mut dyn TunDriver) {
        let version = pkt[0] >> 4;
        if version != 4 || pkt.len() < 20 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        // Never intercept loopback, multicast, broadcast, or TUN's own management subnet
        if dst_ip.is_loopback()
            || dst_ip.is_multicast()
            || dst_ip.is_broadcast()
            || (dst_ip.octets()[0] == 10 && dst_ip.octets()[1] == 198)
        {
            return;
        }

        match proto {
            6 => self.handle_inbound_tcp(pkt, ihl, src_ip, dst_ip),
            17 => self.handle_inbound_udp(pkt, ihl, src_ip, dst_ip, driver),
            _ => {}
        }
    }

    fn handle_inbound_udp(
        &mut self,
        pkt: &[u8],
        ihl: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        driver: &mut dyn TunDriver,
    ) {
        if pkt.len() < ihl + 8 {
            return;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let payload = &pkt[ihl + 8..];

        // Drop UDP 443 (QUIC / HTTP3) with instant ICMPv4 Port Unreachable -> Chrome falls back to TCP:443!
        if dst_port == 443 && self.cfg.drop_quic_udp_443 {
            self.stats.dropped_quic_packets += 1;
            let icmp = build_icmp_port_unreachable(dst_ip, src_ip, pkt, ihl);
            let _ = driver.write_packet(&icmp);
            return;
        }

        // Forward DNS (53) and all other UDP via physical NIC NAT socket
        let key = (src_ip, src_port);
        if !self.udp_nat.contains_key(&key) {
            if self.udp_nat.len() >= MAX_ACTIVE_UDP_NAT {
                let cutoff = Instant::now() - Duration::from_secs(20);
                self.udp_nat.retain(|_, v| v.last_activity > cutoff);
            }
            let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            let sock_res = if let Some(ref iface) = self.cfg.outbound_iface {
                outbound_bind::bind_udp_via_interface(bind_addr, iface)
            } else {
                UdpSocket::bind(bind_addr)
            };
            if let Ok(sock) = sock_res {
                let _ = sock.set_nonblocking(true);
                self.udp_nat.insert(
                    key,
                    UdpNatEntry {
                        sock,
                        client_ip: src_ip,
                        client_port: src_port,
                        last_activity: Instant::now(),
                    },
                );
            } else {
                return;
            }
        }
        if let Some(entry) = self.udp_nat.get_mut(&key) {
            entry.last_activity = Instant::now();
            let _ = entry.sock.send_to(payload, SocketAddrV4::new(dst_ip, dst_port));
        }
    }

    fn pump_udp_nat(&mut self, driver: &mut dyn TunDriver) -> bool {
        let mut progressed = false;
        let mut buf = [0u8; 2048];
        let now = Instant::now();

        for entry in self.udp_nat.values_mut() {
            for _ in 0..8 {
                match entry.sock.recv_from(&mut buf) {
                    Ok((n, SocketAddr::V4(remote))) => {
                        progressed = true;
                        entry.last_activity = now;
                        if remote.port() == 53 {
                            snoop_dns_a_records(&buf[..n], &mut self.dns_cache);
                        }
                        let ip_pkt = build_ipv4_udp_packet(
                            *remote.ip(),
                            remote.port(),
                            entry.client_ip,
                            entry.client_port,
                            &buf[..n],
                        );
                        let _ = driver.write_packet(&ip_pkt);
                    }
                    _ => break,
                }
            }
        }

        // Evict stale NAT mappings (> 30s idle)
        if self.udp_nat.len() > 32 {
            let cutoff = now - Duration::from_secs(30);
            self.udp_nat.retain(|_, v| v.last_activity > cutoff);
        }
        progressed
    }

    fn handle_inbound_tcp(
        &mut self,
        pkt: &[u8],
        ihl: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
    ) {
        if pkt.len() < ihl + 20 {
            return;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let flags = pkt[ihl + 13];
        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

        let key = TcpFlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        if is_syn && !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_ACTIVE_TCP_FLOWS {
                return;
            }
            if let Some(flow) = self.accept_new_tcp_flow(key) {
                self.flows.insert(key, flow);
                self.stats.total_tcp_flows += 1;
            } else {
                return;
            }
        }

        self.vdev.rx_queue.push_back(pkt.to_vec());
    }

    fn accept_new_tcp_flow(&mut self, key: TcpFlowKey) -> Option<ActiveTcpFlow> {
        let dns_host = self.dns_cache.get(&key.dst_ip).map(|(h, _)| h.clone());
        let host_label = dns_host.clone().unwrap_or_else(|| key.dst_ip.to_string());

        let is_bypassed = dns_host
            .as_deref()
            .is_some_and(|h| TlsPassThrough::matches(&self.cfg.bypass_hosts, h, i32::from(key.dst_port)))
            || TlsPassThrough::matches(
                &self.cfg.bypass_hosts,
                &key.dst_ip.to_string(),
                i32::from(key.dst_port),
            );

        let (backend, preface) = if is_bypassed {
            // Non-blocking direct outbound connect over physical NIC (zero jitter, zero MITM!)
            let dst_addr = SocketAddr::V4(SocketAddrV4::new(key.dst_ip, key.dst_port));
            let stream = nonblocking_outbound_connect(dst_addr, self.cfg.outbound_iface.as_ref())?;
            self.stats.bypassed_llm_flows += 1;
            (stream, Vec::new())
        } else {
            // Attribute owning local PID & process name on the TUN client socket!
            let client_proc = process_lookup::lookup_tcp_client(
                SocketAddr::V4(SocketAddrV4::new(key.src_ip, key.src_port)),
                key.dst_port,
            );
            let pid = client_proc.as_ref().map(|p| p.pid).unwrap_or(0);
            let proc_b64 = client_proc
                .as_ref()
                .map(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p.name.as_bytes()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());

            let proxy_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.cfg.proxy_port));
            let stream = TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(500)).ok()?;
            let _ = stream.set_nodelay(true);
            let _ = stream.set_nonblocking(true);

            let line = format!(
                "RS-TUN/1 {} {} {} {} {}\r\n",
                self.cfg.handoff_token, host_label, key.dst_port, pid, proc_b64
            );
            (stream, line.into_bytes())
        };

        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
            TcpSocketBuffer::new(vec![0u8; TCP_SOCK_BUF]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from(key.dst_ip))),
            port: key.dst_port,
        })
        .ok()?;

        let handle = self.sockets.add(sock);
        Some(ActiveTcpFlow {
            handle,
            backend,
            to_backend: VecDeque::from(preface),
            to_tun: VecDeque::new(),
            backend_eof: false,
            tun_eof: false,
            last_activity: Instant::now(),
        })
    }

    fn pump_tcp_flows(&mut self) -> bool {
        let mut progressed = false;
        let mut tmp = [0u8; 16_384];
        let mut remove_keys = Vec::new();
        let now = Instant::now();

        for (&key, flow) in self.flows.iter_mut() {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);

            // A. Drain queued bytes to backend (:8080 or bypass)
            while !flow.to_backend.is_empty() {
                let (s1, _) = flow.to_backend.as_slices();
                match flow.backend.write(s1) {
                    Ok(0) => {
                        flow.backend_eof = true;
                        break;
                    }
                    Ok(n) => {
                        flow.to_backend.drain(..n);
                        flow.last_activity = now;
                        progressed = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        flow.backend_eof = true;
                        break;
                    }
                }
            }

            // B. Read from smoltcp (app -> proxy)
            if sock.can_recv() && flow.to_backend.len() < TCP_SOCK_BUF * 2 {
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        flow.to_backend.extend(&tmp[..n]);
                        flow.last_activity = now;
                        progressed = true;
                    }
                }
            } else if matches!(sock.state(), TcpState::CloseWait | TcpState::Closed | TcpState::TimeWait)
                && !flow.tun_eof
            {
                flow.tun_eof = true;
                if flow.to_backend.is_empty() {
                    let _ = flow.backend.shutdown(Shutdown::Write);
                }
            }
            if flow.tun_eof && flow.to_backend.is_empty() {
                let _ = flow.backend.shutdown(Shutdown::Write);
            }

            // C. Read from backend (proxy -> app)
            if !flow.backend_eof && flow.to_tun.len() < TCP_SOCK_BUF * 2 {
                match flow.backend.read(&mut tmp) {
                    Ok(0) => {
                        flow.backend_eof = true;
                        progressed = true;
                    }
                    Ok(n) => {
                        flow.to_tun.extend(&tmp[..n]);
                        flow.last_activity = now;
                        progressed = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => {
                        flow.backend_eof = true;
                        progressed = true;
                    }
                }
            }

            // D. Write queued backend bytes into smoltcp socket
            while !flow.to_tun.is_empty() && sock.can_send() {
                let (s1, _) = flow.to_tun.as_slices();
                match sock.send_slice(s1) {
                    Ok(0) => break,
                    Ok(n) => {
                        flow.to_tun.drain(..n);
                        flow.last_activity = now;
                        progressed = true;
                    }
                    Err(_) => break,
                }
            }

            if flow.backend_eof && flow.to_tun.is_empty() && sock.is_open() {
                sock.close();
            }

            let state = sock.state();
            let idle_expired = now.duration_since(flow.last_activity) > Duration::from_secs(120);
            if state == TcpState::Closed
                || (flow.backend_eof && flow.tun_eof && flow.to_tun.is_empty() && flow.to_backend.is_empty())
                || idle_expired
            {
                if state != TcpState::Closed {
                    sock.abort();
                }
                remove_keys.push(key);
            }
        }

        for key in remove_keys {
            if let Some(flow) = self.flows.remove(&key) {
                let _ = flow.backend.shutdown(Shutdown::Both);
                self.sockets.remove(flow.handle);
            }
        }

        progressed
    }
}

fn nonblocking_outbound_connect(
    addr: SocketAddr,
    iface: Option<&OutboundInterface>,
) -> Option<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).ok()?;
    if let Some(if_ref) = iface {
        let _ = outbound_bind::bind_socket_to_interface(&sock, addr.is_ipv6(), if_ref);
    }
    let _ = sock.set_nonblocking(true);
    let _ = sock.set_tcp_nodelay(true);
    match sock.connect(&SockAddr::from(addr)) {
        Ok(()) => {}
        Err(e)
            if e.kind() == ErrorKind::WouldBlock
                || e.raw_os_error() == Some(36) // EINPROGRESS on macOS
                || e.raw_os_error() == Some(115) // EINPROGRESS on Linux
                || e.raw_os_error() == Some(10035) // WSAEWOULDBLOCK on Windows
            => {}
        Err(_) => return None,
    }
    Some(sock.into())
}

// ---------------- Pure-Rust IPv4 / ICMP / UDP / DNS Packet Helpers ----------------

fn ipv4_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesizes a valid IPv4 + ICMPv4 Type 3 Code 3 (Port Unreachable) reply so Chrome/QUIC
/// immediately falls back to TCP:443 HTTPS instead of stalling for 300ms+.
pub fn build_icmp_port_unreachable(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    orig_pkt: &[u8],
    orig_ihl: usize,
) -> Vec<u8> {
    let quote_len = orig_pkt.len().min(orig_ihl + 8);
    let icmp_len = 8 + quote_len;
    let total_len = (20 + icmp_len) as u16;

    let mut out = vec![0u8; total_len as usize];
    // IPv4 header
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len.to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());
    let ip_ck = ipv4_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // ICMP header: Type=3 (Dest Unreachable), Code=3 (Port Unreachable)
    out[20] = 3;
    out[21] = 3;
    out[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_ck = ipv4_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_ck.to_be_bytes());
    out
}

pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut out = vec![0u8; total_len as usize];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len.to_be_bytes());
    out[8] = 64;
    out[9] = 17; // UDP
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());
    let ip_ck = ipv4_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    out[20..22].copy_from_slice(&src_port.to_be_bytes());
    out[22..24].copy_from_slice(&dst_port.to_be_bytes());
    out[24..26].copy_from_slice(&udp_len.to_be_bytes());
    // UDP checksum = 0 is valid in IPv4 per RFC 768
    out[28..].copy_from_slice(payload);
    out
}

/// Parses DNS response `A` (IPv4) records (including RFC 1035 name compression pointers)
/// and populates `cache` (`Ipv4Addr -> hostname`) so raw TCP/TLS flows show exact domains.
pub fn snoop_dns_a_records(pkt: &[u8], cache: &mut HashMap<Ipv4Addr, (String, Instant)>) {
    if pkt.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return; // Not a DNS response
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return;
    }

    let mut pos = 12;
    let mut query_name = String::new();
    for qi in 0..qdcount {
        let Some((name, next)) = read_dns_name(pkt, pos, 0) else {
            return;
        };
        if qi == 0 {
            query_name = name;
        }
        pos = next + 4; // QTYPE + QCLASS
        if pos > pkt.len() {
            return;
        }
    }

    let now = Instant::now();
    for _ in 0..ancount {
        if pos >= pkt.len() {
            break;
        }
        let Some((aname, next)) = read_dns_name(pkt, pos, 0) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            );
            let host = if !query_name.is_empty() {
                query_name.clone()
            } else {
                aname
            };
            if !host.is_empty() {
                cache.insert(ip, (host, now));
            }
        }
        pos = rdata_end;
    }

    if cache.len() > 2048 {
        let cutoff = now - Duration::from_secs(600);
        cache.retain(|_, (_, ts)| *ts > cutoff);
    }
}

fn read_dns_name(pkt: &[u8], start: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 8 || start >= pkt.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = start;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            return Some((labels.join("."), pos + 1));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (usize::from(len & 0x3f) << 8) | usize::from(pkt[pos + 1]);
            let (rest, _) = read_dns_name(pkt, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            return Some((labels.join("."), pos + 2));
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(&pkt[pos..pos + l]) {
            labels.push(s.to_string());
        }
        pos += l;
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use super::*;

    struct MockTunDriver {
        inbound: VecDeque<Vec<u8>>,
        outbound: Vec<Vec<u8>>,
    }

    impl TunDriver for MockTunDriver {
        fn name(&self) -> &str {
            "mocktun0"
        }
        fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            let Some(p) = self.inbound.pop_front() else {
                return Ok(None);
            };
            let n = p.len().min(buf.len());
            buf[..n].copy_from_slice(&p[..n]);
            Ok(Some(n))
        }
        fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
            self.outbound.push(packet.to_vec());
            Ok(())
        }
        fn teardown(&mut self) {}
    }

    #[test]
    fn udp_443_quic_is_dropped_with_icmp_port_unreachable() {
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port: 8080,
                handoff_token: "test-tok".to_string(),
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );
        let quic_pkt = build_ipv4_udp_packet(
            TUN_PEER_IP,
            51234,
            Ipv4Addr::new(142, 251, 42, 78),
            443,
            b"QUIC-INITIAL-HELLO",
        );
        let mut drv = MockTunDriver {
            inbound: VecDeque::from([quic_pkt]),
            outbound: Vec::new(),
        };
        assert!(stack.step(&mut drv));
        assert_eq!(stack.stats().dropped_quic_packets, 1);
        assert_eq!(drv.outbound.len(), 1);
        let icmp = &drv.outbound[0];
        assert_eq!(icmp[9], 1, "protocol must be ICMP");
        assert_eq!(icmp[20], 3, "ICMP type 3 Destination Unreachable");
        assert_eq!(icmp[21], 3, "ICMP code 3 Port Unreachable");
    }

    #[test]
    fn dns_a_record_snoop_extracts_domain_and_ipv4() {
        // Minimal DNS response: query "example.com" -> A 93.184.216.34 (using pointer 0xC00C)
        let dns_resp: Vec<u8> = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // QR=1 Response
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00, // NS/AR
            // Question: example.com
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
            // Answer: ptr 0xC00C, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 93.184.216.34
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            93, 184, 216, 34,
        ];
        let mut cache = HashMap::new();
        snoop_dns_a_records(&dns_resp, &mut cache);
        let (host, _) = cache
            .get(&Ipv4Addr::new(93, 184, 216, 34))
            .expect("DNS A record must be cached");
        assert_eq!(host, "example.com");
    }
}
