//! 100% OS-shared userspace TCP/IP engine (`smoltcp`) for Rust Suite Transparent TUN Capture.
//!
//! Responsibilities:
//! 1. UDP 443 is relayed normally in new sessions. Older sessions may request a port block.
//! 2. UDP 53 (DNS) -> forward over physical NIC (`IP_BOUND_IF`) + snoop `A` records into `Ip -> Hostname` cache.
//! 3. Other UDP -> lightweight NAT relay over physical NIC so Zoom/Discord/NTP stay uninterrupted.
//! 4. TCP -> `smoltcp` accepts every SYN (`any_ip`), attributes `(PID, Process Name)` via `process_lookup`,
//!    bypasses LLM APIs directly over the physical NIC, and hands all other TCP flows to the unified
//!    `127.0.0.1:8080` proxy via authenticated `RS-TUN/1` so HTTP/WS land in Proxy and non-HTTP land in TCP!

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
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

use super::driver::{TunDriver, TUN_MTU, TUN_PEER_IP};
use super::udp::{Outcome, UdpLog};

const MAX_ACTIVE_TCP_FLOWS: usize = 2048;
const MAX_ACTIVE_UDP_NAT: usize = 512;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DNS_CACHE_ENTRIES: usize = 2048;
const DNS_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_PENDING_DNS_QUERIES: usize = 32;
const DNS_QUERY_TTL: Duration = Duration::from_secs(15);
const MAX_IPV4_UDP_PAYLOAD: usize = 65_507;
const TCP_SOCK_BUF: usize = 65_536;

static NEXT_IPV4_FRAG_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunCaptureScope {
    #[default]
    All,
    Host,
    Mobile,
}

pub(crate) fn is_mobile_emulator_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower == "emulator" || lower.contains("qemu-system") || lower.contains("netsimd")
}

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
    pub parent_pid: u32,
    pub outbound_iface: Option<OutboundInterface>,
    pub bypass_hosts: Vec<String>,
    pub bypass_llm_apis: bool,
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
    connecting: bool,
    connect_started: Instant,
    backend_eof: bool,
    tun_eof: bool,
    tun_close_sent: bool,
    backend_write_shut: bool,
    last_send_queue: usize,
    last_activity: Instant,
    bypassed: bool,
    is_self_process: bool,
    client_proc_name: Option<String>,
    target_host_hint: Option<String>,
}

struct UdpNatEntry {
    sock: UdpSocket,
    client_ip: Ipv4Addr,
    client_port: u16,
    last_activity: Instant,
    last_process: Option<process_lookup::ClientProcess>,
    has_port_443: bool,
    pending_dns_queries: VecDeque<(u16, Ipv4Addr, String, Instant)>,
}

struct UdpFragments {
    data: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
    first_header: Option<Vec<u8>>,
    last_seen: Instant,
}

struct DnsHint {
    hostname: Option<String>,
    expires: Instant,
}

pub struct TunStack {
    cfg: TunStackConfig,
    capture_scope: TunCaptureScope,
    start_instant: Instant,
    vdev: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<TcpFlowKey, ActiveTcpFlow>,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    udp_owners: process_lookup::UdpOwners,
    udp_nat: HashMap<(Ipv4Addr, u16), UdpNatEntry>,
    udp_fragments: HashMap<(Ipv4Addr, Ipv4Addr, u16), UdpFragments>,
    dns_cache: HashMap<Ipv4Addr, DnsHint>,
    stats: TunStackStats,
    pub(super) udp_log: UdpLog,
    udp_reply: Box<[u8]>,
    last_icmp_rejection: Option<Instant>,
}

impl TunStack {
    pub fn new(cfg: TunStackConfig, mtu: usize) -> Self {
        let start_instant = Instant::now();
        let mut vdev = VirtualTunDevice::new(mtu);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut vdev, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        // IMPORTANT (smoltcp 0.12 any_ip contract):
        // The OS host holds TUN_LOCAL_IP (10.198.0.1); smoltcp is the virtual peer/router
        // holding TUN_PEER_IP (10.198.0.2/24). smoltcp's `process_ipv4` accepts any_ip packets
        // ONLY when `self.has_ip_addr(default_router)` is true, and `route()` routes replies
        // back to TUN_LOCAL_IP (in_same_network) or any other client IP via Medium::Ip!
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from(TUN_PEER_IP)),
                24,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(TUN_PEER_IP));

        Self {
            cfg,
            capture_scope: TunCaptureScope::All,
            start_instant,
            vdev,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            udp_owners: Default::default(),
            udp_nat: HashMap::new(),
            udp_fragments: HashMap::new(),
            dns_cache: HashMap::new(),
            stats: TunStackStats::default(),
            udp_log: UdpLog::default(),
            udp_reply: vec![0; MAX_IPV4_UDP_PAYLOAD].into_boxed_slice(),
            last_icmp_rejection: None,
        }
    }

    pub fn update_proxy_port(&mut self, port: u16) {
        self.cfg.proxy_port = port;
    }

    pub fn stats(&self) -> TunStackStats {
        let mut s = self.stats.clone();
        s.active_flows = self.flows.len();
        s.dns_cached_hosts = self.dns_cache.len();
        s
    }

    pub fn set_capture_scope(&mut self, scope: TunCaptureScope, driver: &mut dyn TunDriver) {
        let bypass_llm_apis = self.cfg.bypass_llm_apis;
        let bypass_hosts = self.cfg.bypass_hosts.clone();
        self.update_capture_policy(bypass_llm_apis, bypass_hosts, scope, driver);
    }

    /// Updates `bypass_llm_apis`, `bypass_hosts`, and `capture_scope` live while TUN is running
    /// (without restarting the OS TUN adapter), immediately resetting any existing non-self TCP flows
    /// whose bypass classification flipped so apps reconnect cleanly along the newly selected path.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_bypass(
        &mut self,
        bypass_llm_apis: bool,
        bypass_hosts: Vec<String>,
        driver: &mut dyn TunDriver,
    ) {
        self.update_capture_policy(bypass_llm_apis, bypass_hosts, self.capture_scope, driver);
    }

    pub fn update_capture_policy(
        &mut self,
        bypass_llm_apis: bool,
        bypass_hosts: Vec<String>,
        capture_scope: TunCaptureScope,
        driver: &mut dyn TunDriver,
    ) {
        let changed = self.cfg.bypass_llm_apis != bypass_llm_apis
            || self.cfg.bypass_hosts != bypass_hosts
            || self.capture_scope != capture_scope;
        self.cfg.bypass_llm_apis = bypass_llm_apis;
        self.cfg.bypass_hosts = bypass_hosts;
        self.capture_scope = capture_scope;
        if !changed {
            return;
        }
        if self.cfg.drop_quic_udp_443
            && matches!(self.capture_scope, TunCaptureScope::All | TunCaptureScope::Host)
        {
            self.udp_nat.retain(|_, entry| {
                if !entry.has_port_443 {
                    return true;
                }
                let is_emu = entry
                    .last_process
                    .as_ref()
                    .is_some_and(|p| is_mobile_emulator_process(&p.name));
                let is_ai = self.cfg.bypass_llm_apis
                    && entry
                        .last_process
                        .as_ref()
                        .is_some_and(|p| is_bypassed_ai_agent_process(&p.name));
                is_emu || is_ai
            });
        }
        let mut drop_keys = Vec::new();
        for (&key, flow) in self.flows.iter() {
            if flow.is_self_process {
                continue;
            }
            let should_bypass_now = self.should_bypass_flow(
                key,
                flow.client_proc_name.as_deref(),
                flow.target_host_hint.as_deref(),
            );
            if should_bypass_now != flow.bypassed {
                drop_keys.push(key);
            }
        }
        if drop_keys.is_empty() {
            return;
        }
        for &key in &drop_keys {
            if let Some(flow) = self.flows.get(&key) {
                let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);
                sock.abort();
            }
        }
        // Poll once BEFORE removing sockets so smoltcp emits TCP RST frames into tx_queue.
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.vdev, &mut self.sockets);
        while let Some(out_pkt) = self.vdev.tx_queue.pop_front() {
            let _ = driver.write_packet(&out_pkt);
        }
        for key in drop_keys {
            if let Some(flow) = self.flows.remove(&key) {
                let _ = flow.backend.shutdown(Shutdown::Both);
                self.sockets.remove(flow.handle);
            }
        }
    }

    fn should_record_udp(&self, process: Option<&process_lookup::ClientProcess>) -> bool {
        match self.capture_scope {
            TunCaptureScope::All => true,
            TunCaptureScope::Host => !process.is_some_and(|p| is_mobile_emulator_process(&p.name)),
            TunCaptureScope::Mobile => process.is_some_and(|p| is_mobile_emulator_process(&p.name)),
        }
    }

    fn should_bypass_flow(
        &self,
        key: TcpFlowKey,
        client_proc_name: Option<&str>,
        dns_host: Option<&str>,
    ) -> bool {
        match self.capture_scope {
            TunCaptureScope::All => {}
            TunCaptureScope::Host => {
                if client_proc_name.is_some_and(is_mobile_emulator_process) {
                    return true;
                }
            }
            TunCaptureScope::Mobile => {
                if !client_proc_name.is_some_and(is_mobile_emulator_process) {
                    return true;
                }
            }
        }
        let is_bypassed_ai_process = self.cfg.bypass_llm_apis
            && client_proc_name.is_some_and(is_bypassed_ai_agent_process);
        is_bypassed_ai_process
            || dns_host.is_some_and(|h| {
                TlsPassThrough::matches(&self.cfg.bypass_hosts, h, i32::from(key.dst_port))
            })
            || TlsPassThrough::matches(
                &self.cfg.bypass_hosts,
                &key.dst_ip.to_string(),
                i32::from(key.dst_port),
            )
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

        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        self.udp_owners.begin_batch();
        self.expire_udp_fragments(Instant::now());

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
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let ip_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || ip_len < ihl || ip_len > pkt.len() {
            if pkt[9] == 17 && self.should_record_udp(None) {
                self.udp_log.record(false, None, None, None, Outcome::Invalid);
            }
            return;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        // Never intercept loopback, multicast, broadcast, or TUN's own management subnet
        if dst_ip.is_loopback()
            || dst_ip.is_multicast()
            || dst_ip.is_broadcast()
            || (dst_ip.octets()[..3] == TUN_PEER_IP.octets()[..3])
        {
            return;
        }

        let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag_field & 0x3fff) != 0 {
            if proto == 17 {
                if let Some(whole) = self.reassemble_udp_fragment(&pkt[..ip_len], ihl, src_ip, dst_ip, frag_field) {
                    self.handle_inbound_udp(&whole, ((whole[0] & 0x0f) as usize) * 4, src_ip, dst_ip, driver);
                }
            }
            return;
        }

        match proto {
            6 => self.handle_inbound_tcp(&pkt[..ip_len], ihl, src_ip, dst_ip, driver),
            17 => self.handle_inbound_udp(&pkt[..ip_len], ihl, src_ip, dst_ip, driver),
            // Report an unsupported Echo request to the local sender using the tunnel peer's address.
            // Never answer ICMP errors or claim that the remote host responded.
            1 if ip_len >= ihl + 8 && pkt[ihl..ihl + 2] == [8, 0]
                && src_ip.octets()[0] != 0 && !src_ip.is_multicast()
                && !src_ip.is_broadcast() && !src_ip.is_loopback()
                && ipv4_checksum(&pkt[..ihl]) == 0 && ipv4_checksum(&pkt[ihl..ip_len]) == 0 => {
                if self.last_icmp_rejection.is_none_or(|last| last.elapsed() >= Duration::from_millis(100)) {
                    self.last_icmp_rejection = Some(Instant::now());
                    let reply = build_icmp_unreachable(TUN_PEER_IP, src_ip, &pkt[..ip_len], ihl, 13);
                    let _ = driver.write_packet(&reply);
                }
            }
            _ => {}
        }
    }

    fn expire_udp_fragments(&mut self, now: Instant) {
        let record_udp = self.should_record_udp(None);
        self.udp_fragments.retain(|_, fragment| {
            let keep = now.duration_since(fragment.last_seen) < Duration::from_secs(5);
            if !keep && record_udp {
                self.udp_log.record(false, None, None, None, Outcome::Fragment);
            }
            keep
        });
    }

    fn reassemble_udp_fragment(
        &mut self,
        pkt: &[u8],
        ihl: usize,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        frag_field: u16,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let key = (src, dst, u16::from_be_bytes([pkt[4], pkt[5]]));
        let offset = usize::from(frag_field & 0x1fff) * 8;
        let payload = &pkt[ihl..];
        let end = offset.checked_add(payload.len())?;
        if payload.is_empty() || end > 65_515 || (frag_field & 0x2000 != 0 && payload.len() % 8 != 0) {
            self.udp_fragments.remove(&key);
            if self.should_record_udp(None) {
                self.udp_log.record(false, None, None, None, Outcome::Invalid);
            }
            return None;
        }
        if !self.udp_fragments.contains_key(&key) {
            if self.udp_fragments.len() >= 64 {
                if let Some(oldest) = self.udp_fragments.iter().min_by_key(|(_, v)| v.last_seen).map(|(k, _)| *k) {
                    self.udp_fragments.remove(&oldest);
                    if self.should_record_udp(None) {
                        self.udp_log.record(false, None, None, None, Outcome::Fragment);
                    }
                }
            }
            self.udp_fragments.insert(key, UdpFragments {
                data: Vec::new(), ranges: Vec::new(), total: None,
                first_header: None, last_seen: now,
            });
        }
        let entry = self.udp_fragments.get_mut(&key)?;
        if entry.ranges.iter().any(|&(a, b)| offset < b && a < end)
            || entry.total.is_some_and(|total| end > total)
        {
            self.udp_fragments.remove(&key);
            if self.should_record_udp(None) {
                self.udp_log.record(false, None, None, None, Outcome::Invalid);
            }
            return None;
        }
        if offset == 0 { entry.first_header = Some(pkt[..ihl].to_vec()); }
        if frag_field & 0x2000 == 0 { entry.total = Some(end); }
        entry.data.resize(entry.data.len().max(end), 0);
        entry.data[offset..end].copy_from_slice(payload);
        entry.ranges.push((offset, end));
        entry.last_seen = now;
        let Some(total) = entry.total else { return None };
        let Some(header) = entry.first_header.as_ref() else { return None };
        if header.len() + total > 65_535 {
            self.udp_fragments.remove(&key);
            if self.should_record_udp(None) {
                self.udp_log.record(false, None, None, None, Outcome::Invalid);
            }
            return None;
        }
        entry.ranges.sort_unstable();
        let mut covered = 0;
        for &(start, finish) in &entry.ranges {
            if start != covered { return None; }
            covered = finish;
        }
        if covered != total { return None; }
        let mut whole = header.clone();
        whole.extend_from_slice(&entry.data[..total]);
        let whole_len = whole.len() as u16;
        whole[2..4].copy_from_slice(&whole_len.to_be_bytes());
        whole[6..8].copy_from_slice(&0u16.to_be_bytes());
        whole[10..12].copy_from_slice(&0u16.to_be_bytes());
        let checksum = ipv4_checksum(&whole[..header.len()]);
        whole[10..12].copy_from_slice(&checksum.to_be_bytes());
        self.udp_fragments.remove(&key);
        Some(whole)
    }

    fn handle_inbound_udp(
        &mut self,
        pkt: &[u8],
        ihl: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        driver: &mut dyn TunDriver,
    ) {
        let ip_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ip_len < ihl + 8 || ip_len > pkt.len() {
            if self.should_record_udp(None) {
                self.udp_log.record(false, None, None, None, Outcome::Invalid);
            }
            return;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
        if udp_len < 8 || ihl + udp_len > ip_len {
            if self.should_record_udp(None) {
                self.udp_log.record(false, Some(src_port), Some(dst_port), None, Outcome::Invalid);
            }
            return;
        }
        let payload = &pkt[ihl + 8..ihl + udp_len];
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let process = self.udp_owners.lookup(SocketAddrV4::new(src_ip, src_port), SocketAddrV4::new(dst_ip, dst_port));
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let process = None;
        let allow_record = self.should_record_udp(process.as_ref());
        let mut record = |outcome| {
            if allow_record {
                self.udp_log.record_datagram(false, src_port, dst_port, dst_ip, payload, outcome, process.clone());
            }
        };

        let is_emu = process
            .as_ref()
            .is_some_and(|p| is_mobile_emulator_process(&p.name));
        let is_bypassed_ai = self.cfg.bypass_llm_apis
            && process
                .as_ref()
                .is_some_and(|p| is_bypassed_ai_agent_process(&p.name));
        // Drop PC UDP:443 (QUIC/HTTP3) with instant ICMPv4 Port Unreachable when capturing PC traffic
        // (All or Host scope) so desktop browsers fall back to TCP:443 for HTTP/HTTPS capture.
        // Emulator QUIC fallback is controlled independently via Android iptables (`mobile_set_quic_fallback`),
        // and bypassed AI agents are never disrupted.
        if dst_port == 443 && self.cfg.drop_quic_udp_443 && allow_record && !is_bypassed_ai && !is_emu {
            self.stats.dropped_quic_packets += 1;
            record(Outcome::PolicyDrop);
            let icmp = build_icmp_unreachable(dst_ip, src_ip, &pkt[..ip_len], ihl, 3);
            let _ = driver.write_packet(&icmp);
            return;
        }

        // Forward DNS (53) and all other UDP via physical NIC NAT socket
        let key = (src_ip, src_port);
        if !self.udp_nat.contains_key(&key) {
            if self.udp_nat.len() >= MAX_ACTIVE_UDP_NAT {
                let now = Instant::now();
                self.udp_nat
                    .retain(|_, v| now.saturating_duration_since(v.last_activity) < Duration::from_secs(20));
            }
            if self.udp_nat.len() >= MAX_ACTIVE_UDP_NAT {
                if let Some(oldest_key) = self
                    .udp_nat
                    .iter()
                    .min_by_key(|(_, v)| v.last_activity)
                    .map(|(k, _)| *k)
                {
                    self.udp_nat.remove(&oldest_key);
                }
            }
            let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            let sock_res = if let Some(ref iface) = self.cfg.outbound_iface {
                outbound_bind::bind_udp_via_interface(bind_addr, iface)
            } else {
                UdpSocket::bind(bind_addr)
            };
            if let Ok(sock) = sock_res.and_then(|sock| {
                sock.set_nonblocking(true)?;
                Ok(sock)
            }) {
                #[cfg(target_os = "windows")]
                disable_windows_udp_connreset(&sock);
                self.udp_nat.insert(
                    key,
                    UdpNatEntry {
                        sock,
                        client_ip: src_ip,
                        client_port: src_port,
                        last_activity: Instant::now(),
                        last_process: process.clone(),
                        has_port_443: dst_port == 443,
                        pending_dns_queries: VecDeque::new(),
                    },
                );
            } else {
                record(Outcome::BindError);
                return;
            }
        }
        if let Some(entry) = self.udp_nat.get_mut(&key) {
            if process.is_some() {
                entry.last_process = process.clone();
            }
            if dst_port == 443 {
                entry.has_port_443 = true;
            }
            let now = Instant::now();
            match entry.sock.send_to(payload, SocketAddrV4::new(dst_ip, dst_port)) {
                Ok(n) if n == payload.len() => record(Outcome::Sent),
                _ => {
                    record(Outcome::SendError);
                    return;
                }
            }
            entry.last_activity = now;
            if dst_port == 53 {
                if let Some((txid, qname)) = parse_dns_query(payload) {
                    while entry
                        .pending_dns_queries
                        .front()
                        .is_some_and(|(_, _, _, ts)| now.saturating_duration_since(*ts) >= DNS_QUERY_TTL)
                    {
                        entry.pending_dns_queries.pop_front();
                    }
                    if entry.pending_dns_queries.len() >= MAX_PENDING_DNS_QUERIES {
                        entry.pending_dns_queries.pop_front();
                    }
                    entry
                        .pending_dns_queries
                        .push_back((txid, dst_ip, qname, now));
                }
            }
        }
    }

    fn pump_udp_nat(&mut self, driver: &mut dyn TunDriver) -> bool {
        let mut progressed = false;
        let buf = &mut self.udp_reply;
        let now = Instant::now();
        let mtu = driver.mtu();

        let capture_scope = self.capture_scope;
        self.udp_nat.retain(|_, entry| {
            for _ in 0..8 {
                match entry.sock.recv_from(buf) {
                    Ok((n, SocketAddr::V4(remote))) => {
                        progressed = true;
                        entry.last_activity = now;
                        if remote.port() == 53 && n >= 12 {
                            let resp_txid = u16::from_be_bytes([buf[0], buf[1]]);
                            entry
                                .pending_dns_queries
                                .retain(|(_, _, _, ts)| now.saturating_duration_since(*ts) < DNS_QUERY_TTL);
                            if let Some(pos) = entry
                                .pending_dns_queries
                                .iter()
                                .position(|(txid, srv_ip, _, _)| {
                                    *txid == resp_txid && *srv_ip == *remote.ip()
                                })
                            {
                                if let Some((_, _, expected_qname, _)) =
                                    entry.pending_dns_queries.remove(pos)
                                {
                                    snoop_dns_a_records_inner(
                                        &buf[..n],
                                        Some(&expected_qname),
                                        &mut self.dns_cache,
                                    );
                                }
                            }
                        }
                        let packets = build_ipv4_udp_packets(
                            *remote.ip(),
                            remote.port(),
                            entry.client_ip,
                            entry.client_port,
                            &buf[..n],
                            mtu,
                        );
                        // A DNS client can close its socket as soon as the reply is injected.
                        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
                        let process = self
                            .udp_owners
                            .lookup(SocketAddrV4::new(entry.client_ip, entry.client_port), remote)
                            .or_else(|| entry.last_process.clone());
                        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
                        let process = entry.last_process.clone();
                        let ok = !packets.is_empty()
                            && packets.iter().all(|pkt| driver.write_packet(pkt).is_ok());
                        let record_reply = match capture_scope {
                            TunCaptureScope::All => true,
                            TunCaptureScope::Host => {
                                !process.as_ref().is_some_and(|p| is_mobile_emulator_process(&p.name))
                            }
                            TunCaptureScope::Mobile => {
                                process.as_ref().is_some_and(|p| is_mobile_emulator_process(&p.name))
                            }
                        };
                        if record_reply {
                            self.udp_log.record_datagram(
                                true, entry.client_port, remote.port(), *remote.ip(), &buf[..n],
                                if ok { Outcome::Received } else { Outcome::WriteError }, process,
                            );
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    _ => {
                        if matches!(capture_scope, TunCaptureScope::All | TunCaptureScope::Host) {
                            self.udp_log.record(true, Some(entry.client_port), None, None, Outcome::ReceiveError);
                        }
                        break;
                    }
                }
            }
            // Check after receiving replies, regardless of the number of open sockets.
            now.saturating_duration_since(entry.last_activity) < UDP_IDLE_TIMEOUT
        });
        progressed
    }

    fn handle_inbound_tcp(
        &mut self,
        pkt: &[u8],
        ihl: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        driver: &mut dyn TunDriver,
    ) {
        if pkt.len() < ihl + 20 {
            return;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        if src_port == 0 || dst_port == 0 {
            return;
        }
        let flags = pkt[ihl + 13];
        // Require pure SYN (SYN=1, ACK=0, RST=0, FIN=0) and non-zero ports
        let is_syn = (flags & 0x17) == 0x02;

        let key = TcpFlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        // Immediately reset orphan non-SYN packets (e.g. pre-TUN persistent HTTP/2 or gRPC
        // sockets whose subsequent PSH|ACK packets get re-routed into TUN when split routes
        // come up) so the owning app receives an instant ECONNRESET and reconnects cleanly
        // over TUN instead of blackholing for minutes.
        if !is_syn && !self.flows.contains_key(&key) {
            if let Some(rst) = build_ipv4_tcp_rst(pkt, ihl) {
                let _ = driver.write_packet(&rst);
            }
            return;
        }

        // If a stale closed/finishing flow reused the exact same 4-tuple, evict it cleanly first
        if is_syn {
            let evict_stale = self.flows.get(&key).is_some_and(|f| {
                let socket = self.sockets.get::<TcpSocket>(f.handle);
                matches!(socket.state(), TcpState::Closed | TcpState::TimeWait)
                    && socket.recv_queue() == 0 && socket.send_queue() == 0
                    && f.to_backend.is_empty() && f.to_tun.is_empty()
            });
            if evict_stale {
                if let Some(old) = self.flows.remove(&key) {
                    let sock = self.sockets.get_mut::<TcpSocket>(old.handle);
                    sock.abort();
                    let _ = old.backend.shutdown(Shutdown::Both);
                    self.sockets.remove(old.handle);
                }
            }
        }

        if is_syn && !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_ACTIVE_TCP_FLOWS {
                return;
            }
            // Flush any previously queued packets before adding a fresh listening socket so
            // concurrent SYNs to the same (dst_ip, dst_port) bind 1-to-1 to their exact 4-tuple!
            if !self.vdev.rx_queue.is_empty() {
                let now = self.smol_now();
                let _ = self.iface.poll(now, &mut self.vdev, &mut self.sockets);
            }
            if let Some(flow) = self.accept_new_tcp_flow(key) {
                let handle = flow.handle;
                self.flows.insert(key, flow);
                self.vdev.rx_queue.push_back(pkt.to_vec());
                let now = self.smol_now();
                let _ = self.iface.poll(now, &mut self.vdev, &mut self.sockets);
                // If smoltcp rejected the SYN (e.g. bad checksum or malformed options), never
                // leave a wildcard Listen socket behind to hijack future flows to (dst_ip, dst_port).
                if self.sockets.get::<TcpSocket>(handle).state() == TcpState::Listen {
                    if let Some(stuck) = self.flows.remove(&key) {
                        let sock = self.sockets.get_mut::<TcpSocket>(stuck.handle);
                        sock.abort();
                        let _ = stuck.backend.shutdown(Shutdown::Both);
                        self.sockets.remove(stuck.handle);
                    }
                    return;
                }
                self.stats.total_tcp_flows += 1;
                return;
            } else {
                if let Some(rst) = build_ipv4_tcp_rst(pkt, ihl) {
                    let _ = driver.write_packet(&rst);
                }
                return;
            }
        }

        self.vdev.rx_queue.push_back(pkt.to_vec());
    }

    fn lookup_valid_dns_host(&mut self, ip: Ipv4Addr) -> Option<String> {
        let hint = self.dns_cache.get(&ip)?;
        if hint.expires > Instant::now() {
            return hint.hostname.clone();
        }
        self.dns_cache.remove(&ip);
        None
    }

    fn accept_new_tcp_flow(&mut self, key: TcpFlowKey) -> Option<ActiveTcpFlow> {
        let dns_host = self.lookup_valid_dns_host(key.dst_ip);

        // Attribute owning local PID & process name on the TUN client socket!
        let client_proc = process_lookup::lookup_tcp_ipv4_flow(
            SocketAddrV4::new(key.src_ip, key.src_port),
            SocketAddrV4::new(key.dst_ip, key.dst_port),
        );
        let pid = client_proc.as_ref().map(|p| p.pid).unwrap_or(0);
        let client_proc_name = client_proc.as_ref().map(|p| p.name.clone());
        // Never feed Rust Suite's own sockets back into :8080 — always bypass directly over physical NIC!
        let is_self_process = pid != 0 && (pid == self.cfg.parent_pid || pid == std::process::id());
        let is_bypassed = is_self_process
            || self.should_bypass_flow(key, client_proc_name.as_deref(), dns_host.as_deref());

        let (backend, preface, connecting) = if is_bypassed {
            // Non-blocking direct outbound connect over physical NIC (zero jitter, zero MITM!)
            let dst_addr = SocketAddr::V4(SocketAddrV4::new(key.dst_ip, key.dst_port));
            let stream = nonblocking_outbound_connect(dst_addr, self.cfg.outbound_iface.as_ref())?;
            if !is_self_process {
                self.stats.bypassed_llm_flows += 1;
            }
            (stream, Vec::new(), true)
        } else {
            let proc_b64 = client_proc
                .as_ref()
                .map(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p.name.as_bytes()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());

            let proxy_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.cfg.proxy_port));
            // Non-blocking loopback connect so a stopped/restarting :8080 proxy never stalls
            // the single-threaded TUN event loop (especially on Windows where closed loopback
            // connect retries take ~1-2s). The `RS-TUN/1` preface is queued at the front of
            // `to_backend` and drained as soon as the non-blocking connect completes.
            let stream = nonblocking_outbound_connect(proxy_addr, None)?;

            let line = format!(
                "RS-TUN/1 {} {} {} {} {}\r\n",
                self.cfg.handoff_token, key.dst_ip, key.dst_port, pid, proc_b64
            );
            (stream, line.into_bytes(), true)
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
        let now = Instant::now();
        Some(ActiveTcpFlow {
            handle,
            backend,
            to_backend: VecDeque::from(preface),
            to_tun: VecDeque::new(),
            connecting,
            connect_started: now,
            backend_eof: false,
            tun_eof: false,
            tun_close_sent: false,
            backend_write_shut: false,
            last_send_queue: 0,
            last_activity: now,
            bypassed: is_bypassed,
            is_self_process,
            client_proc_name,
            target_host_hint: dns_host,
        })
    }

    fn pump_tcp_flows(&mut self) -> bool {
        let mut progressed = false;
        let mut tmp = [0u8; 16_384];
        let mut remove_keys = Vec::new();
        let now = Instant::now();

        'flow: for (&key, flow) in self.flows.iter_mut() {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);

            // Check non-blocking outbound connect completion (both :8080 proxy and bypassed flows)
            if flow.connecting {
                let connect_limit = if flow.bypassed {
                    Duration::from_secs(10)
                } else {
                    Duration::from_secs(2)
                };
                match outbound_connect_ready(&flow.backend) {
                    Ok(true) => {
                        flow.connecting = false;
                        progressed = true;
                    }
                    Ok(false) if now.duration_since(flow.connect_started) < connect_limit => {}
                    _ => {
                        sock.abort();
                        remove_keys.push(key);
                        continue;
                    }
                }
            }

            // A. Drain queued bytes to the backend. A hard failure must reach the client as RST.
            while !flow.connecting && !flow.to_backend.is_empty() {
                let (s1, _) = flow.to_backend.as_slices();
                match flow.backend.write(s1) {
                    Ok(n) if n > 0 => {
                        flow.to_backend.drain(..n);
                        flow.last_activity = now;
                        progressed = true;
                    }
                    Err(ref e) if is_would_block(e) => break,
                    _ => {
                        sock.abort();
                        remove_keys.push(key);
                        continue 'flow;
                    }
                }
            }

            // B. Read from smoltcp (app -> proxy)
            if sock.can_recv()
                && (flow.to_backend.len() < TCP_SOCK_BUF * 2 || sock.state() == TcpState::TimeWait)
            {
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        flow.to_backend.extend(&tmp[..n]);
                        flow.last_activity = now;
                        progressed = true;
                    }
                }
            }
            if !flow.tun_eof
                && !sock.can_recv()
                && matches!(
                    sock.state(),
                    TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::Closed | TcpState::TimeWait
                )
            {
                flow.tun_eof = true;
            }
            if flow.tun_eof
                && !flow.connecting
                && flow.to_backend.is_empty()
                && !flow.backend_write_shut
            {
                flow.backend_write_shut = true;
                let _ = flow.backend.shutdown(Shutdown::Write);
            }

            // C. Read from backend (proxy -> app)
            if !flow.connecting && !flow.backend_eof && flow.to_tun.len() < TCP_SOCK_BUF * 2 {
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
                    Err(ref e) if is_would_block(e) => {}
                    Err(_) => {
                        sock.abort();
                        remove_keys.push(key);
                        continue;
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

            let cur_send_queue = sock.send_queue();
            if cur_send_queue < flow.last_send_queue {
                flow.last_activity = now;
            }
            flow.last_send_queue = cur_send_queue;

            if flow.backend_eof && flow.to_tun.is_empty() && !flow.tun_close_sent && sock.is_open() {
                sock.close();
                flow.tun_close_sent = true;
                progressed = true;
            }

            // A clean server-first FIN can reach TIME-WAIT before the backend accepts
            // the final client bytes. Retain the flow until both OS writes and smoltcp drain.
            let state = sock.state();
            let drained = flow.tun_eof && flow.backend_eof && flow.backend_write_shut
                && flow.to_backend.is_empty() && flow.to_tun.is_empty() && cur_send_queue == 0;
            if state == TcpState::Closed && (!flow.tun_close_sent || drained) {
                remove_keys.push(key);
            } else if now.duration_since(flow.last_activity) > Duration::from_secs(600) {
                sock.abort();
                remove_keys.push(key);
            }
        }

        if !remove_keys.is_empty() {
            // Give abort() a dispatch cycle while its socket still holds the peer tuple.
            let timestamp = self.smol_now();
            self.iface.poll(timestamp, &mut self.vdev, &mut self.sockets);
            progressed = true;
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

fn is_bypassed_ai_agent_process(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem == "antigravity"
        || stem == "antigravity ide"
        || stem == "antigravity helper"
        || stem == "language_server"
        || stem.starts_with("language_server_")
        || stem.starts_with("language_server-")
}

fn is_would_block(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted
}

fn outbound_connect_ready(stream: &TcpStream) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            WSAGetLastError, WSAPoll, POLLWRNORM, SOCKET_ERROR, WSAPOLLFD,
        };

        // Winsock can return a peer address and SO_ERROR=0 while the SYN is still in flight.
        // Wait for writability before the relay attempts its first read or write.
        let mut fd = WSAPOLLFD {
            fd: stream.as_raw_socket() as usize,
            events: POLLWRNORM,
            revents: 0,
        };
        match unsafe { WSAPoll(&mut fd, 1, 0) } {
            SOCKET_ERROR => {
                return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            0 => return Ok(false),
            _ => {}
        }
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        if fd.revents & POLLWRNORM == 0 {
            return Err(ErrorKind::NotConnected.into());
        }
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        Ok(stream.peer_addr().is_ok())
    }
}

#[cfg(target_os = "windows")]
fn disable_windows_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_UDP_CONNRESET};
    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

fn nonblocking_outbound_connect(
    addr: SocketAddr,
    iface: Option<&OutboundInterface>,
) -> Option<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).ok()?;
    if let Some(if_ref) = iface {
        outbound_bind::bind_socket_to_interface(&sock, addr.is_ipv6(), if_ref).ok()?;
    }
    sock.set_nonblocking(true).ok()?;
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

fn build_icmp_unreachable(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    orig_pkt: &[u8],
    orig_ihl: usize,
    code: u8,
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

    out[20] = 3; // Destination Unreachable
    out[21] = code;
    out[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_ck = ipv4_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_ck.to_be_bytes());
    out
}

/// Synthesizes a valid RFC 793 §3.4 IPv4 + TCP `RST` (or `RST|ACK` when the incoming segment
/// had no `ACK` flag) to immediately reset unknown/pre-TUN established sockets routed into TUN.
/// Returns `None` for incoming `RST` packets or malformed TCP headers.
pub fn build_ipv4_tcp_rst(orig_pkt: &[u8], orig_ihl: usize) -> Option<Vec<u8>> {
    if orig_ihl < 20 || orig_pkt.len() < orig_ihl + 20 || (orig_pkt[0] >> 4) != 4 || orig_pkt[9] != 6 {
        return None;
    }
    let tcp_hdr_len = ((orig_pkt[orig_ihl + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || orig_ihl + tcp_hdr_len > orig_pkt.len() {
        return None;
    }
    let in_flags = orig_pkt[orig_ihl + 13];
    // Never generate a RST in response to an incoming RST
    if (in_flags & 0x04) != 0 {
        return None;
    }
    let in_src_ip = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
    let in_dst_ip = Ipv4Addr::new(orig_pkt[16], orig_pkt[17], orig_pkt[18], orig_pkt[19]);
    let in_src_port = u16::from_be_bytes([orig_pkt[orig_ihl], orig_pkt[orig_ihl + 1]]);
    let in_dst_port = u16::from_be_bytes([orig_pkt[orig_ihl + 2], orig_pkt[orig_ihl + 3]]);
    if in_src_port == 0 || in_dst_port == 0 {
        return None;
    }
    let in_seq = u32::from_be_bytes([
        orig_pkt[orig_ihl + 4],
        orig_pkt[orig_ihl + 5],
        orig_pkt[orig_ihl + 6],
        orig_pkt[orig_ihl + 7],
    ]);
    let in_ack = u32::from_be_bytes([
        orig_pkt[orig_ihl + 8],
        orig_pkt[orig_ihl + 9],
        orig_pkt[orig_ihl + 10],
        orig_pkt[orig_ihl + 11],
    ]);

    let ip_total_len = u16::from_be_bytes([orig_pkt[2], orig_pkt[3]]) as usize;
    let effective_len = ip_total_len.min(orig_pkt.len());
    let payload_len = effective_len.saturating_sub(orig_ihl + tcp_hdr_len);

    let (out_seq, out_ack, out_flags) = if (in_flags & 0x10) != 0 {
        (in_ack, 0u32, 0x04u8) // RST
    } else {
        let seg_len = (payload_len as u32)
            .wrapping_add(u32::from((in_flags & 0x02) != 0))
            .wrapping_add(u32::from((in_flags & 0x01) != 0));
        (0u32, in_seq.wrapping_add(seg_len), 0x14u8) // RST | ACK
    };

    let mut out = vec![0u8; 40];
    // IPv4 header
    out[0] = 0x45;
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    let ip_id = NEXT_IPV4_FRAG_ID.fetch_add(1, Ordering::Relaxed);
    out[4..6].copy_from_slice(&ip_id.to_be_bytes());
    out[6..8].copy_from_slice(&[0x40, 0x00]); // DF
    out[8] = 64;
    out[9] = 6; // TCP
    out[12..16].copy_from_slice(&in_dst_ip.octets());
    out[16..20].copy_from_slice(&in_src_ip.octets());
    let ip_ck = ipv4_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // TCP header
    out[20..22].copy_from_slice(&in_dst_port.to_be_bytes());
    out[22..24].copy_from_slice(&in_src_port.to_be_bytes());
    out[24..28].copy_from_slice(&out_seq.to_be_bytes());
    out[28..32].copy_from_slice(&out_ack.to_be_bytes());
    out[32] = 0x50; // data offset = 20 bytes
    out[33] = out_flags;

    let mut pseudo = [0u8; 32];
    pseudo[0..4].copy_from_slice(&in_dst_ip.octets());
    pseudo[4..8].copy_from_slice(&in_src_ip.octets());
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    pseudo[12..32].copy_from_slice(&out[20..40]);
    let tcp_ck = ipv4_checksum(&pseudo);
    out[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
    Some(out)
}

pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_IPV4_UDP_PAYLOAD {
        return None;
    }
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
    Some(out)
}

/// Builds one or more IPv4 UDP packets sized to `<= mtu`, emitting RFC 791 IPv4 fragments
/// whenever `28 + payload.len() > mtu`. Returns an empty `Vec` if `payload.len() > 65507` or `mtu < 28`.
pub fn build_ipv4_udp_packets(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
) -> Vec<Vec<u8>> {
    if payload.len() > MAX_IPV4_UDP_PAYLOAD || mtu < 28 {
        return Vec::new();
    }
    if 28 + payload.len() <= mtu {
        return build_ipv4_udp_packet(src_ip, src_port, dst_ip, dst_port, payload)
            .into_iter()
            .collect();
    }

    let udp_len = (8 + payload.len()) as u16;
    let mut udp_datagram = Vec::with_capacity(8 + payload.len());
    udp_datagram.extend_from_slice(&src_port.to_be_bytes());
    udp_datagram.extend_from_slice(&dst_port.to_be_bytes());
    udp_datagram.extend_from_slice(&udp_len.to_be_bytes());
    udp_datagram.extend_from_slice(&[0u8, 0u8]); // UDP checksum = 0 (RFC 768)
    udp_datagram.extend_from_slice(payload);

    let max_frag_payload = ((mtu - 20) / 8) * 8;
    if max_frag_payload == 0 {
        return Vec::new();
    }
    let ip_id = NEXT_IPV4_FRAG_ID.fetch_add(1, Ordering::Relaxed);
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < udp_datagram.len() {
        let end = (offset + max_frag_payload).min(udp_datagram.len());
        let chunk = &udp_datagram[offset..end];
        let more_frags = end < udp_datagram.len();
        let frag_offset_units = (offset / 8) as u16;
        let flags_frag = if more_frags {
            0x2000 | frag_offset_units
        } else {
            frag_offset_units
        };
        let total_len = (20 + chunk.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_ck = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..].copy_from_slice(chunk);
        fragments.push(pkt);
        offset = end;
    }
    fragments
}

fn is_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

/// Validates a DNS hostname strictly per RFC 1123 (`[A-Za-z0-9-_]`, 1..=63B per label,
/// <= 253B total, no whitespace/control chars), while rejecting IP literals, `localhost`,
/// and `.local` domains so DNS snooping cannot spoof or inject `RS-TUN/1` handoff targets.
pub fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut all_numeric_labels = true;
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
        if !is_numeric_label(label) {
            all_numeric_labels = false;
        }
    }
    if all_numeric_labels {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
        || lower == "localdomain"
        || lower.ends_with(".localdomain")
    {
        return false;
    }
    true
}

fn parse_dns_query(pkt: &[u8]) -> Option<(u16, String)> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Response, not query
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let (qname, next) = read_dns_name(pkt, 12, 0)?;
    if next + 4 > pkt.len() || !is_valid_dns_hostname(&qname) {
        return None;
    }
    Some((txid, qname))
}

/// Parses DNS response `A` (IPv4) records (including RFC 1035 name compression pointers)
/// and remembers unambiguous, unexpired hints for the configured bypass rules.
#[cfg(test)]
fn snoop_dns_a_records(pkt: &[u8], cache: &mut HashMap<Ipv4Addr, DnsHint>) {
    snoop_dns_a_records_inner(pkt, None, cache);
}

fn snoop_dns_a_records_inner(
    pkt: &[u8],
    expected_query: Option<&str>,
    cache: &mut HashMap<Ipv4Addr, DnsHint>,
) {
    if pkt.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & 0x8000 == 0 || flags & 0x020f != 0 {
        return; // Ignore queries, truncated replies, and error responses.
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return;
    }
    if qdcount != 1 {
        return;
    }

    let Some((query_name, next)) = read_dns_name(pkt, 12, 0) else { return };
    let mut pos = next + 4;
    if pos > pkt.len() || pkt[next + 2..pos] != [0, 1] {
        return;
    }
    if let Some(exp) = expected_query {
        if !query_name.eq_ignore_ascii_case(exp) {
            return;
        }
    }

    let now = Instant::now();
    let mut aliases = HashMap::new();
    let mut addresses = Vec::new();
    for _ in 0..ancount {
        if pos >= pkt.len() {
            return;
        }
        let Some((aname, next)) = read_dns_name(pkt, pos, 0) else {
            return;
        };
        if next + 10 > pkt.len() {
            return;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            return;
        }
        let class = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let ttl = u32::from_be_bytes(pkt[next + 4..next + 8].try_into().unwrap());
        let ttl = Duration::from_secs(u64::from(ttl)).min(DNS_CACHE_TTL);
        if class == 1 && rtype == 5 {
            if let Some((target, end)) = read_dns_name(pkt, rdata_start, 0) {
                if end == rdata_end {
                    aliases.insert(aname.to_ascii_lowercase(), (target.to_ascii_lowercase(), ttl));
                }
            }
        } else if class == 1 && rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            );
            // Never cache loopback, link-local, unspecified, multicast, broadcast, or TUN management IPs
            let disallowed_ip = ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
                || ip.octets()[..3] == TUN_PEER_IP.octets()[..3];
            if !disallowed_ip {
                addresses.push((aname.to_ascii_lowercase(), ip, ttl));
            }
        }
        pos = rdata_end;
    }

    let query_name = query_name.to_ascii_lowercase();
    if !is_valid_dns_hostname(&query_name) {
        return;
    }
    // Only use addresses owned by the question or its CNAME chain. Limit traversal
    // to a short, finite chain even if the resolver returns circular aliases.
    let mut owner = &query_name;
    let mut chain_ttl = DNS_CACHE_TTL;
    for _ in 0..16 {
        let Some((next, ttl)) = aliases.get(owner) else { break };
        chain_ttl = chain_ttl.min(*ttl);
        owner = next;
    }
    if aliases.contains_key(owner) {
        return;
    }
    for (name, ip, ttl) in addresses {
        if &name != owner {
            continue;
        }
        let expires = now + ttl.min(chain_ttl);
        if expires == now {
            if cache.get(&ip).and_then(|entry| entry.hostname.as_ref()) == Some(&query_name) {
                cache.remove(&ip);
            }
            continue;
        }
        match cache.get_mut(&ip) {
            Some(hint) if hint.expires > now && hint.hostname.as_ref() != Some(&query_name) => {
                // Multiple live names share this address. None can identify a TCP peer.
                hint.hostname = None;
                hint.expires = hint.expires.max(expires);
            }
            _ => {
                cache.insert(ip, DnsHint { hostname: Some(query_name.clone()), expires });
            }
        }
    }

    if cache.len() > MAX_DNS_CACHE_ENTRIES {
        cache.retain(|_, hint| hint.expires > now);
    }
    if cache.len() > MAX_DNS_CACHE_ENTRIES {
        let mut by_age: Vec<(Ipv4Addr, Instant)> =
            cache.iter().map(|(&ip, hint)| (ip, hint.expires)).collect();
        by_age.sort_by_key(|&(_, ts)| ts);
        let to_drop = cache.len() - MAX_DNS_CACHE_ENTRIES;
        for (ip, _) in by_age.into_iter().take(to_drop) {
            cache.remove(&ip);
        }
    }
}

fn read_dns_name(pkt: &[u8], start: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 8 || start >= pkt.len() {
        return None;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;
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
            // RFC 1035 compression pointers must point backwards to prevent loops/forward jumps
            if ptr >= pos {
                return None;
            }
            let (rest, _) = read_dns_name(pkt, ptr, depth + 1)?;
            if !rest.is_empty() {
                let added = if total_len == 0 {
                    rest.len()
                } else {
                    1 + rest.len()
                };
                if total_len + added > 253 {
                    return None;
                }
                labels.push(rest);
            }
            return Some((labels.join("."), pos + 2));
        }
        // Reject invalid/reserved DNS label length prefixes (0x40..=0xbf)
        if (len & 0xc0) != 0 {
            return None;
        }
        let l = len as usize;
        if l == 0 || l > 63 {
            return None;
        }
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        let raw_label = &pkt[pos..pos + l];
        if raw_label[0] == b'-' || raw_label[l - 1] == b'-' {
            return None;
        }
        if !raw_label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let added = if total_len == 0 { l } else { 1 + l };
        if total_len + added > 253 {
            return None;
        }
        total_len += added;
        let label = std::str::from_utf8(raw_label).ok()?.to_ascii_lowercase();
        labels.push(label);
        pos += l;
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use super::super::driver::TUN_LOCAL_IP;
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

    fn udp_stack() -> TunStack {
        TunStack::new(
            TunStackConfig {
                proxy_port: 8080,
                handoff_token: "test-tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                bypass_llm_apis: false,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        )
    }

    #[test]
    fn udp_length_checks_reject_truncation_and_ignore_padding() {
        let mut stack = udp_stack();
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let dst = Ipv4Addr::new(192, 0, 2, 1);
        let mut pkt = build_ipv4_udp_packet(TUN_LOCAL_IP, 50001, dst, 443, b"").unwrap();
        pkt.extend_from_slice(&[1; 4]);
        stack.handle_inbound_ip_packet(&pkt, &mut drv);
        assert_eq!(stack.udp_log.rows[0].bytes, Some(0));
        assert_eq!(stack.udp_log.rows[0].outcome, Outcome::PolicyDrop);
        for (ip_len, udp_len) in [(33u16, 8u16), (27, 8), (28, 7), (28, 9)] {
            pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            stack.handle_inbound_ip_packet(&pkt, &mut drv);
            assert_eq!(stack.udp_log.rows.back().unwrap().outcome, Outcome::Invalid);
        }
        assert_eq!(drv.outbound.len(), 1);
        assert!(stack.udp_nat.is_empty());
    }

    #[test]
    fn fragmented_udp_request_reassembles_before_policy_handling() {
        let mut stack = udp_stack();
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let original = build_ipv4_udp_packet(
            TUN_LOCAL_IP, 51000, Ipv4Addr::new(192, 0, 2, 1), 443, &[0x5a; 4000],
        ).unwrap();
        let mut fragments = Vec::new();
        for (offset, end) in [(0usize, 1480usize), (1480, 2960), (2960, original.len() - 20)] {
            let mut frag = original[..20].to_vec();
            frag.extend_from_slice(&original[20 + offset..20 + end]);
            let frag_len = frag.len() as u16;
            frag[2..4].copy_from_slice(&frag_len.to_be_bytes());
            frag[4..6].copy_from_slice(&42u16.to_be_bytes());
            let flags = (offset / 8) as u16 | if end < original.len() - 20 { 0x2000 } else { 0 };
            frag[6..8].copy_from_slice(&flags.to_be_bytes());
            frag[10..12].copy_from_slice(&[0, 0]);
            let checksum = ipv4_checksum(&frag[..20]);
            frag[10..12].copy_from_slice(&checksum.to_be_bytes());
            fragments.push(frag);
        }
        for i in [1, 0, 2] { stack.handle_inbound_ip_packet(&fragments[i], &mut drv); }
        assert_eq!(stack.udp_log.rows.len(), 1);
        assert_eq!(stack.udp_log.rows[0].bytes, Some(4000));
        assert_eq!(stack.udp_log.rows[0].outcome, Outcome::PolicyDrop);
        assert_eq!(stack.udp_fragments.len(), 0);
        assert_eq!(drv.outbound.len(), 1);
    }

    #[test]
    fn udp_idle_sockets_expire_even_with_only_two_mappings() {
        let mut stack = udp_stack();
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        for src in [51000, 51001] {
            let local = Ipv4Addr::LOCALHOST;
            let pkt = build_ipv4_udp_packet(TUN_LOCAL_IP, src, local, port, &[]).unwrap();
            stack.handle_inbound_udp(&pkt, 20, TUN_LOCAL_IP, local, &mut drv);
        }
        assert_eq!(stack.udp_nat.len(), 2);
        let stale = stack.udp_nat.get_mut(&(TUN_LOCAL_IP, 51000)).unwrap();
        stale.last_activity -= Duration::from_secs(31);
        stack.pump_udp_nat(&mut drv);
        assert_eq!(stack.udp_nat.len(), 1);
        assert!(stack.udp_nat.contains_key(&(TUN_LOCAL_IP, 51001)));
    }

    #[test]
    fn failing_to_write_a_fragment_reports_one_failed_reply_and_keeps_polling() {
        #[derive(Default)]
        struct BusyDriver(usize);
        impl TunDriver for BusyDriver {
            fn name(&self) -> &str { "busy" }
            fn try_read_packet(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
            fn write_packet(&mut self, _: &[u8]) -> io::Result<()> {
                self.0 += 1;
                if self.0 == 2 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(())
            }
            fn teardown(&mut self) {}
        }

        let mut stack = udp_stack();
        let mut drv = BusyDriver::default();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let local = Ipv4Addr::LOCALHOST;
        let port = server.local_addr().unwrap().port();
        let pkt = build_ipv4_udp_packet(TUN_LOCAL_IP, 51000, local, port, b"ping").unwrap();
        stack.handle_inbound_udp(&pkt, 20, TUN_LOCAL_IP, local, &mut drv);
        let (_, peer) = server.recv_from(&mut [0; 4]).unwrap();
        server.send_to(&[1; 8192], peer).unwrap();
        server.send_to(&[], peer).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while stack.udp_log.rows.len() < 3 {
            stack.pump_udp_nat(&mut drv);
            assert!(Instant::now() < deadline, "UDP replies were not processed");
            std::thread::yield_now();
        }
        assert_eq!(drv.0, 3);
        let rows = &stack.udp_log.rows;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].outcome, Outcome::WriteError);
        assert_eq!(rows[1].bytes, Some(8192));
        assert_eq!(rows[2].outcome, Outcome::Received);
        assert_eq!(rows[2].bytes, Some(0));
    }

    #[test]
    fn udp_large_reply_is_delivered_without_truncation() {
        let mut stack = udp_stack();
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let local = Ipv4Addr::LOCALHOST;
        let port = server.local_addr().unwrap().port();
        let client = UdpSocket::bind((local, 0)).unwrap();
        client.connect((local, port)).unwrap();
        let pkt = build_ipv4_udp_packet(local, client.local_addr().unwrap().port(), local, port, b"ping").unwrap();
        // Invoke the relay directly so this test never leaves loopback.
        stack.handle_inbound_udp(&pkt, 20, local, local, &mut drv);
        let (_, peer) = server.recv_from(&mut [0; 4]).unwrap();
        let payload: Vec<_> = (0..8192).map(|n| (n % 251) as u8).collect();
        server.send_to(&payload, peer).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !stack.pump_udp_nat(&mut drv) {
            assert!(Instant::now() < deadline, "UDP reply was lost");
            std::thread::sleep(Duration::from_millis(1));
        }
        let joined: Vec<u8> = drv.outbound.iter().flat_map(|p| &p[20..]).copied().collect();
        assert_eq!(joined.len(), 8 + payload.len());
        assert_eq!(&joined[8..], payload.as_slice());
        let rows = &stack.udp_log.rows;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].outcome, Outcome::Sent);
        assert_eq!(rows[1].outcome, Outcome::Received);
        assert_eq!(rows[1].bytes, Some(payload.len()));
        assert_eq!(rows[1].remote_port, Some(port));
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        for row in rows {
            assert_eq!(row.process.as_ref().map(|p| p.pid), Some(std::process::id()));
        }
    }

    #[test]
    fn default_udp_443_uses_relay_and_never_sends_on_an_unbound_interface() {
        let mut stack = udp_stack();
        stack.cfg.drop_quic_udp_443 = false;
        stack.cfg.outbound_iface = Some(OutboundInterface { name: String::new(), index: 0 });
        let mut driver = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        for (target, expected_rows) in [(Ipv4Addr::new(10,198,0,88), 0), (Ipv4Addr::new(10,198,2,88), 1)] {
            let packet = build_ipv4_udp_packet(TUN_LOCAL_IP, 50000, target, 443, b"data").unwrap();
            stack.handle_inbound_ip_packet(&packet, &mut driver);
            assert_eq!(stack.udp_log.rows.len(), expected_rows);
        }
        assert_eq!(stack.udp_log.rows[0].outcome, Outcome::BindError);
        assert_eq!(stack.stats().dropped_quic_packets, 0);
        assert!(driver.outbound.is_empty());
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        assert!(nonblocking_outbound_connect(addr.into(), stack.cfg.outbound_iface.as_ref()).is_none());
    }

    #[test]
    fn ipv4_echo_receives_a_local_failure_without_replying_to_errors() {
        let mut stack = udp_stack();
        let mut driver = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let mut packet = build_ipv4_udp_packet(TUN_LOCAL_IP, 1, Ipv4Addr::new(192,0,2,1), 1, &[]).unwrap();
        packet[9] = 1;
        packet[10..12].fill(0);
        let ip_checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        packet[20..28].copy_from_slice(&[8, 0, 0xf7, 0xff, 0, 0, 0, 0]);
        stack.handle_inbound_ip_packet(&packet, &mut driver);
        stack.handle_inbound_ip_packet(&packet, &mut driver);
        assert_eq!(driver.outbound.len(), 1);
        let reply = &driver.outbound[0];
        assert_eq!(&reply[12..16], TUN_PEER_IP.octets());
        assert_eq!(&reply[20..22], &[3, 13]);
        assert_eq!(ipv4_checksum(&reply[20..]), 0);
        stack.last_icmp_rejection = None;
        packet[20..28].copy_from_slice(&[3, 0, 0xfc, 0xff, 0, 0, 0, 0]);
        stack.handle_inbound_ip_packet(&packet, &mut driver);
        assert_eq!(driver.outbound.len(), 1);
    }

    #[test]
    fn incomplete_udp_fragments_report_expiry_and_eviction() {
        let mut stack = udp_stack();
        let dst = Ipv4Addr::new(192, 0, 2, 1);
        let mut part = build_ipv4_udp_packet(TUN_LOCAL_IP, 51000, dst, 53, &[0; 8]).unwrap();
        for id in 1u16..=65 {
            part[4..6].copy_from_slice(&id.to_be_bytes());
            assert!(stack.reassemble_udp_fragment(&part, 20, TUN_LOCAL_IP, dst, 0x2000).is_none());
        }
        assert_eq!(stack.udp_fragments.len(), 64);
        assert_eq!(stack.udp_log.rows.len(), 1);
        stack.expire_udp_fragments(Instant::now() + Duration::from_secs(6));
        assert!(stack.udp_fragments.is_empty());
        assert_eq!(stack.udp_log.rows.len(), 65);
        assert!(stack.udp_log.rows.iter().all(|row| row.outcome == Outcome::Fragment));
    }

    #[test]
    fn udp_443_legacy_policy_is_dropped_with_icmp_port_unreachable() {
        let mut stack = udp_stack();
        let quic_pkt = build_ipv4_udp_packet(
            TUN_LOCAL_IP,
            51234,
            Ipv4Addr::new(142, 251, 42, 78),
            443,
            b"QUIC-INITIAL-HELLO",
        )
        .unwrap();
        let mut drv = MockTunDriver {
            inbound: VecDeque::from([quic_pkt]),
            outbound: Vec::new(),
        };
        assert!(stack.step(&mut drv));
        assert_eq!(stack.stats().dropped_quic_packets, 1);
        assert_eq!(stack.udp_log.rows[0].outcome, Outcome::PolicyDrop);
        assert_eq!(drv.outbound.len(), 1);
        let icmp = &drv.outbound[0];
        assert_eq!(icmp[9], 1, "protocol must be ICMP");
        assert_eq!(icmp[20], 3, "ICMP type 3 Destination Unreachable");
        assert_eq!(icmp[21], 3, "ICMP code 3 Port Unreachable");
    }

    fn build_ipv4_tcp_packet(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total_len = 20 + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 (20 bytes)
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);

        // Compute TCP pseudo-header checksum
        let mut pseudo = Vec::with_capacity(12 + tcp_len);
        pseudo.extend_from_slice(&src_ip.octets());
        pseudo.extend_from_slice(&dst_ip.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tcp_csum = ipv4_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    #[test]
    fn tcp_syn_handshake_and_concurrent_streams_roundtrip_via_smoltcp() {
        use std::net::TcpListener;
        use std::thread;

        // Spawn mock `:8080` proxy receiver that validates RS-TUN/1 and echoes per-stream body
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let srv_handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = proxy_listener.accept().unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    let mut acc = Vec::new();
                    while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = s.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        acc.extend_from_slice(&buf[..n]);
                    }
                    let txt = String::from_utf8_lossy(&acc);
                    assert!(txt.starts_with("RS-TUN/1 secret-tok 93.184.216.34 443 "), "handoff: {}", txt);
                    let tag = if txt.contains("/stream-a") { "RESP-A" } else { "RESP-B" };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n{}", tag);
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                });
            }
        });

        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port,
                handoff_token: "secret-tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                bypass_llm_apis: false,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );

        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        // Even a fresh DNS hint must never replace the original IP in the handoff.
        snoop_dns_a_records(&build_dns_a_response(b"\x04test\x07example\0", dst_ip.octets()), &mut stack.dns_cache);
        assert_eq!(stack.lookup_valid_dns_host(dst_ip).as_deref(), Some("test.example"));
        // Send TWO concurrent SYNs to the EXACT same (dst_ip, 443) in a single step() batch (like Chrome!)
        let syn_a = build_ipv4_tcp_packet(TUN_LOCAL_IP, 51001, dst_ip, 443, 1000, 0, 0x02, &[]);
        let syn_b = build_ipv4_tcp_packet(TUN_LOCAL_IP, 51002, dst_ip, 443, 2000, 0, 0x02, &[]);
        let mut drv = MockTunDriver {
            inbound: VecDeque::from([syn_a, syn_b]),
            outbound: Vec::new(),
        };

        assert!(stack.step(&mut drv));
        assert_eq!(stack.stats().total_tcp_flows, 2);

        // Both SYNs MUST receive valid SYN-ACK packets back from smoltcp!
        let mut srv_seq_a = None;
        let mut srv_seq_b = None;
        for p in drv.outbound.drain(..) {
            assert_eq!(p[9], 6, "outbound must be TCP");
            let dst_port = u16::from_be_bytes([p[22], p[23]]);
            let flags = p[33];
            let seq = u32::from_be_bytes([p[24], p[25], p[26], p[27]]);
            if (flags & 0x12) == 0x12 {
                if dst_port == 51001 {
                    srv_seq_a = Some(seq);
                } else if dst_port == 51002 {
                    srv_seq_b = Some(seq);
                }
            }
        }
        let sa = srv_seq_a.expect("stream A MUST receive SYN-ACK");
        let sb = srv_seq_b.expect("stream B MUST receive SYN-ACK");

        // Complete 3-way handshake + send distinct HTTP payloads on BOTH concurrent streams
        let req_a = b"GET /stream-a HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req_b = b"GET /stream-b HTTP/1.1\r\nHost: example.com\r\n\r\n";
        drv.inbound.push_back(build_ipv4_tcp_packet(TUN_LOCAL_IP, 51001, dst_ip, 443, 1001, sa + 1, 0x18, req_a));
        drv.inbound.push_back(build_ipv4_tcp_packet(TUN_LOCAL_IP, 51002, dst_ip, 443, 2001, sb + 1, 0x18, req_b));

        let mut resp_a = Vec::new();
        let mut resp_b = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && (!resp_a.windows(6).any(|w| w == b"RESP-A") || !resp_b.windows(6).any(|w| w == b"RESP-B")) {
            stack.step(&mut drv);
            for p in drv.outbound.drain(..) {
                if p.len() >= 40 && p[9] == 6 {
                    let ihl = ((p[0] & 0x0f) as usize) * 4;
                    let tcp_hdr_len = ((p[ihl + 12] >> 4) as usize) * 4;
                    if p.len() > ihl + tcp_hdr_len {
                        let dst_port = u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]);
                        let payload = &p[ihl + tcp_hdr_len..];
                        if dst_port == 51001 {
                            resp_a.extend_from_slice(payload);
                        } else if dst_port == 51002 {
                            resp_b.extend_from_slice(payload);
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
        }

        let _ = srv_handle.join();
        assert!(
            String::from_utf8_lossy(&resp_a).contains("RESP-A"),
            "stream A must receive RESP-A without cross-talk, got: {}",
            String::from_utf8_lossy(&resp_a)
        );
        assert!(
            String::from_utf8_lossy(&resp_b).contains("RESP-B"),
            "stream B must receive RESP-B without cross-talk, got: {}",
            String::from_utf8_lossy(&resp_b)
        );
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
        let hint = cache
            .get(&Ipv4Addr::new(93, 184, 216, 34))
            .expect("DNS A record must be cached");
        assert_eq!(hint.hostname.as_deref(), Some("example.com"));
    }

    fn build_dns_a_response(raw_qname_labels: &[u8], answer_ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![
            0xAB, 0xCD, // ID
            0x81, 0x80, // QR=1 Response
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(raw_qname_labels);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // Name ptr -> offset 12
            0x00, 0x01, // TYPE=A
            0x00, 0x01, // CLASS=IN
            0x00, 0x00, 0x00, 0x3C, // TTL=60
            0x00, 0x04, // RDLEN=4
        ]);
        pkt.extend_from_slice(&answer_ip);
        pkt
    }

    #[test]
    fn dns_hints_respect_ttl_ambiguous_names_and_management_prefix() {
        let mut stack = udp_stack();
        let ip = Ipv4Addr::new(10, 198, 1, 15);
        let mut first = build_dns_a_response(b"\x03one\x07example\0", ip.octets());
        let ttl = first.len() - 10;
        first[ttl..ttl + 4].copy_from_slice(&1u32.to_be_bytes());
        let before = Instant::now();
        snoop_dns_a_records(&first, &mut stack.dns_cache);
        assert_eq!(stack.lookup_valid_dns_host(ip).as_deref(), Some("one.example"));
        let expires = stack.dns_cache[&ip].expires;
        assert!(expires >= before + Duration::from_secs(1));
        assert!(expires <= Instant::now() + Duration::from_secs(1));

        first[ttl..ttl + 4].fill(0);
        snoop_dns_a_records(&first, &mut stack.dns_cache);
        assert!(stack.lookup_valid_dns_host(ip).is_none());
        let one = build_dns_a_response(b"\x03one\x07example\0", ip.octets());
        let two = build_dns_a_response(b"\x03two\x07example\0", ip.octets());
        snoop_dns_a_records(&one, &mut stack.dns_cache);
        snoop_dns_a_records(&two, &mut stack.dns_cache);
        assert!(stack.lookup_valid_dns_host(ip).is_none());
        let management = build_dns_a_response(b"\x03one\x07example\0", TUN_PEER_IP.octets());
        snoop_dns_a_records(&management, &mut stack.dns_cache);
        assert!(!stack.dns_cache.contains_key(&TUN_PEER_IP));
    }

    #[test]
    fn dns_label_injection_and_invalid_hostnames_are_rejected() {
        // Strict hostname validation
        assert!(is_valid_dns_hostname("api.example.com"));
        assert!(is_valid_dns_hostname("_dmarc.example-site.org"));
        assert!(!is_valid_dns_hostname(""));
        assert!(!is_valid_dns_hostname("127.0.0.1"));
        assert!(!is_valid_dns_hostname("::1"));
        assert!(!is_valid_dns_hostname("2130706433"));
        assert!(!is_valid_dns_hostname("0x7f000001"));
        assert!(!is_valid_dns_hostname("localhost"));
        assert!(!is_valid_dns_hostname("sub.localhost"));
        assert!(!is_valid_dns_hostname("printer.local"));
        assert!(!is_valid_dns_hostname("evil.com 9877 0 -"));
        assert!(!is_valid_dns_hostname("evil.com\r\nPOST /mcp"));
        assert!(!is_valid_dns_hostname("-leading.example.com"));
        assert!(!is_valid_dns_hostname("trailing-.example.com"));

        // Crafted DNS label containing spaces + CRLF (RS-TUN/1 injection payload)
        let evil_label = b"127.0.0.1 9877 0 -\r\nPOST";
        let mut qname = vec![evil_label.len() as u8];
        qname.extend_from_slice(evil_label);
        qname.push(0);
        let evil_pkt = build_dns_a_response(&qname, [93, 184, 216, 34]);
        let mut cache = HashMap::new();
        snoop_dns_a_records(&evil_pkt, &mut cache);
        assert!(cache.is_empty(), "injected DNS label must never enter cache");

        // Reserved label length prefix (0x41) must be rejected
        let reserved_pkt = build_dns_a_response(&[0x41, b'a', 0], [93, 184, 216, 35]);
        snoop_dns_a_records(&reserved_pkt, &mut cache);
        assert!(cache.is_empty(), "reserved DNS label prefix 0x41 must be rejected");

        // localhost and .local must be rejected
        let localhost_pkt = build_dns_a_response(b"\x09localhost\x00", [93, 184, 216, 36]);
        snoop_dns_a_records(&localhost_pkt, &mut cache);
        assert!(cache.is_empty());
        let local_pkt = build_dns_a_response(b"\x04host\x05local\x00", [93, 184, 216, 37]);
        snoop_dns_a_records(&local_pkt, &mut cache);
        assert!(cache.is_empty());

        // Loopback answer IP must not be cached even for valid domain
        let loopback_ans = build_dns_a_response(b"\x07example\x03com\x00", [127, 0, 0, 1]);
        snoop_dns_a_records(&loopback_ans, &mut cache);
        assert!(cache.is_empty());

        // Hard 2048 cache cap must be enforced
        let now = Instant::now();
        for i in 0..2050u32 {
            let ip = Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            cache.insert(ip, DnsHint { hostname: Some(format!("h{}.example.com", i)), expires: now + DNS_CACHE_TTL });
        }
        let valid_pkt = build_dns_a_response(b"\x07example\x03com\x00", [93, 184, 216, 38]);
        snoop_dns_a_records(&valid_pkt, &mut cache);
        assert!(cache.len() <= MAX_DNS_CACHE_ENTRIES);
    }

    #[test]
    fn udp_packet_builder_guards_max_payload_and_fragments_above_mtu() {
        let src = Ipv4Addr::new(8, 8, 8, 8);
        let dst = TUN_LOCAL_IP;
        // Over-limit payload (> 65507 bytes) must not panic
        let oversized = vec![0u8; MAX_IPV4_UDP_PAYLOAD + 1];
        assert!(build_ipv4_udp_packet(src, 53, dst, 55000, &oversized).is_none());
        assert!(build_ipv4_udp_packets(src, 53, dst, 55000, &oversized, TUN_MTU).is_empty());

        // 2000-byte UDP reply must fragment cleanly into 2 packets <= 1500B MTU
        let payload: Vec<u8> = (0..2000).map(|i| (i & 0xff) as u8).collect();
        let frags = build_ipv4_udp_packets(src, 53, dst, 55000, &payload, TUN_MTU);
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].len(), 1500);
        assert_eq!(frags[1].len(), 20 + (2008 - 1480));
        assert_eq!(frags[0][4..6], frags[1][4..6], "IPv4 ID must match across fragments");
        assert_eq!(u16::from_be_bytes([frags[0][6], frags[0][7]]), 0x2000); // MF=1, offset=0
        assert_eq!(u16::from_be_bytes([frags[1][6], frags[1][7]]), 185); // MF=0, offset=1480/8
        assert_eq!(ipv4_checksum(&frags[0][..20]), 0);
        assert_eq!(ipv4_checksum(&frags[1][..20]), 0);

        // Reassemble UDP payload from fragments and verify exact bytes
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&frags[0][20..]);
        reassembled.extend_from_slice(&frags[1][20..]);
        assert_eq!(reassembled.len(), 2008);
        assert_eq!(&reassembled[8..], payload.as_slice());
    }

    #[test]
    fn ipv4_fragments_and_invalid_syn_flags_do_not_leave_listen_socket() {
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port: 8080,
                handoff_token: "tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                bypass_llm_apis: false,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );
        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);

        // 1. Fragmented IPv4 packet (MF=1)
        let mut frag_syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 51100, dst_ip, 443, 1, 0, 0x02, &[]);
        frag_syn[6] = 0x20; // MF=1
        frag_syn[10] = 0;
        frag_syn[11] = 0;
        let csum = ipv4_checksum(&frag_syn[..20]);
        frag_syn[10..12].copy_from_slice(&csum.to_be_bytes());

        // 2. SYN|RST (0x06), SYN|FIN (0x03), and src_port == 0
        let syn_rst = build_ipv4_tcp_packet(TUN_LOCAL_IP, 51101, dst_ip, 443, 1, 0, 0x06, &[]);
        let syn_fin = build_ipv4_tcp_packet(TUN_LOCAL_IP, 51102, dst_ip, 443, 1, 0, 0x03, &[]);
        let zero_port = build_ipv4_tcp_packet(TUN_LOCAL_IP, 0, dst_ip, 443, 1, 0, 0x02, &[]);

        let mut drv = MockTunDriver {
            inbound: VecDeque::from([frag_syn, syn_rst, syn_fin, zero_port]),
            outbound: Vec::new(),
        };
        stack.step(&mut drv);
        assert_eq!(stack.stats().active_flows, 0);
        assert_eq!(stack.stats().total_tcp_flows, 0);
    }

    #[cfg(windows)]
    #[test]
    fn pending_windows_connect_does_not_reset_the_tun_client() {
        // A full accept queue keeps the second loopback handshake pending without an external host.
        let listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        listener.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into()).unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        let _first = TcpStream::connect(addr).unwrap();
        let mut stack = udp_stack();
        stack.update_proxy_port(addr.port());
        let dst = Ipv4Addr::new(192, 0, 2, 46);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 52004, dst, 443, 100, 0, 0x02, &[]);
        let mut driver = MockTunDriver { inbound: VecDeque::from([syn]), outbound: Vec::new() };
        stack.step(&mut driver);
        let flow = stack.flows.values().next().expect("pending handshake must survive the first tick");
        assert!(flow.connecting);
        assert!(!driver.outbound.iter().any(|packet| packet[33] & 0x04 != 0));
        drop(listener.accept().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            stack.step(&mut driver);
            let flow = stack.flows.values().next().expect("handshake must complete");
            if !flow.connecting && flow.to_backend.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "queued handoff was never forwarded");
            std::thread::sleep(Duration::from_millis(1));
        }
        let (peer, _) = listener.accept().unwrap();
        let mut peer = TcpStream::from(peer);
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut prefix = [0; 9];
        peer.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"RS-TUN/1 ");
    }

    #[test]
    fn backend_reset_is_reported_to_client_in_same_pump_cycle() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut stack = udp_stack();
        stack.update_proxy_port(listener.local_addr().unwrap().port());
        let dst_ip = Ipv4Addr::new(192, 0, 2, 44);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 52002, dst_ip, 80, 100, 0, 0x02, &[]);
        let mut drv = MockTunDriver { inbound: VecDeque::from([syn]), outbound: Vec::new() };
        stack.step(&mut drv);
        let syn_ack = drv.outbound.iter().find(|p| p[33] & 0x12 == 0x12).unwrap();
        let seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap()) + 1;
        drv.inbound.push_back(build_ipv4_tcp_packet(TUN_LOCAL_IP, 52002, dst_ip, 80, 101, seq, 0x10, &[]));
        stack.step(&mut drv);
        let (peer, _) = listener.accept().unwrap();
        socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO)).unwrap();
        drop(peer);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !stack.flows.is_empty() && Instant::now() < deadline {
            stack.step(&mut drv);
            std::thread::yield_now();
        }
        assert!(stack.flows.is_empty());
        assert!(drv.outbound.iter().any(|packet| packet[33] & 0x04 != 0));
        assert!(!drv.outbound.iter().any(|packet| packet[33] & 0x01 != 0));
    }

    #[test]
    fn server_first_close_keeps_backpressured_client_data_after_time_wait() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket2::SockRef::from(&listener).set_recv_buffer_size(4096).unwrap();
        let mut stack = udp_stack();
        stack.update_proxy_port(listener.local_addr().unwrap().port());
        let dst = Ipv4Addr::new(192, 0, 2, 45);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 52003, dst, 80, 100, 0, 0x02, &[]);
        let mut drv = MockTunDriver { inbound: VecDeque::from([syn]), outbound: Vec::new() };
        stack.step(&mut drv);
        let syn_ack = drv.outbound.iter().find(|p| p[33] & 0x12 == 0x12).unwrap();
        let srv_seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap()).wrapping_add(1);
        drv.inbound.push_back(build_ipv4_tcp_packet(TUN_LOCAL_IP, 52003, dst, 80, 101, srv_seq, 0x10, &[]));
        stack.step(&mut drv);
        let (peer, _) = listener.accept().unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !drv.outbound.iter().any(|p| p[33] & 1 != 0) {
            assert!(Instant::now() < deadline, "server FIN was not forwarded");
            stack.step(&mut drv);
        }
        let flow = stack.flows.values_mut().next().unwrap();
        socket2::SockRef::from(&flow.backend).set_send_buffer_size(4096).unwrap();
        // Block backend writes by leaving the peer's small receive window full.
        let fill = [0x55; 16_384];
        let mut filled = 0;
        loop {
            match flow.backend.write(&fill) {
                Ok(n) if n > 0 => {
                    filled += n;
                    assert!(filled < 16 * 1024 * 1024);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                other => panic!("unexpected write: {other:?}"),
            }
        }
        let pending = vec![0x44; TCP_SOCK_BUF * 2];
        flow.to_backend.extend(&pending);
        drv.inbound.push_back(build_ipv4_tcp_packet(TUN_LOCAL_IP, 52003, dst, 80, 101, srv_seq.wrapping_add(1), 0x11, &[]));
        stack.step(&mut drv);
        let flow = stack.flows.values().next().unwrap();
        assert_eq!(stack.sockets.get::<TcpSocket>(flow.handle).state(), TcpState::TimeWait);
        assert!(!flow.to_backend.is_empty());

        // Advance the smoltcp clock through TIME-WAIT while the backend is still blocked.
        stack.start_instant -= Duration::from_secs(12);
        stack.step(&mut drv);
        let flow = stack.flows.values().next().expect("closed socket lost pending client data");
        assert_eq!(stack.sockets.get::<TcpSocket>(flow.handle).state(), TcpState::Closed);
        assert!(!flow.to_backend.is_empty());
        let reader = std::thread::spawn(move || {
            let mut peer = peer;
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stack.flows.is_empty() {
            assert!(Instant::now() < deadline, "backend did not drain");
            stack.step(&mut drv);
            std::thread::sleep(Duration::from_millis(1));
        }
        let received = reader.join().unwrap();
        assert!(received.ends_with(&pending));
    }

    #[test]
    fn half_closed_tcp_flow_drains_large_buffered_response_without_rst() {
        use std::net::TcpListener;
        use std::thread;

        let expected_body: Vec<u8> = (0..32_768).map(|i| b'A' + (i % 26) as u8).collect();
        let body_srv = expected_body.clone();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let srv_handle = thread::spawn(move || {
            let (mut s, _) = proxy_listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 1024];
            let mut acc = Vec::new();
            while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
            }
            let _ = s.write_all(&body_srv);
            let _ = s.flush();
            let _ = s.shutdown(Shutdown::Both);
        });

        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port,
                handoff_token: "halfclose-tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                bypass_llm_apis: false,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );
        let dst_ip = Ipv4Addr::new(93, 184, 216, 40);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 52001, dst_ip, 80, 1000, 0, 0x02, &[]);
        let mut drv = MockTunDriver {
            inbound: VecDeque::from([syn]),
            outbound: Vec::new(),
        };
        stack.step(&mut drv);

        let srv_seq = drv
            .outbound
            .drain(..)
            .find_map(|p| {
                if p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12 {
                    Some(u32::from_be_bytes([p[24], p[25], p[26], p[27]]))
                } else {
                    None
                }
            })
            .expect("must receive SYN-ACK");

        // Send HTTP request WITH FIN flag set immediately (half-close -> CloseWait!)
        let req = b"GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let cli_seq_after = 1001 + req.len() as u32 + 1;
        drv.inbound.push_back(build_ipv4_tcp_packet(
            TUN_LOCAL_IP,
            52001,
            dst_ip,
            80,
            1001,
            srv_seq + 1,
            0x19, // ACK | PSH | FIN
            req,
        ));

        let mut received = Vec::new();
        let mut saw_rst = false;
        let mut expected_srv_seq = srv_seq + 1;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && received.len() < expected_body.len() {
            stack.step(&mut drv);
            let mut need_ack = false;
            for p in drv.outbound.drain(..) {
                if p.len() >= 40 && p[9] == 6 {
                    let ihl = ((p[0] & 0x0f) as usize) * 4;
                    let tcp_hdr_len = ((p[ihl + 12] >> 4) as usize) * 4;
                    let flags = p[ihl + 13];
                    if (flags & 0x04) != 0 {
                        saw_rst = true;
                    }
                    let seq = u32::from_be_bytes([p[ihl + 4], p[ihl + 5], p[ihl + 6], p[ihl + 7]]);
                    let payload = if p.len() > ihl + tcp_hdr_len {
                        &p[ihl + tcp_hdr_len..]
                    } else {
                        &[]
                    };
                    if !payload.is_empty() && seq == expected_srv_seq {
                        received.extend_from_slice(payload);
                        expected_srv_seq = expected_srv_seq.wrapping_add(payload.len() as u32);
                        need_ack = true;
                    }
                    if (flags & 0x01) != 0 && seq.wrapping_add(payload.len() as u32) == expected_srv_seq {
                        expected_srv_seq = expected_srv_seq.wrapping_add(1);
                        need_ack = true;
                    }
                }
            }
            if need_ack {
                drv.inbound.push_back(build_ipv4_tcp_packet(
                    TUN_LOCAL_IP,
                    52001,
                    dst_ip,
                    80,
                    cli_seq_after,
                    expected_srv_seq,
                    0x10, // ACK
                    &[],
                ));
            }
            thread::sleep(Duration::from_millis(2));
        }

        let _ = srv_handle.join();
        assert!(!saw_rst, "half-closed flow must drain cleanly without RST");
        assert_eq!(
            received.len(),
            expected_body.len(),
            "all 32 KiB of buffered response data must be delivered before close"
        );
        assert_eq!(received, expected_body);
    }

    #[test]
    fn orphan_non_syn_tcp_packet_gets_immediate_rfc793_rst() {
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port: 8080,
                handoff_token: "rst-tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: Vec::new(),
                bypass_llm_apis: true,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );
        // Simulate a pre-TUN established socket bound to the physical NIC IP (not 10.198.0.1)
        let phys_ip = Ipv4Addr::new(192, 168, 1, 50);
        let remote_ip = Ipv4Addr::new(172, 217, 116, 4);
        let psh_ack = build_ipv4_tcp_packet(
            phys_ip,
            56310,
            remote_ip,
            443,
            9000,
            42000,
            0x18, // PSH | ACK
            b"http2-data",
        );
        let bare_fin = build_ipv4_tcp_packet(
            phys_ip,
            56311,
            remote_ip,
            443,
            7000,
            0,
            0x01, // FIN (no ACK)
            b"abc",
        );
        let incoming_rst = build_ipv4_tcp_packet(
            phys_ip,
            56312,
            remote_ip,
            443,
            100,
            200,
            0x04, // RST (must never trigger another RST)
            &[],
        );

        let mut drv = MockTunDriver {
            inbound: VecDeque::from([psh_ack, bare_fin, incoming_rst]),
            outbound: Vec::new(),
        };
        assert!(stack.step(&mut drv));
        assert_eq!(stack.stats().active_flows, 0);
        assert_eq!(drv.outbound.len(), 2, "must emit exactly 2 RST replies (none for incoming RST)");

        // 1. Verify PSH|ACK -> RST (seq = incoming ACK = 42000)
        let r1 = &drv.outbound[0];
        assert_eq!(r1.len(), 40);
        assert_eq!(ipv4_checksum(&r1[..20]), 0, "RST IPv4 checksum must be valid");
        assert_eq!(&r1[12..16], &remote_ip.octets());
        assert_eq!(&r1[16..20], &phys_ip.octets());
        assert_eq!(u16::from_be_bytes([r1[20], r1[21]]), 443);
        assert_eq!(u16::from_be_bytes([r1[22], r1[23]]), 56310);
        assert_eq!(u32::from_be_bytes([r1[24], r1[25], r1[26], r1[27]]), 42000);
        assert_eq!(r1[33], 0x04, "ACKed orphan must receive plain RST");
        let mut pseudo1 = [0u8; 32];
        pseudo1[0..4].copy_from_slice(&r1[12..16]);
        pseudo1[4..8].copy_from_slice(&r1[16..20]);
        pseudo1[9] = 6;
        pseudo1[10..12].copy_from_slice(&20u16.to_be_bytes());
        pseudo1[12..32].copy_from_slice(&r1[20..40]);
        assert_eq!(ipv4_checksum(&pseudo1), 0, "RST TCP checksum must be valid");

        // 2. Verify un-ACKed FIN+3B -> RST|ACK (seq = 0, ack = 7000 + 3 + 1 = 7004)
        let r2 = &drv.outbound[1];
        assert_eq!(r2.len(), 40);
        assert_eq!(ipv4_checksum(&r2[..20]), 0);
        assert_eq!(u32::from_be_bytes([r2[24], r2[25], r2[26], r2[27]]), 0);
        assert_eq!(u32::from_be_bytes([r2[28], r2[29], r2[30], r2[31]]), 7004);
        assert_eq!(r2[33], 0x14, "un-ACKed orphan must receive RST|ACK");
        let mut pseudo2 = [0u8; 32];
        pseudo2[0..4].copy_from_slice(&r2[12..16]);
        pseudo2[4..8].copy_from_slice(&r2[16..20]);
        pseudo2[9] = 6;
        pseudo2[10..12].copy_from_slice(&20u16.to_be_bytes());
        pseudo2[12..32].copy_from_slice(&r2[20..40]);
        assert_eq!(ipv4_checksum(&pseudo2), 0, "RST|ACK TCP checksum must be valid");
    }

    #[test]
    fn ai_agent_process_bypass_matches_antigravity_and_language_server_only() {
        assert!(is_bypassed_ai_agent_process("language_server_windows_x64"));
        assert!(is_bypassed_ai_agent_process("language_server_windows_x64.exe"));
        assert!(is_bypassed_ai_agent_process("language_server_macos_arm64"));
        assert!(is_bypassed_ai_agent_process("language_server_linux_x64"));
        assert!(is_bypassed_ai_agent_process("Antigravity"));
        assert!(is_bypassed_ai_agent_process("Antigravity IDE"));
        assert!(!is_bypassed_ai_agent_process("chrome"));
        assert!(!is_bypassed_ai_agent_process("curl"));
        assert!(!is_bypassed_ai_agent_process("node"));
        assert!(!is_bypassed_ai_agent_process("TFTClient-Win64-Shipping"));
    }

    #[test]
    fn live_update_bypass_resets_only_flipped_flows_with_tcp_rst() {
        use std::net::TcpListener;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port,
                handoff_token: "live-tok".to_string(),
                parent_pid: 0,
                outbound_iface: None,
                bypass_hosts: vec!["daily-cloudcode-pa.googleapis.com".to_string()],
                bypass_llm_apis: true,
                drop_quic_udp_443: true,
            },
            TUN_MTU,
        );
        let normal_ip = Ipv4Addr::new(93, 184, 216, 34);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 54001, normal_ip, 443, 1000, 0, 0x02, &[]);
        let mut drv = MockTunDriver {
            inbound: VecDeque::from([syn]),
            outbound: Vec::new(),
        };
        stack.step(&mut drv);
        let srv_seq = drv
            .outbound
            .drain(..)
            .find_map(|p| {
                if p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12 {
                    Some(u32::from_be_bytes([p[24], p[25], p[26], p[27]]))
                } else {
                    None
                }
            })
            .expect("must receive SYN-ACK");
        // Complete handshake so socket enters Established
        drv.inbound.push_back(build_ipv4_tcp_packet(
            TUN_LOCAL_IP,
            54001,
            normal_ip,
            443,
            1001,
            srv_seq + 1,
            0x10,
            &[],
        ));
        stack.step(&mut drv);
        drv.outbound.clear();
        assert_eq!(stack.stats().active_flows, 1);

        // Simulate an already-bypassed AI agent flow in `flows` alongside the normal flow
        let key = TcpFlowKey {
            src_ip: TUN_LOCAL_IP,
            src_port: 54001,
            dst_ip: normal_ip,
            dst_port: 443,
        };
        if let Some(f) = stack.flows.get_mut(&key) {
            f.bypassed = true;
            f.client_proc_name = Some("language_server_windows_x64".to_string());
        }

        // Turning bypass_llm_apis OFF live must emit a TCP RST and drop the previously bypassed flow
        stack.update_bypass(false, Vec::new(), &mut drv);
        assert_eq!(stack.stats().active_flows, 0);
        assert!(
            drv.outbound.iter().any(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x04) != 0),
            "live bypass flip must emit TCP RST so client reconnects through :8080"
        );
    }

    #[test]
    fn capture_scope_gates_tcp_bypass_and_udp_recording() {
        let mut stack = udp_stack();
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let key = TcpFlowKey {
            src_ip: TUN_LOCAL_IP,
            src_port: 55000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
        };
        let desktop = process_lookup::ClientProcess { pid: 100, name: "Google Chrome".to_string() };
        let emu = process_lookup::ClientProcess { pid: 200, name: "qemu-system-aarch64".to_string() };

        // All: intercept both desktop and emulator TCP, record both UDP
        stack.set_capture_scope(TunCaptureScope::All, &mut drv);
        assert!(!stack.should_bypass_flow(key, Some(&desktop.name), None));
        assert!(!stack.should_bypass_flow(key, Some(&emu.name), None));
        assert!(stack.should_record_udp(Some(&desktop)));
        assert!(stack.should_record_udp(Some(&emu)));

        // Host: capture desktop TCP/UDP, bypass emulator TCP and skip emulator UDP
        stack.set_capture_scope(TunCaptureScope::Host, &mut drv);
        assert!(!stack.should_bypass_flow(key, Some(&desktop.name), None));
        assert!(stack.should_bypass_flow(key, Some(&emu.name), None));
        assert!(stack.should_record_udp(Some(&desktop)));
        assert!(!stack.should_record_udp(Some(&emu)));

        // Mobile: bypass desktop TCP & ignore desktop UDP, capture only emulator TCP/UDP
        stack.set_capture_scope(TunCaptureScope::Mobile, &mut drv);
        assert!(stack.should_bypass_flow(key, Some(&desktop.name), None));
        assert!(!stack.should_bypass_flow(key, Some(&emu.name), None));
        assert!(!stack.should_record_udp(Some(&desktop)));
        assert!(stack.should_record_udp(Some(&emu)));
    }

    #[test]
    fn pc_mode_drops_quic_udp_443_and_resets_previously_bypassed_flows() {
        use std::net::TcpListener;

        // 1. Default policy must drop PC UDP:443 so desktop browsers fall back to TCP:443.
        assert!(super::super::DROP_UDP_443_BY_DEFAULT);

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let mut stack = TunStack::new(
            TunStackConfig {
                proxy_port,
                handoff_token: "pc-quic-tok".to_string(),
                parent_pid: 0,
                outbound_iface: Some(OutboundInterface { name: String::new(), index: 0 }),
                bypass_hosts: Vec::new(),
                bypass_llm_apis: true,
                drop_quic_udp_443: super::super::DROP_UDP_443_BY_DEFAULT,
            },
            TUN_MTU,
        );
        let mut drv = MockTunDriver { inbound: VecDeque::new(), outbound: Vec::new() };
        let quic_pkt = build_ipv4_udp_packet(
            TUN_LOCAL_IP,
            55123,
            Ipv4Addr::new(172, 66, 147, 243),
            443,
            b"QUIC-INITIAL",
        )
        .unwrap();

        // 2. Host mode drops PC UDP:443 with ICMPv4 Type 3 Code 3 Port Unreachable.
        stack.set_capture_scope(TunCaptureScope::Host, &mut drv);
        stack.handle_inbound_ip_packet(&quic_pkt, &mut drv);
        assert_eq!(stack.stats().dropped_quic_packets, 1);
        assert_eq!(stack.udp_log.rows.len(), 1);
        assert_eq!(stack.udp_log.rows[0].outcome, Outcome::PolicyDrop);
        assert_eq!(drv.outbound.len(), 1);
        assert_eq!(drv.outbound[0][9], 1);
        assert_eq!(drv.outbound[0][20], 3);
        assert_eq!(drv.outbound[0][21], 3);

        // 3. Mobile mode does NOT drop PC UDP:443.
        drv.outbound.clear();
        stack.udp_log.rows.clear();
        stack.set_capture_scope(TunCaptureScope::Mobile, &mut drv);
        stack.handle_inbound_ip_packet(&quic_pkt, &mut drv);
        assert_eq!(stack.stats().dropped_quic_packets, 1);
        assert!(drv.outbound.is_empty());

        // 4. Live Mobile -> Host switch resets previously bypassed PC TCP flows with TCP RST.
        // Accept the flow against the local mock proxy listener while in All scope, then simulate
        // it having been accepted as bypassed under Mobile scope before switching live to Host.
        stack.set_capture_scope(TunCaptureScope::All, &mut drv);
        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        let syn = build_ipv4_tcp_packet(TUN_LOCAL_IP, 55200, dst_ip, 443, 1000, 0, 0x02, &[]);
        drv.inbound.push_back(syn);
        stack.step(&mut drv);
        assert_eq!(stack.stats().active_flows, 1);
        if let Some(f) = stack.flows.values_mut().next() {
            f.bypassed = true;
            f.client_proc_name = Some("Google Chrome".to_string());
        }
        stack.capture_scope = TunCaptureScope::Mobile;
        drv.outbound.clear();
        stack.set_capture_scope(TunCaptureScope::Host, &mut drv);
        assert_eq!(stack.stats().active_flows, 0);
        assert!(
            drv.outbound.iter().any(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x04) != 0),
            "switching Mobile -> Host must emit TCP RST so PC flows reconnect through :8080"
        );
    }
}
