//! OS-agnostic virtual TUN interface trait + default physical NIC discovery.

use std::io;
use std::net::Ipv4Addr;

use rustsuite_core::core::outbound_bind::OutboundInterface;
#[cfg(target_os = "linux")]
use super::linux::validate_routes;
#[cfg(windows)]
use super::windows::validate_routes;

pub const TUN_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 198, 0, 1);
pub const TUN_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 198, 0, 2);
pub const TUN_MTU: usize = 1500;

pub fn route_conflicts_with_management(ip: Ipv4Addr, prefix: u8) -> bool {
    // Default and split-default routes intentionally cover the entire address space.
    if !(2..=32).contains(&prefix) {
        return false;
    }
    let mask = u32::MAX << (32 - prefix.min(24));
    u32::from(ip) & mask == u32::from(TUN_LOCAL_IP) & mask
}

pub fn remove_runtime_directory(runtime_dir: &std::path::Path) -> Result<(), String> {
    let path = runtime_dir.join("tun");
    match std::fs::remove_dir_all(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Failed to remove {}: {error}", path.display())),
    }
}

/// Thin OS-specific virtual TUN device abstraction.
/// All TCP/IP, QUIC-drop, DNS-snooping, UDP-NAT, and `:8080` handoff logic in `stack.rs`
/// operates strictly through this trait so macOS, Linux, and Windows share 100% of the core engine.
pub trait TunDriver: Send {
    /// Kernel interface name (e.g., `"utun7"`, `"rsuite0"`, `"RustSuiteTUN"`).
    fn name(&self) -> &str;

    /// Interface MTU in bytes (typically 1500).
    fn mtu(&self) -> usize {
        TUN_MTU
    }

    /// Non-blocking read of one raw IPv4/IPv6 packet (without OS PI headers).
    /// Returns `Ok(None)` when no packet is currently queued (`WouldBlock`).
    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// Writes one raw IPv4/IPv6 packet (without OS PI headers) back into the OS network stack.
    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()>;

    /// Explicit cleanup hook called on graceful shutdown (note: macOS & Linux kernels also
    /// auto-remove interface-bound split routes the moment the TUN fd closes on crash/`SIGKILL`).
    fn teardown(&mut self);
}

/// Retains the first device failure for the helper, including writes issued inside the stack.
pub(super) struct MonitoredDriver {
    inner: Box<dyn TunDriver>,
    pub failure: Option<String>,
    network_failure: Option<std::sync::mpsc::Receiver<String>>,
    _network_stop: Option<std::sync::mpsc::Sender<()>>,
}

impl MonitoredDriver {
    pub fn new(inner: Box<dyn TunDriver>) -> Self {
        Self { inner, failure: None, network_failure: None, _network_stop: None }
    }

    pub fn watch_outbound(&mut self, expected: OutboundInterface) {
        let (stop, wait) = std::sync::mpsc::channel();
        let (notify, failure) = std::sync::mpsc::channel();
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        let adapter = self.inner.name().to_owned();
        let worker = std::thread::Builder::new().name("tun-route-watch".into()).spawn(move || loop {
            if detect_default_outbound_interface().as_ref() != Some(&expected) {
                let _ = notify.send(format!("Default IPv4 interface changed or disconnected (was {}). Restart TUN.", expected.name));
                break;
            }
            #[cfg(target_os = "macos")]
            if let Err(error) = super::macos::validate_active_routes(&adapter, &expected.name) {
                let _ = notify.send(format!("IPv4 routes changed: {error}. Restart TUN."));
                break;
            }
            #[cfg(any(windows, target_os = "linux"))]
            if let Err(error) = validate_routes(Some(&adapter)) {
                let _ = notify.send(format!("IPv4 routes changed: {error}. Restart TUN."));
                break;
            }
            if wait.recv_timeout(std::time::Duration::from_secs(3)) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                break;
            }
        });
        if let Err(error) = worker {
            self.failure = Some(format!("Failed to start network monitor: {error}"));
        }
        self.network_failure = Some(failure);
        self._network_stop = Some(stop);
    }

    fn observe<T>(&mut self, operation: &str, result: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &result {
            let transient = matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock);
            #[cfg(unix)]
            let transient = transient || error.raw_os_error() == Some(libc::ENOBUFS);
            if !transient && self.failure.is_none() {
                self.failure = Some(format!("TUN {} {operation}: {error}", self.inner.name()));
            }
        }
        result
    }
}

impl TunDriver for MonitoredDriver {
    fn name(&self) -> &str { self.inner.name() }
    fn mtu(&self) -> usize { self.inner.mtu() }
    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if self.failure.is_none() {
            self.failure = self.network_failure.as_ref().and_then(|rx| rx.try_recv().ok());
        }
        let result = self.inner.try_read_packet(buf);
        self.observe("read", result)
    }
    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        let result = self.inner.write_packet(packet);
        self.observe("write", result)
    }
    fn teardown(&mut self) { self.inner.teardown(); }
}

#[cfg(test)]
mod monitor_tests {
    use super::*;

    #[test]
    fn management_conflicts_include_supernets_and_hosts() {
        for (addr, bits) in [("10.0.0.0", 8), ("10.198.0.0", 24), ("10.198.0.99", 32)] {
            assert!(route_conflicts_with_management(addr.parse().unwrap(), bits));
        }
        for (addr, bits) in [("0.0.0.0", 0), ("0.0.0.0", 1), ("10.198.1.0", 24)] {
            assert!(!route_conflicts_with_management(addr.parse().unwrap(), bits));
        }
    }

    struct FaultyDevice;
    impl TunDriver for FaultyDevice {
        fn name(&self) -> &str { "mock" }
        fn try_read_packet(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn write_packet(&mut self, _: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn teardown(&mut self) {}
    }

    #[test]
    fn disconnected_interface_reaches_helper_failure() {
        let mut driver = MonitoredDriver::new(Box::new(FaultyDevice));
        driver.watch_outbound(OutboundInterface { name: "never-rustsuite-test-nic".into(), index: u32::MAX });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while driver.failure.is_none() && std::time::Instant::now() < deadline {
            let _ = driver.try_read_packet(&mut []);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(driver.failure.as_deref().unwrap().contains("Restart TUN"));
    }

    #[test]
    fn a_busy_device_can_continue_but_a_failed_write_ends_the_session() {
        let mut driver = MonitoredDriver::new(Box::new(FaultyDevice));
        assert!(driver.try_read_packet(&mut []).is_err());
        assert!(driver.failure.is_none());
        assert!(driver.write_packet(&[0]).is_err());
        assert!(driver.failure.as_deref().unwrap().contains("mock write"));
    }
}

/// Detects the current physical default outbound network interface (e.g., `en0` on macOS,
/// `eth0`/`wlan0` on Linux, active Ethernet/Wi-Fi adapter index on Windows), skipping virtual
/// `utun` / `rsuite` / loopback interfaces.
pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    #[cfg(target_os = "macos")]
    {
        super::macos::detect_default_outbound_interface()
    }
    #[cfg(target_os = "linux")]
    {
        super::linux::detect_default_outbound_interface()
    }
    #[cfg(target_os = "windows")]
    {
        super::windows::detect_default_outbound_interface()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}
