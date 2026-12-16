//! OS-agnostic virtual TUN interface trait + default physical NIC discovery.

use std::io;
use std::net::Ipv4Addr;

use rustsuite_core::core::outbound_bind::OutboundInterface;

pub const TUN_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 198, 0, 1);
pub const TUN_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 198, 0, 2);
pub const TUN_MTU: usize = 1500;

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
