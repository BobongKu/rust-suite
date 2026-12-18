//! Cross-platform outbound interface binding for TUN loop prevention.
//!
//! When Rust Suite's transparent TUN mode is active, OS traffic is routed into the virtual
//! TUN interface (`utun` on macOS, `Wintun` on Windows, `/dev/net/tun` on Linux). Every
//! upstream socket opened by Rust Suite itself binds directly to the physical default
//! network interface (`IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE`
//! on Linux) so upstream dials bypass TUN cleanly without routing loops or root privileges.

use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundInterface {
    pub name: String,
    pub index: u32,
}

static OUTBOUND_IFACE: OnceLock<RwLock<Option<OutboundInterface>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<OutboundInterface>> {
    OUTBOUND_IFACE.get_or_init(|| RwLock::new(None))
}

/// Sets (or clears) the physical outbound interface bound to every non-loopback upstream socket.
pub fn set_outbound_interface(iface: Option<OutboundInterface>) {
    *slot().write().unwrap() = iface;
}

/// Returns the currently active outbound physical interface binding, if TUN mode is active.
pub fn outbound_interface() -> Option<OutboundInterface> {
    slot().read().unwrap().clone()
}

/// Resolves an OS interface name (e.g., `"en0"`, `"eth0"`) into its kernel interface index.
pub fn interface_index_by_name(name: &str) -> Option<u32> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        let cstr = std::ffi::CString::new(trimmed).ok()?;
        let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        if idx > 0 {
            Some(idx)
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        let _ = trimmed;
        None
    }
}

/// Applies the configured physical interface binding to a raw `socket2::Socket` before connect/bind.
pub fn bind_socket_to_interface(
    sock: &Socket,
    is_ipv6: bool,
    iface: &OutboundInterface,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        const IP_BOUND_IF: libc::c_int = 25;
        const IPV6_BOUND_IF: libc::c_int = 125;
        let idx: u32 = iface.index;
        if idx == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing outbound interface index"));
        }
        let (level, opt) = if is_ipv6 {
            (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, IP_BOUND_IF)
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&idx as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = is_ipv6;
        if iface.name.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty outbound interface"));
        }
        sock.bind_device(Some(iface.name.as_bytes()))
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        const IP_UNICAST_IF: i32 = 31;
        const IPV6_UNICAST_IF: i32 = 31;
        let idx = iface.index;
        if idx == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing outbound interface index"));
        }
        let (level, opt, val) = if is_ipv6 {
            (
                windows_sys::Win32::Networking::WinSock::IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                idx,
            )
        } else {
            // Windows IP_UNICAST_IF expects network byte order for IPv4 interface index
            (
                windows_sys::Win32::Networking::WinSock::IPPROTO_IP,
                IP_UNICAST_IF,
                idx.to_be(),
            )
        };
        let rc = unsafe {
            windows_sys::Win32::Networking::WinSock::setsockopt(
                sock.as_raw_socket() as usize,
                level,
                opt,
                (&val as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (sock, is_ipv6, iface);
        Ok(())
    }
}

/// Connects a TCP stream with timeout, automatically binding to the configured physical outbound
/// interface whenever TUN mode is active and `addr` is not loopback.
pub fn connect_tcp_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    if addr.is_ipv6() || addr.ip().is_loopback() {
        return TcpStream::connect_timeout(addr, timeout);
    }
    let Some(iface) = outbound_interface() else {
        return TcpStream::connect_timeout(addr, timeout);
    };
    connect_tcp_via_interface(addr, timeout, &iface)
}

/// Connects a TCP stream explicitly bound to a specific physical interface.
pub fn connect_tcp_via_interface(
    addr: &SocketAddr,
    timeout: Duration,
    iface: &OutboundInterface,
) -> io::Result<TcpStream> {
    let domain = Domain::for_address(*addr);
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    bind_socket_to_interface(&sock, addr.is_ipv6(), iface)?;
    sock.connect_timeout(&SockAddr::from(*addr), timeout)?;
    let stream: TcpStream = sock.into();
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Creates a UDP socket bound to a physical outbound interface (for TUN DNS & UDP NAT relay).
pub fn bind_udp_via_interface(
    bind_addr: SocketAddr,
    iface: &OutboundInterface,
) -> io::Result<UdpSocket> {
    let domain = Domain::for_address(bind_addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    bind_socket_to_interface(&sock, bind_addr.is_ipv6(), iface)?;
    sock.bind(&SockAddr::from(bind_addr))?;
    Ok(sock.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_connect_works_with_or_without_outbound_binding() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _stream = connect_tcp_timeout(&addr, Duration::from_secs(2)).expect("loopback connect");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_non_root_ip_bound_if_succeeds_on_loopback_iface() {
        let lo0 = interface_index_by_name("lo0").expect("lo0 must exist on macOS");
        assert!(lo0 > 0);
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind_socket_to_interface(
            &sock,
            false,
            &OutboundInterface {
                name: "lo0".to_string(),
                index: lo0,
            },
        )
        .expect("non-root IP_BOUND_IF must succeed on macOS");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_non_admin_ip_unicast_if_succeeds_on_loopback_iface() {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        bind_socket_to_interface(
            &sock,
            false,
            &OutboundInterface {
                name: "Loopback".to_string(),
                index: 1,
            },
        )
        .expect("non-admin IP_UNICAST_IF must succeed on Windows");
    }
}
