//! Cross-platform client TCP socket -> (PID, Process Name) attribution.
//!
//! Resolves the owning local process for any connection accepted on the unified `:8080`
//! proxy port or intercepted inside the transparent TUN interface:
//! - macOS: native `libproc` (`proc_listallpids` + `proc_pidinfo` + `proc_pidfdinfo`) — ~0.3ms, no `lsof` fork!
//! - Linux: `/proc/net/tcp[6]` inode lookup + `/proc/<pid>/fd` + `/proc/<pid>/comm`
//! - Windows: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_CONNECTIONS)` + `QueryFullProcessImageNameW`

use std::net::SocketAddr;

#[cfg(target_os = "macos")]
pub mod macos_udp;
#[cfg(target_os = "macos")]
pub use macos_udp::UdpOwners;
#[cfg(any(windows, target_os = "linux"))]
mod udp;
#[cfg(any(windows, target_os = "linux"))]
pub use udp::UdpOwners;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClientProcess {
    pub pid: u32,
    pub name: String,
}

impl ClientProcess {
    pub fn display_label(&self) -> String {
        if self.name.is_empty() {
            format!("PID {}", self.pid)
        } else {
            format!("{} ({})", self.name, self.pid)
        }
    }
}

/// Resolves the local process owning a TCP socket whose client-side endpoint is `client_addr`
/// connected to remote port `peer_port` (e.g., `127.0.0.1:54321 -> *:8080`, or on TUN
/// `10.198.0.2:54321 -> dst_ip:443`).
pub fn lookup_tcp_client(client_addr: SocketAddr, peer_port: u16) -> Option<ClientProcess> {
    lookup(client_addr, peer_port, None)
}

/// Matches both endpoints of an IPv4 connection observed by the TUN driver.
pub fn lookup_tcp_ipv4_flow(
    client: std::net::SocketAddrV4,
    remote: std::net::SocketAddrV4,
) -> Option<ClientProcess> {
    lookup(SocketAddr::V4(client), remote.port(), Some(*remote.ip()))
}

fn lookup(client_addr: SocketAddr, peer_port: u16, peer_ip: Option<std::net::Ipv4Addr>) -> Option<ClientProcess> {
    let local_port = client_addr.port();
    if local_port == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        macos::lookup_tcp_client(client_addr, peer_port, peer_ip)
    }
    #[cfg(target_os = "linux")]
    {
        linux::lookup_tcp_client(client_addr, peer_port, peer_ip)
    }
    #[cfg(target_os = "windows")]
    {
        windows::lookup_tcp_client(client_addr, peer_port, peer_ip)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (client_addr, peer_port, peer_ip);
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::ClientProcess;
    use std::ffi::CStr;
    use std::net::SocketAddr;

    // Verified against macOS SDK <sys/proc_info.h> / <libproc.h>
    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: i32 = 2;

    const SIZEOF_SOCKET_FDINFO: usize = 792;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_FPORT: usize = 264;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INSI_FADDR4: usize = 308;
    const OFF_INSI_LADDR4: usize = 324;
    const INI_IPV4: u8 = 1;
    const INI_IPV6: u8 = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    extern "C" {
        fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_name(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    fn read_i32_ne(buf: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    pub(super) fn process_display_name(pid: i32) -> String {
        // Prefer full executable path basename (e.g. "Google Chrome Helper" -> "Google Chrome",
        // "python3.12" -> "python3.12") because proc_name truncates at 16/32 bytes.
        let mut path_buf = [0u8; 4096];
        let plen = unsafe {
            proc_pidpath(
                pid,
                path_buf.as_mut_ptr().cast::<libc::c_void>(),
                path_buf.len() as u32,
            )
        };
        if plen > 0 {
            let s = String::from_utf8_lossy(&path_buf[..plen as usize]);
            // Collapse macOS .app helper paths (e.g. ".../Google Chrome.app/Contents/Frameworks/.../Google Chrome Helper")
            // to the human-friendly app bundle name ("Google Chrome") while preserving CLI binaries ("curl", "python3").
            if let Some(app_idx) = s.find(".app/") {
                let prefix = &s[..app_idx];
                if let Some(name) = prefix.rsplit('/').next() {
                    if !name.is_empty() {
                        return name.to_string();
                    }
                }
            }
            if let Some(base) = s.rsplit('/').next() {
                if !base.is_empty() {
                    return base.to_string();
                }
            }
        }
        let mut name_buf = [0u8; 256];
        let nlen = unsafe {
            proc_name(
                pid,
                name_buf.as_mut_ptr().cast::<libc::c_void>(),
                name_buf.len() as u32,
            )
        };
        if nlen > 0 {
            if let Ok(cs) = CStr::from_bytes_until_nul(&name_buf) {
                return cs.to_string_lossy().into_owned();
            }
        }
        format!("pid-{}", pid)
    }

    pub fn lookup_tcp_client(client_addr: SocketAddr, peer_port: u16, peer_ip: Option<std::net::Ipv4Addr>) -> Option<ClientProcess> {
        let want_lport = client_addr.port();
        let want_v4 = match client_addr {
            SocketAddr::V4(v4) => Some(v4.ip().octets()),
            SocketAddr::V6(_) => None,
        };
        let self_pid = std::process::id() as i32;

        // First query how many PIDs exist
        let count_hint = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        let cap = if count_hint > 0 {
            (count_hint as usize) + 64
        } else {
            2048
        };
        let mut pids = vec![0i32; cap];
        let bytes = (pids.len() * std::mem::size_of::<i32>()) as libc::c_int;
        let got = unsafe { proc_listallpids(pids.as_mut_ptr().cast::<libc::c_void>(), bytes) };
        if got <= 0 {
            return None;
        }
        let n_pids = (got as usize).min(pids.len());
        let mut fd_buf: Vec<ProcFdInfo> = Vec::with_capacity(256);
        let mut sinfo = [0u8; SIZEOF_SOCKET_FDINFO];

        // Check non-self processes first; fall back to self_pid (useful in unit tests and self-probes!)
        let mut fallback_self: Option<ClientProcess> = None;

        for &pid in &pids[..n_pids] {
            if pid <= 0 {
                continue;
            }
            let fd_bytes = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
            if fd_bytes <= 0 {
                continue;
            }
            let n_fds = (fd_bytes as usize) / std::mem::size_of::<ProcFdInfo>();
            fd_buf.resize(
                n_fds + 16,
                ProcFdInfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                },
            );
            let actual_bytes = unsafe {
                proc_pidinfo(
                    pid,
                    PROC_PIDLISTFDS,
                    0,
                    fd_buf.as_mut_ptr().cast::<libc::c_void>(),
                    (fd_buf.len() * std::mem::size_of::<ProcFdInfo>()) as libc::c_int,
                )
            };
            if actual_bytes <= 0 {
                continue;
            }
            let count = (actual_bytes as usize) / std::mem::size_of::<ProcFdInfo>();
            for fd in &fd_buf[..count] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                let ret = unsafe {
                    proc_pidfdinfo(
                        pid,
                        fd.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sinfo.as_mut_ptr().cast::<libc::c_void>(),
                        SIZEOF_SOCKET_FDINFO as libc::c_int,
                    )
                };
                if ret < (OFF_INSI_LADDR4 + 4) as i32 {
                    continue;
                }
                let kind = read_i32_ne(&sinfo, OFF_SOI_KIND);
                if kind != SOCKINFO_TCP {
                    continue;
                }
                // XNU stores insi_lport & insi_fport in network byte order in the low 16 bits
                let raw_lport = read_i32_ne(&sinfo, OFF_INSI_LPORT);
                let raw_fport = read_i32_ne(&sinfo, OFF_INSI_FPORT);
                let lport = u16::from_be((raw_lport & 0xFFFF) as u16);
                let fport = u16::from_be((raw_fport & 0xFFFF) as u16);
                if lport != want_lport || (peer_port != 0 && fport != peer_port) {
                    continue;
                }
                let vflag = sinfo[OFF_INSI_VFLAG];
                if let Some(remote) = peer_ip {
                    // The IPv4 fields occupy the low 32 bits of the two in_sockinfo address unions.
                    if (vflag & INI_IPV4) == 0
                        || sinfo[OFF_INSI_FADDR4..OFF_INSI_FADDR4 + 4] != remote.octets()
                        || Some(&sinfo[OFF_INSI_LADDR4..OFF_INSI_LADDR4 + 4]) != want_v4.as_ref().map(|ip| ip.as_slice())
                    {
                        continue;
                    }
                }
                if let Some(w4) = want_v4 {
                    if (vflag & INI_IPV4) != 0 {
                        let l4 = [
                            sinfo[OFF_INSI_LADDR4],
                            sinfo[OFF_INSI_LADDR4 + 1],
                            sinfo[OFF_INSI_LADDR4 + 2],
                            sinfo[OFF_INSI_LADDR4 + 3],
                        ];
                        if l4 != w4 && l4 != [0, 0, 0, 0] {
                            continue;
                        }
                    } else if (vflag & INI_IPV6) == 0 {
                        continue;
                    }
                }
                let found = ClientProcess {
                    pid: pid as u32,
                    name: process_display_name(pid),
                };
                if pid == self_pid {
                    fallback_self = Some(found);
                } else {
                    return Some(found);
                }
            }
        }
        fallback_self
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::ClientProcess;
    use std::fs;
    use std::net::{IpAddr, SocketAddr};

    fn find_socket_inode(client_addr: SocketAddr, peer_port: u16, peer_ip: Option<std::net::Ipv4Addr>) -> Option<u64> {
        let (path, want_hex_ip) = match client_addr.ip() {
            IpAddr::V4(v4) => {
                let hex = format!("{:08X}", u32::from_ne_bytes(v4.octets()));
                ("/proc/net/tcp", Some(hex))
            }
            IpAddr::V6(_) => ("/proc/net/tcp6", None),
        };
        let text = fs::read_to_string(path).ok()?;
        let want_lport = format!("{:04X}", client_addr.port());
        let want_remote = peer_ip.map(|ip| format!("{:08X}", u32::from_ne_bytes(ip.octets())));
        let want_rport = format!("{:04X}", peer_port);
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((lip, lp)) = cols[1].split_once(':') else {
                continue;
            };
            let Some((rip, rp)) = cols[2].split_once(':') else {
                continue;
            };
            if !lp.eq_ignore_ascii_case(&want_lport) {
                continue;
            }
            if peer_port != 0 && !rp.eq_ignore_ascii_case(&want_rport) {
                continue;
            }
            if want_remote.as_ref().is_some_and(|ip| !rip.eq_ignore_ascii_case(ip)) {
                continue;
            }
            if let Some(ref w) = want_hex_ip {
                if !lip.eq_ignore_ascii_case(w) && (peer_ip.is_some() || lip != "00000000") {
                    continue;
                }
            }
            if let Ok(inode) = cols[9].parse::<u64>() {
                if inode > 0 {
                    return Some(inode);
                }
            }
        }
        None
    }

    pub fn lookup_tcp_client(client_addr: SocketAddr, peer_port: u16, peer_ip: Option<std::net::Ipv4Addr>) -> Option<ClientProcess> {
        let inode = find_socket_inode(client_addr, peer_port, peer_ip)?;
        let target = format!("socket:[{}]", inode);
        let self_pid = std::process::id();
        let mut fallback_self = None;
        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_s) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_s.parse::<u32>() else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    if link.to_string_lossy() == target {
                        let name = fs::read_to_string(entry.path().join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let found = ClientProcess {
                            pid,
                            name: if name.is_empty() {
                                format!("pid-{}", pid)
                            } else {
                                name
                            },
                        };
                        if pid == self_pid {
                            fallback_self = Some(found);
                        } else {
                            return Some(found);
                        }
                    }
                }
            }
        }
        fallback_self
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::ClientProcess;
    use std::net::{IpAddr, SocketAddr};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const _: () = assert!(
        std::mem::align_of::<MIB_TCPTABLE_OWNER_PID>() <= std::mem::align_of::<u32>()
            && std::mem::align_of::<MIB_TCPROW_OWNER_PID>() <= std::mem::align_of::<u32>()
    );

    pub(super) fn process_name(pid: u32) -> String {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return format!("pid-{}", pid);
            }
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            let _ = CloseHandle(handle);
            if ok != 0 && size > 0 {
                let full = String::from_utf16_lossy(&buf[..size as usize]);
                if let Some(base) = full.rsplit('\\').next() {
                    return base.strip_suffix(".exe").unwrap_or(base).to_string();
                }
            }
            format!("pid-{}", pid)
        }
    }

    pub fn lookup_tcp_client(client_addr: SocketAddr, peer_port: u16, peer_ip: Option<std::net::Ipv4Addr>) -> Option<ClientProcess> {
        let IpAddr::V4(v4) = client_addr.ip() else {
            return None;
        };
        let want_ip = u32::from_ne_bytes(v4.octets());
        let want_lport = client_addr.port();
        unsafe {
            const MAX_RETRIES: usize = 3;
            let mut size: u32 = 0;
            let first_rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if (first_rc != ERROR_INSUFFICIENT_BUFFER && first_rc != NO_ERROR) || size == 0 {
                return None;
            }
            let mut buf: Vec<u32> = Vec::new();
            let mut ok = false;
            for _ in 0..MAX_RETRIES {
                let min_bytes = std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>();
                let alloc_bytes = (size as usize).saturating_add(4096).max(min_bytes);
                let word_count = alloc_bytes.div_ceil(std::mem::size_of::<u32>());
                let total_bytes = word_count.checked_mul(std::mem::size_of::<u32>())?;
                let Ok(mut cap) = u32::try_from(total_bytes) else {
                    return None;
                };
                buf = vec![0u32; word_count];
                let rc = GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut cap,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                );
                if rc == NO_ERROR {
                    ok = true;
                    break;
                }
                if rc == ERROR_INSUFFICIENT_BUFFER {
                    size = cap.max(size.saturating_mul(2));
                    continue;
                }
                return None;
            }
            if !ok {
                return None;
            }
            let byte_len = buf.len().checked_mul(std::mem::size_of::<u32>())?;
            if byte_len < std::mem::size_of::<u32>() {
                return None;
            }
            let raw = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            let count = std::ptr::addr_of!((*raw).dwNumEntries).read() as usize;
            if count == 0 {
                return None;
            }
            let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let needed = count
                .checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())?
                .checked_add(table_offset)?;
            if needed > byte_len {
                return None;
            }
            let rows_ptr = std::ptr::addr_of!((*raw).table).cast::<MIB_TCPROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            let self_pid = std::process::id();
            let mut fallback_self: Option<ClientProcess> = None;
            for row in rows {
                let lport = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                let rport = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                if lport == want_lport
                    && (peer_port == 0 || rport == peer_port)
                    && (row.dwLocalAddr == want_ip || (peer_ip.is_none() && row.dwLocalAddr == 0))
                    && peer_ip.is_none_or(|ip| row.dwRemoteAddr == u32::from_ne_bytes(ip.octets()))
                {
                    let pid = row.dwOwningPid;
                    if pid == 0 {
                        continue;
                    }
                    let found = ClientProcess {
                        pid,
                        name: process_name(pid),
                    };
                    if pid == self_pid {
                        fallback_self = Some(found);
                    } else {
                        return Some(found);
                    }
                }
            }
            return fallback_self;
        }
        #[allow(unreachable_code)]
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn resolves_live_loopback_client_pid_and_name() {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", srv_port)).unwrap();
        let (_accepted, peer_addr) = srv.accept().unwrap();

        let found = lookup_tcp_client(peer_addr, srv_port).expect("should resolve live socket PID");
        assert_eq!(found.pid, std::process::id());
        assert!(!found.name.is_empty(), "process name should not be empty");
        let SocketAddr::V4(local) = peer_addr else { unreachable!() };
        let SocketAddr::V4(remote) = srv.local_addr().unwrap() else { unreachable!() };
        assert_eq!(lookup_tcp_ipv4_flow(local, remote).unwrap().pid, found.pid);
        let different = std::net::SocketAddrV4::new("127.0.0.2".parse().unwrap(), remote.port());
        assert!(lookup_tcp_ipv4_flow(local, different).is_none());
        drop(client);
    }
}
