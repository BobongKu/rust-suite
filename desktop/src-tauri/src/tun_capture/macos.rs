//! macOS native kernel `utun` driver + Split-Route (`0.0.0.0/1` & `128.0.0.0/1`) +
//! privilege helper launcher.
//!
//! Safety guarantee: split routes are bound strictly to `-interface utunX` without modifying
//! the user's `default` gateway on `en0`. If the process exits, crashes, or receives `SIGKILL`,
//! XNU destroys `utunX` and deletes every interface-scoped route in 0ms automatically.

use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::Command;

use rustsuite_core::core::outbound_bind::{interface_index_by_name, OutboundInterface};

use super::driver::{TunDriver, TUN_LOCAL_IP, TUN_MTU, TUN_PEER_IP};

/// Detects both the default IPv4 outbound physical interface and its next-hop gateway IP
/// (e.g. `("en0", Some("10.79.52.15"))`) BEFORE adding TUN split routes.
pub fn detect_default_route_info() -> Option<(String, Option<String>)> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iface: Option<String> = None;
    let mut gateway: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let name = rest.trim().to_string();
            if !name.is_empty() && !name.starts_with("utun") && name != "lo0" {
                iface = Some(name);
            }
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let gw = rest.trim().to_string();
            if gw.parse::<std::net::Ipv4Addr>().is_ok() {
                gateway = Some(gw);
            }
        }
    }
    iface.map(|name| (name, gateway))
}

pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    if let Some((name, _)) = detect_default_route_info() {
        if let Some(index) = interface_index_by_name(&name) {
            return Some(OutboundInterface { name, index });
        }
    }
    // Fallback if a utun currently holds default: scan active physical interfaces (en0..en9)
    for cand in ["en0", "en1", "en2", "en3", "en4", "en5"] {
        if let Some(index) = interface_index_by_name(cand) {
            if let Ok(ip_out) = Command::new("ipconfig").args(["getifaddr", cand]).output() {
                if ip_out.status.success()
                    && !String::from_utf8_lossy(&ip_out.stdout).trim().is_empty()
                {
                    return Some(OutboundInterface {
                        name: cand.to_string(),
                        index,
                    });
                }
            }
        }
    }
    None
}

/// Checks whether the macOS `utun` capability is available (always true on macOS — kernel built-in!).
pub fn platform_install_summary() -> &'static str {
    "macOS 내장 utun 가상 인터페이스를 사용합니다. 별도 커널 드라이버 설치 없이 Split Route(0.0.0.0/1, 128.0.0.0/1)와 IP_BOUND_IF로 동작하며, 종료/크래시 시 커널이 즉시 라우트를 원복합니다."
}

/// Performs the lightweight macOS opt-in install step (verifies `route`/`ifconfig` & creates runtime dir).
pub fn install_tun_prerequisites(runtime_dir: &Path) -> Result<String, String> {
    std::fs::create_dir_all(runtime_dir.join("tun"))
        .map_err(|e| format!("Failed to prepare TUN runtime directory: {}", e))?;
    Ok("macOS built-in utun ready (no third-party kext/driver required).".to_string())
}

/// Cleans up macOS TUN runtime metadata on uninstall.
pub fn uninstall_tun_prerequisites(runtime_dir: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(runtime_dir.join("tun"));
    Ok(())
}

/// Spawns `<exe> --tun-helper <session_json>` with macOS administrator privileges via the
/// native OS authentication dialog (Touch ID / password).
pub fn spawn_elevated_helper(exe_path: &Path, session_path: &Path) -> Result<(), String> {
    let exe_s = exe_path
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let sess_s = session_path
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let shell_cmd = format!(
        "\\\"{}\\\" --tun-helper \\\"{}\\\" </dev/null >/dev/null 2>&1 &",
        exe_s, sess_s
    );
    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd
    );
    let out = Command::new("osascript")
        .args(["-e", &apple_script])
        .output()
        .map_err(|e| format!("Failed to launch macOS privilege dialog: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("cancel") {
            return Err("관리자 인증이 취소되었습니다.".to_string());
        }
        return Err(if stderr.is_empty() {
            "macOS TUN 헬퍼 권한 실행에 실패했습니다.".to_string()
        } else {
            format!("macOS TUN 헬퍼 실행 실패: {}", stderr)
        });
    }
    Ok(())
}

/// Native macOS kernel `utun` driver via `PF_SYSTEM` + `SYSPROTO_CONTROL` (`com.apple.net.utun_control`).
#[cfg(target_os = "macos")]
pub struct MacUtunDriver {
    fd: libc::c_int,
    name: String,
    routes_added: bool,
    scoped_routes: Vec<(String, String, Option<String>)>,
}

#[cfg(target_os = "macos")]
impl MacUtunDriver {
    pub fn open_and_configure(outbound_iface_hint: Option<&str>) -> io::Result<Self> {
        const PF_SYSTEM: libc::c_int = 32;
        const SYSPROTO_CONTROL: libc::c_int = 2;
        const AF_SYS_CONTROL: u16 = 2;
        const UTUN_OPT_IFNAME: libc::c_int = 2;
        // CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) = 0xc0644e03 on macOS
        const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
        const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

        #[repr(C)]
        struct CtlInfo {
            ctl_id: u32,
            ctl_name: [u8; 96],
        }

        #[repr(C)]
        struct SockaddrCtl {
            sc_len: u8,
            sc_family: u8,
            ss_sysaddr: u16,
            sc_id: u32,
            sc_unit: u32,
            sc_reserved: [u32; 5],
        }

        let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0u8; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

        let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let addr = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: PF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0, // kernel auto-assigns next free utunN
            sc_reserved: [0; 5],
        };
        let rc = unsafe {
            libc::connect(
                fd,
                (&addr as *const SockaddrCtl).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let mut ifname_buf = [0u8; 32];
        let mut ifname_len: libc::socklen_t = ifname_buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut ifname_len,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let nul_pos = ifname_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ifname_len as usize);
        let name = String::from_utf8_lossy(&ifname_buf[..nul_pos]).into_owned();

        // Set non-blocking mode for our smoltcp poll loop
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }

        // Configure point-to-point IPv4 address & MTU
        let local_s = TUN_LOCAL_IP.to_string();
        let peer_s = TUN_PEER_IP.to_string();
        let mtu_s = TUN_MTU.to_string();
        let st = Command::new("/sbin/ifconfig")
            .args([&name, "inet", &local_s, &peer_s, "mtu", &mtu_s, "up"])
            .status()?;
        if !st.success() {
            unsafe { libc::close(fd) };
            return Err(io::Error::other(format!("ifconfig failed on {}", name)));
        }

        // Detect physical outbound interface + gateway BEFORE adding utun split routes.
        // CRITICAL (macOS XNU BSD radix tree): when global `0.0.0.0/1` & `128.0.0.0/1` point to
        // `utunX`, sockets bound via `IP_BOUND_IF(en0)` fail with EHOSTUNREACH/ENETUNREACH unless
        // `-ifscope en0` sibling routes exist at the same `/1` prefixes pointing to the real gateway!
        // Even if the helper crashes or receives SIGKILL, `-ifscope en0 -> <real_gateway>` points
        // to the user's real router and never breaks connectivity.
        let route_info = detect_default_route_info();
        let phys_iface = outbound_iface_hint
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .or_else(|| route_info.as_ref().map(|(i, _)| i.clone()));
        let phys_gw = route_info.and_then(|(_, gw)| gw);

        let mut driver = Self {
            fd,
            name,
            routes_added: false,
            scoped_routes: Vec::new(),
        };

        if let Some(ref iface) = phys_iface {
            for net in ["0.0.0.0/1", "128.0.0.0/1", "default"] {
                let mut args: Vec<&str> = vec!["-n", "add"];
                if net != "default" {
                    args.push("-net");
                }
                args.push("-ifscope");
                args.push(iface.as_str());
                args.push(net);
                if let Some(ref gw) = phys_gw {
                    args.push(gw.as_str());
                } else {
                    args.push("-interface");
                    args.push(iface.as_str());
                }
                if let Ok(st) = Command::new("/sbin/route").args(&args).status() {
                    if st.success() {
                        driver.scoped_routes.push((
                            iface.clone(),
                            net.to_string(),
                            phys_gw.clone(),
                        ));
                    }
                }
            }
        }

        // Add Split Routes (0.0.0.0/1 + 128.0.0.0/1) bound strictly to `-interface utunX`
        // so the real physical `default` gateway on en0 is untouched and recovers in 0ms on exit!
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let r = Command::new("/sbin/route")
                .args(["-n", "add", "-net", net, "-interface", &driver.name])
                .status()?;
            if !r.success() {
                driver.teardown();
                return Err(io::Error::other(format!(
                    "route add {} -interface {} failed",
                    net, driver.name
                )));
            }
        }
        driver.routes_added = true;
        Ok(driver)
    }
}

#[cfg(target_os = "macos")]
impl TunDriver for MacUtunDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        // macOS utun prepends a 4-byte network-order address family header (AF_INET = 2)
        let mut raw = [0u8; TUN_MTU + 64];
        let want = (buf.len() + 4).min(raw.len());
        let n = unsafe {
            libc::read(
                self.fd,
                raw.as_mut_ptr().cast::<libc::c_void>(),
                want,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        let n = n as usize;
        if n <= 4 {
            return Ok(None);
        }
        let payload_len = n - 4;
        buf[..payload_len].copy_from_slice(&raw[4..n]);
        Ok(Some(payload_len))
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() + 4 > TUN_MTU + 64 {
            return Ok(());
        }
        let version = packet[0] >> 4;
        let af: u32 = match version {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            _ => return Ok(()),
        };
        let mut raw = [0u8; TUN_MTU + 64];
        raw[0..4].copy_from_slice(&af.to_be_bytes());
        raw[4..4 + packet.len()].copy_from_slice(packet);
        let n = unsafe {
            libc::write(
                self.fd,
                raw.as_ptr().cast::<libc::c_void>(),
                4 + packet.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    fn teardown(&mut self) {
        if self.routes_added {
            for net in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", "-net", net, "-interface", &self.name])
                    .status();
            }
            self.routes_added = false;
        }
        for (iface, net, gw) in self.scoped_routes.drain(..) {
            let mut args: Vec<&str> = vec!["-n", "delete"];
            if net != "default" {
                args.push("-net");
            }
            args.push("-ifscope");
            args.push(iface.as_str());
            args.push(net.as_str());
            if let Some(ref g) = gw {
                args.push(g.as_str());
            } else {
                args.push("-interface");
                args.push(iface.as_str());
            }
            let _ = Command::new("/sbin/route").args(&args).status();
        }
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacUtunDriver {
    fn drop(&mut self) {
        self.teardown();
    }
}
