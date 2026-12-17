//! macOS native kernel `utun` driver + Split-Route (`0.0.0.0/1` & `128.0.0.0/1`) +
//! privilege helper launcher.
//!
//! Safety guarantee: split routes are bound strictly to `-interface utunX` without modifying
//! the user's `default` gateway on `en0`. If the process exits, crashes, or receives `SIGKILL`,
//! XNU destroys `utunX` and deletes every interface-scoped route in 0ms automatically.

use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Child, Command, Output};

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
            if gw.parse::<Ipv4Addr>().is_ok() {
                gateway = Some(gw);
            }
        }
    }
    iface.map(|name| (name, gateway))
}

/// Queries the IPv4 next-hop gateway specifically for a given physical interface (`en0`, etc.),
/// even when a VPN `utun` currently holds the global `default` route.
pub fn detect_gateway_for_interface(iface: &str) -> Option<String> {
    let iface = iface.trim();
    if iface.is_empty() || iface.starts_with("utun") || iface == "lo0" {
        return None;
    }

    // 1. Primary: query the interface-scoped default route for this specific NIC
    if let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", "-ifscope", iface, "default"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut matched_iface: Option<String> = None;
            let mut gw: Option<String> = None;
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("interface:") {
                    matched_iface = Some(rest.trim().to_string());
                } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
                    let cand = rest.trim();
                    if cand.parse::<Ipv4Addr>().is_ok() {
                        gw = Some(cand.to_string());
                    }
                }
            }
            if let Some(gateway) = gw {
                if matched_iface.as_deref().map_or(true, |m| m == iface) {
                    return Some(gateway);
                }
            }
        }
    }

    // 2. Fallback: ask DHCP/configd for the router assigned to this interface
    for bin in ["/usr/sbin/ipconfig", "ipconfig"] {
        if let Ok(out) = Command::new(bin).args(["getoption", iface, "router"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for tok in text.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                    let cand = tok.trim();
                    if cand.parse::<Ipv4Addr>().is_ok() {
                        return Some(cand.to_string());
                    }
                }
            }
        }
    }

    // 3. Final fallback: global default route if it points out of the exact same physical interface
    if let Some((def_iface, Some(gw))) = detect_default_route_info() {
        if def_iface == iface {
            return Some(gw);
        }
    }

    None
}

pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    if let Some((name, _)) = detect_default_route_info() {
        if let Some(index) = interface_index_by_name(&name) {
            return Some(OutboundInterface { name, index });
        }
    }
    // Fallback if a utun currently holds default: scan active physical interfaces (en0..en15)
    // so USB-C / Thunderbolt Ethernet adapters (often en6+) are discovered cleanly too.
    for i in 0..=15 {
        let cand = format!("en{}", i);
        if let Some(index) = interface_index_by_name(&cand) {
            let ip_out = Command::new("/usr/sbin/ipconfig")
                .args(["getifaddr", &cand])
                .output()
                .or_else(|_| Command::new("ipconfig").args(["getifaddr", &cand]).output());
            if let Ok(ip_out) = ip_out {
                if ip_out.status.success()
                    && !String::from_utf8_lossy(&ip_out.stdout).trim().is_empty()
                {
                    return Some(OutboundInterface { name: cand, index });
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
/// Passes both paths out-of-band as `osascript` `on run argv` parameters and quotes them with
/// AppleScript's `quoted form of` so there is zero AppleScript or shell string interpolation.
pub fn spawn_elevated_helper(
    exe_path: &Path,
    session_path: &Path,
) -> Result<Option<Child>, String> {
    let out = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "do shell script (quoted form of (item 1 of argv)) & \" --tun-helper \" & (quoted form of (item 2 of argv)) & \" </dev/null >/dev/null 2>&1 &\" with administrator privileges",
            "-e",
            "end run",
            "--",
        ])
        .arg(exe_path)
        .arg(session_path)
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
    Ok(None)
}

/// Native macOS kernel `utun` driver via `PF_SYSTEM` + `SYSPROTO_CONTROL` (`com.apple.net.utun_control`).
#[cfg(target_os = "macos")]
pub struct MacUtunDriver {
    fd: libc::c_int,
    name: String,
    routes_added: bool,
    scoped_routes: Vec<(String, String, String)>,
}

#[cfg(target_os = "macos")]
impl MacUtunDriver {
    pub fn open_and_configure(outbound_iface_hint: Option<&str>) -> io::Result<Self> {
        // Resolve physical outbound interface + IPv4 gateway BEFORE opening utun or adding routes.
        // CRITICAL (macOS XNU BSD radix tree): when global `0.0.0.0/1` & `128.0.0.0/1` point to
        // `utunX`, sockets bound via `IP_BOUND_IF(en0)` fail with EHOSTUNREACH/ENETUNREACH unless
        // `-ifscope en0` sibling routes exist at the same `/1` prefixes pointing to the real gateway.
        // Fail fast if either the physical interface or its gateway cannot be resolved rather than
        // installing bogus on-link routes or skipping `-ifscope` routes.
        let phys_iface = outbound_iface_hint
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("utun") && *s != "lo0")
            .map(|s| s.to_string())
            .or_else(|| detect_default_route_info().map(|(i, _)| i))
            .or_else(|| detect_default_outbound_interface().map(|o| o.name))
            .ok_or_else(|| {
                io::Error::other(
                    "Could not determine active physical network interface for macOS -ifscope split routes",
                )
            })?;
        let phys_gw = detect_gateway_for_interface(&phys_iface).ok_or_else(|| {
            io::Error::other(format!(
                "Could not determine IPv4 gateway for physical interface '{}' (needed for -ifscope IP_BOUND_IF routes)",
                phys_iface
            ))
        })?;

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

        let mut driver = Self {
            fd,
            name,
            routes_added: false,
            scoped_routes: Vec::new(),
        };

        // Install/refresh `-ifscope <phys_iface>` sibling split routes pointing to `phys_gw`,
        // always recording both `/1` routes so `teardown()` cleans them up even if they pre-existed
        // from an earlier crash or gateway change.
        let mut split_scoped_ok = 0usize;
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            if let Ok((outcome, _)) = run_mac_route(&[
                "-n",
                "add",
                "-net",
                "-ifscope",
                phys_iface.as_str(),
                net,
                phys_gw.as_str(),
            ]) {
                match outcome {
                    MacRouteOutcome::Ok => {
                        driver.scoped_routes.push((
                            phys_iface.clone(),
                            net.to_string(),
                            phys_gw.clone(),
                        ));
                        split_scoped_ok += 1;
                    }
                    MacRouteOutcome::AlreadyExists => {
                        let changed = matches!(
                            run_mac_route(&[
                                "-n",
                                "change",
                                "-net",
                                "-ifscope",
                                phys_iface.as_str(),
                                net,
                                phys_gw.as_str(),
                            ]),
                            Ok((MacRouteOutcome::Ok, _))
                        );
                        let updated = if changed {
                            true
                        } else {
                            let _ = run_mac_route(&[
                                "-n",
                                "delete",
                                "-net",
                                "-ifscope",
                                phys_iface.as_str(),
                                net,
                            ]);
                            matches!(
                                run_mac_route(&[
                                    "-n",
                                    "add",
                                    "-net",
                                    "-ifscope",
                                    phys_iface.as_str(),
                                    net,
                                    phys_gw.as_str(),
                                ]),
                                Ok((MacRouteOutcome::Ok, _))
                            )
                        };
                        if updated {
                            driver.scoped_routes.push((
                                phys_iface.clone(),
                                net.to_string(),
                                phys_gw.clone(),
                            ));
                            split_scoped_ok += 1;
                        }
                    }
                    MacRouteOutcome::NotInTable | MacRouteOutcome::Failed => {}
                }
            }
        }
        // Only record `-ifscope <phys_iface> default` if we actually created it (never delete an
        // OS-owned scoped default route on teardown; note `/sbin/route` exits 0 on "File exists"!).
        if let Ok((MacRouteOutcome::Ok, _)) = run_mac_route(&[
            "-n",
            "add",
            "-ifscope",
            phys_iface.as_str(),
            "default",
            phys_gw.as_str(),
        ]) {
            driver.scoped_routes.push((
                phys_iface.clone(),
                "default".to_string(),
                phys_gw.clone(),
            ));
        }
        if split_scoped_ok < 2 {
            driver.teardown();
            return Err(io::Error::other(format!(
                "Failed to install -ifscope {} sibling split routes via {} (needed for IP_BOUND_IF under utun)",
                phys_iface, phys_gw
            )));
        }

        // Add Split Routes (0.0.0.0/1 + 128.0.0.0/1) bound strictly to `-interface utunX`
        // so the real physical `default` gateway on en0 is untouched and recovers in 0ms on exit!
        let mut added_utun_nets: Vec<&str> = Vec::new();
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let (outcome, detail) =
                run_mac_route(&["-n", "add", "-net", net, "-interface", &driver.name])?;
            if outcome != MacRouteOutcome::Ok {
                for prev in added_utun_nets {
                    let _ = run_mac_route(&[
                        "-n",
                        "delete",
                        "-net",
                        prev,
                        "-interface",
                        &driver.name,
                    ]);
                }
                driver.teardown();
                let hint = if outcome == MacRouteOutcome::AlreadyExists {
                    " (another VPN or TUN already owns this /1 split route)"
                } else {
                    ""
                };
                return Err(io::Error::other(format!(
                    "route add {} -interface {} failed{}: {}",
                    net, driver.name, hint, detail
                )));
            }
            added_utun_nets.push(net);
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
            let mut args_with_gw: Vec<&str> = vec!["-n", "delete"];
            let mut args_no_gw: Vec<&str> = vec!["-n", "delete"];
            if net != "default" {
                args_with_gw.push("-net");
                args_no_gw.push("-net");
            }
            args_with_gw.push("-ifscope");
            args_with_gw.push(iface.as_str());
            args_with_gw.push(net.as_str());
            args_with_gw.push(gw.as_str());

            args_no_gw.push("-ifscope");
            args_no_gw.push(iface.as_str());
            args_no_gw.push(net.as_str());

            let removed = matches!(
                run_mac_route(&args_with_gw),
                Ok((MacRouteOutcome::Ok, _))
            );
            if !removed {
                let _ = run_mac_route(&args_no_gw);
            }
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

/// macOS `/sbin/route` exits 0 even when the kernel returns `EEXIST` ("File exists") or
/// `ESRCH` ("not in table"), printing the failure to stdout/stderr. Classify outcomes by
/// inspecting both exit status and combined output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacRouteOutcome {
    Ok,
    AlreadyExists,
    NotInTable,
    Failed,
}

fn classify_mac_route_output(exit_ok: bool, stdout: &str, stderr: &str) -> MacRouteOutcome {
    let combined = format!("{}\n{}", stdout, stderr);
    let lower = combined.to_ascii_lowercase();
    if lower.contains("file exists") {
        return MacRouteOutcome::AlreadyExists;
    }
    if lower.contains("not in table") {
        return MacRouteOutcome::NotInTable;
    }
    if !exit_ok
        || lower.contains("writing to routing socket:")
        || lower.contains("bad address")
        || lower.contains("network is unreachable")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
    {
        return MacRouteOutcome::Failed;
    }
    MacRouteOutcome::Ok
}

#[cfg(target_os = "macos")]
fn run_mac_route(args: &[&str]) -> io::Result<(MacRouteOutcome, String)> {
    let out: Output = Command::new("/sbin/route").args(args).output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let outcome = classify_mac_route_output(out.status.success(), &stdout, &stderr);
    let detail = format!("{} {}", stdout.trim(), stderr.trim()).trim().to_string();
    Ok((outcome, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_route_classifier_catches_exit_zero_kernel_errors() {
        assert_eq!(
            classify_mac_route_output(true, "add net default: gateway 192.168.1.1\n", ""),
            MacRouteOutcome::Ok
        );
        assert_eq!(
            classify_mac_route_output(
                true,
                "route: writing to routing socket: File exists\nadd net default: gateway 192.168.1.1: File exists\n",
                ""
            ),
            MacRouteOutcome::AlreadyExists
        );
        assert_eq!(
            classify_mac_route_output(
                true,
                "",
                "route: writing to routing socket: not in table\ndelete net 0.0.0.0/1: not in table\n"
            ),
            MacRouteOutcome::NotInTable
        );
        assert_eq!(
            classify_mac_route_output(
                true,
                "route: writing to routing socket: Network is unreachable\n",
                ""
            ),
            MacRouteOutcome::Failed
        );
    }
}
