//! Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) driver + Split Route + `pkexec` elevation support.

use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use rustsuite_core::core::outbound_bind::{interface_index_by_name, OutboundInterface};
use rustsuite_core::core::private_files::PrivateFiles;

use super::driver::{TunDriver, TUN_LOCAL_IP, TUN_MTU};

pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    let out = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        for w in parts.windows(2) {
            if w[0] == "dev" && !w[1].starts_with("rsuite") && w[1] != "lo" {
                let name = w[1].to_string();
                if let Some(index) = interface_index_by_name(&name) {
                    return Some(OutboundInterface { name, index });
                }
            }
        }
    }
    None
}

pub(super) fn validate_routes(adapter: Option<&str>) -> io::Result<()> {
    let routes = Command::new("ip").args(["-4", "-o", "route", "show", "table", "all"]).output()?;
    if !routes.status.success() {
        return Err(io::Error::other(format!("Cannot inspect IPv4 routes: {}", String::from_utf8_lossy(&routes.stderr))));
    }
    check_routes(&String::from_utf8_lossy(&routes.stdout), adapter)
}

fn check_routes(table: &str, adapter: Option<&str>) -> io::Result<()> {
    let mut halves = [false; 2];
    for line in table.lines() {
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or_default();
        let prefix = match first {
            "unicast" | "local" | "broadcast" | "blackhole" | "unreachable" | "prohibit" | "throw" | "anycast" | "multicast" => words.next().unwrap_or_default(),
            other => other,
        };
        let (ip, bits) = prefix.split_once('/').unwrap_or((prefix, "32"));
        let (Ok(ip), Ok(bits)) = (ip.parse::<std::net::Ipv4Addr>(), bits.parse::<u8>()) else { continue };
        if bits != 1 && !super::driver::route_conflicts_with_management(ip, bits) { continue; }
        let fields: Vec<_> = words.collect();
        let field = |key| fields.windows(2).find(|pair| pair[0] == key).map(|pair| pair[1]);
        if adapter.is_none() || field("dev") != adapter {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("IPv4 route overlaps TUN: {line}")));
        }
        if bits == 1 {
            if !(first == prefix || first == "unicast") || field("via").is_some()
                || !matches!(field("table"), None | Some("main" | "254"))
                || fields.iter().any(|f| matches!(*f, "linkdown" | "nexthop" | "nhid"))
            {
                return Err(io::Error::other(format!("TUN split route changed: {line}")));
            }
            halves[usize::from(ip.octets()[0] >= 128)] = true;
        }
    }
    if adapter.is_some() && halves != [true, true] {
        return Err(io::Error::other("A TUN split-default route disappeared"));
    }
    Ok(())
}

pub fn platform_install_summary() -> &'static str {
    "Linux 내장 /dev/net/tun을 사용합니다. 시작 시 pkexec으로 --tun-helper만 권한 상승해 Split Route(0.0.0.0/1, 128.0.0.0/1)와 SO_BINDTODEVICE로 동작하며, 정상 종료 시 앱이 추가한 IPv4 경로를 삭제합니다."
}

pub fn install_tun_prerequisites(runtime_dir: &Path) -> Result<String, String> {
    PrivateFiles::ensure_directory(&runtime_dir.join("tun"))
        .map_err(|e| format!("Failed to prepare TUN directory: {}", e))?;
    if !Path::new("/dev/net/tun").exists() {
        return Err(
            "/dev/net/tun device not found (load the 'tun' kernel module first).".to_string(),
        );
    }
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        let has_pkexec = Path::new("/usr/bin/pkexec").exists()
            || Command::new("which")
                .arg("pkexec")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !has_pkexec {
            return Err(
                "pkexec (polkit) not found. Install polkit so Rust Suite can elevate --tun-helper cleanly."
                    .to_string(),
            );
        }
    }
    Ok("Linux /dev/net/tun ready (will elevate --tun-helper via pkexec on start).".to_string())
}

pub fn uninstall_tun_prerequisites(runtime_dir: &Path) -> Result<(), String> {
    // The current installer grants no file capabilities. An unmarked capability
    // set may belong to the administrator, even if it matches an older release.
    super::driver::remove_runtime_directory(runtime_dir)
}

pub fn spawn_elevated_helper(
    exe_path: &Path,
    session_path: &Path,
) -> Result<Option<Child>, String> {
    if unsafe { libc::geteuid() == 0 } {
        let child = Command::new(exe_path)
            .arg("--tun-helper")
            .arg(session_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to spawn Linux TUN helper: {}", e))?;
        return Ok(Some(child));
    }
    let child = Command::new("pkexec")
        .arg(exe_path)
        .arg("--tun-helper")
        .arg(session_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to elevate Linux TUN helper via pkexec: {}", e))?;
    Ok(Some(child))
}

#[cfg(target_os = "linux")]
pub struct LinuxTunDriver {
    fd: libc::c_int,
    name: String,
}

#[cfg(target_os = "linux")]
impl LinuxTunDriver {
    pub fn open_and_configure() -> io::Result<Self> {
        use std::ffi::CString;
        const IFF_TUN: libc::c_short = 0x0001;
        const IFF_NO_PI: libc::c_short = 0x1000;
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

        #[repr(C)]
        struct IfReq {
            ifr_name: [u8; 16],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }

        validate_routes(None)?;
        let path = CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut req = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TUN | IFF_NO_PI | libc::IFF_TUN_EXCL as libc::c_short,
            _pad: [0u8; 22],
        };
        let dev_name = b"rsuite0";
        req.ifr_name[..dev_name.len()].copy_from_slice(dev_name);

        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let nul = req.ifr_name.iter().position(|&b| b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&req.ifr_name[..nul]).into_owned();

        let mut driver = Self {
            fd,
            name,
        };
        let cidr = format!("{}/24", TUN_LOCAL_IP);
        let mtu_s = TUN_MTU.to_string();
        let addr = Command::new("ip").args(["addr", "add", &cidr, "dev", &driver.name]).status()?;
        if !addr.success() {
            return Err(io::Error::other(format!("ip addr add failed on {}", driver.name)));
        }
        let st = Command::new("ip")
            .args(["link", "set", "dev", &driver.name, "mtu", &mtu_s, "up"])
            .status()?;
        if !st.success() {
            return Err(io::Error::other(format!("ip link set up failed on {}", driver.name)));
        }
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let r = Command::new("ip")
                .args(["route", "add", net, "dev", &driver.name])
                .status()?;
            if !r.success() {
                driver.teardown();
                return Err(io::Error::other(format!("ip route add {} failed; another route may already exist", net)));
            }
        }
        validate_routes(Some(&driver.name))?;
        Ok(driver)
    }
}

#[cfg(target_os = "linux")]
impl TunDriver for LinuxTunDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(n as usize))
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        let n = unsafe {
            libc::write(
                self.fd,
                packet.as_ptr().cast::<libc::c_void>(),
                packet.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != packet.len() {
            return Err(io::Error::new(ErrorKind::WriteZero, "short TUN packet write"));
        }
        Ok(())
    }

    fn teardown(&mut self) {
        // Closing our exclusive, non-persistent TUN removes its interface and routes
        // together, including during partial setup or after an external route change.
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxTunDriver {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_tun_requires_both_on_link_main_table_routes() {
        let low = "0.0.0.0/1 dev rsuite0 scope link";
        let high = "128.0.0.0/1 dev rsuite0 scope link";
        let table = format!("{low}\n{high}\nlocal 10.198.0.1 dev rsuite0 table local");
        let active = Some("rsuite0");
        assert!(check_routes(&table, active).is_ok());
        assert!(check_routes(&table, None).is_err());
        assert!(check_routes(low, active).is_err());
        for changed in [
            "128.0.0.0/1 dev vpn0", "128.0.0.0/1 dev rsuite0 table 100",
            "128.0.0.0/1 via 10.198.0.9 dev rsuite0", "128.0.0.0/1 dev rsuite0 linkdown",
            "blackhole 128.0.0.0/1",
        ] {
            assert!(check_routes(&format!("{low}\n{changed}"), active).is_err(), "{changed}");
        }
        assert!(check_routes(&format!("{table}\n0.0.0.0/1 dev vpn0"), active).is_err());
    }
}
