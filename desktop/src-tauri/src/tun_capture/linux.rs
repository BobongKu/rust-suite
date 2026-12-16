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

pub fn platform_install_summary() -> &'static str {
    "Linux 내장 /dev/net/tun을 사용합니다. 시작 시 pkexec으로 --tun-helper만 권한 상승해 Split Route(0.0.0.0/1, 128.0.0.0/1)와 SO_BINDTODEVICE로 동작하며, 종료/크래시 시 커널이 즉시 라우트를 원복합니다."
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
    let _ = std::fs::remove_dir_all(runtime_dir.join("tun"));
    // Strip any legacy cap_net_admin/cap_net_raw file capabilities left on the main binary by older versions.
    if let Ok(exe) = std::env::current_exe() {
        let has_legacy_caps = Command::new("getcap")
            .arg(&exe)
            .output()
            .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false);
        if has_legacy_caps {
            let stripped = Command::new("setcap")
                .args(["-r"])
                .arg(&exe)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !stripped {
                let _ = Command::new("pkexec")
                    .args(["setcap", "-r"])
                    .arg(&exe)
                    .status();
            }
        }
    }
    Ok(())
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
    routes_added: bool,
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

        let path = CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut req = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TUN | IFF_NO_PI,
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

        let cidr = format!("{}/24", TUN_LOCAL_IP);
        let mtu_s = TUN_MTU.to_string();
        let _ = Command::new("ip").args(["addr", "add", &cidr, "dev", &name]).status();
        let st = Command::new("ip")
            .args(["link", "set", "dev", &name, "mtu", &mtu_s, "up"])
            .status()?;
        if !st.success() {
            unsafe { libc::close(fd) };
            return Err(io::Error::other(format!("ip link set up failed on {}", name)));
        }

        let mut driver = Self {
            fd,
            name,
            routes_added: false,
        };
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let r = Command::new("ip")
                .args(["route", "replace", net, "dev", &driver.name])
                .status()?;
            if !r.success() {
                driver.teardown();
                return Err(io::Error::other(format!("ip route replace {} failed", net)));
            }
        }
        driver.routes_added = true;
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
                let _ = Command::new("ip")
                    .args(["route", "del", net, "dev", &self.name])
                    .status();
            }
            self.routes_added = false;
        }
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
