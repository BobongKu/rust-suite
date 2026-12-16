use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};

use serde::{Deserialize, Serialize};

use super::dotfiles::{cleanup_cli_bridge_files, write_file_atomic};

pub const WATCHDOG_ARG: &str = "--proxy-watchdog";
pub const CAPTURE_STATE_FILE: &str = "capture-state.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedCaptureState {
    pub pid: u32,
    pub proxy_port: i32,
    #[serde(default)]
    pub socks_port: Option<u16>,
    pub runtime_dir: PathBuf,
    pub home_dir: Option<PathBuf>,
    #[serde(default)]
    pub managed_dotfiles: Vec<PathBuf>,
    pub system_proxy_active: bool,
    #[cfg(target_os = "macos")]
    #[serde(default)]
    pub mac_backups: Vec<super::macos::MacProxyBackup>,
    #[cfg(target_os = "windows")]
    #[serde(default)]
    pub win_backup: Option<super::windows::WinProxyBackup>,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    pub linux_backup: Option<super::linux::LinuxProxyBackup>,
}

pub fn save_capture_state(path: &Path, state: &PersistedCaptureState) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| io::Error::other(format!("serialize capture state: {}", e)))?;
    write_file_atomic(path, &bytes, true)
}

pub fn load_capture_state(path: &Path) -> Option<PersistedCaptureState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn restore_from_persisted_state(state: &PersistedCaptureState, state_file_path: &Path) {
    if state.system_proxy_active {
        #[cfg(target_os = "macos")]
        {
            if !state.mac_backups.is_empty() {
                super::macos::restore_system_proxy(&state.mac_backups);
            } else {
                let socks_ports = [
                    state.socks_port.map(|p| p as i32).unwrap_or(state.proxy_port),
                    state.proxy_port,
                    8080,
                    1080,
                ];
                let _ = super::macos::recover_orphaned_system_proxy(
                    &[state.proxy_port, 8080],
                    &socks_ports,
                );
            }
        }
        #[cfg(target_os = "windows")]
        {
            super::windows::restore_system_proxy(state.win_backup.as_ref());
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(ref b) = state.linux_backup {
                super::linux::restore_system_proxy(b);
            } else {
                let _ = super::linux::recover_orphaned_system_proxy(&[state.proxy_port, 8080]);
            }
        }
    }
    cleanup_cli_bridge_files(
        &state.runtime_dir,
        state.home_dir.as_deref(),
        &state.managed_dotfiles,
    );
    let _ = fs::remove_file(state.runtime_dir.join("runtime.json"));
    let _ = fs::remove_file(state_file_path);
}

/// Core watchdog loop separated for deterministic unit testing.
/// Returns `true` if emergency crash-recovery ran (parent died without sending "CLEAN").
pub fn run_watchdog_loop<R: Read>(mut reader: R, state_file_path: &Path) -> bool {
    let mut buf = Vec::with_capacity(32);
    let _ = reader.read_to_end(&mut buf);
    let msg = String::from_utf8_lossy(&buf);
    if msg.lines().any(|l| l.trim() == "CLEAN") {
        return false;
    }
    if let Some(state) = load_capture_state(state_file_path) {
        restore_from_persisted_state(&state, state_file_path);
        return true;
    }
    false
}

/// Call at the very top of `main()` BEFORE Tauri initializes.
/// If invoked as `rust-suite --proxy-watchdog <state-path>`, blocks on stdin pipe
/// with ~0% CPU and restores OS proxy + dotfiles within milliseconds if the parent
/// dies via `kill -9`, Task Manager termination, or panic.
pub fn maybe_run_watchdog_from_args() {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == WATCHDOG_ARG {
            if let Some(path_os) = args.next() {
                let state_path = PathBuf::from(path_os);
                let stdin = io::stdin();
                let _ = run_watchdog_loop(stdin.lock(), &state_path);
            }
            std::process::exit(0);
        }
    }
}

pub struct WatchdogHandle {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl WatchdogHandle {
    pub fn spawn(state_file_path: &Path) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let mut cmd = Command::new(exe);
        cmd.arg(WATCHDOG_ARG)
            .arg(state_file_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().ok()?;
        let stdin = child.stdin.take();
        Some(Self { child, stdin })
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn disarm_clean(mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"CLEAN\n");
            let _ = stdin.flush();
        }
        let _ = self.child.wait();
    }
}
