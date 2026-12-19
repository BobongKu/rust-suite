//! Windows `Wintun` (`wintun.dll`) adapter + native `iphlpapi` Split Routes
//! (`0.0.0.0/1` & `128.0.0.0/1`) + UAC elevation driver.
//!
//! Safety & security guarantees:
//! - Only official WireGuard WHQL-signed Wintun 0.14.1 binaries matching pinned SHA-256 hashes
//!   are staged or loaded.
//! - Inside the elevated `--tun-helper`, `wintun.dll` is opened with `FILE_SHARE_READ` only
//!   (blocking concurrent writes/renames/deletes) while its SHA-256 is verified and `LoadLibraryW`
//!   maps the image — eliminating local privilege escalation via DLL swap (TOCTOU).
//! - Split routes are bound strictly to the Wintun `NET_LUID` without touching the user's physical
//!   `0.0.0.0/0` default gateway. When `--tun-helper` stops or crashes, Wintun destroys the virtual
//!   adapter and Windows automatically deletes every LUID-bound route in 0ms.

mod session;
pub(super) use session::{read_session_file, verify_session_owner, write_session_file};

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read};
use std::net::Ipv4Addr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rustsuite_core::core::outbound_bind::OutboundInterface;
use sha2::{Digest as _, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS,
    ERROR_OBJECT_ALREADY_EXISTS, HANDLE, HMODULE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetIfEntry2,
    GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::driver::{TunDriver, TUN_LOCAL_IP, TUN_MTU};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const WINTUN_ADAPTER_NAME: &str = "RustSuiteTUN";
const WINTUN_TUNNEL_TYPE: &str = "RustSuite";
const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer

const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
const MAX_WINTUN_ZIP_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WINTUN_DLL_BYTES: u64 = 4 * 1024 * 1024;

// Deterministic adapter GUID so Windows reuses one clean network profile across restarts.
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const RUST_SUITE_TUN_GUID: Guid = Guid {
    data1: 0x7c8b_91a4,
    data2: 0x5f3e,
    data3: 0x4b12,
    data4: [0x9a, 0x61, 0x3d, 0x2e, 0x1f, 0x8c, 0x4a, 0x90],
};

fn expected_wintun_arch_entry_and_sha256() -> Result<(&'static str, &'static str), String> {
    if cfg!(target_arch = "x86_64") {
        Ok((
            "wintun/bin/amd64/wintun.dll",
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        ))
    } else if cfg!(target_arch = "aarch64") {
        Ok((
            "wintun/bin/arm64/wintun.dll",
            "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
        ))
    } else if cfg!(target_arch = "x86") {
        Ok((
            "wintun/bin/x86/wintun.dll",
            "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
        ))
    } else {
        Err("Unsupported Windows CPU architecture for Wintun.".to_string())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn ipv4_sockaddr_inet(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn is_virtual_or_self_adapter_alias(alias: &str) -> bool {
    let lower = alias.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.contains("rustsuitetun")
        || lower.contains("wintun")
        || lower.contains("loopback")
}

/// Detects the active physical default IPv4 outbound interface directly via Win32 `iphlpapi`
/// (`GetIpForwardTable2` + `GetIfEntry2` + `GetIpInterfaceEntry`), selecting the lowest effective
/// route+interface metric while skipping loopback, disconnected, and Wintun/RustSuiteTUN adapters.
pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    unsafe {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table_ptr) != NO_ERROR || table_ptr.is_null() {
            return None;
        }
        let result = (|| -> Option<OutboundInterface> {
            let count = (*table_ptr).NumEntries as usize;
            if count == 0 {
                return None;
            }
            let rows_ptr = std::ptr::addr_of!((*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = std::slice::from_raw_parts(rows_ptr, count);

            let mut best_gateway: Option<(u32, OutboundInterface)> = None;
            let mut best_onlink: Option<(u32, OutboundInterface)> = None;
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                if row.DestinationPrefix.Prefix.si_family != AF_INET {
                    continue;
                }
                let next_hop_addr = row.NextHop.Ipv4.sin_addr.S_un.S_addr;

                let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
                if_row.InterfaceLuid = row.InterfaceLuid;
                if GetIfEntry2(&mut if_row) != NO_ERROR {
                    continue;
                }
                if if_row.Type == IF_TYPE_SOFTWARE_LOOPBACK || if_row.OperStatus != IfOperStatusUp {
                    continue;
                }
                let alias = wide_slice_to_string(&if_row.Alias);
                if is_virtual_or_self_adapter_alias(&alias) {
                    continue;
                }

                let mut ip_if: MIB_IPINTERFACE_ROW = std::mem::zeroed();
                InitializeIpInterfaceEntry(&mut ip_if);
                ip_if.Family = AF_INET;
                ip_if.InterfaceLuid = row.InterfaceLuid;
                let iface_metric = if GetIpInterfaceEntry(&mut ip_if) == NO_ERROR {
                    ip_if.Metric
                } else {
                    0
                };
                let effective_metric = row.Metric.saturating_add(iface_metric);
                let index = if row.InterfaceIndex != 0 {
                    row.InterfaceIndex
                } else {
                    if_row.InterfaceIndex
                };
                if index == 0 {
                    continue;
                }

                let cand = OutboundInterface { name: alias, index };
                let slot = if next_hop_addr != 0 {
                    &mut best_gateway
                } else {
                    &mut best_onlink
                };
                match slot {
                    Some((best_m, _)) if effective_metric >= *best_m => {}
                    _ => *slot = Some((effective_metric, cand)),
                }
            }
            best_gateway.or(best_onlink).map(|(_, iface)| iface)
        })();
        FreeMibTable(table_ptr.cast());
        result
    }
}

fn check_route_owner(
    ip: Ipv4Addr, length: u8, next_hop: Ipv4Addr, name: &str, active_adapter: Option<&str>, halves: &mut [bool; 2],
) -> io::Result<()> {
    if length != 1 && !super::driver::route_conflicts_with_management(ip, length) {
        return Ok(());
    }
    if Some(name) != active_adapter {
        return Err(io::Error::new(io::ErrorKind::AddrInUse,
            format!("IPv4 route {ip}/{length} on {name} overlaps TUN routes")));
    }
    if length == 1 {
        if !next_hop.is_unspecified() {
            return Err(io::Error::other(format!("TUN split route {ip}/1 now points to {next_hop}")));
        }
        halves[usize::from(ip.octets()[0] >= 128)] = true;
    }
    Ok(())
}

/// Refuse foreign split-default routes before setup, and check that both owned
/// halves are still present while running. Never adopt an existing route.
pub(super) fn validate_routes(active_adapter: Option<&str>) -> io::Result<()> {
    unsafe {
        let mut table = std::ptr::null_mut();
        let status = GetIpForwardTable2(AF_INET, &mut table);
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if table.is_null() {
            return Err(io::Error::other("Windows returned no IPv4 routing table"));
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let result = (|| {
            let mut owned_halves = [false; 2];
            for row in rows {
                let length = row.DestinationPrefix.PrefixLength;
                let ip = Ipv4Addr::from(row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                if length != 1 && !super::driver::route_conflicts_with_management(ip, length) {
                    continue;
                }
                let mut alias = [0u16; 257];
                let status = ConvertInterfaceLuidToAlias(&row.InterfaceLuid, alias.as_mut_ptr(), alias.len());
                if status != NO_ERROR {
                    return Err(io::Error::from_raw_os_error(status as i32));
                }
                let name = wide_slice_to_string(&alias);
                let next_hop = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                check_route_owner(ip, length, next_hop, &name, active_adapter, &mut owned_halves)?;
            }
            if active_adapter.is_some() && owned_halves != [true, true] {
                return Err(io::Error::other("A TUN split-default route disappeared"));
            }
            Ok(())
        })();
        FreeMibTable(table.cast());
        result
    }
}

pub fn platform_install_summary() -> &'static str {
    "Windows용 공식 Wintun 가상 네트워크 드라이버(wintun.dll, WireGuard 서명 · SHA-256 검증)를 설치합니다. 실행 시 관리자 권한(UAC) 승인 후 Split Route(0.0.0.0/1, 128.0.0.0/1)와 IP_UNICAST_IF로 동작하며, 정상 종료 시 앱이 추가한 IPv4 경로와 어댑터를 정리합니다."
}

fn verify_dll_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to stat {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular or symlinked DLL at {}", path.display()));
    }
    if meta.len() == 0 || meta.len() > MAX_WINTUN_DLL_BYTES {
        return Ok(false);
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    Ok(sha256_hex(&bytes).eq_ignore_ascii_case(expected_hex))
}

fn download_and_extract_verified_wintun(dst: &Path) -> Result<(), String> {
    let (zip_entry_name, expected_dll_sha256) = expected_wintun_arch_entry_and_sha256()?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(12))
        .timeout_read(Duration::from_secs(30))
        .build();
    let resp = agent
        .get(WINTUN_ZIP_URL)
        .call()
        .map_err(|e| format!("Failed downloading official Wintun 0.14.1 archive: {}", e))?;

    let mut zip_bytes = Vec::new();
    resp.into_reader()
        .take(MAX_WINTUN_ZIP_BYTES + 1)
        .read_to_end(&mut zip_bytes)
        .map_err(|e| format!("Failed reading Wintun archive response: {}", e))?;
    if zip_bytes.len() as u64 > MAX_WINTUN_ZIP_BYTES {
        return Err("Wintun archive exceeded maximum expected size.".to_string());
    }

    let actual_zip_sha = sha256_hex(&zip_bytes);
    if !actual_zip_sha.eq_ignore_ascii_case(WINTUN_ZIP_SHA256) {
        return Err(format!(
            "Wintun archive SHA-256 mismatch (got {}, expected {}).",
            actual_zip_sha, WINTUN_ZIP_SHA256
        ));
    }

    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("Failed opening Wintun zip archive: {}", e))?;
    let mut entry = archive
        .by_name(zip_entry_name)
        .map_err(|e| format!("Wintun zip missing '{}': {}", zip_entry_name, e))?;
    if entry.size() == 0 || entry.size() > MAX_WINTUN_DLL_BYTES {
        return Err("Unexpected wintun.dll size inside archive.".to_string());
    }
    let mut dll_bytes = Vec::with_capacity(entry.size() as usize);
    entry
        .read_to_end(&mut dll_bytes)
        .map_err(|e| format!("Failed extracting {}: {}", zip_entry_name, e))?;

    let actual_dll_sha = sha256_hex(&dll_bytes);
    if !actual_dll_sha.eq_ignore_ascii_case(expected_dll_sha256) {
        return Err(format!(
            "Extracted wintun.dll SHA-256 mismatch (got {}, expected {}).",
            actual_dll_sha, expected_dll_sha256
        ));
    }

    crate::platform_proxy::dotfiles::write_file_atomic(dst, &dll_bytes, false)
        .map_err(|e| format!("Failed writing verified wintun.dll to {}: {}", dst.display(), e))?;
    Ok(())
}

pub fn install_tun_prerequisites(runtime_dir: &Path) -> Result<String, String> {
    let (_, expected_dll_sha256) = expected_wintun_arch_entry_and_sha256()?;
    let tun_dir = runtime_dir.join("tun");
    fs::create_dir_all(&tun_dir)
        .map_err(|e| format!("Failed to create TUN directory: {}", e))?;
    let dst = tun_dir.join("wintun.dll");
    if dst.exists() && verify_dll_file_sha256(&dst, expected_dll_sha256).unwrap_or(false) {
        return Ok(format!("Verified Wintun 0.14.1 ready at {}", dst.display()));
    }

    // 1. Check bundled verified wintun.dll next to executable first
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join("wintun.dll"), dir.join("resources").join("wintun.dll")] {
                if cand.exists() && verify_dll_file_sha256(&cand, expected_dll_sha256).unwrap_or(false) {
                    let bytes = fs::read(&cand)
                        .map_err(|e| format!("Failed reading bundled wintun.dll: {}", e))?;
                    crate::platform_proxy::dotfiles::write_file_atomic(&dst, &bytes, false)
                        .map_err(|e| format!("Failed staging bundled wintun.dll: {}", e))?;
                    return Ok(format!(
                        "Installed bundled Wintun 0.14.1 driver to {}",
                        dst.display()
                    ));
                }
            }
        }
    }

    // 2. Download official WireGuard Wintun 0.14.1 archive with strict SHA-256 pinning
    download_and_extract_verified_wintun(&dst).map_err(|e| {
        format!(
            "{} You can also place official Wintun 0.14.1 wintun.dll manually at {}.",
            e,
            dst.display()
        )
    })?;
    Ok(format!(
        "Downloaded and verified official Wintun 0.14.1 at {}",
        dst.display()
    ))
}

pub fn uninstall_tun_prerequisites(runtime_dir: &Path) -> Result<(), String> {
    super::driver::remove_runtime_directory(runtime_dir)
}

fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn spawn_elevated_helper(
    exe_path: &Path,
    session_path: &Path,
) -> Result<Option<Child>, String> {
    if is_process_elevated() {
        let child = Command::new(exe_path)
            .arg("--tun-helper")
            .arg(session_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to spawn Windows TUN helper: {}", e))?;
        return Ok(Some(child));
    }

    // Pass paths out-of-band via environment variables (avoiding PowerShell string interpolation),
    // force terminating errors (`$ErrorActionPreference = 'Stop'`) so UAC cancellation exits non-zero
    // immediately on Windows PowerShell 5.1, and quote the session path so spaces are preserved.
    let ps = r#"$ErrorActionPreference = 'Stop'; $exe = $env:RS_TUN_EXE; $sess = $env:RS_TUN_SESSION -replace '"', '\"'; Start-Process -FilePath $exe -ArgumentList ('--tun-helper', "`"$sess`"") -Verb RunAs -WindowStyle Hidden"#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .env("RS_TUN_EXE", exe_path)
        .env("RS_TUN_SESSION", session_path)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to launch Windows UAC dialog: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let lower = stderr.to_ascii_lowercase();
        if stderr.is_empty()
            || lower.contains("canceled")
            || lower.contains("cancelled")
            || lower.contains("1223")
            || stderr.contains("취소")
        {
            return Err("Windows UAC 관리자 승인이 취소되었습니다.".to_string());
        }
        return Err(format!("Windows UAC 헬퍼 실행 실패: {}", stderr));
    }
    Ok(None)
}

// ---------------- Wintun 0.14.1 Dynamic FFI & TunDriver Implementation ----------------

type WintunCreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> *mut c_void;
type WintunCloseAdapterFn = unsafe extern "system" fn(*mut c_void);
type WintunGetAdapterLuidFn = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type WintunStartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type WintunEndSessionFn = unsafe extern "system" fn(*mut c_void);
type WintunReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *const u8;
type WintunReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
type WintunAllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type WintunSendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);

struct WintunApi {
    module: HMODULE,
    create_adapter: WintunCreateAdapterFn,
    close_adapter: WintunCloseAdapterFn,
    get_adapter_luid: WintunGetAdapterLuidFn,
    start_session: WintunStartSessionFn,
    end_session: WintunEndSessionFn,
    receive_packet: WintunReceivePacketFn,
    release_receive_packet: WintunReleaseReceivePacketFn,
    allocate_send_packet: WintunAllocateSendPacketFn,
    send_packet: WintunSendPacketFn,
}

unsafe fn resolve_proc<T>(module: HMODULE, name: &[u8]) -> io::Result<T> {
    let proc = GetProcAddress(module, name.as_ptr());
    match proc {
        Some(f) => Ok(std::mem::transmute_copy(&f)),
        None => Err(io::Error::other(format!(
            "wintun.dll missing export '{}'",
            String::from_utf8_lossy(name).trim_end_matches('\0')
        ))),
    }
}

/// Resolves the canonical NT volume path of an already-open file handle (with all NTFS
/// directory junctions, symlinks, and mount points resolved) and rejects UNC/network paths.
fn final_local_path_from_handle(file: &fs::File) -> io::Result<Vec<u16>> {
    let handle = file.as_raw_handle() as HANDLE;
    let flags = VOLUME_NAME_DOS | FILE_NAME_NORMALIZED;
    let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; (needed as usize) + 1];
    let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) };
    if written == 0 || (written as usize) >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(written as usize);
    let resolved = String::from_utf16_lossy(&buf);
    if resolved.starts_with(r"\\?\UNC\") || !resolved.starts_with(r"\\?\") {
        return Err(io::Error::other(format!(
            "Refusing non-local wintun.dll path '{}'",
            resolved
        )));
    }
    buf.push(0);
    Ok(buf)
}

/// TOCTOU-free verified `LoadLibraryExW`:
/// 1. Opens `wintun.dll` with `FILE_SHARE_READ` (blocking concurrent write/rename/delete on the inode
///    and preventing any real ancestor directory along its canonical path from being renamed).
/// 2. Verifies SHA-256 directly on the locked handle.
/// 3. Resolves the canonical final path via `GetFinalPathNameByHandleW` (eliminating NTFS directory
///    junction TOCTOU swaps on user-writable parent folders) and loads via `LoadLibraryExW` with
///    `LOAD_LIBRARY_SEARCH_SYSTEM32` while keeping `lock_file` open.
fn load_verified_wintun_api(dll_path: &Path) -> io::Result<WintunApi> {
    let (_, expected_sha256) =
        expected_wintun_arch_entry_and_sha256().map_err(io::Error::other)?;
    let meta = fs::symlink_metadata(dll_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::other(format!(
            "Refusing symlinked or non-regular wintun.dll at {}",
            dll_path.display()
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_WINTUN_DLL_BYTES {
        return Err(io::Error::other("wintun.dll has unexpected file size"));
    }

    let mut lock_file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(dll_path)?;

    let mut bytes = Vec::with_capacity(meta.len() as usize);
    lock_file
        .by_ref()
        .take(MAX_WINTUN_DLL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(io::Error::other(format!(
            "Refusing unverified wintun.dll at {} (SHA-256 mismatch: got {}, expected {})",
            dll_path.display(),
            actual_sha,
            expected_sha256
        )));
    }

    let canonical_wide = final_local_path_from_handle(&lock_file)?;
    let module = unsafe {
        LoadLibraryExW(
            canonical_wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // `LoadLibraryExW` has mapped the SEC_IMAGE section; lock_file can now be released safely.
    drop(lock_file);

    let api_res: io::Result<WintunApi> = unsafe {
        Ok(WintunApi {
            module,
            create_adapter: resolve_proc(module, b"WintunCreateAdapter\0")?,
            close_adapter: resolve_proc(module, b"WintunCloseAdapter\0")?,
            get_adapter_luid: resolve_proc(module, b"WintunGetAdapterLUID\0")?,
            start_session: resolve_proc(module, b"WintunStartSession\0")?,
            end_session: resolve_proc(module, b"WintunEndSession\0")?,
            receive_packet: resolve_proc(module, b"WintunReceivePacket\0")?,
            release_receive_packet: resolve_proc(module, b"WintunReleaseReceivePacket\0")?,
            allocate_send_packet: resolve_proc(module, b"WintunAllocateSendPacket\0")?,
            send_packet: resolve_proc(module, b"WintunSendPacket\0")?,
        })
    };
    if api_res.is_err() {
        unsafe {
            FreeLibrary(module);
        }
    }
    api_res
}

fn locate_wintun_dll(runtime_tun_dir: Option<&Path>) -> io::Result<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = runtime_tun_dir {
        candidates.push(dir.join("wintun.dll"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
            candidates.push(dir.join("resources").join("wintun.dll"));
        }
    }
    for cand in &candidates {
        if cand.is_file() {
            let abs = if cand.is_absolute() {
                cand.clone()
            } else {
                std::env::current_dir()
                    .map(|d| d.join(cand))
                    .unwrap_or_else(|_| cand.clone())
            };
            return Ok(abs);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "wintun.dll not found. Re-install Transparent Capture (TUN) from the Capture menu.",
    ))
}

pub struct WinTunDriver {
    api: WintunApi,
    adapter: *mut c_void,
    session: *mut c_void,
    name: String,
    ip_row: Option<MIB_UNICASTIPADDRESS_ROW>,
    routes: Vec<MIB_IPFORWARD_ROW2>,
    torn_down: bool,
}

// `WinTunDriver` owns its Wintun adapter/session/HMODULE handles exclusively and is only
// accessed through `&mut self` on the single `--tun-helper` event loop thread.
unsafe impl Send for WinTunDriver {}

impl WinTunDriver {
    pub fn open_and_configure(runtime_tun_dir: Option<&Path>) -> io::Result<Self> {
        validate_routes(None)?;
        let dll_path = locate_wintun_dll(runtime_tun_dir)?;
        let api = load_verified_wintun_api(&dll_path)?;

        let adapter_name_w = to_wide_null(WINTUN_ADAPTER_NAME);
        let tunnel_type_w = to_wide_null(WINTUN_TUNNEL_TYPE);
        let mut adapter = unsafe {
            (api.create_adapter)(
                adapter_name_w.as_ptr(),
                tunnel_type_w.as_ptr(),
                &RUST_SUITE_TUN_GUID,
            )
        };
        if adapter.is_null() {
            // Brief retry in case a previous adapter handle is still finishing kernel teardown
            std::thread::sleep(Duration::from_millis(150));
            adapter = unsafe {
                (api.create_adapter)(
                    adapter_name_w.as_ptr(),
                    tunnel_type_w.as_ptr(),
                    &RUST_SUITE_TUN_GUID,
                )
            };
        }
        if adapter.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                FreeLibrary(api.module);
            }
            return Err(io::Error::other(format!(
                "WintunCreateAdapter failed (ensure Administrator privileges): {}",
                err
            )));
        }

        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        unsafe {
            (api.get_adapter_luid)(adapter, &mut luid);
        }

        let mut alias_buf = [0u16; 257];
        let alias = unsafe {
            if ConvertInterfaceLuidToAlias(&luid, alias_buf.as_mut_ptr(), alias_buf.len())
                == NO_ERROR
            {
                let s = wide_slice_to_string(&alias_buf);
                if s.is_empty() {
                    WINTUN_ADAPTER_NAME.to_string()
                } else {
                    s
                }
            } else {
                WINTUN_ADAPTER_NAME.to_string()
            }
        };

        let mut driver = Self {
            api,
            adapter,
            session: std::ptr::null_mut(),
            name: alias,
            ip_row: None,
            routes: Vec::new(),
            torn_down: false,
        };

        // 1. Assign 10.198.0.1/24 to the Wintun adapter with IpDadStatePreferred (no DAD delay)
        let mut ip_row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeUnicastIpAddressEntry(&mut ip_row);
        }
        ip_row.InterfaceLuid = luid;
        ip_row.Address = ipv4_sockaddr_inet(TUN_LOCAL_IP);
        ip_row.OnLinkPrefixLength = 24;
        ip_row.DadState = IpDadStatePreferred;
        let ip_rc = unsafe { CreateUnicastIpAddressEntry(&ip_row) };
        if ip_rc != NO_ERROR && ip_rc != ERROR_OBJECT_ALREADY_EXISTS {
            driver.teardown();
            return Err(io::Error::other(format!(
                "CreateUnicastIpAddressEntry({}) failed with Win32 error {}",
                TUN_LOCAL_IP, ip_rc
            )));
        }
        if ip_rc == NO_ERROR {
            driver.ip_row = Some(ip_row);
        }

        // 2. Configure IPv4 MTU (1500), low interface metric (5), and Weak Host send/receive ONLY on
        //    the virtual Wintun adapter so Windows delivers our synthesized TCP RSTs (for pre-TUN
        //    established sockets bound to the physical NIC IP) and physical-IP-bound UDP/DNS replies
        //    instead of silently dropping them under Windows' default Strong Host Model.
        let mut if_row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut if_row);
            if_row.Family = AF_INET;
            if_row.InterfaceLuid = luid;
            let read_status = GetIpInterfaceEntry(&mut if_row);
            if read_status != NO_ERROR {
                return Err(io::Error::other(format!("GetIpInterfaceEntry failed ({read_status})")));
            }
            if_row.SitePrefixLength = 0;
            if_row.NlMtu = TUN_MTU as u32;
            if_row.UseAutomaticMetric = 0;
            if_row.Metric = 5;
            if_row.WeakHostSend = 1;
            if_row.WeakHostReceive = 1;
            let write_status = SetIpInterfaceEntry(&mut if_row);
            if write_status != NO_ERROR {
                return Err(io::Error::other(format!("SetIpInterfaceEntry failed ({write_status})")));
            }
        }

        // 3. Start Wintun ring session BEFORE adding split routes so packets are accepted immediately
        let session = unsafe { (driver.api.start_session)(driver.adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            let err = io::Error::last_os_error();
            driver.teardown();
            return Err(io::Error::other(format!("WintunStartSession failed: {}", err)));
        }
        driver.session = session;

        // 4. Add on-link IPv4 Split Routes (0.0.0.0/1 & 128.0.0.0/1) bound strictly to Wintun LUID
        //    so the physical 0.0.0.0/0 default route stays untouched and recovers in 0ms on exit/crash.
        for (prefix_ip, prefix_len) in [
            (Ipv4Addr::new(0, 0, 0, 0), 1u8),
            (Ipv4Addr::new(128, 0, 0, 0), 1u8),
        ] {
            let mut route: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
            unsafe {
                InitializeIpForwardEntry(&mut route);
            }
            route.InterfaceLuid = luid;
            route.DestinationPrefix.Prefix = ipv4_sockaddr_inet(prefix_ip);
            route.DestinationPrefix.PrefixLength = prefix_len;
            route.NextHop = ipv4_sockaddr_inet(Ipv4Addr::UNSPECIFIED);
            route.Metric = 0;
            let rc = unsafe { CreateIpForwardEntry2(&route) };
            if rc != NO_ERROR {
                driver.teardown();
                return Err(io::Error::other(format!(
                    "CreateIpForwardEntry2({}/{}) failed with Win32 error {}",
                    prefix_ip, prefix_len, rc
                )));
            }
            driver.routes.push(route);
        }

        validate_routes(Some(&driver.name))?;
        Ok(driver)
    }
}

impl TunDriver for WinTunDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if self.session.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "Wintun session closed"));
        }
        let mut pkt_size: u32 = 0;
        let ptr = unsafe { (self.api.receive_packet)(self.session, &mut pkt_size) };
        if ptr.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(None);
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let copy_len = (pkt_size as usize).min(buf.len());
        unsafe {
            std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), copy_len);
            (self.api.release_receive_packet)(self.session, ptr);
        }
        if copy_len == 0 {
            return Ok(None);
        }
        Ok(Some(copy_len))
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.session.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "Wintun session closed"));
        }
        if packet.is_empty() || packet.len() > TUN_MTU + 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN packet size"));
        }
        let ptr = unsafe { (self.api.allocate_send_packet)(self.session, packet.len() as u32) };
        if ptr.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_BUFFER_OVERFLOW {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
            (self.api.send_packet)(self.session, ptr);
        }
        Ok(())
    }

    fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        for route in self.routes.drain(..) {
            unsafe {
                let _ = DeleteIpForwardEntry2(&route);
            }
        }
        if let Some(ip_row) = self.ip_row.take() {
            unsafe {
                let _ = DeleteUnicastIpAddressEntry(&ip_row);
            }
        }
        if !self.session.is_null() {
            unsafe {
                (self.api.end_session)(self.session);
            }
            self.session = std::ptr::null_mut();
        }
        if !self.adapter.is_null() {
            unsafe {
                (self.api.close_adapter)(self.adapter);
            }
            self.adapter = std::ptr::null_mut();
        }
        if !self.api.module.is_null() {
            unsafe {
                FreeLibrary(self.api.module);
            }
            self.api.module = std::ptr::null_mut();
        }
    }
}

impl Drop for WinTunDriver {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_and_management_conflicts_are_refused_before_and_after_startup() {
        let mut halves = [false; 2];
        let low = Ipv4Addr::UNSPECIFIED;
        let high = Ipv4Addr::new(128, 0, 0, 0);
        assert!(check_route_owner(low, 1, Ipv4Addr::UNSPECIFIED, "VPN", None, &mut halves).is_err());
        assert!(check_route_owner(TUN_LOCAL_IP, 24, Ipv4Addr::UNSPECIFIED, "Ethernet", None, &mut halves).is_err());
        let active = Some("RustSuiteTUN");
        assert!(check_route_owner(high, 1, Ipv4Addr::UNSPECIFIED, "VPN", active, &mut halves).is_err());
        assert!(check_route_owner(low, 1, Ipv4Addr::LOCALHOST, "RustSuiteTUN", active, &mut halves).is_err());
        check_route_owner(low, 1, Ipv4Addr::UNSPECIFIED, "RustSuiteTUN", active, &mut halves).unwrap();
        check_route_owner(high, 1, Ipv4Addr::UNSPECIFIED, "RustSuiteTUN", active, &mut halves).unwrap();
        assert_eq!(halves, [true, true]);
    }

    #[test]
    fn windows_wintun_sha256_pin_and_interface_detection_work() {
        let (entry, sha) = expected_wintun_arch_entry_and_sha256().expect("supported arch");
        assert!(entry.ends_with("/wintun.dll"));
        assert_eq!(sha.len(), 64);

        // Tampered DLL must be rejected before LoadLibraryW
        let tmp = std::env::temp_dir().join(format!(
            "rustsuite-wintun-tamper-test-{}.dll",
            std::process::id()
        ));
        fs::write(&tmp, b"not-a-real-wintun-dll").unwrap();
        let err = load_verified_wintun_api(&tmp).err().expect("tampered DLL must fail");
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "unexpected error: {}",
            err
        );
        let _ = fs::remove_file(&tmp);

        // Verify GetFinalPathNameByHandleW resolves canonical local path on locked handle
        let tmp_ok = std::env::temp_dir().join(format!(
            "rustsuite-final-path-test-{}.bin",
            std::process::id()
        ));
        fs::write(&tmp_ok, b"ok").unwrap();
        let f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&tmp_ok)
            .unwrap();
        let resolved_wide = final_local_path_from_handle(&f).expect("canonical path");
        assert_eq!(*resolved_wide.last().unwrap(), 0);
        let resolved_str = String::from_utf16_lossy(&resolved_wide[..resolved_wide.len() - 1]);
        assert!(resolved_str.starts_with(r"\\?\"));
        assert!(!resolved_str.starts_with(r"\\?\UNC\"));
        drop(f);
        let _ = fs::remove_file(&tmp_ok);

        // Native iphlpapi outbound detection should succeed cleanly without spawning PowerShell
        if let Some(iface) = detect_default_outbound_interface() {
            assert!(iface.index > 0);
            assert!(!iface.name.is_empty());
            assert!(!is_virtual_or_self_adapter_alias(&iface.name));
        }
    }
}
