use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rand::RngCore;
use rustsuite_core::core::private_files::PrivateFiles;
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

pub const MANAGED_BLOCK_START: &str = "# >>> rust-suite-live-proxy >>>";
pub const MANAGED_BLOCK_END: &str = "# <<< rust-suite-live-proxy <<<";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurlTlsBackend {
    OpenSslOrLibreSsl,
    WindowsSchannel,
}

pub fn detect_curl_tls_backend() -> CurlTlsBackend {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = Command::new("curl.exe")
            .arg("--version")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("Schannel") || text.contains("WinSSL") {
                return CurlTlsBackend::WindowsSchannel;
            }
        }
    }
    CurlTlsBackend::OpenSslOrLibreSsl
}

/// Escapes `\` and `"` for double-quoted config strings (legacy `.curlrc` test helper).
#[cfg(test)]
pub fn shell_escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Wraps `s` in POSIX single quotes (`'...'`), replacing embedded `'` with `'\''`.
/// Inside POSIX single quotes, `$`, `` ` ``, `\`, `"`, and newlines are strictly literal.
pub fn shell_escape_posix_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Escapes content for placement inside a PowerShell single-quoted string (`'...'`).
/// Doubles both ASCII `'` and Unicode smart single quotes (`U+2018`..=`U+201B`) that PowerShell's
/// lexer recognizes as string delimiters, and strips CR/LF/NUL control characters.
pub fn escape_powershell_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Strips characters (`"`, `%`, `\r`, `\n`, `\0`) that can break out of or expand variables
/// inside `cmd.exe` `set "KEY=VALUE"` assignments.
pub fn sanitize_cmd_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '"' | '%' | '\r' | '\n' | '\0'))
        .collect()
}

pub fn build_no_proxy_value(bypass_llm_apis: bool) -> String {
    // Only bypass Rust Suite's own control/proxy loopback ports (not all of localhost/127.0.0.1)
    // so local pentest targets like http://localhost:3000 (Juice Shop, DVWA, local APIs) are captured!
    let mut items: Vec<String> = vec![
        "127.0.0.1:8080".to_string(),
        "localhost:8080".to_string(),
        "127.0.0.1:9877".to_string(),
        "localhost:9877".to_string(),
    ];
    let mut seen: HashSet<String> = items.iter().map(|s| s.to_ascii_lowercase()).collect();
    if bypass_llm_apis {
        for host in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            let normalized = if let Some(rest) = host.strip_prefix("*.") {
                if rest.is_empty() || rest.contains('*') {
                    continue;
                }
                format!(".{}", rest)
            } else if host.contains('*') {
                continue;
            } else {
                (*host).to_string()
            };
            if seen.insert(normalized.to_ascii_lowercase()) {
                items.push(normalized);
            }
        }
    }
    items.join(",")
}

pub fn write_file_atomic(path: &Path, bytes: &[u8], owner_only: bool) -> io::Result<()> {
    // When modifying existing user dotfiles (`owner_only == false`), follow symlinks so
    // Stow/chezmoi/Nix-managed symlinked dotfiles are updated in place rather than replaced.
    let target: PathBuf = if !owner_only
        && fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if owner_only {
                let is_symlink = fs::symlink_metadata(parent)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if !parent.exists() {
                    PrivateFiles::ensure_directory(parent)?;
                } else if !is_symlink
                    && parent != crate::user_home().as_path()
                    && parent != std::env::temp_dir().as_path()
                {
                    PrivateFiles::ensure_directory(parent)?;
                }
            } else {
                fs::create_dir_all(parent)?;
            }
        }
    }

    #[cfg(unix)]
    let (create_mode, preserve_mode): (u32, Option<u32>) = {
        use std::os::unix::fs::PermissionsExt;
        if owner_only {
            (0o600, Some(0o600))
        } else {
            match fs::metadata(&target) {
                Ok(m) => {
                    let mode = m.permissions().mode() & 0o777;
                    (mode, Some(mode))
                }
                Err(_) => (0o644, None),
            }
        }
    };

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
    let rand_val = u64::from_ne_bytes(rand_bytes);
    let tmp_name = format!(".{}.tmp.{}.{}.{:016x}", file_name, pid, seq, rand_val);
    let tmp = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(create_mode);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        if let Some(mode) = preserve_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        }
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        #[cfg(target_os = "windows")]
        {
            let mut last_err = None;
            for attempt in 0..4 {
                match fs::rename(&tmp, &target) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt < 3 {
                            std::thread::sleep(std::time::Duration::from_millis(15));
                        }
                    }
                }
            }
            if let Some(e) = last_err {
                return Err(e);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            fs::rename(&tmp, &target)?;
        }
        if owner_only {
            PrivateFiles::restrict_file(&target);
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn strip_managed_block_str(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut skipping = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == MANAGED_BLOCK_START {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed == MANAGED_BLOCK_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
    }
    // Never truncate a user's dotfile through EOF if the closing marker was deleted/corrupted.
    if skipping {
        return existing.to_string();
    }
    out
}

#[cfg(test)]
pub fn upsert_managed_block(path: &Path, block_body: &str) -> io::Result<()> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut cleaned = strip_managed_block_str(&existing);
    while cleaned.ends_with("\n\n") {
        cleaned.pop();
    }
    if !cleaned.is_empty() && !cleaned.ends_with('\n') {
        cleaned.push('\n');
    }
    if !cleaned.is_empty() {
        cleaned.push('\n');
    }
    cleaned.push_str(MANAGED_BLOCK_START);
    cleaned.push('\n');
    cleaned.push_str(block_body.trim_end_matches('\n'));
    cleaned.push('\n');
    cleaned.push_str(MANAGED_BLOCK_END);
    cleaned.push('\n');
    write_file_atomic(path, cleaned.as_bytes(), false)
}

pub fn remove_managed_block(path: &Path) -> io::Result<()> {
    let Ok(existing) = fs::read_to_string(path) else {
        return Ok(());
    };
    if !existing.contains(MANAGED_BLOCK_START) {
        return Ok(());
    }
    let cleaned = strip_managed_block_str(&existing);
    if cleaned.trim().is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let trimmed_end = format!("{}\n", cleaned.trim_end());
    write_file_atomic(path, trimmed_end.as_bytes(), false)
}

pub fn default_managed_dotfiles(home: &Path) -> Vec<PathBuf> {
    let mut list = Vec::new();
    if cfg!(target_os = "windows") {
        list.push(home.join("_curlrc"));
    } else {
        list.push(home.join(".curlrc"));
        list.push(home.join(".wgetrc"));
        list.push(home.join(".zshenv"));
        if cfg!(target_os = "linux") {
            list.push(home.join(".bashrc"));
        }
    }
    list
}

/// Removes any legacy managed Rust Suite proxy blocks from user home dotfiles
/// (`~/.curlrc` / `_curlrc`, `~/.wgetrc`, `~/.zshenv`, and `~/.bashrc` on Linux),
/// preserving all user content, permissions, and symlinks.
pub fn cleanup_legacy_shell_dotfiles(home: &Path) {
    for p in default_managed_dotfiles(home) {
        let _ = remove_managed_block(&p);
    }
}

/// Test-only helper that exercises legacy home dotfile managed-block injection and cleanup.
#[cfg(test)]
pub fn sync_shell_dotfiles_in_home(
    home: &Path,
    enabled: bool,
    proxy_url: Option<&str>,
    no_proxy: &str,
    ca_bundle_path: &Path,
    curl_backend: CurlTlsBackend,
) -> Vec<PathBuf> {
    let curlrc = if cfg!(target_os = "windows") {
        home.join("_curlrc")
    } else {
        home.join(".curlrc")
    };
    let wgetrc = home.join(".wgetrc");
    let zshenv = home.join(".zshenv");
    let bashrc = home.join(".bashrc");

    if enabled {
        if let Some(p_url) = proxy_url {
            let mut touched = Vec::new();
            let ca_bundle_s = ca_bundle_path.to_string_lossy();
            let curl_block = match curl_backend {
                // Windows Schannel curl.exe natively reads Windows Root Store; setting cacert PEM
                // can override Schannel verification and break corporate/OS certs.
                CurlTlsBackend::WindowsSchannel => format!(
                    "proxy = \"{}\"\nnoproxy = \"{}\"",
                    shell_escape_double_quoted(p_url),
                    shell_escape_double_quoted(no_proxy),
                ),
                CurlTlsBackend::OpenSslOrLibreSsl => format!(
                    "proxy = \"{}\"\nnoproxy = \"{}\"\ncacert = \"{}\"",
                    shell_escape_double_quoted(p_url),
                    shell_escape_double_quoted(no_proxy),
                    shell_escape_double_quoted(&ca_bundle_s),
                ),
            };
            if upsert_managed_block(&curlrc, &curl_block).is_ok() {
                touched.push(curlrc);
            }

            #[cfg(unix)]
            {
                let wget_block = format!(
                    "use_proxy = on\nhttp_proxy = {}\nhttps_proxy = {}\nno_proxy = {}\nca_certificate = {}",
                    p_url, p_url, no_proxy, ca_bundle_s,
                );
                if upsert_managed_block(&wgetrc, &wget_block).is_ok() {
                    touched.push(wgetrc);
                }

                let shell_hook = concat!(
                    "[ -f \"$HOME/.rustsuite/proxy-active.env\" ] && . \"$HOME/.rustsuite/proxy-active.env\"\n",
                    "[ -f \"$HOME/.rustsuite/bash-env.sh\" ] && export BASH_ENV=\"$HOME/.rustsuite/bash-env.sh\""
                );
                if upsert_managed_block(&zshenv, shell_hook).is_ok() {
                    touched.push(zshenv);
                }
                #[cfg(target_os = "linux")]
                {
                    if upsert_managed_block(&bashrc, shell_hook).is_ok() {
                        touched.push(bashrc);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = &bashrc;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (&wgetrc, &zshenv, &bashrc);
            }
            return touched;
        }
    }

    let _ = remove_managed_block(&curlrc);
    #[cfg(unix)]
    {
        let _ = remove_managed_block(&wgetrc);
        let _ = remove_managed_block(&zshenv);
        #[cfg(target_os = "linux")]
        {
            let _ = remove_managed_block(&bashrc);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &bashrc;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (&wgetrc, &zshenv, &bashrc);
    }
    Vec::new()
}

pub fn render_posix_proxy_env(
    pid: u32,
    proxy_url: &str,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let proxy_q = shell_escape_posix_single(proxy_url);
    let no_proxy_q = shell_escape_posix_single(no_proxy);
    let ca_bundle_q = shell_escape_posix_single(&ca_bundle_s);
    let ca_pem_q = shell_escape_posix_single(&ca_pem_s);

    let mut sh = String::new();
    sh.push_str(&format!(
        "# Managed live by Rust Suite Proxy Bridge (PID {})\n",
        pid
    ));
    sh.push_str("# Auto-removed when Capture turns OFF or on app exit; self-guarded if PID is gone.\n");
    sh.push_str(&format!("if kill -0 {} 2>/dev/null; then\n", pid));
    sh.push_str("  export _RUSTSUITE_PROXY_MANAGED='1'\n");
    sh.push_str(&format!("  export HTTP_PROXY={}\n", proxy_q));
    sh.push_str(&format!("  export http_proxy={}\n", proxy_q));
    sh.push_str(&format!("  export HTTPS_PROXY={}\n", proxy_q));
    sh.push_str(&format!("  export https_proxy={}\n", proxy_q));
    // Never export global ALL_PROXY=socks5h:// here: Python httpx/uv/pip crash with
    // `ImportError: socksio is not installed` when ALL_PROXY uses a socks5 scheme.
    // Raw TCP tools use `rustsuite-tcp <cmd>` or `nc -X 5 -x 127.0.0.1:8080` directly.
    sh.push_str(&format!("  export NO_PROXY={}\n", no_proxy_q));
    sh.push_str(&format!("  export no_proxy={}\n", no_proxy_q));
    sh.push_str(&format!("  export SSL_CERT_FILE={}\n", ca_bundle_q));
    sh.push_str(&format!("  export REQUESTS_CA_BUNDLE={}\n", ca_bundle_q));
    sh.push_str(&format!("  export CURL_CA_BUNDLE={}\n", ca_bundle_q));
    sh.push_str(&format!("  export GIT_SSL_CAINFO={}\n", ca_bundle_q));
    sh.push_str(&format!("  export AWS_CA_BUNDLE={}\n", ca_bundle_q));
    sh.push_str(&format!("  export PIP_CERT={}\n", ca_bundle_q));
    sh.push_str(&format!("  export DENO_CERT={}\n", ca_pem_q));
    sh.push_str(&format!("  export NODE_EXTRA_CA_CERTS={}\n", ca_pem_q));
    sh.push_str("  export NODE_USE_ENV_PROXY='1'\n");
    sh.push_str("  if [ -d \"$HOME/.rustsuite/bin\" ]; then\n");
    sh.push_str("    case \":$PATH:\" in *\":$HOME/.rustsuite/bin:\"*) ;; *) export PATH=\"$HOME/.rustsuite/bin:$PATH\" ;; esac\n");
    sh.push_str("  fi\n");
    sh.push_str("  if [ -z \"${_RUSTSUITE_HOOK_INSTALLED:-}\" ]; then\n");
    sh.push_str("    case \"$-\" in\n");
    sh.push_str("      *i*)\n");
    sh.push_str("        _RUSTSUITE_HOOK_INSTALLED=\"1\"\n");
    sh.push_str("        _rustsuite_sync_proxy_env() {\n");
    sh.push_str("          if [ -f \"$HOME/.rustsuite/proxy-active.env\" ]; then\n");
    sh.push_str("            . \"$HOME/.rustsuite/proxy-active.env\"\n");
    sh.push_str("          elif [ -n \"${_RUSTSUITE_PROXY_MANAGED:-}\" ]; then\n");
    sh.push_str("            unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE PIP_CERT DENO_CERT NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
    sh.push_str("          fi\n");
    sh.push_str("        }\n");
    sh.push_str("        if [ -n \"${ZSH_VERSION:-}\" ]; then\n");
    sh.push_str("          autoload -Uz add-zsh-hook 2>/dev/null && add-zsh-hook precmd _rustsuite_sync_proxy_env\n");
    sh.push_str("        elif [ -n \"${BASH_VERSION:-}\" ]; then\n");
    sh.push_str("          PROMPT_COMMAND=\"_rustsuite_sync_proxy_env${PROMPT_COMMAND:+; $PROMPT_COMMAND}\"\n");
    sh.push_str("        fi\n");
    sh.push_str("        ;;\n");
    sh.push_str("    esac\n");
    sh.push_str("  fi\n");
    sh.push_str("elif [ -n \"${_RUSTSUITE_PROXY_MANAGED:-}\" ]; then\n");
    sh.push_str("  unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE PIP_CERT DENO_CERT NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
    sh.push_str("fi\n");
    sh
}

pub fn render_powershell_proxy_env(
    proxy_url: &str,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let proxy_e = escape_powershell_single(proxy_url);
    let no_proxy_e = escape_powershell_single(no_proxy);
    let ca_bundle_e = escape_powershell_single(&ca_bundle_s);
    let ca_pem_e = escape_powershell_single(&ca_pem_s);

    let mut ps1 = String::new();
    ps1.push_str("# Managed live by Rust Suite Proxy Bridge\n");
    ps1.push_str(&format!("$env:HTTP_PROXY = '{}'\n", proxy_e));
    ps1.push_str(&format!("$env:HTTPS_PROXY = '{}'\n", proxy_e));
    ps1.push_str(&format!("$env:NO_PROXY = '{}'\n", no_proxy_e));
    ps1.push_str(&format!("$env:SSL_CERT_FILE = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:REQUESTS_CA_BUNDLE = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:CURL_CA_BUNDLE = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:GIT_SSL_CAINFO = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:AWS_CA_BUNDLE = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:PIP_CERT = '{}'\n", ca_bundle_e));
    ps1.push_str(&format!("$env:DENO_CERT = '{}'\n", ca_pem_e));
    ps1.push_str(&format!("$env:NODE_EXTRA_CA_CERTS = '{}'\n", ca_pem_e));
    ps1.push_str("$env:NODE_USE_ENV_PROXY = '1'\n");
    ps1
}

pub fn render_cmd_proxy_env(
    proxy_url: &str,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let proxy_c = sanitize_cmd_value(proxy_url);
    let no_proxy_c = sanitize_cmd_value(no_proxy);
    let ca_bundle_c = sanitize_cmd_value(&ca_bundle_s);
    let ca_pem_c = sanitize_cmd_value(&ca_pem_s);

    let mut cmd = String::new();
    cmd.push_str("@echo off\r\n");
    cmd.push_str(&format!("set \"HTTP_PROXY={}\"\r\n", proxy_c));
    cmd.push_str(&format!("set \"HTTPS_PROXY={}\"\r\n", proxy_c));
    cmd.push_str(&format!("set \"NO_PROXY={}\"\r\n", no_proxy_c));
    cmd.push_str(&format!("set \"SSL_CERT_FILE={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"REQUESTS_CA_BUNDLE={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"CURL_CA_BUNDLE={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"GIT_SSL_CAINFO={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"AWS_CA_BUNDLE={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"PIP_CERT={}\"\r\n", ca_bundle_c));
    cmd.push_str(&format!("set \"DENO_CERT={}\"\r\n", ca_pem_c));
    cmd.push_str(&format!("set \"NODE_EXTRA_CA_CERTS={}\"\r\n", ca_pem_c));
    cmd.push_str("set \"NODE_USE_ENV_PROXY=1\"\r\n");
    cmd
}

pub fn parse_socks5_host_port(socks5_url: &str) -> Option<(String, u16)> {
    let rest = socks5_url
        .trim()
        .strip_prefix("socks5h://")
        .or_else(|| socks5_url.trim().strip_prefix("socks5://"))?;
    let (host, port_s) = rest.rsplit_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

pub fn sync_tcp_helper_files(
    runtime_dir: &Path,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) {
    let pc_path = runtime_dir.join("proxychains.conf");
    let wrapper_path = runtime_dir.join("bin").join("rustsuite-tcp");

    if let Some(s_url) = socks5_url {
        if let Some((host, port)) = parse_socks5_host_port(s_url) {
            let pc_host = if host == "localhost" || host == "0.0.0.0" {
                "127.0.0.1"
            } else {
                host.as_str()
            };
            let pc_conf = format!(
                "# Managed live by Rust Suite TCP Capture (SOCKS5)\n\
                 strict_chain\n\
                 proxy_dns\n\
                 quiet_mode\n\
                 tcp_read_time_out 15000\n\
                 tcp_connect_time_out 8000\n\
                 [ProxyList]\n\
                 socks5 {} {}\n",
                pc_host, port
            );
            let _ = write_file_atomic(&pc_path, pc_conf.as_bytes(), false);

            #[cfg(unix)]
            {
                let ca_pem_s = ca_pem_path.to_string_lossy();
                let ca_bundle_s = ca_bundle_path.to_string_lossy();
                let pc_path_s = pc_path.to_string_lossy();
                let s_url_q = shell_escape_posix_single(s_url);
                let no_proxy_q = shell_escape_posix_single(no_proxy);
                let ca_bundle_q = shell_escape_posix_single(&ca_bundle_s);
                let ca_pem_q = shell_escape_posix_single(&ca_pem_s);
                let pc_path_q = shell_escape_posix_single(&pc_path_s);
                let usage_msg = format!(
                    "Routes raw TCP tools through Rust Suite SOCKS5 ({})",
                    s_url
                );
                let fallback_msg = format!(
                    "[rustsuite-tcp] Note: proxychains4 not found; only ALL_PROXY={} is set (proxy-unaware tools may bypass capture). Install proxychains-ng or enable Transparent TUN.",
                    s_url
                );
                let script = format!(
                    "#!/bin/sh\n\
                     # Managed live by Rust Suite TCP Capture\n\
                     if [ \"$#\" -eq 0 ]; then\n\
                       printf '%s\\n' 'Usage: rustsuite-tcp <command> [args...]'\n\
                       printf '%s\\n' {}\n\
                       exit 1\n\
                     fi\n\
                     export ALL_PROXY={}\n\
                     export all_proxy={}\n\
                     export NO_PROXY={}\n\
                     export no_proxy={}\n\
                     export SSL_CERT_FILE={}\n\
                     export REQUESTS_CA_BUNDLE={}\n\
                     export CURL_CA_BUNDLE={}\n\
                     export NODE_EXTRA_CA_CERTS={}\n\
                     export NODE_USE_ENV_PROXY='1'\n\
                     if command -v proxychains4 >/dev/null 2>&1; then\n\
                       exec proxychains4 -q -f {} \"$@\"\n\
                     elif command -v proxychains >/dev/null 2>&1; then\n\
                       exec proxychains -q -f {} \"$@\"\n\
                     else\n\
                       printf '%s\\n' {} >&2\n\
                       exec \"$@\"\n\
                     fi\n",
                    shell_escape_posix_single(&usage_msg),
                    s_url_q,
                    s_url_q,
                    no_proxy_q,
                    no_proxy_q,
                    ca_bundle_q,
                    ca_bundle_q,
                    ca_bundle_q,
                    ca_pem_q,
                    pc_path_q,
                    pc_path_q,
                    shell_escape_posix_single(&fallback_msg),
                );
                if write_file_atomic(&wrapper_path, script.as_bytes(), false).is_ok() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (no_proxy, &ca_pem_path, &ca_bundle_path, &wrapper_path);
            }
            return;
        }
    }

    let _ = fs::remove_file(&pc_path);
    let _ = fs::remove_file(&wrapper_path);
}

pub fn sync_cli_bridge_files(
    runtime_dir: &Path,
    home: Option<&Path>,
    enabled: bool,
    proxy_url: Option<&str>,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
    pid: u32,
    curl_backend: CurlTlsBackend,
) -> Vec<PathBuf> {
    let env_path = runtime_dir.join("proxy-active.env");
    let ps1_path = runtime_dir.join("proxy-active.ps1");
    let cmd_path = runtime_dir.join("proxy-active.cmd");
    let bash_env_path = runtime_dir.join("bash-env.sh");

    // Always keep proxychains.conf + bin/rustsuite-tcp synced with active SOCKS5 listener
    sync_tcp_helper_files(runtime_dir, socks5_url, no_proxy, ca_pem_path, ca_bundle_path);

    // Always clean any legacy managed dotfile blocks (~/.zshenv, ~/.curlrc, ~/.wgetrc, ~/.bashrc)
    // so Rust Suite NEVER pollutes or silently mutates the user's home shell dotfiles.
    // Users capture via: (1) Transparent TUN, (2) System Proxy, or (3) Proxy Terminal / explicit env file.
    let _ = curl_backend;
    if let Some(h) = home {
        cleanup_legacy_shell_dotfiles(h);
    }

    if enabled {
        if let Some(p_url) = proxy_url {
            let sh = render_posix_proxy_env(pid, p_url, no_proxy, ca_pem_path, ca_bundle_path);
            let _ = write_file_atomic(&env_path, sh.as_bytes(), false);

            let ps1 = format!(
                "\u{FEFF}{}",
                render_powershell_proxy_env(p_url, no_proxy, ca_pem_path, ca_bundle_path)
            );
            let _ = write_file_atomic(&ps1_path, ps1.as_bytes(), false);

            let cmd = render_cmd_proxy_env(p_url, no_proxy, ca_pem_path, ca_bundle_path);
            let _ = write_file_atomic(&cmd_path, cmd.as_bytes(), false);
            let _ = fs::remove_file(&bash_env_path);
            return Vec::new();
        }
    }

    let _ = fs::remove_file(&env_path);
    let _ = fs::remove_file(&ps1_path);
    let _ = fs::remove_file(&cmd_path);
    let _ = fs::remove_file(&bash_env_path);
    Vec::new()
}

pub fn cleanup_cli_bridge_files(
    runtime_dir: &Path,
    home: Option<&Path>,
    managed_dotfiles: &[PathBuf],
) {
    let _ = fs::remove_file(runtime_dir.join("proxy-active.env"));
    let _ = fs::remove_file(runtime_dir.join("proxy-active.ps1"));
    let _ = fs::remove_file(runtime_dir.join("proxy-active.cmd"));
    let _ = fs::remove_file(runtime_dir.join("bash-env.sh"));
    let _ = fs::remove_file(runtime_dir.join("proxychains.conf"));
    let _ = fs::remove_file(runtime_dir.join("bin").join("rustsuite-tcp"));
    for p in managed_dotfiles {
        let _ = remove_managed_block(p);
    }
    if let Some(h) = home {
        cleanup_legacy_shell_dotfiles(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_file_atomic_preserves_existing_mode_and_symlinks_and_restricts_owner_only() {
        let base = std::env::temp_dir().join(format!(
            "rustsuite-atomic-test-{}-{}",
            std::process::id(),
            crate::project::now_epoch_ms()
        ));
        fs::create_dir_all(&base).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            // 1. Existing 0600 dotfile preserves 0600 even with owner_only == false
            let dot = base.join(".curlrc");
            fs::write(&dot, "user = \"me:secret\"\n").unwrap();
            fs::set_permissions(&dot, fs::Permissions::from_mode(0o600)).unwrap();
            write_file_atomic(&dot, b"user = \"me:secret\"\n# updated\n", false).unwrap();
            let mode = fs::metadata(&dot).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "existing 0600 dotfile must not be widened to 0644");

            // 2. Symlinked dotfile stays a symlink and target keeps 0600 mode
            let real_target = base.join("stow-curlrc");
            fs::write(&real_target, "silent\n").unwrap();
            fs::set_permissions(&real_target, fs::Permissions::from_mode(0o600)).unwrap();
            let link_path = base.join("linked-curlrc");
            symlink(&real_target, &link_path).unwrap();
            write_file_atomic(&link_path, b"silent\n# cleaned\n", false).unwrap();
            assert!(
                fs::symlink_metadata(&link_path)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "symlink must not be destroyed by atomic replace"
            );
            assert_eq!(
                fs::read_to_string(&real_target).unwrap(),
                "silent\n# cleaned\n"
            );
            let target_mode = fs::metadata(&real_target).unwrap().permissions().mode() & 0o777;
            assert_eq!(target_mode, 0o600);

            // 3. owner_only == true creates private 0700 parent dir and 0600 file
            let priv_dir = base.join("private_sub");
            let priv_file = priv_dir.join("secret.token");
            write_file_atomic(&priv_file, b"top-secret", true).unwrap();
            assert_eq!(
                fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&priv_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shell_and_terminal_escapers_neutralize_metacharacters() {
        assert_eq!(
            shell_escape_posix_single("a'b$(id)`whoami`$HOME"),
            "'a'\\''b$(id)`whoami`$HOME'"
        );
        assert_eq!(
            escape_powershell_single("a'b\u{2018}c\u{2019}d\r\ne"),
            "a''b\u{2018}\u{2018}c\u{2019}\u{2019}de"
        );
        assert_eq!(
            sanitize_cmd_value("foo\" & calc %PATH%\r\nbar"),
            "foo & calc PATHbar"
        );

        let tricky_dir = Path::new("/tmp/o'reilly $(id) `uname` %PATH%");
        let pem = tricky_dir.join("ca.pem");
        let bundle = tricky_dir.join("ca-bundle.pem");

        let sh = render_posix_proxy_env(
            1234,
            "http://127.0.0.1:8080",
            "127.0.0.1:8080",
            &pem,
            &bundle,
        );
        assert!(sh.contains("export HTTP_PROXY='http://127.0.0.1:8080'"));
        assert!(sh.contains(&format!(
            "export CURL_CA_BUNDLE={}",
            shell_escape_posix_single(&bundle.to_string_lossy())
        )));
        assert!(sh.contains("o'\\''reilly $(id) `uname` %PATH%"));

        let ps1 = render_powershell_proxy_env(
            "http://127.0.0.1:8080",
            "127.0.0.1:8080",
            &pem,
            &bundle,
        );
        assert!(ps1.contains("$env:HTTP_PROXY = 'http://127.0.0.1:8080'"));
        assert!(ps1.contains("o''reilly $(id) `uname` %PATH%"));

        let cmd = render_cmd_proxy_env(
            "http://127.0.0.1:8080",
            "127.0.0.1:8080",
            &pem,
            &bundle,
        );
        assert!(!cmd.contains("%PATH%"));
        assert!(cmd.contains("set \"HTTP_PROXY=http://127.0.0.1:8080\""));
    }
}
