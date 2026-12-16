use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;

use rustsuite_core::core::private_files::PrivateFiles;
use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

pub const MANAGED_BLOCK_START: &str = "# >>> rust-suite-live-proxy >>>";
pub const MANAGED_BLOCK_END: &str = "# <<< rust-suite-live-proxy <<<";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurlTlsBackend {
    OpenSslOrLibreSsl,
    WindowsSchannel,
}

pub fn detect_curl_tls_backend() -> CurlTlsBackend {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("curl.exe").arg("--version").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("Schannel") || text.contains("WinSSL") {
                return CurlTlsBackend::WindowsSchannel;
            }
        }
    }
    CurlTlsBackend::OpenSslOrLibreSsl
}

pub fn shell_escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let res = (|| -> io::Result<()> {
        if owner_only {
            PrivateFiles::create_owner_only_file(&tmp)?;
        }
        fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if owner_only { 0o600 } else { 0o644 };
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
        fs::rename(&tmp, path)?;
        if owner_only {
            PrivateFiles::restrict_file(path);
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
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
    out
}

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

/// Syncs ~/.curlrc (_curlrc on Windows), ~/.wgetrc, ~/.zshenv (and ~/.bashrc on Linux),
/// preserving all user content outside the managed marker block.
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
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let mut sh = String::new();
    sh.push_str(&format!(
        "# Managed live by Rust Suite Proxy Bridge (PID {})\n",
        pid
    ));
    sh.push_str("# Auto-removed when Capture turns OFF or on app exit; self-guarded if PID is gone.\n");
    sh.push_str(&format!("if kill -0 {} 2>/dev/null; then\n", pid));
    sh.push_str("  export _RUSTSUITE_PROXY_MANAGED=\"1\"\n");
    sh.push_str(&format!(
        "  export HTTP_PROXY=\"{}\"\n",
        shell_escape_double_quoted(proxy_url)
    ));
    sh.push_str(&format!(
        "  export http_proxy=\"{}\"\n",
        shell_escape_double_quoted(proxy_url)
    ));
    sh.push_str(&format!(
        "  export HTTPS_PROXY=\"{}\"\n",
        shell_escape_double_quoted(proxy_url)
    ));
    sh.push_str(&format!(
        "  export https_proxy=\"{}\"\n",
        shell_escape_double_quoted(proxy_url)
    ));
    // Never export global ALL_PROXY=socks5h:// here: Python httpx/uv/pip crash with
    // `ImportError: socksio is not installed` when ALL_PROXY uses a socks5 scheme.
    // Raw TCP tools use `rustsuite-tcp <cmd>` or `nc -X 5 -x 127.0.0.1:8080` directly.
    let _ = socks5_url;
    sh.push_str(&format!(
        "  export NO_PROXY=\"{}\"\n",
        shell_escape_double_quoted(no_proxy)
    ));
    sh.push_str(&format!(
        "  export no_proxy=\"{}\"\n",
        shell_escape_double_quoted(no_proxy)
    ));
    sh.push_str(&format!(
        "  export SSL_CERT_FILE=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export REQUESTS_CA_BUNDLE=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export CURL_CA_BUNDLE=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export GIT_SSL_CAINFO=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export AWS_CA_BUNDLE=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export PIP_CERT=\"{}\"\n",
        shell_escape_double_quoted(&ca_bundle_s)
    ));
    sh.push_str(&format!(
        "  export DENO_CERT=\"{}\"\n",
        shell_escape_double_quoted(&ca_pem_s)
    ));
    sh.push_str(&format!(
        "  export NODE_EXTRA_CA_CERTS=\"{}\"\n",
        shell_escape_double_quoted(&ca_pem_s)
    ));
    sh.push_str("  export NODE_USE_ENV_PROXY=\"1\"\n");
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
    sh.push_str("            unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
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
    sh.push_str("  unset HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY BASH_ENV _RUSTSUITE_PROXY_MANAGED\n");
    sh.push_str("fi\n");
    sh
}

pub fn render_powershell_proxy_env(
    proxy_url: &str,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let mut ps1 = String::new();
    ps1.push_str("# Managed live by Rust Suite Proxy Bridge\n");
    ps1.push_str(&format!("$env:HTTP_PROXY = \"{}\"\n", proxy_url));
    ps1.push_str(&format!("$env:HTTPS_PROXY = \"{}\"\n", proxy_url));
    let _ = socks5_url;
    ps1.push_str(&format!("$env:NO_PROXY = \"{}\"\n", no_proxy));
    ps1.push_str(&format!("$env:SSL_CERT_FILE = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:REQUESTS_CA_BUNDLE = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:CURL_CA_BUNDLE = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:GIT_SSL_CAINFO = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:AWS_CA_BUNDLE = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:PIP_CERT = \"{}\"\n", ca_bundle_s));
    ps1.push_str(&format!("$env:DENO_CERT = \"{}\"\n", ca_pem_s));
    ps1.push_str(&format!("$env:NODE_EXTRA_CA_CERTS = \"{}\"\n", ca_pem_s));
    ps1.push_str("$env:NODE_USE_ENV_PROXY = \"1\"\n");
    ps1
}

pub fn render_cmd_proxy_env(
    proxy_url: &str,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> String {
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let mut cmd = String::new();
    cmd.push_str("@echo off\r\n");
    cmd.push_str(&format!("set \"HTTP_PROXY={}\"\r\n", proxy_url));
    cmd.push_str(&format!("set \"HTTPS_PROXY={}\"\r\n", proxy_url));
    let _ = socks5_url;
    cmd.push_str(&format!("set \"NO_PROXY={}\"\r\n", no_proxy));
    cmd.push_str(&format!("set \"SSL_CERT_FILE={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"REQUESTS_CA_BUNDLE={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"CURL_CA_BUNDLE={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"GIT_SSL_CAINFO={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"AWS_CA_BUNDLE={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"PIP_CERT={}\"\r\n", ca_bundle_s));
    cmd.push_str(&format!("set \"DENO_CERT={}\"\r\n", ca_pem_s));
    cmd.push_str(&format!("set \"NODE_EXTRA_CA_CERTS={}\"\r\n", ca_pem_s));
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
                let script = format!(
                    "#!/bin/sh\n\
                     # Managed live by Rust Suite TCP Capture\n\
                     if [ \"$#\" -eq 0 ]; then\n\
                       echo \"Usage: rustsuite-tcp <command> [args...]\"\n\
                       echo \"Routes raw TCP tools through Rust Suite SOCKS5 ({})\"\n\
                       exit 1\n\
                     fi\n\
                     export ALL_PROXY=\"{}\"\n\
                     export all_proxy=\"{}\"\n\
                     export NO_PROXY=\"{}\"\n\
                     export no_proxy=\"{}\"\n\
                     export SSL_CERT_FILE=\"{}\"\n\
                     export REQUESTS_CA_BUNDLE=\"{}\"\n\
                     export CURL_CA_BUNDLE=\"{}\"\n\
                     export NODE_EXTRA_CA_CERTS=\"{}\"\n\
                     export NODE_USE_ENV_PROXY=\"1\"\n\
                     if command -v proxychains4 >/dev/null 2>&1; then\n\
                       exec proxychains4 -q -f \"{}\" \"$@\"\n\
                     elif command -v proxychains >/dev/null 2>&1; then\n\
                       exec proxychains -q -f \"{}\" \"$@\"\n\
                     else\n\
                       exec \"$@\"\n\
                     fi\n",
                    s_url,
                    shell_escape_double_quoted(s_url),
                    shell_escape_double_quoted(s_url),
                    shell_escape_double_quoted(no_proxy),
                    shell_escape_double_quoted(no_proxy),
                    shell_escape_double_quoted(&ca_bundle_s),
                    shell_escape_double_quoted(&ca_bundle_s),
                    shell_escape_double_quoted(&ca_bundle_s),
                    shell_escape_double_quoted(&ca_pem_s),
                    shell_escape_double_quoted(&pc_path_s),
                    shell_escape_double_quoted(&pc_path_s),
                );
                if write_file_atomic(&wrapper_path, script.as_bytes(), false).is_ok() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (&ca_pem_path, &ca_bundle_path, &wrapper_path);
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
        let _ = sync_shell_dotfiles_in_home(h, false, None, no_proxy, ca_bundle_path, curl_backend);
    }

    if enabled {
        if let Some(p_url) = proxy_url {
            let sh = render_posix_proxy_env(pid, p_url, socks5_url, no_proxy, ca_pem_path, ca_bundle_path);
            let _ = write_file_atomic(&env_path, sh.as_bytes(), false);

            let ps1 = render_powershell_proxy_env(p_url, socks5_url, no_proxy, ca_pem_path, ca_bundle_path);
            let _ = write_file_atomic(&ps1_path, ps1.as_bytes(), false);

            let cmd = render_cmd_proxy_env(p_url, socks5_url, no_proxy, ca_pem_path, ca_bundle_path);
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
        for p in default_managed_dotfiles(h) {
            let _ = remove_managed_block(&p);
        }
    }
}
