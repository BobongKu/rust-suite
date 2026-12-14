//! Launches a Chromium-based browser preconfigured for the proxy.
//!
//! The browser runs in its own isolated profile, routes all traffic through the
//! proxy, and trusts the Open Suite CA through the SPKI-list flag, so there is no
//! certificate to install and no manual proxy setup. Only certificates under the
//! Open Suite CA are trusted, so this is safe.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sysinfo::{Pid, ProcessesToUpdate, Signal, System};

use crate::core::debug;
use crate::core::os;
use crate::proxy::browser_flags::BrowserFlags;
use crate::proxy::new_tab_page::NewTabPage;
use crate::proxy::proxy_server::ProxyServer;

/// Candidate browser binaries, in order of preference (de-googled / Chromium builds first).
const CANDIDATES: [&str; 11] = [
    "/usr/bin/ungoogled-chromium",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/brave-browser",
    "/Applications/Ungoogled Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedBrowser {
    pub kind: String,
    pub label: String,
    pub path: String,
    pub degoogled: bool,
}

// Note: Java's static volatile Process running and Path throwaway become Mutex-guarded
// statics; Arc<Mutex<Child>> lets both shutdown() and the exit-watcher thread inspect the Child.
static RUNNING: Mutex<Option<Arc<Mutex<Child>>>> = Mutex::new(None);
static THROWAWAY: Mutex<Option<PathBuf>> = Mutex::new(None);
static TIDIED: Mutex<bool> = Mutex::new(false);
static SANDBOX_WORKS: Mutex<Option<bool>> = Mutex::new(None);
static LAUNCH_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

// Note: Swing JOptionPane is frozen; default start-failure callback logs via Debug and can
// be replaced by callers or tests.
static ON_START_FAILURE: RwLock<Option<Arc<dyn Fn(&str) + Send + Sync>>> = RwLock::new(None);

/// A browser that ends this soon after starting never came up.
const EARLY_EXIT_MS: i64 = 8000;

// Note: Java's BrowserDesktopEntry.WM_CLASS constant kept directly while AWT icon drawing is frozen.
const WM_CLASS: &str = "opensuite-browser";

pub struct EmbeddedBrowser;

impl EmbeddedBrowser {
    /// Where earlier versions fetched the browser to: a folder in plain sight in the home folder.
    pub const OLD_ROOT: &'static str = "opensuite";

    /// Said by `launch` when there is no browser at all; the caller then offers to fetch one.
    pub const NO_BROWSER: &'static str = "No browser is installed yet.";

    /// Where a Chromium-family browser is installed on this system, most preferred first.
    fn system_browsers() -> Vec<String> {
        if !os::WINDOWS {
            let mut out: Vec<String> = CANDIDATES.iter().map(|s| (*s).to_string()).collect();
            if os::MAC {
                let home = user_home();
                // Insert user-level macOS app installs ahead of stock Google Chrome.
                let user_cands = [
                    home.join("Applications/Ungoogled Chromium.app/Contents/MacOS/Chromium"),
                    home.join("Applications/Chromium.app/Contents/MacOS/Chromium"),
                ];
                let insert_at = out
                    .iter()
                    .position(|p| p.contains("Google Chrome.app"))
                    .unwrap_or(out.len());
                for (idx, p) in user_cands.into_iter().enumerate() {
                    out.insert(insert_at + idx, p.to_string_lossy().to_string());
                }
            }
            return out;
        }
        let mut out = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            let Ok(base) = std::env::var(var) else {
                continue;
            };
            if base.trim().is_empty() {
                continue;
            }
            out.push(format!("{}\\ungoogled-chromium\\chrome.exe", base));
            out.push(format!(
                "{}\\Ungoogled Chromium\\Application\\chrome.exe",
                base
            ));
            out.push(format!("{}\\Chromium\\Application\\chrome.exe", base));
            out.push(format!("{}\\Google\\Chrome\\Application\\chrome.exe", base));
            out.push(format!(
                "{}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                base
            ));
        }
        out
    }

    /// Classifies a Chromium-family binary path into a stable kind, display label, and
    /// whether it is free of Google Account sync integrations by default.
    pub fn classify_browser_path(path: &str) -> (&'static str, &'static str, bool) {
        let lower = path.to_ascii_lowercase();
        if lower.contains("ungoogled") {
            ("ungoogled", "Ungoogled Chromium", true)
        } else if lower.contains("chromium") {
            ("chromium", "Chromium / Ungoogled", true)
        } else if lower.contains("brave") {
            ("brave", "Brave Browser", true)
        } else if lower.contains("google chrome")
            || lower.contains("google-chrome")
            || lower.contains("\\google\\chrome\\")
            || lower.contains("/google/chrome/")
        {
            ("chrome", "Google Chrome", false)
        } else if lower.contains("edge") {
            ("edge", "Microsoft Edge", false)
        } else {
            ("custom", "Custom Chromium Binary", false)
        }
    }

    /// Returns all runnable Chromium-family browsers detected on this system, ordered by preference.
    pub fn detect_installed_browsers() -> Vec<DetectedBrowser> {
        let mut found = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut push_if_new = |path: String| {
            let key = if os::WINDOWS {
                path.to_ascii_lowercase()
            } else {
                path.clone()
            };
            if seen.insert(key) {
                let (kind, label, degoogled) = Self::classify_browser_path(&path);
                found.push(DetectedBrowser {
                    kind: kind.to_string(),
                    label: label.to_string(),
                    path,
                    degoogled,
                });
            }
        };

        if let Some(bundled) = Self::bundled_browser() {
            push_if_new(abs_string(&bundled));
        }
        for c in Self::system_browsers() {
            if Self::runnable(Path::new(&c)) {
                push_if_new(c);
            }
        }
        if !os::WINDOWS {
            for name in [
                "ungoogled-chromium",
                "chromium",
                "chromium-browser",
                "google-chrome",
                "brave-browser",
            ] {
                if let Ok(output) = Command::new("which").arg(name).output() {
                    if output.status.success() {
                        let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        if !out.is_empty() && can_execute(Path::new(&out)) {
                            push_if_new(out);
                        }
                    }
                }
            }
        }
        found
    }

    /// Resolves the browser binary to launch, honoring an explicit custom path when valid.
    pub fn resolve_binary(custom_path: Option<&str>) -> Option<String> {
        if let Some(raw) = custom_path {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && Self::runnable(Path::new(trimmed)) {
                return Some(trimmed.to_string());
            }
        }
        Self::find_binary()
    }

    /// Whether a program file is there to be run. Windows has no execute bit, and
    /// what Java asks instead is refused on some network and shared folders though
    /// the program starts from them, so there the file being present is the test.
    pub fn runnable(f: &Path) -> bool {
        if os::WINDOWS {
            return f.is_file();
        }
        can_execute(f)
    }

    /// The Chromium bundled in the product's browser/ folder, or None.
    fn bundled_browser() -> Option<PathBuf> {
        for root in Self::product_dirs() {
            let cands = [
                root.join("browser/ungoogled-chromium/Chromium.app/Contents/MacOS/Chromium"),
                root.join("browser/ungoogled-chromium/chrome"),
                root.join("browser/ungoogled-chromium/chrome.exe"),
                root.join("browser/chrome-linux/chrome"), // plain Chromium snapshot
                root.join("browser/chrome-linux64/chrome"), // Chrome for Testing layout
                root.join("browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium"), // macOS snapshot
                root.join("browser/chrome-win/chrome.exe"),                           // Windows snapshot
                root.join("browser/chrome"),
            ];
            for f in cands {
                if Self::runnable(&f) {
                    return Some(f);
                }
            }
        }
        None
    }

    /// Likely locations of the product directory (where dist/ and browser/ live).
    fn product_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        // Next to the running binary: <product>/dist/opensuite -> <product>.
        if let Ok(exe) = std::env::current_exe() {
            if exe.is_file() {
                if let Some(d) = exe.parent() {
                    if let Some(parent) = d.parent() {
                        dirs.push(parent.to_path_buf());
                    }
                    dirs.push(d.to_path_buf());
                }
            } else if exe.is_dir() {
                dirs.push(exe.clone());
                if let Some(parent) = exe.parent() {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
        let home = user_home();
        Self::tidy_old_install(&home);
        dirs.push(home.join(".rustsuite").join("bundled"));
        dirs.push(Self::fetched_root(&home));
        dirs.push(home.join(Self::OLD_ROOT)); // a copy fetched by an earlier version that could not be moved
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd);
        }
        dirs
    }

    /// The folder a fetched browser's `browser/` lives in: inside the application's own hidden folder.
    pub fn fetched_root(home: &Path) -> PathBuf {
        home.join(".opensuite").join("bundled")
    }

    /// Earlier versions fetched the browser to `~/opensuite/browser`, a
    /// folder left loose in the home folder. It is moved once into the
    /// application's own folder, and the old folder removed if nothing else is
    /// in it. Anything that cannot be moved is left where it is, and still found.
    pub fn tidy_old_install(home: &Path) {
        let mut tidied = TIDIED.lock().unwrap_or_else(|e| e.into_inner());
        if *tidied && home == user_home().as_path() {
            return;
        }
        *tidied = true;
        let _ = (|| -> std::io::Result<()> {
            let old = home.join(Self::OLD_ROOT);
            let from = old.join("browser");
            let to = Self::fetched_root(home).join("browser");
            if !from.is_dir() || to.exists() {
                return Ok(());
            }
            // Only a folder that is the fetched browser and nothing else: a chrome or a driver in it.
            if !from.join("chromedriver").exists()
                && !from.join("chrome-linux").is_dir()
                && !from.join("chrome-linux64").is_dir()
                && !from.join("chrome-mac").is_dir()
            {
                return Ok(());
            }
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&from, &to)?;
            if let Ok(mut entries) = fs::read_dir(&old) {
                if entries.next().is_none() {
                    let _ = fs::remove_dir(&old);
                }
            }
            Ok(())
        })();
    }

    /// The chromedriver matching the bundled or system Chromium. Prefers the one
    /// shipped in `browser/`, then the system path. Returns None if none is found.
    pub fn find_driver() -> Option<String> {
        for root in Self::product_dirs() {
            let cands = [
                root.join("browser/chromedriver"),
                root.join("browser/chromedriver.exe"),
                root.join("browser/chrome-linux/chromedriver"),
                root.join("browser/chrome-linux64/chromedriver"),
            ];
            for f in cands {
                if Self::runnable(&f) {
                    return Some(abs_string(&f));
                }
            }
        }
        for c in [
            "/usr/bin/chromedriver",
            "/usr/local/bin/chromedriver",
            "/opt/homebrew/bin/chromedriver",
            "/snap/bin/chromium.chromedriver",
        ] {
            if can_execute(Path::new(c)) {
                return Some(c.to_string());
            }
        }
        if let Ok(output) = Command::new("which").arg("chromedriver").output() {
            if output.status.success() {
                let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !out.is_empty() && can_execute(Path::new(&out)) {
                    return Some(out);
                }
            }
        }
        None
    }

    /// Where the browser is fetched to: `browser/` in the product folder
    /// when that can be written, else `~/.opensuite/bundled/browser`.
    pub fn install_dir() -> PathBuf {
        let home = user_home();
        let old = home.join(Self::OLD_ROOT);
        for root in Self::product_dirs() {
            if !root.is_dir() || root == old {
                continue;
            }
            if !root.join("dist").is_dir() && !root.join("browser").is_dir() {
                continue;
            }
            // Never into a macOS app bundle: anything added there breaks its signature.
            if is_writable(&root) && !root.to_string_lossy().contains(".app/") {
                return root.join("browser");
            }
        }
        Self::fetched_root(&home).join("browser")
    }

    /// True if a Chromium-family browser can be found.
    pub fn available() -> bool {
        Self::find_binary().is_some()
    }

    /// A scan's browser crawl needs both the browser and the driver that steers it.
    pub fn ready_for_scans() -> bool {
        Self::find_binary().is_some() && Self::find_driver().is_some()
    }

    /// Whether the browser can start with its sandbox on this system, found by
    /// starting it once without a window.
    pub fn sandbox_works() -> bool {
        if let Some(known) = *SANDBOX_WORKS.lock().unwrap_or_else(|e| e.into_inner()) {
            return known;
        }
        if os::WINDOWS || os::MAC {
            *SANDBOX_WORKS.lock().unwrap_or_else(|e| e.into_inner()) = Some(true);
            return true;
        }
        let mut works = true;
        if let Some(binary) = Self::find_binary() {
            if let Ok(mut pr) = Command::new(&binary)
                .args(["--headless=new", "--disable-gpu", "--dump-dom", "about:blank"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                let said = Arc::new(Mutex::new(String::new()));
                let reader_out = pr.stdout.take().map(|mut s| {
                    let said = Arc::clone(&said);
                    thread::Builder::new()
                        .name("browser-sandbox-probe-out".to_string())
                        .spawn(move || read_capped(&mut s, &said, 20000))
                        .ok()
                });
                let reader_err = pr.stderr.take().map(|mut s| {
                    let said = Arc::clone(&said);
                    thread::Builder::new()
                        .name("browser-sandbox-probe-err".to_string())
                        .spawn(move || read_capped(&mut s, &said, 20000))
                        .ok()
                });
                let deadline = Instant::now() + Duration::from_secs(15);
                loop {
                    match pr.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = pr.kill();
                            let _ = pr.wait();
                            break;
                        }
                        Ok(None) => thread::sleep(Duration::from_millis(25)),
                    }
                }
                let join_deadline = Instant::now() + Duration::from_millis(2000);
                for h in [reader_out.flatten(), reader_err.flatten()]
                    .into_iter()
                    .flatten()
                {
                    while !h.is_finished() && Instant::now() < join_deadline {
                        thread::sleep(Duration::from_millis(20));
                    }
                    if h.is_finished() {
                        let _ = h.join();
                    }
                }
                let text = said.lock().unwrap_or_else(|e| e.into_inner()).clone();
                works = !Self::refuses_sandbox(Some(&text));
            }
        }
        *SANDBOX_WORKS.lock().unwrap_or_else(|e| e.into_inner()) = Some(works);
        works
    }

    /// Whether what a browser wrote as it ended says its sandbox was refused.
    pub fn refuses_sandbox(said: Option<&str>) -> bool {
        let Some(said) = said else {
            return false;
        };
        said.contains("No usable sandbox")
            || said.contains("setuid sandbox")
            || said.contains("namespace sandbox")
    }

    pub fn find_binary() -> Option<String> {
        // Prefer the Chromium bundled with the product, so it works even when the
        // machine has no browser installed.
        if let Some(bundled) = Self::bundled_browser() {
            return Some(abs_string(&bundled));
        }
        for c in Self::system_browsers() {
            if Self::runnable(Path::new(&c)) {
                return Some(c);
            }
        }
        if os::WINDOWS {
            return None; // no "which" there, and the places above are where it would be
        }
        // Last resort: rely on PATH.
        for name in [
            "ungoogled-chromium",
            "chromium",
            "chromium-browser",
            "google-chrome",
            "brave-browser",
        ] {
            if let Ok(output) = Command::new("which").arg(name).output() {
                if output.status.success() {
                    let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if !out.is_empty() && can_execute(Path::new(&out)) {
                        return Some(out);
                    }
                }
            }
        }
        None
    }

    /// Launch (or focus) the browser pointed at the proxy.
    ///
    /// Returns None on success, or a human-readable error.
    pub fn launch(server: &ProxyServer, start_url: Option<&str>) -> Option<String> {
        Self::launch_with_security(server, start_url, true)
    }

    /// Launch the browser, optionally with its own security enforcement relaxed
    /// so that requests it would otherwise refuse to send still reach the proxy.
    pub fn launch_with_security(
        server: &ProxyServer,
        start_url: Option<&str>,
        relax_security: bool,
    ) -> Option<String> {
        let _guard = LAUNCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(binary) = Self::find_binary() else {
            return Some(Self::NO_BROWSER.to_string());
        };

        let port = Self::running_port(server);
        if port < 0 {
            return Some(
                "No proxy listener is running. Enable one on the proxy options tab first."
                    .to_string(),
            );
        }

        let spki = match server.ca().spki_fingerprint() {
            Ok(s) => s,
            Err(e) => return Some(format!("Could not read the CA fingerprint: {}", e)),
        };

        // Settings > Tools > Browser: where the profile lives, or a throwaway one when data is not stored.
        let settings = server.settings();
        let keep = BrowserFlags::stores_data(Some(&settings));
        let profile = if keep {
            BrowserFlags::data_folder(Some(&settings))
        } else {
            match create_temp_dir("opensuite-browser") {
                Ok(p) => p,
                Err(e) => {
                    return Some(format!(
                        "Could not create a temporary browser profile: {}",
                        e
                    ))
                }
            }
        };
        let _ = fs::create_dir_all(&profile);
        Self::clear_cache(&profile);
        let used = profile.clone();

        let mut cmd = Vec::new();
        cmd.push(binary);
        cmd.push(format!("--user-data-dir={}", profile.display()));
        cmd.push(format!("--proxy-server=http://127.0.0.1:{}", port));
        // Do not send local addresses direct; everything goes through the proxy
        // except the loopback literal the browser needs for internal pages.
        cmd.push("--proxy-bypass-list=<-loopback>".to_string());
        cmd.push(format!("--ignore-certificate-errors-spki-list={}", spki));
        // Suppresses Chromium's yellow "unsupported command-line flag" banner
        // that the SPKI flag otherwise triggers.
        cmd.push("--test-type".to_string());
        cmd.push("--no-first-run".to_string());
        cmd.push("--no-default-browser-check".to_string());
        cmd.push("--disable-background-networking".to_string());
        cmd.push("--disable-sync".to_string());
        cmd.push("--disable-component-update".to_string());
        // Force all traffic over TCP through the proxy. Without this, Chromium
        // switches to QUIC/HTTP3 (UDP) for sites advertising Alt-Svc h3.
        cmd.push("--disable-quic".to_string());
        // A pentest browser should show all traffic, so don't let the cache hide requests.
        cmd.push("--disk-cache-size=1".to_string());
        cmd.extend(BrowserFlags::for_testing(relax_security));
        cmd.extend(BrowserFlags::from_settings(Some(&settings)));
        if os::MAC {
            // Its own profile asks for no Keychain access, so no password prompt appears on first start.
            cmd.push("--use-mock-keychain".to_string());
        } else if !os::WINDOWS {
            cmd.push(format!("--class={}", WM_CLASS));
            cmd.push("--ozone-platform=x11".to_string());
            // Note: BrowserDesktopEntry.install() uses AWT Graphics2D/ImageIO (frozen UI).
        }
        cmd.push("--new-window".to_string());
        let target_url = match start_url {
            Some(u) if !u.trim().is_empty() => u,
            _ => "http://opensuite/",
        };
        cmd.push(target_url.to_string());

        let said = std::env::temp_dir().join(format!(
            "opensuite-browser-{}-{}.log",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let began = now_millis();

        let via_channel = NewTabPage::start(&cmd, &said, "http://opensuite/");
        let started = match via_channel {
            Some(child) => child,
            None => {
                let err_file = match File::create(&said) {
                    Ok(f) => f,
                    Err(e) => return Some(format!("Failed to launch the browser: {}", e)),
                };
                match Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .stdout(Stdio::null())
                    .stderr(Stdio::from(err_file))
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => return Some(format!("Failed to launch the browser: {}", e)),
                }
            }
        };

        let child = Arc::new(Mutex::new(started));
        Self::track(Some(Arc::clone(&child)), if keep { None } else { Some(used.clone()) });
        // Note: BrowserWindowIcon.watch(running) uses AWT BufferedImage (frozen UI).

        // Note: Java's Process.onExit().thenRun(...) maps to a detached waiter thread that
        // polls try_wait so shutdown() can still lock and terminate the process without deadlock.
        let _ = thread::Builder::new()
            .name("opensuite-browser-exit".to_string())
            .spawn(move || {
                let exit_code = loop {
                    let status = child
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .try_wait();
                    match status {
                        Ok(Some(s)) => break exit_status_code(s),
                        Ok(None) => thread::sleep(Duration::from_millis(100)),
                        Err(_) => break 1,
                    }
                };
                let mut why = None;
                if now_millis() - began < EARLY_EXIT_MS {
                    let text = fs::read(&said)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    why = Self::start_failure(exit_code, Some(&text));
                }
                let _ = fs::remove_file(&said);
                if !keep {
                    Self::delete_tree(&used);
                }
                if let Some(why) = why {
                    Self::notify_start_failure(&why);
                }
            });
        None
    }

    /// Replace the callback told why a browser gave up as it started.
    pub fn set_on_start_failure(cb: Option<Arc<dyn Fn(&str) + Send + Sync>>) {
        *ON_START_FAILURE.write().unwrap_or_else(|e| e.into_inner()) = cb;
    }

    fn notify_start_failure(why: &str) {
        let cb = ON_START_FAILURE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb(why);
        } else {
            debug::log(&format!("Open browser: {}", why));
        }
    }

    /// Why a browser that ended straight after starting did so, from its exit
    /// code and what it wrote; None when it ended without complaint.
    pub fn start_failure(exit_code: i32, said: Option<&str>) -> Option<String> {
        if exit_code == 0 {
            return None;
        }
        let text = said.unwrap_or("");
        if Self::refuses_sandbox(Some(text)) {
            return Some(
                "Open Suite's browser could not start because the system does not permit its sandbox.\n\
                 Some Linux systems restrict the feature that the sandbox requires.\n\n\
                 To run the browser, enable \"Allow Open Suite's browser to run without a sandbox\"\n\
                 under Settings > Tools > Browser, or allow unprivileged user namespaces for it on this system.\n\n\
                 Without the sandbox, browsing hostile websites exposes the local host to greater risk."
                    .to_string(),
            );
        }
        let mut first = String::new();
        for line in text.split('\n') {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                first = t.chars().take(300).collect();
                break;
            }
        }
        Some(format!(
            "Open Suite's browser exited during startup (exit code {}).{}",
            exit_code,
            if first.is_empty() {
                String::new()
            } else {
                format!("\n\n{}", first)
            }
        ))
    }

    /// Remove cached responses so every navigation reaches the proxy.
    fn clear_cache(profile: &Path) {
        let dirs = [
            "Default/Cache",
            "Default/Code Cache",
            "Default/GPUCache",
            "Default/Service Worker/CacheStorage",
            "Cache",
            "GPUCache",
        ];
        for d in dirs {
            Self::delete_tree(&profile.join(d));
        }
    }

    fn delete_tree(f: &Path) {
        if !f.exists() && fs::symlink_metadata(f).is_err() {
            return;
        }
        let _ = if f.is_dir() && !f.is_symlink() {
            fs::remove_dir_all(f)
        } else {
            fs::remove_file(f)
        };
    }

    /// The port of the first running listener, or -1.
    fn running_port(server: &ProxyServer) -> i32 {
        let listeners = server.listeners().lock().unwrap().clone();
        for l in listeners {
            let g = l.lock().unwrap();
            if g.running {
                return g.port;
            }
        }
        -1
    }

    pub fn is_running() -> bool {
        let p = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(p) = p else {
            return false;
        };
        let mut child = p.lock().unwrap_or_else(|e| e.into_inner());
        matches!(child.try_wait(), Ok(None))
    }

    /// Note the browser now running, and the throwaway profile to remove when it is closed (None when kept).
    pub fn track(browser: Option<Arc<Mutex<Child>>>, profile: Option<PathBuf>) {
        *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = browser;
        *THROWAWAY.lock().unwrap_or_else(|e| e.into_inner()) = profile;
    }

    /// Close the testing browser as the suite exits. Left running it would point
    /// at a proxy that is gone, and a throwaway profile would be left on disk.
    pub fn shutdown() {
        let p = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(p) = p {
            let mut child = p.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(child.try_wait(), Ok(None)) {
                let root_pid = child.id();
                terminate_tree(root_pid);
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        Ok(None) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            }
        }
        let t = THROWAWAY.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = t {
            Self::delete_tree(&t);
        }
    }
}

fn user_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn abs_string(p: &Path) -> String {
    if p.is_absolute() {
        p.to_string_lossy().into_owned()
    } else {
        std::env::current_dir()
            .map(|c| c.join(p).to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string_lossy().into_owned())
    }
}

fn can_execute(p: &Path) -> bool {
    let Ok(md) = fs::metadata(p) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_writable(p: &Path) -> bool {
    let Ok(md) = fs::metadata(p) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o222 != 0
    }
    #[cfg(not(unix))]
    {
        !md.permissions().readonly()
    }
}

fn create_temp_dir(prefix: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        prefix,
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn read_capped(input: &mut dyn Read, into: &Mutex<String>, max: usize) {
    let mut buf = [0u8; 4096];
    loop {
        match input.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut guard = into.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= max {
                    break;
                }
                for &b in &buf[..n] {
                    guard.push(b as char);
                    if guard.len() >= max {
                        break;
                    }
                }
            }
        }
    }
}

// Note: ProcessHandle.descendants().forEach(ProcessHandle::destroy) + p.destroy() via sysinfo.
fn terminate_tree(root_pid: u32) {
    let Ok(mut sys) = System::new_all() else {
        return;
    };
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let root = Pid::from_u32(root_pid);
    let mut frontier = vec![root];
    let mut descendants = Vec::new();
    while let Some(parent) = frontier.pop() {
        for (pid, proc_) in sys.processes() {
            if proc_.parent() == Some(parent) && !descendants.contains(pid) {
                descendants.push(*pid);
                frontier.push(*pid);
            }
        }
    }
    for pid in descendants {
        if let Some(proc_) = sys.process(pid) {
            if !proc_.kill_with(Signal::Term).unwrap_or(false) {
                let _ = proc_.kill();
            }
        }
    }
    if let Some(proc_) = sys.process(root) {
        if !proc_.kill_with(Signal::Term).unwrap_or(false) {
            let _ = proc_.kill();
        }
    }
}

fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
