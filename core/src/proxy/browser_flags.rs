//! Command-line flags for the testing browser.
//!
//! Shared by the browser the tester drives by hand and the headless browser
//! the crawler drives, so the two always see the application the same way.

use std::path::PathBuf;

use chrono::Local;

use crate::core::settings::Settings;

pub struct BrowserFlags;

impl BrowserFlags {
    /// Settings key for the relaxed-security toggle.
    pub const RELAX_KEY: &'static str = "browser.relaxSecurity";

    const NAVIGATION_FEATURES: [&'static str; 5] = [
        "HttpsUpgrades",
        "HttpsFirstModeV2",
        "HttpsFirstBalancedMode",
        "HttpsFirstBalancedModeAutoEnable",
        // Just noise in a testing browser.
        "Translate",
    ];

    const BLOCKING_FEATURES: [&'static str; 6] = [
        // Blocks a public page from reaching a private or loopback address.
        "BlockInsecurePrivateNetworkRequests",
        "PrivateNetworkAccessSendPreflights",
        "PrivateNetworkAccessRespectPreflightResults",
        // Silently rewrites http sub-resources on an https page to https, which
        // hides the mixed content rather than letting it be observed.
        "AutoupgradeMixedContent",
        // Opaque responses never reach script, so cross-origin reads look empty.
        "CrossOriginOpenerPolicy",
        "CrossOriginEmbedderPolicy",
    ];

    /// The flags to add for a testing browser.
    pub fn for_testing(relax_security: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut disable_features: Vec<String> = Self::NAVIGATION_FEATURES
            .iter()
            .map(|s| s.to_string())
            .collect();
        if relax_security {
            out.push("--disable-web-security".to_string());
            out.push("--allow-running-insecure-content".to_string());
            out.push("--allow-insecure-localhost".to_string());
            out.push("--disable-popup-blocking".to_string());
            out.push("--disable-site-isolation-trials".to_string());
            disable_features.extend(Self::BLOCKING_FEATURES.iter().map(|s| s.to_string()));
        }
        out.push(format!("--disable-features={}", disable_features.join(",")));
        out
    }

    // ---- Settings > Tools > Browser ----

    pub const STORE_DATA: &'static str = "browser.storeData";
    pub const DATA_FOLDER: &'static str = "browser.dataFolder";
    pub const NO_SANDBOX: &'static str = "browser.noSandbox";
    pub const GPU: &'static str = "browser.gpu";
    pub const LOG: &'static str = "browser.log";
    pub const LOG_FOLDER: &'static str = "browser.logFolder";
    /// Minimal-flag stealth launch hygiene inspired by nodriver/zendriver.
    pub const STEALTH_MODE: &'static str = "browser.stealthMode";
    /// Launch Chromium in official Guest Mode (`--guest`, no Google sign-in, ephemeral storage).
    pub const GUEST_MODE: &'static str = "browser.guestMode";
    /// Expose loopback-only Chrome DevTools Protocol (`127.0.0.1` random port) for Rust Suite MCP browser control.
    pub const CDP_ENABLED: &'static str = "browser.cdpEnabled";
    /// Optional explicit browser executable path override (e.g. ungoogled-chromium).
    pub const BINARY_PATH: &'static str = "browser.binaryPath";

    pub fn stealth_mode(s: Option<&Settings>) -> bool {
        match s {
            None => true,
            Some(s) => s.get_bool(Self::STEALTH_MODE, true),
        }
    }

    pub fn guest_mode(s: Option<&Settings>) -> bool {
        match s {
            None => false,
            Some(s) => s.get_bool(Self::GUEST_MODE, false),
        }
    }

    pub fn cdp_enabled(s: Option<&Settings>) -> bool {
        match s {
            None => true,
            Some(s) => s.get_bool(Self::CDP_ENABLED, true),
        }
    }

    pub fn binary_path(s: Option<&Settings>) -> String {
        s.map(|s| s.get(Self::BINARY_PATH, "").trim().to_string())
            .unwrap_or_default()
    }

    pub fn default_data_folder() -> String {
        format!("{}/.opensuite/browser", home())
    }

    pub fn default_log_folder() -> String {
        format!("{}/.opensuite/logs/browser", home())
    }

    /// Whether the browser's profile is kept from one launch to the next.
    pub fn stores_data(s: Option<&Settings>) -> bool {
        match s {
            None => true,
            Some(s) => s.get_bool(Self::STORE_DATA, true),
        }
    }

    /// The folder the browser keeps its profile in.
    // Note: Java dataFolder(Settings); the Option keeps the null case.
    pub fn data_folder(s: Option<&Settings>) -> PathBuf {
        let dir = s
            .map(|s| s.get(Self::DATA_FOLDER, "").trim().to_string())
            .unwrap_or_default();
        PathBuf::from(if dir.is_empty() {
            Self::default_data_folder()
        } else {
            dir
        })
    }

    /// The flags the Browser running and Browser logging settings ask for.
    pub fn from_settings(s: Option<&Settings>) -> Vec<String> {
        let mut out = Vec::new();
        let Some(s) = s else {
            return out;
        };
        if s.get_bool(Self::NO_SANDBOX, false) {
            out.push("--no-sandbox".to_string());
        }
        if !s.get_bool(Self::GPU, true) {
            out.push("--disable-gpu".to_string());
        }
        if s.get_bool(Self::LOG, false) {
            let dir = s.get(Self::LOG_FOLDER, "").trim().to_string();
            let folder = PathBuf::from(if dir.is_empty() {
                Self::default_log_folder()
            } else {
                dir
            });
            if folder.is_dir() || std::fs::create_dir_all(&folder).is_ok() {
                let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
                out.push("--enable-logging".to_string());
                out.push(format!(
                    "--log-file={}",
                    folder.join(format!("browser-{}.log", stamp)).display()
                ));
                out.push(format!(
                    "--log-net-log={}",
                    folder
                        .join(format!("browser-{}-network.json", stamp))
                        .display()
                ));
            }
        }
        out
    }

    /// A short description of the state, for the status line and the alert log.
    pub fn describe(relax_security: bool) -> String {
        if relax_security {
            "browser security relaxed: cross-origin reads, mixed content and private network requests are allowed so the proxy can observe them".to_string()
        } else {
            "browser security at default settings".to_string()
        }
    }
}

// Note: JDK System.getProperty("user.home") has no std equivalent.
fn home() -> String {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default()
}
