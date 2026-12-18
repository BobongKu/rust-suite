//! Desktop settings commands. A preference write and its compatibility keys share one commit.

use crate::AppState;
use rustsuite_core::proxy::browser_flags::BrowserFlags;
use std::collections::HashMap;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub(crate) fn settings_get_all(state: State<'_, Arc<AppState>>) -> HashMap<String, String> {
    let s = state.ctx.settings();
    let mut out = HashMap::new();
    out.insert(
        BrowserFlags::STORE_DATA.to_string(),
        s.get(BrowserFlags::STORE_DATA, "false"),
    );
    out.insert(
        BrowserFlags::NO_SANDBOX.to_string(),
        s.get(BrowserFlags::NO_SANDBOX, "false"),
    );
    out.insert(
        BrowserFlags::RELAX_KEY.to_string(),
        s.get(BrowserFlags::RELAX_KEY, "false"),
    );
    out.insert(
        BrowserFlags::STEALTH_MODE.to_string(),
        s.get(BrowserFlags::STEALTH_MODE, "true"),
    );
    out.insert(
        BrowserFlags::GUEST_MODE.to_string(),
        s.get(BrowserFlags::GUEST_MODE, "false"),
    );
    out.insert(
        BrowserFlags::CDP_ENABLED.to_string(),
        s.get(BrowserFlags::CDP_ENABLED, "true"),
    );
    out.insert(
        BrowserFlags::BINARY_PATH.to_string(),
        s.get(BrowserFlags::BINARY_PATH, ""),
    );
    out.insert(
        "oast.server".to_string(),
        s.get("oast.server", "https://oast.pro"),
    );
    out.insert("oast.token".to_string(), s.get("oast.token", ""));
    out.insert(
        "ui.charset.mode".to_string(),
        s.get("ui.charset.mode", "auto"),
    );
    out.insert(
        "ui.charset.specific".to_string(),
        s.get("ui.charset.specific", "UTF-8"),
    );
    for k in s.keys() {
        out.insert(k.clone(), s.get(&k, ""));
    }
    out
}

#[tauri::command]
pub(crate) fn settings_set(
    state: State<'_, Arc<AppState>>,
    key: String,
    value: String,
) -> Result<(), String> {
    let mut changes = vec![(key.as_str(), value.as_str())];
    let prefs: serde_json::Value;
    if key == "ui.prefs.json" {
        prefs = serde_json::from_str(&value).map_err(|err| err.to_string())?;
        for (field, setting) in [
            ("language", "ui.language"),
            ("colorTheme", "ui.colorTheme"),
            ("charsetMode", "ui.charset.mode"),
            ("charsetSpecific", "ui.charset.specific"),
        ] {
            if let Some(value) = prefs[field].as_str() {
                changes.push((setting, value));
            }
        }
    }
    state
        .ctx
        .settings()
        .try_set_many(&changes)
        .map_err(|err| err.to_string())
}
