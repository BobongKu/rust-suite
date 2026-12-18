//! Shared on-disk contracts. Changes to field names, defaults or versions need a compatibility test.
//! Keep file I/O, session management and command handlers out of this module.

use crate::{
    LoggerConfigDto, MatchReplaceRuleDto, ProxyOptionsDto, ScopeRuleDto, TlsPassthroughConfigDto,
};
use serde::{Deserialize, Serialize};

pub(crate) const PROJECT_DB_FORMAT_VERSION: u32 = 2;
pub(crate) const PROJECT_FORMAT_ID: &str = "rust-suite-project";
#[cfg(test)]
pub(crate) const LEGACY_FORMAT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedHttpEntryRecord {
    pub(crate) id: u64,
    pub(crate) highlight: Option<String>,
    pub(crate) index_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedWsFrameRecord {
    pub(crate) id: u64,
    pub(crate) index_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedOrganizerRecord {
    pub(crate) id: u64,
    pub(crate) collection: String,
    pub(crate) tool: String,
    pub(crate) host: String,
    pub(crate) status: String,
    pub(crate) notes: String,
    pub(crate) time: i64,
    pub(crate) request_raw_b64: String,
    pub(crate) response_raw_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedAdvancedScopeRuleRecord {
    pub(crate) enabled: bool,
    pub(crate) kind: String, // "include" | "exclude"
    pub(crate) protocol: String,
    pub(crate) host: String,
    pub(crate) port: String,
    pub(crate) file: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LegacyProjectFile {
    pub(crate) format: String,
    pub(crate) version: u32,
    pub(crate) name: String,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    pub(crate) entries: Vec<SavedHttpEntryRecord>,
    pub(crate) ws_frames: Vec<SavedWsFrameRecord>,
    pub(crate) scope_rules: Vec<ScopeRuleDto>,
    #[serde(default)]
    pub(crate) advanced_scope_rules: Vec<SavedAdvancedScopeRuleRecord>,
    pub(crate) match_replace_rules: Vec<MatchReplaceRuleDto>,
    pub(crate) proxy_options: ProxyOptionsDto,
    pub(crate) tls_passthrough: TlsPassthroughConfigDto,
    pub(crate) logger_config: LoggerConfigDto,
    pub(crate) organizer_collections: Vec<String>,
    pub(crate) organizer_items: Vec<SavedOrganizerRecord>,
    pub(crate) browser_noise_enabled: bool,
    pub(crate) browser_noise_hosts: Vec<String>,
    pub(crate) browser_start_url: String,
    pub(crate) workspace_state: serde_json::Value,
    #[serde(default)]
    pub(crate) tcp_session: Option<crate::tcp_proxy::SavedTcpSessionDto>,
    #[serde(default)]
    pub(crate) attack_surface: Option<crate::attack_surface::SavedAttackSurfaceStateDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDbHeader {
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDbStateSnapshot {
    pub scope_rules: Vec<ScopeRuleDto>,
    #[serde(default)]
    pub advanced_scope_rules: Vec<SavedAdvancedScopeRuleRecord>,
    pub match_replace_rules: Vec<MatchReplaceRuleDto>,
    pub proxy_options: ProxyOptionsDto,
    pub tls_passthrough: TlsPassthroughConfigDto,
    pub logger_config: LoggerConfigDto,
    pub organizer_collections: Vec<String>,
    pub browser_noise_enabled: bool,
    pub browser_noise_hosts: Vec<String>,
    pub browser_start_url: String,
    pub workspace_state: serde_json::Value,
    #[serde(default)]
    pub tcp_session_meta: Option<crate::tcp_proxy::SavedTcpSessionDto>,
    #[serde(default)]
    pub attack_surface: Option<crate::attack_surface::SavedAttackSurfaceStateDto>,
}
