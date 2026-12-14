//! The settings that decide what a project keeps and what the proxy records.
//!
//! They are ordinary Settings keys, so they travel in the project file like
//! every other setting; this class only names them and their defaults in one place.

use crate::core::settings::Settings;

pub struct ProjectOptions;

impl ProjectOptions {
    /// Keep the full response body of every audit request in the project file. Off by default.
    pub const KEEP_AUDIT_BODIES: &'static str = "project.keepAuditBodies";
    /// Largest response body written to the project, in KB. 0 means no cap.
    pub const BODY_CAP_KB: &'static str = "project.bodyCapKb";
    /// How much audit traffic the session keeps in memory, in MB; the oldest is dropped past this.
    pub const AUDIT_MEMORY_MB: &'static str = "project.auditMemoryMb";
    /// How much WebSocket frame payload the session keeps in memory, in MB; the oldest is dropped past this.
    pub const WS_MEMORY_MB: &'static str = "project.wsMemoryMb";
    /// Whether the proxy records traffic that is outside the target scope.
    pub const LOG_OUT_OF_SCOPE: &'static str = "proxy.logOutOfScope";
    /// What to do when an item is added to scope: `ask`, `stop`
    /// (stop recording out-of-scope traffic) or `keep`.
    pub const OUT_OF_SCOPE_CHOICE: &'static str = "proxy.outOfScopeChoice";
    /// Whether the scope tab shows the regex rule editor rather than URL prefixes.
    pub const SCOPE_ADVANCED: &'static str = "scope.advanced";

    pub const DEFAULT_AUDIT_MEMORY_MB: i32 = 100;
    pub const DEFAULT_WS_MEMORY_MB: i32 = 32;

    /// The tool tag the engine gives its audit probes; the one kind of traffic saved headers-only.
    pub const AUDIT_TOOL: &'static str = "audit";

    pub fn keep_audit_bodies(s: &Settings) -> bool {
        s.get_bool(Self::KEEP_AUDIT_BODIES, false)
    }

    /// The body cap in bytes, or 0 for none.
    pub fn body_cap_bytes(s: &Settings) -> i32 {
        let kb = s.get_int(Self::BODY_CAP_KB, 0);
        if kb <= 0 {
            0
        } else {
            kb * 1024
        }
    }

    /// The in-memory audit cap in bytes, or 0 for none.
    pub fn audit_memory_bytes(s: &Settings) -> i64 {
        let mb = s.get_int(Self::AUDIT_MEMORY_MB, Self::DEFAULT_AUDIT_MEMORY_MB);
        if mb <= 0 {
            0
        } else {
            mb as i64 * 1024 * 1024
        }
    }

    /// The in-memory WebSocket cap in bytes, or 0 for none.
    pub fn ws_memory_bytes(s: &Settings) -> i64 {
        let mb = s.get_int(Self::WS_MEMORY_MB, Self::DEFAULT_WS_MEMORY_MB);
        if mb <= 0 {
            0
        } else {
            mb as i64 * 1024 * 1024
        }
    }

    pub fn log_out_of_scope(s: &Settings) -> bool {
        s.get_bool(Self::LOG_OUT_OF_SCOPE, true)
    }

    pub fn out_of_scope_choice(s: &Settings) -> String {
        s.get(Self::OUT_OF_SCOPE_CHOICE, "ask")
    }
}
