//! Translate between the running application and persisted project records.

use crate::project_format::{SavedAdvancedScopeRuleRecord, SavedOrganizerRecord};
use crate::{
    AppState, MatchReplaceRuleDto, ProxyOptionsDto, ScopeRuleDto, TlsPassthroughConfigDto,
};
use base64::Engine as _;
use rustsuite_core::core::log_entry::LogEntry;
use rustsuite_core::core::scope::Rule as ScopeRule;
use rustsuite_core::core::web_socket_message::WebSocketMessage;
use rustsuite_core::organizer::organizer_item::OrganizerItem;
use rustsuite_core::proxy::match_replace_rule::MatchReplaceRule;
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) fn snapshot_proxy_options(state: &AppState) -> ProxyOptionsDto {
    let p = &state.proxy;
    ProxyOptionsDto {
        intercept_requests: p.intercept_requests.load(Ordering::SeqCst),
        intercept_responses: p.intercept_responses.load(Ordering::SeqCst),
        fix_request_newlines: p.fix_request_newlines.load(Ordering::SeqCst),
        update_content_length_requests: p.update_content_length_requests.load(Ordering::SeqCst),
        update_content_length_responses: p.update_content_length_responses.load(Ordering::SeqCst),
        unpack_gzip: p.unpack_gzip.load(Ordering::SeqCst),
        unpack_requests: p.unpack_requests.load(Ordering::SeqCst),
        unhide_hidden_fields: p.unhide_hidden_fields.load(Ordering::SeqCst),
        highlight_unhidden: p.highlight_unhidden.load(Ordering::SeqCst),
        enable_disabled_fields: p.enable_disabled_fields.load(Ordering::SeqCst),
        remove_length_limits: p.remove_length_limits.load(Ordering::SeqCst),
        remove_js_validation: p.remove_js_validation.load(Ordering::SeqCst),
        remove_all_java_script: p.remove_all_java_script.load(Ordering::SeqCst),
        remove_object_tags: p.remove_object_tags.load(Ordering::SeqCst),
        https_links_to_http: p.https_links_to_http.load(Ordering::SeqCst),
        remove_secure_flag: p.remove_secure_flag.load(Ordering::SeqCst),
        strip_security_headers: p.strip_security_headers.load(Ordering::SeqCst),
        http10: p.http10.load(Ordering::SeqCst),
        http10_responses: p.http10_responses.load(Ordering::SeqCst),
        close_requests: p.close_requests.load(Ordering::SeqCst),
        close_responses: p.close_responses.load(Ordering::SeqCst),
        strip_proxy_headers: p.strip_proxy_headers.load(Ordering::SeqCst),
        remove_unsupported_encodings: p.remove_unsupported_encodings.load(Ordering::SeqCst),
        strip_ws_extensions: p.strip_ws_extensions.load(Ordering::SeqCst),
        disable_web_interface: p.disable_web_interface.load(Ordering::SeqCst),
        suppress_errors: p.suppress_errors.load(Ordering::SeqCst),
        dont_log: p.dont_log.load(Ordering::SeqCst),
        log_out_of_scope: p.log_out_of_scope.load(Ordering::SeqCst),
        match_replace_in_scope_only: p.match_replace_in_scope_only.load(Ordering::SeqCst),
        ws_match_replace_in_scope_only: p.ws_match_replace_in_scope_only.load(Ordering::SeqCst),
    }
}

pub(super) fn apply_proxy_options(state: &AppState, opts: &ProxyOptionsDto) {
    let p = &state.proxy;
    p.intercept_requests
        .store(opts.intercept_requests, Ordering::SeqCst);
    p.intercept_responses
        .store(opts.intercept_responses, Ordering::SeqCst);
    p.fix_request_newlines
        .store(opts.fix_request_newlines, Ordering::SeqCst);
    p.update_content_length_requests
        .store(opts.update_content_length_requests, Ordering::SeqCst);
    p.update_content_length_responses
        .store(opts.update_content_length_responses, Ordering::SeqCst);
    p.unpack_gzip.store(opts.unpack_gzip, Ordering::SeqCst);
    p.unpack_requests
        .store(opts.unpack_requests, Ordering::SeqCst);
    p.unhide_hidden_fields
        .store(opts.unhide_hidden_fields, Ordering::SeqCst);
    p.highlight_unhidden
        .store(opts.highlight_unhidden, Ordering::SeqCst);
    p.enable_disabled_fields
        .store(opts.enable_disabled_fields, Ordering::SeqCst);
    p.remove_length_limits
        .store(opts.remove_length_limits, Ordering::SeqCst);
    p.remove_js_validation
        .store(opts.remove_js_validation, Ordering::SeqCst);
    p.remove_all_java_script
        .store(opts.remove_all_java_script, Ordering::SeqCst);
    p.remove_object_tags
        .store(opts.remove_object_tags, Ordering::SeqCst);
    p.https_links_to_http
        .store(opts.https_links_to_http, Ordering::SeqCst);
    p.remove_secure_flag
        .store(opts.remove_secure_flag, Ordering::SeqCst);
    p.strip_security_headers
        .store(opts.strip_security_headers, Ordering::SeqCst);
    p.http10.store(opts.http10, Ordering::SeqCst);
    p.http10_responses
        .store(opts.http10_responses, Ordering::SeqCst);
    p.close_requests
        .store(opts.close_requests, Ordering::SeqCst);
    p.close_responses
        .store(opts.close_responses, Ordering::SeqCst);
    p.strip_proxy_headers
        .store(opts.strip_proxy_headers, Ordering::SeqCst);
    p.remove_unsupported_encodings
        .store(opts.remove_unsupported_encodings, Ordering::SeqCst);
    p.strip_ws_extensions
        .store(opts.strip_ws_extensions, Ordering::SeqCst);
    p.disable_web_interface
        .store(opts.disable_web_interface, Ordering::SeqCst);
    p.suppress_errors
        .store(opts.suppress_errors, Ordering::SeqCst);
    p.dont_log.store(opts.dont_log, Ordering::SeqCst);
    p.log_out_of_scope
        .store(opts.log_out_of_scope, Ordering::SeqCst);
    p.match_replace_in_scope_only
        .store(opts.match_replace_in_scope_only, Ordering::SeqCst);
    p.ws_match_replace_in_scope_only
        .store(opts.ws_match_replace_in_scope_only, Ordering::SeqCst);
}

pub fn snapshot_scope_rules(state: &AppState) -> Vec<ScopeRuleDto> {
    let scope = state.ctx.scope();
    let mut out = Vec::new();
    for (i, r) in scope.include().read().unwrap().iter().enumerate() {
        out.push(ScopeRuleDto {
            id: format!("inc-{}", i),
            enabled: r.enabled,
            kind: "include".to_string(),
            prefix: r.describe(),
            include_subdomains: r.subdomains,
        });
    }
    for (i, r) in scope.exclude().read().unwrap().iter().enumerate() {
        out.push(ScopeRuleDto {
            id: format!("exc-{}", i),
            enabled: r.enabled,
            kind: "exclude".to_string(),
            prefix: r.describe(),
            include_subdomains: r.subdomains,
        });
    }
    out
}

pub(super) fn snapshot_scope_rules_split(
    state: &AppState,
) -> (Vec<ScopeRuleDto>, Vec<SavedAdvancedScopeRuleRecord>) {
    let scope = state.ctx.scope();
    let mut prefix_rules = Vec::new();
    let mut advanced_rules = Vec::new();
    for (i, r) in scope.include().read().unwrap().iter().enumerate() {
        if r.is_prefix() {
            prefix_rules.push(ScopeRuleDto {
                id: format!("inc-{}", i),
                enabled: r.enabled,
                kind: "include".to_string(),
                prefix: r.describe(),
                include_subdomains: r.subdomains,
            });
        } else {
            advanced_rules.push(SavedAdvancedScopeRuleRecord {
                enabled: r.enabled,
                kind: "include".to_string(),
                protocol: r.protocol.clone(),
                host: r.host.clone(),
                port: r.port.clone(),
                file: r.file.clone(),
            });
        }
    }
    for (i, r) in scope.exclude().read().unwrap().iter().enumerate() {
        if r.is_prefix() {
            prefix_rules.push(ScopeRuleDto {
                id: format!("exc-{}", i),
                enabled: r.enabled,
                kind: "exclude".to_string(),
                prefix: r.describe(),
                include_subdomains: r.subdomains,
            });
        } else {
            advanced_rules.push(SavedAdvancedScopeRuleRecord {
                enabled: r.enabled,
                kind: "exclude".to_string(),
                protocol: r.protocol.clone(),
                host: r.host.clone(),
                port: r.port.clone(),
                file: r.file.clone(),
            });
        }
    }
    (prefix_rules, advanced_rules)
}

pub(super) fn apply_scope_rules_full(
    state: &AppState,
    prefix_rules: &[ScopeRuleDto],
    advanced_rules: &[SavedAdvancedScopeRuleRecord],
) {
    let scope = state.ctx.scope();
    let mut inc = Vec::new();
    let mut exc = Vec::new();
    for r in prefix_rules {
        if let Some(mut rule) = ScopeRule::prefix(&r.prefix, r.include_subdomains) {
            rule.enabled = r.enabled;
            if r.kind == "exclude" {
                exc.push(rule);
            } else {
                inc.push(rule);
            }
        }
    }
    for a in advanced_rules {
        let mut rule = ScopeRule::of(&a.protocol, &a.host, &a.port, &a.file);
        rule.enabled = a.enabled;
        if a.kind == "exclude" {
            exc.push(rule);
        } else {
            inc.push(rule);
        }
    }
    *scope.include().write().unwrap() = inc;
    *scope.exclude().write().unwrap() = exc;
    state.ctx.scope_changed();
}

pub fn apply_scope_rules(state: &AppState, rules: &[ScopeRuleDto]) {
    apply_scope_rules_full(state, rules, &[]);
}

pub fn append_scope_rules(state: &AppState, rules: &[ScopeRuleDto]) {
    let scope = state.ctx.scope();
    let mut inc = scope.include().write().unwrap();
    let mut exc = scope.exclude().write().unwrap();
    for r in rules {
        if let Some(mut rule) = ScopeRule::prefix(&r.prefix, r.include_subdomains) {
            rule.enabled = r.enabled;
            if r.kind == "exclude" {
                exc.push(rule);
            } else {
                inc.push(rule);
            }
        }
    }
    drop(exc);
    drop(inc);
    state.ctx.scope_changed();
}

pub(super) fn snapshot_match_replace(state: &AppState) -> Vec<MatchReplaceRuleDto> {
    let mut out = Vec::new();
    for (i, r) in state.proxy.match_replace.read().unwrap().iter().enumerate() {
        out.push(MatchReplaceRuleDto {
            id: format!("http-{}", i),
            enabled: r.enabled,
            scope: "http".to_string(),
            item: r.r#type.clone(),
            name: r.name.clone(),
            match_pat: r.r#match.clone(),
            replace: r.replace.clone(),
            rule_type: if r.literal { "Literal" } else { "Regex" }.to_string(),
            comment: r.comment.clone(),
        });
    }
    for (i, r) in state
        .proxy
        .ws_match_replace
        .read()
        .unwrap()
        .iter()
        .enumerate()
    {
        out.push(MatchReplaceRuleDto {
            id: format!("ws-{}", i),
            enabled: r.enabled,
            scope: "ws".to_string(),
            item: r.r#type.clone(),
            name: r.name.clone(),
            match_pat: r.r#match.clone(),
            replace: r.replace.clone(),
            rule_type: if r.literal { "Literal" } else { "Regex" }.to_string(),
            comment: r.comment.clone(),
        });
    }
    out
}

pub(super) fn apply_match_replace(state: &AppState, rules: &[MatchReplaceRuleDto]) {
    let mut http_rules = Vec::new();
    let mut ws_rules = Vec::new();
    for r in rules {
        let mapped = MatchReplaceRule {
            enabled: r.enabled,
            r#type: r.item.clone(),
            r#match: r.match_pat.clone(),
            replace: r.replace.clone(),
            comment: r.comment.clone(),
            name: r.name.clone(),
            literal: r.rule_type.eq_ignore_ascii_case("literal"),
        };
        if r.scope == "ws" {
            ws_rules.push(mapped);
        } else {
            http_rules.push(mapped);
        }
    }
    *state.proxy.match_replace.write().unwrap() = http_rules;
    *state.proxy.ws_match_replace.write().unwrap() = ws_rules;
}

pub(super) fn clear_live_session_stores(state: &AppState) {
    state.proxy.intercept_queue().release_all();
    state.pending_index.lock().unwrap().clear();
    state.entry_index.lock().unwrap().clear();
    state.deleted_ids.write().unwrap().clear();
    state.highlights.write().unwrap().clear();
    state.ctx.store().clear();
    state.ws_index.lock().unwrap().clear();
    state.ctx.ws_store().clear();
    state.organizer_index.lock().unwrap().clear();
    state.organizer_item_collection.write().unwrap().clear();
    *state.organizer_collections.write().unwrap() = vec!["Inbox".to_string()];
    state.ctx.organizer().clear();
    apply_scope_rules(state, &[]);
    *state.workspace_state.write().unwrap() = serde_json::Value::Null;
    state.next_id.store(100, Ordering::SeqCst);
    crate::tcp_proxy::clear_tcp_session(state);
    crate::tun_capture::clear_project_udp_history(state);
    state.mobile.on_project_reset();
    state.attack_surface.clear();
}

pub(super) fn snapshot_organizer(
    state: &AppState,
) -> Result<crate::project_db::OrganizerSnapshot, String> {
    let items = state.organizer_index.lock().unwrap().clone();
    crate::project_db::OrganizerSnapshot::encode(
        items
            .iter()
            .map(|(id, item)| organizer_item_to_saved_record(state, *id, item)),
    )
}

pub(crate) fn organizer_item_to_saved_record(
    state: &AppState,
    id: u64,
    it: &OrganizerItem,
) -> SavedOrganizerRecord {
    let col = state
        .organizer_item_collection
        .read()
        .unwrap()
        .get(&id)
        .cloned()
        .or_else(|| it.collection.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Inbox".to_string());
    let req_bytes = it
        .request
        .as_ref()
        .map(|m| m.raw().to_vec())
        .unwrap_or_default();
    let resp_bytes = it
        .response
        .as_ref()
        .map(|m| m.raw().to_vec())
        .unwrap_or_default();
    SavedOrganizerRecord {
        id,
        collection: col,
        tool: it.source_tool.clone(),
        host: it.service.as_ref().map(|s| s.url()).unwrap_or_default(),
        status: it.status.clone().unwrap_or_else(|| "New".to_string()),
        notes: it.notes.clone(),
        time: it.time,
        request_raw_b64: base64::engine::general_purpose::STANDARD.encode(req_bytes),
        response_raw_b64: base64::engine::general_purpose::STANDARD.encode(resp_bytes),
    }
}

pub(super) fn build_project_db_state_snapshot(
    state: &AppState,
    empty_session: bool,
) -> crate::project_format::ProjectDbStateSnapshot {
    let tls_passthrough = TlsPassthroughConfigDto {
        rules: state.tls_passthrough.read().unwrap().clone(),
        auto_add: state.tls_passthrough_auto_add.load(Ordering::SeqCst),
    };
    let (scope_rules, advanced_scope_rules) = if empty_session {
        (Vec::new(), Vec::new())
    } else {
        snapshot_scope_rules_split(state)
    };
    crate::project_format::ProjectDbStateSnapshot {
        scope_rules,
        advanced_scope_rules,
        match_replace_rules: snapshot_match_replace(state),
        proxy_options: snapshot_proxy_options(state),
        tls_passthrough,
        logger_config: state.logger_config.read().unwrap().clone(),
        organizer_collections: if empty_session {
            vec!["Inbox".to_string()]
        } else {
            state.organizer_collections.read().unwrap().clone()
        },
        browser_noise_enabled: state.browser_noise_enabled.load(Ordering::SeqCst),
        browser_noise_hosts: state.browser_noise_hosts.read().unwrap().clone(),
        browser_start_url: state.browser_start_url.read().unwrap().clone(),
        workspace_state: if empty_session {
            serde_json::Value::Null
        } else {
            state.workspace_state.read().unwrap().clone()
        },
        tcp_session_meta: if empty_session {
            None
        } else {
            Some(crate::tcp_proxy::snapshot_tcp_session_meta_only(state))
        },
        attack_surface: if empty_session {
            None
        } else {
            Some(state.attack_surface.snapshot_saved())
        },
    }
}

/// Ensures any live records inserted directly in memory (e.g. unit tests or legacy v1 import)
/// are synchronized into the active `redb` session before a flush/export.
pub(super) fn sync_live_stores_to_db(state: &AppState) -> usize {
    let active = state.project_db.active();
    let deleted = state.deleted_ids.read().unwrap().clone();
    let highlights = state.highlights.read().unwrap().clone();

    let entries_snap: Vec<(u64, LogEntry)> = state.entry_index.lock().unwrap().clone();
    let mut live_entry_count = 0usize;
    for (id, entry) in &entries_snap {
        if deleted.contains(id) {
            if active.has_http_entry(*id) {
                active.delete_http_entry(*id);
            }
            continue;
        }
        live_entry_count += 1;
        if !active.has_http_entry(*id) {
            let hl = highlights.get(id).cloned().flatten().or_else(|| {
                let h = entry.highlight();
                if h.trim().is_empty() {
                    None
                } else {
                    Some(h)
                }
            });
            active.put_http_entry(*id, hl, entry);
        }
    }

    let ws_snap: Vec<(u64, WebSocketMessage)> = state.ws_index.lock().unwrap().clone();
    for (id, frame) in &ws_snap {
        if !frame.offloaded() {
            active.put_ws_frame(*id, frame);
        }
    }

    let tcp_pkts = crate::tcp_proxy::list_tcp_history(state);
    for pkt in &tcp_pkts {
        active.put_tcp_packet(pkt);
    }

    live_entry_count
}

pub(super) fn rebind_all_entries_to_session(
    state: &AppState,
    session: &crate::project_db::ProjectDbSession,
) {
    let loader = session.loader();
    let entry_loader: Arc<dyn rustsuite_core::core::log_entry::ExternalBodyLoader> = loader.clone();
    let ws_loader: Arc<dyn rustsuite_core::core::web_socket_message::ExternalWsPayloadLoader> =
        loader;
    for (id, entry) in state.entry_index.lock().unwrap().iter() {
        entry.rebind_external_loader(*id, Arc::clone(&entry_loader));
    }
    for (id, frame) in state.ws_index.lock().unwrap().iter() {
        frame.rebind_external_loader(*id, Arc::clone(&ws_loader));
    }
}
