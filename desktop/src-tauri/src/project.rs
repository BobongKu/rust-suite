use super::*;

pub const PROJECT_FORMAT_ID: &str = "rust-suite-project";
#[cfg(test)]
pub const PROJECT_FORMAT_VERSION: u32 = 1;
const MAX_RECENT_PROJECTS: usize = 20;
const MAX_PROJECT_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PROJECT_JSON_BYTES: usize = 512 * 1024 * 1024;

static PROJECT_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);
static PROJECT_SAVE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSessionState {
    pub mode: String, // "temporary" | "disk"
    pub name: String,
    pub file_path: Option<String>,
    pub auto_save: bool,
    pub dirty: bool,
    pub created_at: i64,
    pub last_saved_at_ms: Option<i64>,
    pub file_size_bytes: u64,
}

impl Default for ProjectSessionState {
    fn default() -> Self {
        let now = now_epoch_ms();
        Self {
            mode: "temporary".to_string(),
            name: "Temporary project".to_string(),
            file_path: None,
            auto_save: false,
            dirty: false,
            created_at: now,
            last_saved_at_ms: None,
            file_size_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSessionDto {
    pub mode: String,
    pub name: String,
    pub file_path: Option<String>,
    pub auto_save: bool,
    pub dirty: bool,
    pub last_saved_at: Option<String>,
    pub entry_count: usize,
    pub ws_count: usize,
    pub organizer_count: usize,
    pub file_size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentProjectDto {
    pub name: String,
    pub file_path: String,
    pub last_accessed_ms: i64,
    pub last_accessed_label: String,
    pub file_size_bytes: u64,
    pub entry_count: usize,
    pub exists: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStartupInfoDto {
    pub default_dir: String,
    pub default_project_name: String,
    pub current_session: ProjectSessionDto,
    pub recent_projects: Vec<RecentProjectDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectOpenResultDto {
    pub session: ProjectSessionDto,
    pub workspace_state: serde_json::Value,
    pub recent_projects: Vec<RecentProjectDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedHttpEntryRecord {
    id: u64,
    highlight: Option<String>,
    index_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedWsFrameRecord {
    id: u64,
    index_json: String,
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
struct RustSuiteProjectFile {
    format: String,
    version: u32,
    name: String,
    created_at: i64,
    updated_at: i64,
    entries: Vec<SavedHttpEntryRecord>,
    ws_frames: Vec<SavedWsFrameRecord>,
    scope_rules: Vec<ScopeRuleDto>,
    #[serde(default)]
    advanced_scope_rules: Vec<SavedAdvancedScopeRuleRecord>,
    match_replace_rules: Vec<MatchReplaceRuleDto>,
    proxy_options: ProxyOptionsDto,
    tls_passthrough: TlsPassthroughConfigDto,
    logger_config: LoggerConfigDto,
    organizer_collections: Vec<String>,
    organizer_items: Vec<SavedOrganizerRecord>,
    browser_noise_enabled: bool,
    browser_noise_hosts: Vec<String>,
    browser_start_url: String,
    workspace_state: serde_json::Value,
    #[serde(default)]
    tcp_session: Option<crate::tcp_proxy::SavedTcpSessionDto>,
    #[serde(default)]
    attack_surface: Option<crate::attack_surface::SavedAttackSurfaceStateDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRecentEntry {
    name: String,
    file_path: String,
    last_accessed_ms: i64,
    entry_count: usize,
}

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn format_time_label(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}

fn format_clock_label(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%H:%M:%S").to_string(),
        None => String::new(),
    }
}

pub fn default_projects_dir() -> PathBuf {
    user_home().join("RustSuiteProjects")
}

pub fn default_project_name() -> String {
    let today = Local::now().format("%Y-%m-%d");
    format!("rust-suite-{}", today)
}

fn recent_projects_store_path() -> PathBuf {
    user_home().join(".rustsuite").join("recent-projects.json")
}

pub fn normalize_project_path(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Project file path cannot be empty.".to_string());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        user_home().join(rest)
    } else if trimmed == "~" {
        user_home()
    } else {
        PathBuf::from(trimmed)
    };
    let with_ext = if expanded.extension().is_none() {
        expanded.with_extension("rsuite")
    } else {
        expanded
    };
    Ok(with_ext)
}

pub fn project_display_name(name: &str, path: &Path) -> String {
    let trimmed = name.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Untitled project")
        .to_string()
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{}", unc);
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    raw.to_string()
}

fn display_canonical_path(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    PathBuf::from(strip_windows_verbatim_prefix(&canonical.to_string_lossy()))
}

fn load_recent_entries_from(store_path: &Path) -> Vec<RecentProjectDto> {
    let raw = match fs::read_to_string(store_path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let stored: Vec<StoredRecentEntry> = serde_json::from_str(&raw).unwrap_or_default();
    let mut out = Vec::with_capacity(stored.len());
    for item in stored {
        let clean_path = strip_windows_verbatim_prefix(&item.file_path);
        let p = PathBuf::from(&clean_path);
        let (exists, size) = match fs::metadata(&p) {
            Ok(meta) if meta.is_file() => (true, meta.len()),
            _ => (false, 0),
        };
        out.push(RecentProjectDto {
            name: item.name,
            file_path: clean_path,
            last_accessed_ms: item.last_accessed_ms,
            last_accessed_label: format_time_label(item.last_accessed_ms),
            file_size_bytes: size,
            entry_count: item.entry_count,
            exists,
        });
    }
    out.sort_by(|a, b| b.last_accessed_ms.cmp(&a.last_accessed_ms));
    out
}

fn record_recent_entry_in(store_path: &Path, name: &str, file_path: &Path, entry_count: usize) {
    let canonical = display_canonical_path(file_path);
    let path_str = canonical.to_string_lossy().to_string();
    let mut list: Vec<StoredRecentEntry> = fs::read_to_string(store_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|e| !same_path(Path::new(&e.file_path), &canonical));
    list.insert(
        0,
        StoredRecentEntry {
            name: project_display_name(name, &canonical),
            file_path: path_str,
            last_accessed_ms: now_epoch_ms(),
            entry_count,
        },
    );
    if list.len() > MAX_RECENT_PROJECTS {
        list.truncate(MAX_RECENT_PROJECTS);
    }
    if let Some(parent) = store_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&list) {
        let _ = write_file_atomic(store_path, json.as_bytes());
    }
}

fn remove_recent_entry_from(store_path: &Path, file_path: &str) -> Vec<RecentProjectDto> {
    let target = display_canonical_path(Path::new(file_path));
    let mut list: Vec<StoredRecentEntry> = fs::read_to_string(store_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|e| !same_path(Path::new(&e.file_path), &target));
    if let Some(parent) = store_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&list) {
        let _ = write_file_atomic(store_path, json.as_bytes());
    }
    load_recent_entries_from(store_path)
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    use rand::RngCore as _;
    use std::io::Write as _;

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
        }
    }
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    let pid = std::process::id();

    let mut created: Option<(PathBuf, fs::File)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let seq = PROJECT_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let tmp_name = format!(
            ".{}.tmp.{}.{}.{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            base_name, pid, seq, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]
        );
        let tmp_path = target.with_file_name(tmp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Failed to create temporary file {}: {}",
                    tmp_path.display(),
                    e
                ));
            }
        }
    }
    let (tmp_path, mut file) = created.ok_or_else(|| {
        format!(
            "Failed to allocate unique temporary file for {}: {}",
            target.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "file exists".to_string())
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to set permissions on temporary file {}: {}",
                tmp_path.display(),
                e
            ));
        }
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to write temporary file {}: {}",
            tmp_path.display(),
            e
        ));
    }
    drop(file);

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to finalize project file {}: {}", target.display(), e)
    })
}

pub fn mark_project_dirty(state: &AppState) {
    let mut proj = state.project.write().unwrap();
    proj.dirty = true;
}

pub fn current_session_dto(state: &AppState) -> ProjectSessionDto {
    let proj = state.project.read().unwrap().clone();
    let deleted = state.deleted_ids.read().unwrap().clone();
    let entry_count = state
        .entry_index
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, _)| !deleted.contains(id))
        .count();
    let ws_count = state.ws_index.lock().unwrap().len();
    let organizer_count = state.organizer_index.lock().unwrap().len();
    ProjectSessionDto {
        mode: proj.mode,
        name: proj.name,
        file_path: proj.file_path,
        auto_save: proj.auto_save,
        dirty: proj.dirty,
        last_saved_at: proj.last_saved_at_ms.map(format_clock_label),
        entry_count,
        ws_count,
        organizer_count,
        file_size_bytes: proj.file_size_bytes,
    }
}

fn snapshot_proxy_options(state: &AppState) -> ProxyOptionsDto {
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

fn apply_proxy_options(state: &AppState, opts: &ProxyOptionsDto) {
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

fn snapshot_scope_rules_split(state: &AppState) -> (Vec<ScopeRuleDto>, Vec<SavedAdvancedScopeRuleRecord>) {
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

fn apply_scope_rules_full(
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

fn snapshot_match_replace(state: &AppState) -> Vec<MatchReplaceRuleDto> {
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

fn apply_match_replace(state: &AppState, rules: &[MatchReplaceRuleDto]) {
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

fn clear_live_session_stores(state: &AppState) {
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
    state.attack_surface.clear();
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

fn build_project_db_state_snapshot(
    state: &AppState,
    empty_session: bool,
) -> crate::project_db::ProjectDbStateSnapshot {
    let tls_passthrough = TlsPassthroughConfigDto {
        rules: state.tls_passthrough.read().unwrap().clone(),
        auto_add: state.tls_passthrough_auto_add.load(Ordering::SeqCst),
    };
    let (scope_rules, advanced_scope_rules) = if empty_session {
        (Vec::new(), Vec::new())
    } else {
        snapshot_scope_rules_split(state)
    };
    crate::project_db::ProjectDbStateSnapshot {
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
fn sync_live_stores_to_db(state: &AppState) -> usize {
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
            let hl = highlights
                .get(id)
                .cloned()
                .flatten()
                .or_else(|| {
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

    let org_snap: Vec<(u64, Arc<OrganizerItem>)> = state.organizer_index.lock().unwrap().clone();
    for (id, item) in &org_snap {
        let rec = organizer_item_to_saved_record(state, *id, item);
        active.put_organizer_item(&rec);
    }

    let tcp_pkts = crate::tcp_proxy::list_tcp_history(state);
    for pkt in &tcp_pkts {
        active.put_tcp_packet(pkt);
    }

    live_entry_count
}

fn rebind_all_entries_to_session(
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

fn same_path(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        let sa = ca.to_string_lossy();
        let sb = cb.to_string_lossy();
        let na = sa.strip_prefix(r"\\?\").unwrap_or(&sa);
        let nb = sb.strip_prefix(r"\\?\").unwrap_or(&sb);
        na.eq_ignore_ascii_case(nb)
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

#[cfg(test)]
fn build_project_file_snapshot(state: &AppState, name: &str, created_at: i64) -> RustSuiteProjectFile {
    let deleted = state.deleted_ids.read().unwrap().clone();
    let highlights = state.highlights.read().unwrap().clone();
    let entries: Vec<SavedHttpEntryRecord> = {
        let idx = state.entry_index.lock().unwrap();
        idx.iter()
            .filter(|(id, _)| !deleted.contains(id))
            .filter_map(|(id, e)| {
                let resident = e.materialise();
                let bytes = resident.index_bytes().ok()?;
                let index_json = String::from_utf8(bytes).ok()?;
                let hl = highlights
                    .get(id)
                    .cloned()
                    .flatten()
                    .or_else(|| {
                        let h = e.highlight();
                        if h.trim().is_empty() { None } else { Some(h) }
                    });
                Some(SavedHttpEntryRecord {
                    id: *id,
                    highlight: hl,
                    index_json,
                })
            })
            .collect()
    };

    let ws_frames: Vec<SavedWsFrameRecord> = {
        let idx = state.ws_index.lock().unwrap();
        idx.iter()
            .filter_map(|(id, m)| {
                let bytes = m.index_bytes().ok()?;
                let index_json = String::from_utf8(bytes).ok()?;
                Some(SavedWsFrameRecord {
                    id: *id,
                    index_json,
                })
            })
            .collect()
    };

    let organizer_collections = state.organizer_collections.read().unwrap().clone();
    let org_col_map = state.organizer_item_collection.read().unwrap().clone();
    let organizer_items: Vec<SavedOrganizerRecord> = {
        let idx = state.organizer_index.lock().unwrap();
        idx.iter()
            .map(|(id, it)| {
                let col = org_col_map
                    .get(id)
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
                    id: *id,
                    collection: col,
                    tool: it.source_tool.clone(),
                    host: it.service.as_ref().map(|s| s.url()).unwrap_or_default(),
                    status: it.status.clone().unwrap_or_else(|| "New".to_string()),
                    notes: it.notes.clone(),
                    time: it.time,
                    request_raw_b64: base64::engine::general_purpose::STANDARD.encode(req_bytes),
                    response_raw_b64: base64::engine::general_purpose::STANDARD.encode(resp_bytes),
                }
            })
            .collect()
    };

    let tls_passthrough = TlsPassthroughConfigDto {
        rules: state.tls_passthrough.read().unwrap().clone(),
        auto_add: state.tls_passthrough_auto_add.load(Ordering::SeqCst),
    };

    let (scope_rules, advanced_scope_rules) = snapshot_scope_rules_split(state);

    RustSuiteProjectFile {
        format: PROJECT_FORMAT_ID.to_string(),
        version: PROJECT_FORMAT_VERSION,
        name: name.to_string(),
        created_at,
        updated_at: now_epoch_ms(),
        entries,
        ws_frames,
        scope_rules,
        advanced_scope_rules,
        match_replace_rules: snapshot_match_replace(state),
        proxy_options: snapshot_proxy_options(state),
        tls_passthrough,
        logger_config: state.logger_config.read().unwrap().clone(),
        organizer_collections,
        organizer_items,
        browser_noise_enabled: state.browser_noise_enabled.load(Ordering::SeqCst),
        browser_noise_hosts: state.browser_noise_hosts.read().unwrap().clone(),
        browser_start_url: state.browser_start_url.read().unwrap().clone(),
        workspace_state: state.workspace_state.read().unwrap().clone(),
        tcp_session: Some(crate::tcp_proxy::snapshot_tcp_session(state)),
        attack_surface: Some(state.attack_surface.snapshot_saved()),
    }
}

#[cfg(test)]
fn encode_project_file(snapshot: &RustSuiteProjectFile) -> Result<Vec<u8>, String> {
    let json_bytes = serde_json::to_vec(snapshot)
        .map_err(|e| format!("Failed to serialize project session: {}", e))?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &json_bytes)
        .map_err(|e| format!("Failed to compress project session: {}", e))?;
    gz.finish()
        .map_err(|e| format!("Failed to finalize compressed project session: {}", e))
}

pub fn save_project_to_path(
    state: &AppState,
    path: &Path,
    name: &str,
    auto_save: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectSessionDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let created_at = state.project.read().unwrap().created_at;
    let display_name = project_display_name(name, path);
    let now = now_epoch_ms();
    let header = crate::project_db::ProjectDbHeader {
        name: display_name.clone(),
        created_at,
        updated_at: now,
    };
    let state_snap = build_project_db_state_snapshot(state, false);
    let entry_count = sync_live_stores_to_db(state);

    let active = state.project_db.active();
    let mut final_entry_count = entry_count;
    let file_size = if !active.is_temp() && same_path(active.path(), path) {
        // Fast path: live traffic is already incrementally persisted in `redb`; only flush
        // lightweight header + state snapshot (~2-5ms even at 50,000+ entries).
        active.save_state_and_flush(&header, &state_snap)?
    } else {
        // Save As, Temporary->Disk promotion, or legacy v1->v2 upgrade: export a compacted
        // MVCC snapshot atomically, swap the target `.rsuite` v2 DB active, then replay any
        // delta live traffic/mutations that arrived mid-export BEFORE rebinding loaders and
        // closing the old DB so offloaded bodies remain readable during delta copy.
        let blooms = active.snapshot_blooms();
        let _exported_size = active.export_compacted_to_path(path, &header, &state_snap)?;
        let next_session =
            crate::project_db::ProjectDbSession::open_disk_reusing_blooms(path, blooms)?;
        let old = state.project_db.swap_session(Arc::clone(&next_session));
        final_entry_count = sync_live_stores_to_db(state);
        let final_state = build_project_db_state_snapshot(state, false);
        let flushed_size = next_session.save_state_and_flush(&header, &final_state)?;
        rebind_all_entries_to_session(state, &next_session);
        old.shutdown_writer();
        flushed_size
    };

    let canonical = display_canonical_path(path);
    let actual_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(file_size);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.last_saved_at_ms = Some(now);
        proj.file_size_bytes = actual_size;
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(&store_path, &display_name, &canonical, final_entry_count);
    Ok(current_session_dto(state))
}

pub fn auto_save_on_exit(state: &AppState) {
    let (is_disk, auto_save, path_opt, name) = {
        let proj = state.project.read().unwrap();
        (
            proj.mode == "disk",
            proj.auto_save,
            proj.file_path.clone(),
            proj.name.clone(),
        )
    };
    if is_disk && auto_save {
        if let Some(p) = path_opt {
            let _ = save_project_to_path(state, Path::new(&p), &name, auto_save, None);
        }
    }
    state.project_db.active().shutdown_writer();
}

fn read_project_file_bounded(
    path: &Path,
    max_file_bytes: u64,
    max_json_bytes: usize,
) -> Result<RustSuiteProjectFile, String> {
    let file = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("Project file not found: {}", path.display())
        } else {
            format!("Failed to open project file {}: {}", path.display(), e)
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to read project file metadata {}: {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("Project file not found: {}", path.display()));
    }
    if meta.len() > max_file_bytes {
        return Err(format!(
            "Project file {} ({} bytes) exceeds maximum allowed size ({} bytes).",
            path.display(),
            meta.len(),
            max_file_bytes
        ));
    }

    let mut reader = std::io::BufReader::new(file);
    let peek = std::io::BufRead::fill_buf(&mut reader)
        .map_err(|e| format!("Failed to read project file {}: {}", path.display(), e))?;
    let is_gzip = peek.len() >= 2 && peek[0] == 0x1f && peek[1] == 0x8b;

    let mut json_bytes = Vec::new();
    let cap = (max_json_bytes as u64).saturating_add(1);
    if is_gzip {
        let dec = flate2::read::GzDecoder::new(reader);
        std::io::Read::read_to_end(&mut std::io::Read::take(dec, cap), &mut json_bytes)
            .map_err(|e| format!("Failed to decompress project file {}: {}", path.display(), e))?;
    } else {
        std::io::Read::read_to_end(&mut std::io::Read::take(reader, cap), &mut json_bytes)
            .map_err(|e| format!("Failed to read project file {}: {}", path.display(), e))?;
    }
    if json_bytes.len() > max_json_bytes {
        return Err(format!(
            "Project file {} exceeds maximum uncompressed size ({} bytes).",
            path.display(),
            max_json_bytes
        ));
    }
    serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("Invalid Rust Suite project file: {}", e))
}

pub fn load_project_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    if !path.is_file() {
        return Err(format!("Project file not found: {}", path.display()));
    }
    // On Windows, `redb` holds a mandatory byte-range lock (`LockFileEx`) on the active DB file,
    // so opening a second handle in `is_redb_project_file()` fails with `ERROR_LOCK_VIOLATION (33)`
    // when reopening the currently active disk project. Route directly to v2 reload so it releases
    // the active lock before probing and reopening the file.
    let reopening_active_v2 = {
        let active = state.project_db.active();
        !active.is_temp() && same_path(active.path(), path)
    };
    if reopening_active_v2 || crate::project_db::is_redb_project_file(path) {
        return load_project_v2_from_path(state, path, auto_save, pause_intercept, recent_store);
    }
    load_project_v1_from_path(state, path, auto_save, pause_intercept, recent_store)
}

fn load_project_v2_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // If reopening the currently active disk DB path, release its redb advisory lock first.
    let mut released_active_disk = false;
    {
        let active = state.project_db.active();
        if !active.is_temp() && same_path(active.path(), path) {
            let _ = active.flush();
            state.project_db.reset_to_fresh_temporary()?;
            released_active_disk = true;
        }
    }

    let (next_session, loaded) = match crate::project_db::ProjectDbSession::open_existing_disk(path) {
        Ok(res) => res,
        Err(err) => {
            if released_active_disk {
                // Prevent 30s auto-save from overwriting the target file from the empty temp DB.
                let mut proj = state.project.write().unwrap();
                proj.mode = "temporary".to_string();
                proj.file_path = None;
                proj.auto_save = false;
            }
            return Err(err);
        }
    };

    // Pre-compute max_id and swap the new DB in BEFORE clearing live stores so any concurrent
    // traffic captured during reload writes to `next_session` with non-colliding IDs.
    let mut pre_max_id: u64 = 100;
    for (id, _, _) in &loaded.entries {
        pre_max_id = pre_max_id.max(id.saturating_add(1));
    }
    for (id, _) in &loaded.ws_frames {
        pre_max_id = pre_max_id.max(id.saturating_add(1));
    }
    for item in &loaded.organizer_items {
        pre_max_id = pre_max_id.max(item.id.saturating_add(1));
    }

    let old_session = state.project_db.swap_session(next_session);
    clear_live_session_stores(state);
    state.next_id.store(pre_max_id, Ordering::SeqCst);
    old_session.shutdown_writer();

    let mut max_id: u64 = 100;
    let mut restored_entries: Vec<(u64, LogEntry)> = Vec::with_capacity(loaded.entries.len());
    let mut core_entries: Vec<LogEntry> = Vec::with_capacity(loaded.entries.len());
    let mut highlights_map: HashMap<u64, Option<String>> = HashMap::new();
    let mut max_entry_num: i32 = 0;

    for (id, hl_opt, entry) in loaded.entries {
        max_id = max_id.max(id.saturating_add(1));
        max_entry_num = max_entry_num.max(entry.number());
        if let Some(hl) = hl_opt {
            let norm = normalize_highlight_color(Some(hl));
            entry.set_highlight(norm.clone());
            highlights_map.insert(id, norm);
        }
        core_entries.push(entry.clone());
        restored_entries.push((id, entry));
    }
    if max_entry_num > 0 {
        LogEntry::set_counter(max_entry_num);
    }
    let entry_count = restored_entries.len();
    *state.entry_index.lock().unwrap() = restored_entries;
    *state.highlights.write().unwrap() = highlights_map;
    state.ctx.store().replace_all(core_entries);

    let mut restored_ws: Vec<(u64, WebSocketMessage)> = Vec::with_capacity(loaded.ws_frames.len());
    let mut core_ws: Vec<WebSocketMessage> = Vec::with_capacity(loaded.ws_frames.len());
    for (id, frame) in loaded.ws_frames {
        max_id = max_id.max(id.saturating_add(1));
        core_ws.push(frame.clone());
        restored_ws.push((id, frame));
    }
    *state.ws_index.lock().unwrap() = restored_ws;
    state.ctx.ws_store().replace_all(Some(core_ws));

    let st = loaded.state;
    apply_scope_rules_full(state, &st.scope_rules, &st.advanced_scope_rules);
    apply_match_replace(state, &st.match_replace_rules);
    apply_proxy_options(state, &st.proxy_options);
    if pause_intercept {
        state
            .proxy
            .intercepting_enabled
            .store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }

    let (cleaned_pt_rules, _) =
        crate::strip_poisoned_builtin_passthrough_rules(st.tls_passthrough.rules.clone());
    *state.tls_passthrough.write().unwrap() = cleaned_pt_rules;
    state
        .tls_passthrough_auto_add
        .store(st.tls_passthrough.auto_add, Ordering::SeqCst);
    *state.logger_config.write().unwrap() = st.logger_config.clone();

    let mut cols = st.organizer_collections.clone();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case("inbox")) {
        cols.insert(0, "Inbox".to_string());
    }
    *state.organizer_collections.write().unwrap() = cols;

    let mut org_idx: Vec<(u64, Arc<OrganizerItem>)> =
        Vec::with_capacity(loaded.organizer_items.len());
    let mut org_core: Vec<Arc<OrganizerItem>> = Vec::with_capacity(loaded.organizer_items.len());
    let mut org_col_map: HashMap<u64, String> = HashMap::new();
    for item in &loaded.organizer_items {
        max_id = max_id.max(item.id.saturating_add(1));
        let col = if item.collection.trim().is_empty() {
            "Inbox".to_string()
        } else {
            item.collection.trim().to_string()
        };
        ensure_collection_registered(state, &col);
        let req_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.request_raw_b64.as_bytes())
            .unwrap_or_default();
        let resp_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.response_raw_b64.as_bytes())
            .unwrap_or_default();
        let mut org = OrganizerItem::new();
        org.collection = Some(col.clone());
        org.source_tool = item.tool.clone();
        org.status = Some(item.status.clone());
        org.notes = item.notes.clone();
        org.service = HttpService::parse(&item.host);
        org.request = Some(HttpMessage::new(req_bytes));
        org.response = Some(HttpMessage::new(resp_bytes));
        org.time = item.time;
        let arc = Arc::new(org);
        org_col_map.insert(item.id, col);
        org_core.push(Arc::clone(&arc));
        org_idx.push((item.id, arc));
    }
    *state.organizer_item_collection.write().unwrap() = org_col_map;
    *state.organizer_index.lock().unwrap() = org_idx;
    state.ctx.organizer().restore(Some(&org_core));

    state
        .browser_noise_enabled
        .store(st.browser_noise_enabled, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() =
        normalize_noise_hosts(st.browser_noise_hosts.clone());
    let restored_start = st.browser_start_url.trim();
    *state.browser_start_url.write().unwrap() =
        if restored_start.is_empty() || restored_start.eq_ignore_ascii_case("about:blank") {
            crate::browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
        } else {
            restored_start.to_string()
        };
    sync_effective_tls_passthrough(state);

    state.next_id.store(max_id, Ordering::SeqCst);
    *state.workspace_state.write().unwrap() = st.workspace_state.clone();
    if let Some(mut tcp_saved) = st.tcp_session_meta {
        if tcp_saved.packets.is_empty() && !loaded.tcp_packets.is_empty() {
            tcp_saved.packets = loaded.tcp_packets;
        }
        crate::tcp_proxy::restore_tcp_session(state, &tcp_saved);
    } else if !loaded.tcp_packets.is_empty() {
        let tcp_saved = crate::tcp_proxy::SavedTcpSessionDto {
            packets: loaded.tcp_packets,
            ..crate::tcp_proxy::SavedTcpSessionDto::default()
        };
        crate::tcp_proxy::restore_tcp_session(state, &tcp_saved);
    }
    if let Some(ref surface_saved) = st.attack_surface {
        state.attack_surface.restore_saved(surface_saved);
    } else {
        state.attack_surface.bump_and_emit("project_loaded");
    }

    let canonical = display_canonical_path(path);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
    let display_name = project_display_name(&loaded.header.name, &canonical);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.created_at = loaded.header.created_at;
        proj.last_saved_at_ms = Some(loaded.header.updated_at);
        proj.file_size_bytes = file_size;
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(&store_path, &display_name, &canonical, entry_count);

    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: st.workspace_state,
        recent_projects: load_recent_entries_from(&store_path),
    })
}

fn load_project_v1_from_path(
    state: &AppState,
    path: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let parsed = read_project_file_bounded(path, MAX_PROJECT_FILE_BYTES, MAX_PROJECT_JSON_BYTES)?;
    if parsed.format != PROJECT_FORMAT_ID {
        return Err(format!(
            "Unsupported project format '{}' (expected '{}').",
            parsed.format, PROJECT_FORMAT_ID
        ));
    }

    // Create the fresh temporary backing DB BEFORE mutating live stores so any I/O error
    // leaves the active session completely intact.
    let fresh_temp = state.project_db.create_fresh_temporary()?;
    let mut pre_max_id: u64 = 100;
    for rec in &parsed.entries {
        pre_max_id = pre_max_id.max(rec.id.saturating_add(1));
    }
    for rec in &parsed.ws_frames {
        pre_max_id = pre_max_id.max(rec.id.saturating_add(1));
    }
    for item in &parsed.organizer_items {
        pre_max_id = pre_max_id.max(item.id.saturating_add(1));
    }

    let old_session = state.project_db.swap_session(fresh_temp);
    clear_live_session_stores(state);
    state.next_id.store(pre_max_id, Ordering::SeqCst);
    old_session.shutdown_writer();

    let mut max_id: u64 = 100;
    let mut restored_entries: Vec<(u64, LogEntry)> = Vec::with_capacity(parsed.entries.len());
    let mut core_entries: Vec<LogEntry> = Vec::with_capacity(parsed.entries.len());
    let mut highlights_map: HashMap<u64, Option<String>> = HashMap::new();
    let mut max_entry_num: i32 = 0;

    for rec in &parsed.entries {
        if let Ok(entry) = LogEntry::from_index(rec.index_json.as_bytes(), None) {
            max_id = max_id.max(rec.id.saturating_add(1));
            max_entry_num = max_entry_num.max(entry.number());
            if let Some(ref hl) = rec.highlight {
                let norm = normalize_highlight_color(Some(hl.clone()));
                entry.set_highlight(norm.clone());
                highlights_map.insert(rec.id, norm);
            }
            core_entries.push(entry.clone());
            restored_entries.push((rec.id, entry));
        }
    }
    if max_entry_num > 0 {
        LogEntry::set_counter(max_entry_num);
    }
    *state.entry_index.lock().unwrap() = restored_entries;
    *state.highlights.write().unwrap() = highlights_map;
    state.ctx.store().replace_all(core_entries);

    let mut restored_ws: Vec<(u64, WebSocketMessage)> = Vec::with_capacity(parsed.ws_frames.len());
    let mut core_ws: Vec<WebSocketMessage> = Vec::with_capacity(parsed.ws_frames.len());
    for rec in &parsed.ws_frames {
        if let Ok(frame) = WebSocketMessage::from_index(rec.index_json.as_bytes(), None) {
            max_id = max_id.max(rec.id.saturating_add(1));
            core_ws.push(frame.clone());
            restored_ws.push((rec.id, frame));
        }
    }
    *state.ws_index.lock().unwrap() = restored_ws;
    state.ctx.ws_store().replace_all(Some(core_ws));

    apply_scope_rules_full(state, &parsed.scope_rules, &parsed.advanced_scope_rules);
    apply_match_replace(state, &parsed.match_replace_rules);
    apply_proxy_options(state, &parsed.proxy_options);
    if pause_intercept {
        state.proxy.intercepting_enabled.store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }

    let (cleaned_pt_rules, _) =
        crate::strip_poisoned_builtin_passthrough_rules(parsed.tls_passthrough.rules.clone());
    *state.tls_passthrough.write().unwrap() = cleaned_pt_rules;
    state
        .tls_passthrough_auto_add
        .store(parsed.tls_passthrough.auto_add, Ordering::SeqCst);
    *state.logger_config.write().unwrap() = parsed.logger_config.clone();

    let mut cols = parsed.organizer_collections.clone();
    if !cols.iter().any(|c| c.eq_ignore_ascii_case("inbox")) {
        cols.insert(0, "Inbox".to_string());
    }
    *state.organizer_collections.write().unwrap() = cols;

    let mut org_idx: Vec<(u64, Arc<OrganizerItem>)> = Vec::with_capacity(parsed.organizer_items.len());
    let mut org_core: Vec<Arc<OrganizerItem>> = Vec::with_capacity(parsed.organizer_items.len());
    let mut org_col_map: HashMap<u64, String> = HashMap::new();
    for item in &parsed.organizer_items {
        max_id = max_id.max(item.id.saturating_add(1));
        let col = if item.collection.trim().is_empty() {
            "Inbox".to_string()
        } else {
            item.collection.trim().to_string()
        };
        ensure_collection_registered(state, &col);
        let req_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.request_raw_b64.as_bytes())
            .unwrap_or_default();
        let resp_bytes = base64::engine::general_purpose::STANDARD
            .decode(item.response_raw_b64.as_bytes())
            .unwrap_or_default();
        let mut org = OrganizerItem::new();
        org.collection = Some(col.clone());
        org.source_tool = item.tool.clone();
        org.status = Some(item.status.clone());
        org.notes = item.notes.clone();
        org.service = HttpService::parse(&item.host);
        org.request = Some(HttpMessage::new(req_bytes));
        org.response = Some(HttpMessage::new(resp_bytes));
        org.time = item.time;
        let arc = Arc::new(org);
        org_col_map.insert(item.id, col);
        org_core.push(Arc::clone(&arc));
        org_idx.push((item.id, arc));
    }
    *state.organizer_item_collection.write().unwrap() = org_col_map;
    *state.organizer_index.lock().unwrap() = org_idx;
    state.ctx.organizer().restore(Some(&org_core));

    state
        .browser_noise_enabled
        .store(parsed.browser_noise_enabled, Ordering::SeqCst);
    *state.browser_noise_hosts.write().unwrap() =
        normalize_noise_hosts(parsed.browser_noise_hosts.clone());
    let restored_start = parsed.browser_start_url.trim();
    *state.browser_start_url.write().unwrap() =
        if restored_start.is_empty() || restored_start.eq_ignore_ascii_case("about:blank") {
            crate::browser_home::BUILTIN_START_PAGE_TOKEN.to_string()
        } else {
            restored_start.to_string()
        };
    sync_effective_tls_passthrough(state);

    state.next_id.store(max_id, Ordering::SeqCst);
    *state.workspace_state.write().unwrap() = parsed.workspace_state.clone();
    if let Some(ref tcp_saved) = parsed.tcp_session {
        crate::tcp_proxy::restore_tcp_session(state, tcp_saved);
    }
    if let Some(ref surface_saved) = parsed.attack_surface {
        state.attack_surface.restore_saved(surface_saved);
    } else {
        state.attack_surface.bump_and_emit("project_loaded");
    }

    // Persist restored v1 entries into the fresh temporary redb store so live body offloading
    // works immediately; the original v1 file on disk stays untouched until the user saves,
    // at which point save_project_to_path atomically upgrades it to compacted .rsuite v2.
    let _ = sync_live_stores_to_db(state);

    let canonical = display_canonical_path(path);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
    let display_name = project_display_name(&parsed.name, &canonical);
    {
        let mut proj = state.project.write().unwrap();
        proj.mode = "disk".to_string();
        proj.name = display_name.clone();
        proj.file_path = Some(canonical.to_string_lossy().to_string());
        proj.auto_save = auto_save;
        proj.dirty = false;
        proj.created_at = parsed.created_at;
        proj.last_saved_at_ms = Some(parsed.updated_at);
        proj.file_size_bytes = file_size;
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(&store_path, &display_name, &canonical, parsed.entries.len());

    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: parsed.workspace_state,
        recent_projects: load_recent_entries_from(&store_path),
    })
}

// ---- Tauri Commands ----

#[tauri::command]
pub fn project_startup_info(state: State<'_, Arc<AppState>>) -> ProjectStartupInfoDto {
    let recents = load_recent_entries_from(&recent_projects_store_path());
    ProjectStartupInfoDto {
        default_dir: default_projects_dir().to_string_lossy().to_string(),
        default_project_name: default_project_name(),
        current_session: current_session_dto(&state),
        recent_projects: recents,
    }
}

fn restore_managed_tcp_capture_if_enabled(state: &Arc<AppState>) {
    // Retire any legacy separate :1080 listener from older project files; unified :8080 handles all protocols
    crate::tcp_proxy::stop_managed_socks5_listener(state);
    crate::mcp::notify_proxy_topology_changed(state);
}

#[tauri::command]
pub fn project_start_temporary(
    state: State<'_, Arc<AppState>>,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fresh_temp = state.project_db.create_fresh_temporary()?;
    let old_session = state.project_db.swap_session(fresh_temp);
    clear_live_session_stores(&state);
    old_session.shutdown_writer();
    restore_managed_tcp_capture_if_enabled(&state);
    if pause_intercept {
        state.proxy.intercepting_enabled.store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }
    let now = now_epoch_ms();
    {
        let mut proj = state.project.write().unwrap();
        *proj = ProjectSessionState {
            mode: "temporary".to_string(),
            name: "Temporary project".to_string(),
            file_path: None,
            auto_save: false,
            dirty: false,
            created_at: now,
            last_saved_at_ms: None,
            file_size_bytes: 0,
        };
    }
    Ok(ProjectOpenResultDto {
        session: current_session_dto(&state),
        workspace_state: serde_json::Value::Null,
        recent_projects: load_recent_entries_from(&recent_projects_store_path()),
    })
}

fn create_disk_project_at_path(
    state: &Arc<AppState>,
    name: &str,
    target: &Path,
    auto_save: bool,
    pause_intercept: bool,
    recent_store: Option<&Path>,
) -> Result<ProjectOpenResultDto, String> {
    let _save_guard = PROJECT_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_epoch_ms();
    let display_name = project_display_name(name, target);
    // Stage the empty initial v2 `.rsuite` redb file at a sibling temp path BEFORE clearing live
    // session stores or releasing the active DB lock so a write failure never wipes the active
    // session or leaves the old `.rsuite` pointer armed for auto-save overwrite.
    let header = crate::project_db::ProjectDbHeader {
        name: display_name.clone(),
        created_at: now,
        updated_at: now,
    };
    let empty_state = build_project_db_state_snapshot(state, true);
    let staged_tmp =
        crate::project_db::ProjectDbSession::stage_empty_disk_temp(target, &header, &empty_state)?;

    // On Windows, `redb` holds an exclusive LockFileEx handle on the active disk `.rsuite` file.
    // If overwriting the active disk project itself, release its lock only AFTER staging succeeded.
    let mut released_active_disk = false;
    {
        let active = state.project_db.active();
        if !active.is_temp() && same_path(active.path(), target) {
            if let Err(err) = state.project_db.reset_to_fresh_temporary() {
                let _ = fs::remove_file(&staged_tmp);
                return Err(err);
            }
            released_active_disk = true;
        }
    }

    let next_session =
        match crate::project_db::ProjectDbSession::finalize_staged_disk(&staged_tmp, target) {
            Ok(s) => s,
            Err(err) => {
                if released_active_disk {
                    let mut proj = state.project.write().unwrap();
                    proj.mode = "temporary".to_string();
                    proj.file_path = None;
                    proj.auto_save = false;
                }
                return Err(err);
            }
        };

    let canonical = display_canonical_path(target);
    let file_size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);

    let old_session = state.project_db.swap_session(next_session);
    clear_live_session_stores(state);
    old_session.shutdown_writer();
    restore_managed_tcp_capture_if_enabled(state);
    if pause_intercept {
        state.proxy.intercepting_enabled.store(false, Ordering::SeqCst);
        state.proxy.intercept_queue().release_all();
    }
    {
        let mut proj = state.project.write().unwrap();
        *proj = ProjectSessionState {
            mode: "disk".to_string(),
            name: display_name.clone(),
            file_path: Some(canonical.to_string_lossy().to_string()),
            auto_save,
            dirty: false,
            created_at: now,
            last_saved_at_ms: Some(now),
            file_size_bytes: file_size,
        };
    }

    let store_path = recent_store
        .map(|p| p.to_path_buf())
        .unwrap_or_else(recent_projects_store_path);
    record_recent_entry_in(&store_path, &display_name, &canonical, 0);
    Ok(ProjectOpenResultDto {
        session: current_session_dto(state),
        workspace_state: serde_json::Value::Null,
        recent_projects: load_recent_entries_from(&store_path),
    })
}

#[tauri::command]
pub fn project_create_disk(
    state: State<'_, Arc<AppState>>,
    name: String,
    file_path: String,
    auto_save: bool,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let target = normalize_project_path(&file_path)?;
    create_disk_project_at_path(&state, &name, &target, auto_save, pause_intercept, None)
}

#[tauri::command]
pub fn project_open_disk(
    state: State<'_, Arc<AppState>>,
    file_path: String,
    auto_save: bool,
    pause_intercept: bool,
) -> Result<ProjectOpenResultDto, String> {
    let target = normalize_project_path(&file_path)?;
    let res = load_project_from_path(&state, &target, auto_save, pause_intercept, None)?;
    restore_managed_tcp_capture_if_enabled(&state);
    Ok(res)
}

#[tauri::command]
pub fn project_save(
    state: State<'_, Arc<AppState>>,
    workspace_state: Option<serde_json::Value>,
) -> Result<ProjectSessionDto, String> {
    if let Some(ws) = workspace_state {
        *state.workspace_state.write().unwrap() = ws;
    }
    let (mode, path_opt, name, auto_save) = {
        let proj = state.project.read().unwrap();
        (
            proj.mode.clone(),
            proj.file_path.clone(),
            proj.name.clone(),
            proj.auto_save,
        )
    };
    if mode != "disk" {
        return Err("Temporary project has no disk file yet. Use Save As.".to_string());
    }
    let path_str = path_opt.ok_or_else(|| "Project file path is missing.".to_string())?;
    save_project_to_path(&state, Path::new(&path_str), &name, auto_save, None)
}

#[tauri::command]
pub fn project_save_as(
    state: State<'_, Arc<AppState>>,
    name: String,
    file_path: String,
    auto_save: bool,
    workspace_state: Option<serde_json::Value>,
) -> Result<ProjectOpenResultDto, String> {
    if let Some(ws) = workspace_state {
        *state.workspace_state.write().unwrap() = ws;
    }
    let target = normalize_project_path(&file_path)?;
    let session = save_project_to_path(&state, &target, &name, auto_save, None)?;
    let ws = state.workspace_state.read().unwrap().clone();
    Ok(ProjectOpenResultDto {
        session,
        workspace_state: ws,
        recent_projects: load_recent_entries_from(&recent_projects_store_path()),
    })
}

#[tauri::command]
pub fn project_sync_workspace(
    state: State<'_, Arc<AppState>>,
    workspace_state: serde_json::Value,
) {
    *state.workspace_state.write().unwrap() = workspace_state;
    mark_project_dirty(&state);
}

#[tauri::command]
pub fn project_remove_recent(file_path: String) -> Vec<RecentProjectDto> {
    remove_recent_entry_from(&recent_projects_store_path(), &file_path)
}

#[cfg(test)]
pub(crate) fn unique_test_temp_dir(prefix: &str) -> PathBuf {
    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "{}-{}-{}-{}",
        prefix,
        std::process::id(),
        now_epoch_ms(),
        seq
    ))
}

#[tauri::command]
pub async fn project_pick_file(
    mode: String,
    default_name: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        project_pick_file_blocking(mode, default_name, default_dir)
    })
    .await
    .map_err(|e| format!("File picker task failed: {}", e))?
}

fn project_pick_file_blocking(
    mode: String,
    default_name: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let dir = default_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_projects_dir);
        if mode == "save" {
            let _ = fs::create_dir_all(&dir);
        }
        let mut cmd = Command::new("/usr/bin/osascript");
        if mode == "save" {
            let fname = default_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    if s.ends_with(".rsuite") {
                        s.to_string()
                    } else {
                        format!("{}.rsuite", s)
                    }
                })
                .unwrap_or_else(|| format!("{}.rsuite", default_project_name()));
            cmd.args([
                "-e",
                "on run argv",
                "-e",
                "POSIX path of (choose file name with prompt \"Save Rust Suite project\" default name (item 1 of argv) default location (POSIX file (item 2 of argv)))",
                "-e",
                "end run",
                "--",
            ])
            .arg(&fname)
            .arg(&dir);
        } else {
            let loc = if dir.is_dir() { dir } else { user_home() };
            cmd.args([
                "-e",
                "on run argv",
                "-e",
                "POSIX path of (choose file with prompt \"Open Rust Suite project\" default location (POSIX file (item 1 of argv)))",
                "-e",
                "end run",
                "--",
            ])
            .arg(&loc);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to invoke file picker: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // User pressed Cancel (-128)
            if stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
                return Ok(None);
            }
            return Err(stderr.trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const SAVE_PS_SCRIPT: &str = "\
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
            Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.SaveFileDialog; \
            $d.Title = 'Save Rust Suite project'; \
            $d.Filter = 'Rust Suite Project (*.rsuite)|*.rsuite|All files (*.*)|*.*'; \
            $d.DefaultExt = 'rsuite'; \
            if ($env:RS_PICK_DIR) { $d.InitialDirectory = $env:RS_PICK_DIR }; \
            if ($env:RS_PICK_NAME) { $d.FileName = $env:RS_PICK_NAME }; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Write($d.FileName) }";
        const OPEN_PS_SCRIPT: &str = "\
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
            Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.OpenFileDialog; \
            $d.Title = 'Open Rust Suite project'; \
            $d.Filter = 'Rust Suite Project (*.rsuite)|*.rsuite|All files (*.*)|*.*'; \
            if ($env:RS_PICK_DIR) { $d.InitialDirectory = $env:RS_PICK_DIR }; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Write($d.FileName) }";
        let dir = default_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_projects_dir);
        if mode == "save" {
            let _ = fs::create_dir_all(&dir);
        }
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-STA",
            "-Command",
            if mode == "save" {
                SAVE_PS_SCRIPT
            } else {
                OPEN_PS_SCRIPT
            },
        ])
        .env("RS_PICK_DIR", &dir)
        .creation_flags(CREATE_NO_WINDOW);
        if mode == "save" {
            let fname = default_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    if s.ends_with(".rsuite") {
                        s.to_string()
                    } else {
                        format!("{}.rsuite", s)
                    }
                })
                .unwrap_or_else(|| format!("{}.rsuite", default_project_name()));
            cmd.env("RS_PICK_NAME", &fname);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to invoke Windows file picker: {}", e))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (mode, default_name, default_dir);
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) mod project_tests {
    use super::*;

    pub(crate) fn make_test_state() -> Arc<AppState> {
        rustsuite_core::core::settings::Settings::enable_test_store();
        let ctx = SuiteContext::new_isolated();
        let tmp_ca = unique_test_temp_dir("rustsuite-proj-ca");
        let _ = fs::create_dir_all(&tmp_ca);
        let proxy = ProxyServer::new(ctx.clone(), &tmp_ca).expect("proxy init");
        Arc::new(AppState {
            ctx,
            proxy: Arc::clone(&proxy),
            next_id: AtomicU64::new(100),
            entry_index: Mutex::new(Vec::new()),
            ws_index: Mutex::new(Vec::new()),
            pending_index: Mutex::new(Vec::new()),
            organizer_index: Mutex::new(Vec::new()),
            active_attacks: Mutex::new(HashMap::new()),
            logging_enabled: AtomicBool::new(true),
            highlights: RwLock::new(HashMap::new()),
            deleted_ids: RwLock::new(HashSet::new()),
            tls_passthrough: RwLock::new(Vec::new()),
            tls_passthrough_auto_add: AtomicBool::new(false),
            logger_config: RwLock::new(LoggerConfigDto::default()),
            listener_ids: Mutex::new(vec![0]),
            listener_meta: RwLock::new(HashMap::new()),
            organizer_collections: RwLock::new(vec!["Inbox".to_string()]),
            organizer_item_collection: RwLock::new(HashMap::new()),
            sni_override_lock: Mutex::new(()),
            browser_noise_enabled: AtomicBool::new(true),
            browser_noise_hosts: RwLock::new(default_browser_noise_hosts()),
            browser_start_url: RwLock::new("about:blank".to_string()),
            browser_cdp: Arc::new(crate::browser_cdp::BrowserCdpState::default()),
            suppressed_noise_count: AtomicU64::new(0),
            project: RwLock::new(ProjectSessionState::default()),
            project_db: Arc::new(crate::project_db::ProjectDbManager::new_ephemeral_for_tests()),
            workspace_state: RwLock::new(serde_json::Value::Null),
            mcp: Arc::new(crate::mcp::McpManager::new(
                crate::mcp::McpConfigDto::default(),
            )),
            tcp: Arc::new(crate::tcp_proxy::TcpProxyManager::new()),
            attack_surface: Arc::new(crate::attack_surface::AttackSurfaceManager::new()),
            tun: Arc::new(crate::tun_capture::TunManager::new(false)),
        })
    }

    #[test]
    fn project_round_trip_persists_entries_scope_organizer_and_workspace() {
        let dir = unique_test_temp_dir("rustsuite-proj-test");
        fs::create_dir_all(&dir).unwrap();
        let proj_file = dir.join("acme-engagement.rsuite");
        let recent_store = dir.join("recent.json");

        let state_a = make_test_state();
        let svc = HttpService::new("api.acme.test".to_string(), 443, true);
        let req = HttpMessage::new(b"POST /v1/login HTTP/1.1\r\nHost: api.acme.test\r\n\r\n{\"u\":\"admin\"}".to_vec());
        let resp = HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
        entry.set_response(Some(resp));
        entry.set_notes(Some("Verify MFA bypass".to_string()));
        entry.set_highlight(Some("orange".to_string()));
        state_a.entry_index.lock().unwrap().push((105, entry.clone()));
        state_a
            .highlights
            .write()
            .unwrap()
            .insert(105, Some("orange".to_string()));

        let ws = WebSocketMessage::new(
            7,
            Some("wss://api.acme.test".to_string()),
            WsDirection::C2s,
            WsOp::Text,
            Some(b"{\"ping\":1}".to_vec()),
            false,
        );
        state_a.ws_index.lock().unwrap().push((106, ws));

        apply_scope_rules(
            &state_a,
            &[ScopeRuleDto {
                id: "inc-0".to_string(),
                enabled: true,
                kind: "include".to_string(),
                prefix: "https://api.acme.test".to_string(),
                include_subdomains: true,
            }],
        );
        *state_a.workspace_state.write().unwrap() = serde_json::json!({
            "activeTool": "repeater",
            "repeaterTabs": [{ "id": "rep-1", "title": "Login probe" }]
        });

        // Also seed a TCP listener with custom XOR codec + per-connection override to verify .rsuite TCP persistence!
        let mut hts_codec = crate::tcp_proxy::TcpCodecConfigDto::default();
        hts_codec.enabled = true;
        hts_codec.both.stages = vec![crate::tcp_proxy::TcpCodecStageDto {
            kind: "xor".to_string(),
            key: "hts-key-2026".to_string(),
            ..crate::tcp_proxy::TcpCodecStageDto::default()
        }];
        let tcp_l = crate::tcp_proxy::add_and_start_listener(
            &state_a,
            crate::tcp_proxy::TcpListenerConfigDto {
                name: "HTS Encrypted".to_string(),
                mode: "forward".to_string(),
                bind_host: "127.0.0.1".to_string(),
                listen_port: 9100,
                target_host: "hts.internal".to_string(),
                target_port: 9100,
                client_tls: false,
                upstream_tls: false,
                protocol: "raw".to_string(),
                framing: "len2_be".to_string(),
                codec: hts_codec,
            },
            false,
        )
        .expect("seed tcp listener");
        let mut conn_ov = std::collections::BTreeMap::new();
        conn_ov.insert(
            "session_key".to_string(),
            crate::tcp_proxy::TcpKeyValueDto {
                value: "deadbeef".to_string(),
                encoding: "hex".to_string(),
            },
        );
        let _ = crate::tcp_proxy::set_tcp_connection_keys(&state_a, 7, conn_ov, false);

        let saved = save_project_to_path(&state_a, &proj_file, "Acme Pentest", true, Some(&recent_store))
            .expect("save should succeed");
        assert_eq!(saved.mode, "disk");
        assert_eq!(saved.name, "Acme Pentest");
        assert_eq!(saved.entry_count, 1);
        assert_eq!(saved.ws_count, 1);
        assert!(!saved.dirty);
        assert!(saved.file_size_bytes > 0);

        // Also verify legacy v1 gzip-compressed AND uncompressed plain-JSON .rsuite files still load cleanly!
        let legacy_snap = build_project_file_snapshot(&state_a, "Legacy Acme", now_epoch_ms());
        let legacy_gz_bytes = encode_project_file(&legacy_snap).expect("encode legacy v1 gz");
        assert!(legacy_gz_bytes.len() >= 2 && legacy_gz_bytes[0] == 0x1f && legacy_gz_bytes[1] == 0x8b);
        let legacy_gz_file = dir.join("legacy-v1-gz.rsuite");
        fs::write(&legacy_gz_file, &legacy_gz_bytes).unwrap();
        let legacy_plain_file = dir.join("legacy-v1-plain.rsuite");
        let plain_json = serde_json::to_vec(&legacy_snap).unwrap();
        fs::write(&legacy_plain_file, &plain_json).unwrap();
        let legacy_recent = dir.join("recent-legacy.json");
        let state_legacy_gz = make_test_state();
        let loaded_legacy_gz = load_project_from_path(&state_legacy_gz, &legacy_gz_file, false, true, Some(&legacy_recent))
            .expect("legacy v1 gzip .rsuite must load cleanly");
        assert_eq!(loaded_legacy_gz.session.entry_count, 1);
        let state_legacy = make_test_state();
        let loaded_legacy = load_project_from_path(&state_legacy, &legacy_plain_file, false, true, Some(&legacy_recent))
            .expect("legacy plain JSON .rsuite must load cleanly");
        assert_eq!(loaded_legacy.session.entry_count, 1);

        // Close state_a's disk DB handle (simulating app exit) before probing magic bytes
        // (Windows redb holds a mandatory LockFileEx lock while open) and reopening from a fresh AppState
        state_a.project_db.reset_to_fresh_temporary().unwrap();
        // Saved .rsuite v2 files must be single-file redb databases (magic `redb\x1A\n\xA9\r\n`)
        assert!(crate::project_db::is_redb_project_file(&proj_file));

        let state_b = make_test_state();
        let loaded = load_project_from_path(&state_b, &proj_file, true, true, Some(&recent_store))
            .expect("load should succeed");
        assert_eq!(loaded.session.name, "Acme Pentest");
        assert_eq!(loaded.session.entry_count, 1);
        assert_eq!(loaded.session.ws_count, 1);
        assert_eq!(
            loaded.workspace_state["activeTool"].as_str(),
            Some("repeater")
        );

        let idx_b = state_b.entry_index.lock().unwrap();
        assert_eq!(idx_b.len(), 1);
        assert_eq!(idx_b[0].0, 105);
        // v2 redb open must keep HTTP body bytes off the heap until requested on demand!
        assert_eq!(idx_b[0].1.resident_bytes(), 0);
        assert_eq!(idx_b[0].1.notes(), "Verify MFA bypass");
        assert_eq!(idx_b[0].1.status(), 200);
        assert_eq!(idx_b[0].1.method(), "POST");
        let lazy_req = idx_b[0].1.request().expect("on-demand lazy request load");
        assert!(String::from_utf8_lossy(lazy_req.raw()).contains("/v1/login"));

        let scope_b = snapshot_scope_rules(&state_b);
        assert_eq!(scope_b.len(), 1);
        assert_eq!(scope_b[0].kind, "include");

        let tcp_listeners_b = crate::tcp_proxy::list_tcp_listeners(&state_b);
        assert_eq!(tcp_listeners_b.len(), 1);
        assert_eq!(tcp_listeners_b[0].id, tcp_l.id);
        assert_eq!(tcp_listeners_b[0].name, "HTS Encrypted");
        assert!(tcp_listeners_b[0].codec.enabled);
        assert_eq!(tcp_listeners_b[0].codec_summary, "XOR");
        let conn_keys_b = crate::tcp_proxy::get_tcp_connection_keys(&state_b, 7);
        assert_eq!(conn_keys_b.overrides.get("session_key").unwrap().value, "deadbeef");

        let recents = load_recent_entries_from(&recent_store);
        assert_eq!(recents.len(), 1);
        assert!(recents[0].exists);
        assert_eq!(recents[0].entry_count, 1);

        let after_rm = remove_recent_entry_from(&recent_store, &recents[0].file_path);
        assert!(after_rm.is_empty());

        let _ = state_b.project_db.reset_to_fresh_temporary();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_project_path_appends_rsuite_extension() {
        let p = normalize_project_path("/tmp/demo-engagement").unwrap();
        assert_eq!(p.extension().and_then(|s| s.to_str()), Some("rsuite"));
        let p2 = normalize_project_path("/tmp/custom.json").unwrap();
        assert_eq!(p2.extension().and_then(|s| s.to_str()), Some("json"));
        assert!(normalize_project_path("   ").is_err());
    }

    #[test]
    fn create_disk_failure_preserves_live_session_and_previous_disk_project_pointer() {
        let dir = unique_test_temp_dir("rustsuite-proj-create-fail");
        fs::create_dir_all(&dir).unwrap();
        let old_proj = dir.join("existing.rsuite");
        let recent_store = dir.join("recent.json");

        let state = make_test_state();
        let svc = HttpService::new("bank.example.test".to_string(), 443, true);
        let req = HttpMessage::new(b"GET /account HTTP/1.1\r\nHost: bank.example.test\r\n\r\n".to_vec());
        let entry = LogEntry::new("Proxy".to_string(), svc, Some(req));
        state.entry_index.lock().unwrap().push((501, entry));
        save_project_to_path(&state, &old_proj, "Existing Engagement", true, Some(&recent_store))
            .expect("save existing project");
        let old_len_before = fs::metadata(&old_proj).unwrap().len();

        // Attempt to create a new disk project at a target path that is an existing directory (forces rename failure)
        let bad_target = dir.join("not-a-file.rsuite");
        fs::create_dir_all(&bad_target).unwrap();
        let err = create_disk_project_at_path(&state, "Broken New", &bad_target, true, true, Some(&recent_store));
        assert!(err.is_err(), "creating project over directory must fail");

        // Live session stores and previous disk pointer must be completely intact
        assert_eq!(state.entry_index.lock().unwrap().len(), 1);
        let proj = state.project.read().unwrap().clone();
        assert_eq!(proj.mode, "disk");
        assert_eq!(proj.name, "Existing Engagement");
        assert_eq!(
            proj.file_path.as_deref(),
            Some(display_canonical_path(&old_proj).to_string_lossy().as_ref())
        );

        // Simulating auto-save on exit must keep the existing entry rather than wiping the previous .rsuite file
        save_project_to_path(&state, &old_proj, &proj.name, proj.auto_save, Some(&recent_store))
            .expect("re-saving previous project must keep live entries");
        state.project_db.reset_to_fresh_temporary().unwrap();
        let verify_state = make_test_state();
        let reopened = load_project_from_path(&verify_state, &old_proj, false, true, Some(&recent_store))
            .expect("existing .rsuite must remain intact");
        assert_eq!(reopened.session.entry_count, 1);
        assert!(old_len_before > 0);

        verify_state.project_db.reset_to_fresh_temporary().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_project_rejects_gzip_decompression_bomb() {
        let dir = unique_test_temp_dir("rustsuite-proj-gzbomb");
        fs::create_dir_all(&dir).unwrap();
        let bomb_path = dir.join("bomb.rsuite");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![b' '; 256 * 1024];
        std::io::Write::write_all(&mut gz, &zeros).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(compressed.len() < 4096, "compressed bomb should be tiny");
        fs::write(&bomb_path, &compressed).unwrap();

        let res = read_project_file_bounded(&bomb_path, 1024 * 1024, 32 * 1024);
        assert!(res.is_err());
        let msg = res.err().unwrap();
        assert!(msg.contains("maximum uncompressed size"), "unexpected error: {}", msg);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_roundtrip_and_append_preserve_subdomains_flag_and_advanced_rules() {
        let dir = unique_test_temp_dir("rustsuite-proj-scope");
        fs::create_dir_all(&dir).unwrap();
        let proj_file = dir.join("scope.rsuite");
        let recent_store = dir.join("recent.json");

        let state_a = make_test_state();
        apply_scope_rules(
            &state_a,
            &[
                ScopeRuleDto {
                    id: "inc-0".to_string(),
                    enabled: true,
                    kind: "include".to_string(),
                    prefix: "https://exact.example.test".to_string(),
                    include_subdomains: false,
                },
                ScopeRuleDto {
                    id: "exc-0".to_string(),
                    enabled: true,
                    kind: "exclude".to_string(),
                    prefix: "https://exact.example.test/logout".to_string(),
                    include_subdomains: false,
                },
            ],
        );
        // Add an advanced regex exclude rule directly to Scope
        state_a
            .ctx
            .scope()
            .exclude()
            .write()
            .unwrap()
            .push(ScopeRule::of("https", r"^exact\.example\.test$", "^443$", r"/admin/.*"));

        // snapshot_scope_rules must report include_subdomains: false (not hardcoded true)
        let snap = snapshot_scope_rules(&state_a);
        assert_eq!(snap.len(), 3);
        assert!(!snap[0].include_subdomains);
        assert!(!snap[1].include_subdomains);

        // append_scope_rules must preserve both exact-host and advanced rules
        append_scope_rules(
            &state_a,
            &[ScopeRuleDto {
                id: "inc-1".to_string(),
                enabled: true,
                kind: "include".to_string(),
                prefix: "https://api.example.test".to_string(),
                include_subdomains: true,
            }],
        );
        assert_eq!(state_a.ctx.scope().include().read().unwrap().len(), 2);
        assert_eq!(state_a.ctx.scope().exclude().read().unwrap().len(), 2);

        // Save and reload .rsuite
        save_project_to_path(&state_a, &proj_file, "Scope Test", false, Some(&recent_store))
            .expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&proj_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, ".rsuite file must be owner-only 0600");
        }

        state_a.project_db.reset_to_fresh_temporary().unwrap();
        let state_b = make_test_state();
        load_project_from_path(&state_b, &proj_file, false, true, Some(&recent_store))
            .expect("load");
        let scope_b = state_b.ctx.scope();
        let exact_svc = HttpService::new("exact.example.test".to_string(), 443, true);
        let sub_svc = HttpService::new("sub.exact.example.test".to_string(), 443, true);
        assert!(scope_b.is_in_scope(Some(&exact_svc), Some("/home")));
        assert!(
            !scope_b.is_in_scope(Some(&sub_svc), Some("/home")),
            "include_subdomains=false must NOT widen to subdomains after save/load"
        );
        assert!(
            !scope_b.is_in_scope(Some(&exact_svc), Some("/admin/delete")),
            "advanced regex exclude rule must survive save/load"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
