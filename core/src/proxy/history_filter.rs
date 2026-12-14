//! The display filter applied to a history or site-map table.
//!
//! It holds two independent searches: `url_search` is the fast URL-only search,
//! while `search_term` searches the full request and response. Everything else
//! is a structural filter; `hide_empty_folders` is read by the site map alone.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::core::log_entry::LogEntry;
use crate::core::scope::Scope;
use crate::core::settings::Settings;
use crate::core::{bytes, debug};
use crate::script::api::http_request::HttpRequest;
use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::http_response::HttpResponse;
use crate::script::api::utilities::Utilities;
use crate::script::enabled_scripts::EnabledScripts;
use crate::script::filter_fn::FilterFn;
use crate::script::filter_run::{self, Outcome};
use crate::script::script_compiler::{self, ScriptCompiler};
use crate::script::script_kind::ScriptKind;

/// What Script mode starts with: every item shown.
pub const DEFAULT_SCRIPT: &str = "return true;";

// Note: Java's Pattern is either the linear regex engine or, for the lookaround and
// backreferences that engine rejects, fancy_regex. Both retain Pattern.find's search-anywhere use.
enum CompiledPattern {
    Linear(regex::Regex),
    Fancy(fancy_regex::Regex),
}

#[derive(Default)]
struct PatternCache {
    compiled: Option<CompiledPattern>,
    compiled_for: Option<String>,
    compiled_case: bool,
}

// Note: FilterRun's worker thread needs owned, Send values. This adapter keeps the exact
// compiled FilterFn and Utilities objects shared through Arc, as Java's references do; the
// Utilities argument supplied by FilterRun is unused in favour of that same shared object.
struct SharedFilterRun {
    r#fn: Arc<dyn FilterFn + Send + Sync>,
    utilities: Arc<Utilities>,
}

impl FilterFn for SharedFilterRun {
    // Note: delegates to the shared Java-equivalent objects; no additional filter behaviour.
    fn matches(
        &self,
        request_response: &HttpRequestResponse,
        _utilities: &Utilities,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        self.r#fn.matches(request_response, &self.utilities)
    }
}

#[derive(Serialize, Deserialize)]
pub struct HistoryFilter {
    // serialVersionUID has no Rust counterpart: Java serialization only.

    // Structural filters.
    pub in_scope_only: bool,
    pub hide_without_responses: bool,
    pub hide_not_found: bool,
    pub parameterised_only: bool,
    pub show_html: bool,
    pub show_script: bool,
    pub show_xml: bool,
    pub show_json: bool,
    pub show_css: bool,
    pub show_images: bool,
    pub show_other_text: bool,
    pub show_other_binary: bool,
    pub show2xx: bool,
    pub show3xx: bool,
    pub show4xx: bool,
    pub show5xx: bool,
    pub ext_show_only_on: bool,
    pub ext_hide_on: bool,
    pub ext_show_only: String,
    pub ext_hide: String,
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub hide_empty_folders: bool,

    // Fast URL search (the quick box). Option preserves Java's nullable String.
    pub url_search: Option<String>,

    // Thorough full-text search (the filter popup). Option preserves Java's nullable String.
    pub search_term: Option<String>,
    pub search_regex: bool,
    pub search_case_sensitive: bool,
    pub search_negative: bool,

    #[serde(skip)]
    // Note: transient Scope is a shared, nullable reference; Arc preserves copy semantics.
    pub scope: Option<Arc<Scope>>,

    /// Script mode: the script decides what is shown, in place of the settings above.
    /// The quick URL search still applies.
    pub script_mode: bool,
    /// Option preserves Java's nullable script text.
    pub script: Option<String>,
    #[serde(skip)]
    // Note: transient compiled FilterFn is shared by copies and compared by identity. Arc
    // supplies Java's reference semantics; Send + Sync are required by FilterRun's worker thread.
    pub script_fn: RwLock<Option<Arc<dyn FilterFn + Send + Sync>>>,
    #[serde(skip)]
    // Note: transient Utilities is created on first use and shared with every worker run.
    utilities: OnceLock<Arc<Utilities>>,
    #[serde(skip)]
    // Note: the transient flag is atomic so test(&self) retains Java's lazy field writes.
    script_tried: AtomicBool,
    /// Whether a script restored by copy_from_project may be compiled on first use.
    #[serde(skip)]
    // Note: Java transient field; it is set only through &mut copy methods.
    script_may_compile: bool,
    #[serde(skip)]
    // Note: Java's volatile transient reference becomes a RwLock; Arc::ptr_eq is `==`.
    script_stuck: RwLock<Option<Arc<dyn FilterFn + Send + Sync>>>,

    #[serde(skip)]
    // Note: Java's transient compiled/compiledFor/compiledCase fields are grouped behind one
    // mutex so pattern() can rebuild and return the same consistent cache from a read-only test().
    compiled: Mutex<PatternCache>,
}

impl HistoryFilter {
    // Note: Java's implicit public no-arg constructor; field initializers carry over.
    pub fn new() -> HistoryFilter {
        HistoryFilter {
            in_scope_only: false,
            hide_without_responses: false,
            hide_not_found: false,
            parameterised_only: false,
            show_html: true,
            show_script: true,
            show_xml: true,
            show_json: true,
            show_css: true,
            show_images: true,
            show_other_text: true,
            show_other_binary: true,
            show2xx: true,
            show3xx: true,
            show4xx: true,
            show5xx: true,
            ext_show_only_on: false,
            ext_hide_on: false,
            ext_show_only: "asp,aspx,jsp,php".to_string(),
            ext_hide: "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg".to_string(),
            notes_only: false,
            highlighted_only: false,
            hide_empty_folders: false,
            url_search: Some(String::new()),
            search_term: Some(String::new()),
            search_regex: false,
            search_case_sensitive: false,
            search_negative: false,
            scope: None,
            script_mode: false,
            script: Some(DEFAULT_SCRIPT.to_string()),
            script_fn: RwLock::new(None),
            utilities: OnceLock::new(),
            script_tried: AtomicBool::new(false),
            script_may_compile: false,
            script_stuck: RwLock::new(None),
            compiled: Mutex::new(PatternCache::default()),
        }
    }

    /// A filter that hides nothing: the Logger's starting point.
    pub fn everything() -> HistoryFilter {
        HistoryFilter::new()
    }

    /// The site map's starting filter: not-found items, stylesheets, images, binaries, 4xx and empty folders hidden.
    pub fn site_map_defaults() -> HistoryFilter {
        let mut f = HistoryFilter::new();
        f.hide_not_found = true;
        f.show_css = false;
        f.show_images = false;
        f.show_other_binary = false;
        f.show4xx = false;
        f.hide_empty_folders = true;
        f
    }

    /// The proxy history's starting filter: stylesheets, images and static-asset extensions hidden.
    pub fn proxy_defaults() -> HistoryFilter {
        let mut f = HistoryFilter::new();
        f.show_css = false;
        f.show_images = false;
        f.ext_hide_on = true;
        f
    }

    pub fn test(&self, e: &LogEntry) -> bool {
        // Fast URL search first: it rejects the most rows for the least work.
        if let Some(url_search) = self.url_search.as_deref() {
            if !java_is_blank(url_search) {
                // Note: LogEntry.url() is never null in the Rust core API, so Java's null
                // fallback to "" is already represented by that returned String.
                let url = e.url();
                if !url.to_lowercase().contains(&url_search.to_lowercase()) {
                    return false;
                }
            }
        }

        if self.script_mode {
            return self.script_matches(e);
        }

        if self.in_scope_only
            && (self.scope.is_none() || !self.scope.as_deref().unwrap().is_in_scope_entry(Some(e)))
        {
            return false;
        }
        if self.hide_without_responses && !e.has_response() {
            return false;
        }
        if self.hide_not_found && e.status() == 404 {
            return false;
        }
        if self.parameterised_only && !e.has_parameters() {
            return false;
        }
        if self.notes_only && java_is_blank(&e.notes()) {
            return false;
        }
        if self.highlighted_only && java_is_blank(&e.highlight()) {
            return false;
        }

        let sc = e.status();
        if sc >= 200 && sc < 300 && !self.show2xx {
            return false;
        }
        if sc >= 300 && sc < 400 && !self.show3xx {
            return false;
        }
        if sc >= 400 && sc < 500 && !self.show4xx {
            return false;
        }
        if sc >= 500 && sc < 600 && !self.show5xx {
            return false;
        }

        if e.has_response() {
            let m = e.mime_type();
            if m == "HTML" && !self.show_html {
                return false;
            }
            if m == "script" && !self.show_script {
                return false;
            }
            if m == "XML" && !self.show_xml {
                return false;
            }
            if m == "JSON" && !self.show_json {
                return false;
            }
            if m == "CSS" && !self.show_css {
                return false;
            }
            if m == "images" && !self.show_images {
                return false;
            }
            if m == "other text" && !self.show_other_text {
                return false;
            }
            if m == "other binary" && !self.show_other_binary {
                return false;
            }
        }

        let ext = e.file_extension();
        if self.ext_show_only_on
            && !java_is_blank(&self.ext_show_only)
            && !Self::ext_list_contains(&self.ext_show_only, Some(&ext))
        {
            return false;
        }
        if self.ext_hide_on
            && !java_is_blank(&self.ext_hide)
            && Self::ext_list_contains(&self.ext_hide, Some(&ext))
        {
            return false;
        }

        // Thorough full-text search last: it is the most expensive, and the
        // cheaper filters above have already discarded most rows.
        if let Some(search_term) = self.search_term.as_deref() {
            if !java_is_blank(search_term) {
                let mut hit = self.full_text_match(e);
                if self.search_negative {
                    hit = !hit;
                }
                if !hit {
                    return false;
                }
            }
        }
        true
    }

    fn full_text_match(&self, e: &LogEntry) -> bool {
        let request = e.request();
        let response = e.response();
        let hay = format!(
            "{}\n{}",
            request
                .as_ref()
                .map(|m| bytes::str(Some(m.raw())))
                .unwrap_or_default(),
            response
                .as_ref()
                .map(|m| bytes::str(Some(m.raw())))
                .unwrap_or_default()
        );
        if self.search_regex {
            let p = self.pattern();
            // Note: Java catches StackOverflowError. The linear engine cannot recurse per
            // character; fancy_regex reports its own backtracking/overflow failure, which is the
            // same no-match result here.
            return match &p.compiled {
                Some(CompiledPattern::Linear(p)) => p.is_match(&hay),
                Some(CompiledPattern::Fancy(p)) => p.is_match(&hay).unwrap_or(false),
                None => false,
            };
        }
        let search_term = self.search_term.as_deref().unwrap();
        if self.search_case_sensitive {
            return hay.contains(search_term);
        }
        hay.to_lowercase().contains(&search_term.to_lowercase())
    }

    fn pattern(&self) -> MutexGuard<'_, PatternCache> {
        let mut cache = self.compiled.lock().unwrap_or_else(|e| e.into_inner());
        if cache.compiled.is_none()
            || cache.compiled_for != self.search_term
            || cache.compiled_case != self.search_case_sensitive
        {
            let term = self.search_term.as_deref().unwrap();
            // Note: Pattern.CASE_INSENSITIVE is ASCII-only, hence (?i-u). fancy_regex covers
            // Java-only lookaround/backreferences but rejects -u, so its documented fallback is (?i).
            let flags = if self.search_case_sensitive {
                ""
            } else {
                "(?i-u)"
            };
            cache.compiled = match regex::Regex::new(&format!("{}{}", flags, term)) {
                Ok(p) => Some(CompiledPattern::Linear(p)),
                Err(_) => {
                    let flags = if self.search_case_sensitive {
                        ""
                    } else {
                        "(?i)"
                    };
                    fancy_regex::Regex::new(&format!("{}{}", flags, term))
                        .ok()
                        .map(CompiledPattern::Fancy)
                }
            };
            cache.compiled_for = self.search_term.clone();
            cache.compiled_case = self.search_case_sensitive;
        }
        cache
    }

    fn ext_list_contains(list: &str, ext: Option<&str>) -> bool {
        let ext = ext.unwrap_or("");
        // Note: Java's default \s is the ASCII whitespace set. Empty pieces from consecutive
        // separators are ignored below, just as they are after split("[,\\s]+").
        for part in list.split(|c: char| {
            c == ',' || matches!(c, ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r')
        }) {
            let mut p = java_trim(part).to_lowercase();
            if p.starts_with('.') {
                p = p[1..].to_string();
            }
            if !p.is_empty() && p == ext.to_lowercase() {
                return true;
            }
        }
        false
    }

    /// True when no structural filter and no search is active.
    pub fn is_everything(&self) -> bool {
        !self.in_scope_only
            && !self.hide_without_responses
            && !self.hide_not_found
            && !self.parameterised_only
            && !self.notes_only
            && !self.highlighted_only
            && self.all_mime_shown()
            && self.all_status_shown()
            && !(self.ext_show_only_on && !java_is_blank(&self.ext_show_only))
            && !(self.ext_hide_on && !java_is_blank(&self.ext_hide))
            && self
                .search_term
                .as_deref()
                .map(java_is_blank)
                .unwrap_or(true)
    }

    /// A one-line description of the active structural filter, for the bar.
    pub fn summary(&self) -> String {
        if self.script_mode {
            return "Script mode".to_string();
        }
        let mut parts: Vec<String> = Vec::new();

        let mut items: Vec<String> = Vec::new();
        if self.in_scope_only {
            items.push("out of scope".to_string());
        }
        if self.hide_not_found {
            items.push("not found".to_string());
        }
        if self.hide_without_responses {
            items.push("unanswered".to_string());
        }
        if self.parameterised_only {
            items.push("unparameterised".to_string());
        }
        if !items.is_empty() {
            parts.push(format!("hiding {} items", Self::join(&items)));
        }

        let mut content: Vec<String> = Vec::new();
        if !self.show_html {
            content.push("HTML".to_string());
        }
        if !self.show_script {
            content.push("script".to_string());
        }
        if !self.show_xml {
            content.push("XML".to_string());
        }
        if !self.show_json {
            content.push("JSON".to_string());
        }
        if !self.show_css {
            content.push("CSS".to_string());
        }
        if !self.show_images {
            content.push("image".to_string());
        }
        if !self.show_other_text {
            content.push("other text".to_string());
        }
        if !self.show_other_binary {
            content.push("general binary".to_string());
        }
        if content.len() == 8 {
            parts.push("hiding all content types".to_string());
        } else if !content.is_empty() {
            parts.push(format!("hiding {} content", Self::join(&content)));
        }

        let mut codes: Vec<String> = Vec::new();
        if !self.show2xx {
            codes.push("2xx".to_string());
        }
        if !self.show3xx {
            codes.push("3xx".to_string());
        }
        if !self.show4xx {
            codes.push("4xx".to_string());
        }
        if !self.show5xx {
            codes.push("5xx".to_string());
        }
        if !codes.is_empty() {
            parts.push(format!("hiding {} responses", Self::join(&codes)));
        }

        if self.ext_show_only_on && !java_is_blank(&self.ext_show_only) {
            parts.push(format!(
                "showing only {} extensions",
                self.ext_show_only.replace(',', ", ")
            ));
        }
        if self.ext_hide_on && !java_is_blank(&self.ext_hide) {
            parts.push("hiding specific extensions".to_string());
        }
        if self.notes_only {
            parts.push("showing only items with notes".to_string());
        }
        if self.highlighted_only {
            parts.push("showing only highlighted items".to_string());
        }
        if let Some(search_term) = self.search_term.as_deref() {
            if !java_is_blank(search_term) {
                parts.push(format!(
                    "{} items matching \"{}\"",
                    if self.search_negative {
                        "hiding"
                    } else {
                        "showing only"
                    },
                    search_term
                ));
            }
        }
        if self.hide_empty_folders {
            parts.push("hiding empty folders".to_string());
        }

        if parts.is_empty() {
            return "Showing all items".to_string();
        }
        let s = parts.join("; ");
        let mut chars = s.chars();
        let first = chars.next().unwrap();
        format!("{}{}", java_char_to_upper_case(first), chars.as_str())
    }

    fn join(words: &[String]) -> String {
        if words.len() == 1 {
            return words[0].clone();
        }
        format!(
            "{} and {}",
            words[..words.len() - 1].join(", "),
            words[words.len() - 1]
        )
    }

    fn all_mime_shown(&self) -> bool {
        self.show_html
            && self.show_script
            && self.show_xml
            && self.show_json
            && self.show_css
            && self.show_images
            && self.show_other_text
            && self.show_other_binary
    }

    fn all_status_shown(&self) -> bool {
        self.show2xx && self.show3xx && self.show4xx && self.show5xx
    }

    pub fn show_all(&mut self) {
        self.in_scope_only = false;
        self.hide_without_responses = false;
        self.hide_not_found = false;
        self.parameterised_only = false;
        self.notes_only = false;
        self.highlighted_only = false;
        self.show_html = true;
        self.show_script = true;
        self.show_xml = true;
        self.show_json = true;
        self.show_css = true;
        self.show_images = true;
        self.show_other_text = true;
        self.show_other_binary = true;
        self.show2xx = true;
        self.show3xx = true;
        self.show4xx = true;
        self.show5xx = true;
        self.ext_show_only_on = false;
        self.ext_hide_on = false;
        self.search_term = Some(String::new());
        self.hide_empty_folders = false;
    }

    /// Run the script on one item. One that throws counts as not matching, so a fault hides rather than shows.
    fn script_matches(&self, e: &LogEntry) -> bool {
        let mut r#fn = self
            .script_fn
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if r#fn.is_none() && !self.script_tried.load(Ordering::SeqCst) && self.script_may_compile {
            // A filter restored from a project saved here has its script but not its compiled form.
            self.script_tried.store(true, Ordering::SeqCst);
            let c = ScriptCompiler::shared();
            if c.available() {
                let made = c.compile_filter(self.script.as_deref().unwrap());
                if made.ok() {
                    let made: Arc<dyn FilterFn + Send + Sync> = Arc::from(made.r#fn);
                    *self.script_fn.write().unwrap_or_else(|e| e.into_inner()) =
                        Some(Arc::clone(&made));
                    r#fn = Some(made);
                }
            }
        }
        let Some(r#fn) = r#fn else {
            return true;
        };
        let Some(request) = e.request() else {
            return false;
        };
        {
            let stuck = self.script_stuck.read().unwrap_or_else(|e| e.into_inner());
            if stuck
                .as_ref()
                .is_some_and(|stuck| Arc::ptr_eq(&r#fn, stuck))
            {
                return false;
            }
        }
        let utilities = self
            .utilities
            .get_or_init(|| Arc::new(Utilities::new(Box::new(|_text: &str| {}))));
        // Note: Java catches Throwable around construction, the run and logging; catch_unwind
        // covers Rust panics at the same boundary, while script Results are handled by FilterRun.
        catch_unwind(AssertUnwindSafe(|| {
            let rr = HttpRequestResponse::new(
                Some(HttpRequest::of(
                    Some(crate::core::http_service::HttpService::new(
                        e.service().host().to_string(),
                        e.service().port(),
                        e.service().secure(),
                    )),
                    Some(request),
                )),
                e.response()
                    .as_ref()
                    .map(|response| HttpResponse::of(Some(response))),
            );
            let run = SharedFilterRun {
                r#fn: Arc::clone(&r#fn),
                utilities: Arc::clone(utilities),
            };
            // FilterRun owns a Utilities for its 'static worker. SharedFilterRun uses the retained
            // one above, so this argument is only the unused placeholder documented on that adapter.
            let placeholder = Utilities::new(Box::new(|_text: &str| {}));
            let ran = filter_run::matches(Box::new(run), rr, placeholder);
            if ran == Outcome::Timeout {
                *self
                    .script_stuck
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&r#fn));
                debug::error(
                    &format!(
                        "history filter script stopped after {} s (time limit); the filter now hides every item until the script is applied again",
                        filter_run::limit_seconds()
                    ),
                    None,
                );
            }
            ran == Outcome::Shown
        }))
        .unwrap_or(false)
    }

    /// The settings written as a filter script that keeps the same items, for "Convert to script".
    /// Scope, notes and highlights are not open to scripts, so a setting on them becomes a comment.
    // Note: Java emits Java source. ScriptCompiler executes Rhai, so this emits the same
    // statements in Rhai syntax: let, unit `()` for null, arrays for Set.of, if expressions for
    // Java ternaries, sub_string/to_lower, and utilities.find for Pattern.matcher(text).find().
    pub fn to_script(&self) -> String {
        let mut b = String::new();
        b.push_str("// Converted from the filter settings.\n");
        b.push_str("let request = requestResponse.request();\n");
        b.push_str(
            "let response = if requestResponse.has_response() { requestResponse.response() } else { () };\n",
        );
        if self.in_scope_only {
            b.push_str("// \"Show only in-scope items\" cannot be written as a script; it is not applied here.\n");
        }
        if self.notes_only {
            b.push_str("// \"Show only items with notes\" cannot be written as a script; it is not applied here.\n");
        }
        if self.highlighted_only {
            b.push_str("// \"Show only highlighted items\" cannot be written as a script; it is not applied here.\n");
        }
        if self.hide_without_responses {
            b.push_str("if (response == ()) { return false; }\n");
        }
        if self.parameterised_only {
            b.push_str("if (request.parameters().is_empty()) { return false; }\n");
        }
        let any_status =
            self.hide_not_found || !self.show2xx || !self.show3xx || !self.show4xx || !self.show5xx;
        if any_status {
            b.push_str("let status = if response == () { 0 } else { response.status_code() };\n");
            if self.hide_not_found {
                b.push_str("if (status == 404) { return false; }\n");
            }
            if !self.show2xx {
                b.push_str("if (status >= 200 && status < 300) { return false; }\n");
            }
            if !self.show3xx {
                b.push_str("if (status >= 300 && status < 400) { return false; }\n");
            }
            if !self.show4xx {
                b.push_str("if (status >= 400 && status < 500) { return false; }\n");
            }
            if !self.show5xx {
                b.push_str("if (status >= 500 && status < 600) { return false; }\n");
            }
        }
        let mut hidden: Vec<String> = Vec::new();
        if !self.show_html {
            hidden.push("HTML".to_string());
        }
        if !self.show_script {
            hidden.push("script".to_string());
        }
        if !self.show_xml {
            hidden.push("XML".to_string());
        }
        if !self.show_json {
            hidden.push("JSON".to_string());
        }
        if !self.show_css {
            hidden.push("CSS".to_string());
        }
        if !self.show_images {
            hidden.push("images".to_string());
        }
        if !self.show_other_text {
            hidden.push("other text".to_string());
        }
        if !self.show_other_binary {
            hidden.push("other binary".to_string());
        }
        if !hidden.is_empty() {
            b.push_str(&format!(
                "if (response != () && [{}].contains(response.mime_type())) {{ return false; }}\n",
                Self::quoted(&hidden)
            ));
        }
        let only_ext = self.ext_show_only_on && !java_is_blank(&self.ext_show_only);
        let hide_ext = self.ext_hide_on && !java_is_blank(&self.ext_hide);
        if only_ext || hide_ext {
            b.push_str("let path = request.path();\n");
            b.push_str(
                "let slash = path.last_index_of('/');\nlet dot = path.last_index_of('.');\n",
            );
            b.push_str(
                "let extension = if dot > slash { path.sub_string(dot + 1).to_lower() } else { \"\" };\n",
            );
            if only_ext {
                b.push_str(&format!(
                    "if (![{}].contains(extension)) {{ return false; }}\n",
                    Self::quoted(&Self::list(&self.ext_show_only))
                ));
            }
            if hide_ext {
                b.push_str(&format!(
                    "if ([{}].contains(extension)) {{ return false; }}\n",
                    Self::quoted(&Self::list(&self.ext_hide))
                ));
            }
        }
        if let Some(search_term) = self.search_term.as_deref() {
            if !java_is_blank(search_term) {
                b.push_str("let text = request.text() + \"\\n\" + (if response == () { \"\" } else { response.text() });\n");
                let lit = Self::java_(search_term);
                let test = if self.search_regex {
                    let pattern = if self.search_case_sensitive {
                        lit
                    } else {
                        Self::java_(&format!("(?i){}", search_term))
                    };
                    format!("utilities.find({}, text) != ()", pattern)
                } else if self.search_case_sensitive {
                    format!("text.contains({})", lit)
                } else {
                    format!(
                        "text.to_lower().contains({})",
                        Self::java_(&search_term.to_lowercase())
                    )
                };
                b.push_str(&format!("let found = {};\n", test));
                b.push_str(if self.search_negative {
                    "if (found) { return false; }\n"
                } else {
                    "if (!found) { return false; }\n"
                });
            }
        }
        b.push_str("return true;\n");
        b
    }

    fn list(csv: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for p in csv.split(',') {
            let t = java_trim(p).to_lowercase();
            if !t.is_empty() {
                out.push(t);
            }
        }
        out
    }

    fn quoted(items: &[String]) -> String {
        let mut q: Vec<String> = Vec::new();
        for i in items {
            q.push(Self::java_(i));
        }
        q.join(", ")
    }

    /// A string literal of `s`, in the syntax shared by Java and Rhai.
    fn java_(s: &str) -> String {
        let mut b = String::from("\"");
        for c in s.chars() {
            match c {
                '\\' => b.push_str("\\\\"),
                '"' => b.push_str("\\\""),
                '\n' => b.push_str("\\n"),
                '\r' => b.push_str("\\r"),
                '\t' => b.push_str("\\t"),
                _ => {
                    if c < '\u{0020}' {
                        b.push_str(&format!("\\u{:04x}", c as u32));
                    } else {
                        b.push(c);
                    }
                }
            }
        }
        b.push('"');
        b
    }

    pub fn copy(&self) -> HistoryFilter {
        let mut c = HistoryFilter::new();
        c.copy_from(self);
        c
    }

    pub fn copy_from(&mut self, o: &HistoryFilter) {
        self.in_scope_only = o.in_scope_only;
        self.hide_without_responses = o.hide_without_responses;
        self.hide_not_found = o.hide_not_found;
        self.parameterised_only = o.parameterised_only;
        self.show_html = o.show_html;
        self.show_script = o.show_script;
        self.show_xml = o.show_xml;
        self.show_json = o.show_json;
        self.show_css = o.show_css;
        self.show_images = o.show_images;
        self.show_other_text = o.show_other_text;
        self.show_other_binary = o.show_other_binary;
        self.show2xx = o.show2xx;
        self.show3xx = o.show3xx;
        self.show4xx = o.show4xx;
        self.show5xx = o.show5xx;
        self.ext_show_only_on = o.ext_show_only_on;
        self.ext_hide_on = o.ext_hide_on;
        self.ext_show_only = o.ext_show_only.clone();
        self.ext_hide = o.ext_hide.clone();
        self.notes_only = o.notes_only;
        self.highlighted_only = o.highlighted_only;
        self.hide_empty_folders = o.hide_empty_folders;
        self.url_search = o.url_search.clone();
        self.search_term = o.search_term.clone();
        self.search_regex = o.search_regex;
        self.search_case_sensitive = o.search_case_sensitive;
        self.search_negative = o.search_negative;
        self.scope = o.scope.clone();
        self.script_mode = o.script_mode;
        self.script = o.script.clone();
        *self.script_fn.write().unwrap_or_else(|e| e.into_inner()) = o
            .script_fn
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        *self.script_stuck.write().unwrap_or_else(|e| e.into_inner()) = o
            .script_stuck
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.script_may_compile = o.script_may_compile;
    }

    /// Compile the script now, as the filter window does when it applies one. False when it does not compile.
    pub fn apply_script(&self) -> bool {
        let c = ScriptCompiler::shared();
        if !c.available() {
            return false;
        }
        let made = c.compile_filter(self.script.as_deref().unwrap());
        let ok = made.ok();
        let made_fn = if ok {
            Some(Arc::from(made.r#fn) as Arc<dyn FilterFn + Send + Sync>)
        } else {
            None
        };
        *self.script_fn.write().unwrap_or_else(|e| e.into_inner()) = made_fn;
        *self.script_stuck.write().unwrap_or_else(|e| e.into_inner()) = None;
        ok
    }

    /// Copy a filter read from a project file. A script runs again only when this installation pinned it.
    pub fn copy_from_project(&mut self, o: &HistoryFilter, settings: &Arc<Settings>) -> bool {
        self.copy_from(o);
        *self.script_fn.write().unwrap_or_else(|e| e.into_inner()) = None;
        *self.script_stuck.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.script_tried.store(false, Ordering::SeqCst);
        self.script_may_compile = self.script_mode
            && Self::pins(settings).is_enabled(
                &Self::pin_name(self.script.as_deref().unwrap()),
                self.script.as_deref().unwrap(),
            );
        !self.script_mode || self.script_may_compile
    }

    /// Called as this installation saves a project: an applied script may run again when reopened here.
    pub fn pin_script(&self, settings: &Arc<Settings>) {
        if !self.script_mode
            || self.script.is_none()
            || (self
                .script_fn
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
                && !self.script_may_compile)
        {
            return;
        }
        let pins = Self::pins(settings);
        let script = self.script.as_deref().unwrap();
        if !pins.is_enabled(&Self::pin_name(script), script) {
            pins.enable(&Self::pin_name(script), script);
        }
    }

    fn pins(settings: &Arc<Settings>) -> EnabledScripts {
        EnabledScripts::new(Arc::clone(settings), ScriptKind::Filter)
    }

    /// Each script text the user applied has a pin of its own, so several projects can each keep theirs.
    fn pin_name(source: &str) -> String {
        format!("Applied filter {}", &script_compiler::sha256(source)[..16])
    }
}

impl Default for HistoryFilter {
    fn default() -> Self {
        Self::new()
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode White_Space.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

// Note: Character.toUpperCase(char) is UnicodeData's simple mapping, a single code unit.
// std exposes the full mapping; where it expands, the original character is retained.
fn java_char_to_upper_case(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}
