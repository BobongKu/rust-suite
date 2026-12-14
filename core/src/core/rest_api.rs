use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rand::{rngs::OsRng, RngCore};
use regex::Regex;
use sha2::{Digest, Sha256};
use url::Url;

use super::debug;
use super::http_message::HttpMessage;
use super::issue::Issue;
use super::scan_task::{State, Type};
use super::settings::Settings;
use super::suite_context::{SuiteContext, SuiteContextInner};

/// The REST API of Settings > Suite > REST API: other tools start scans,
/// follow their progress and read issues and traffic over HTTP.
pub struct RestApi {
    ctx: Weak<SuiteContextInner>,
    settings: Arc<Settings>,
    // Note: Java's volatile ServerSocket and strings are shared through locks in Rust.
    server: RwLock<Option<Arc<TcpListener>>>,
    bound_to: RwLock<String>,
    problem: RwLock<String>,
    sync_lock: Mutex<()>,

    /// The scans started here: task id to the URLs asked for and the first task number that belongs to it.
    scans: Mutex<HashMap<i32, Started>>,
    next_scan: AtomicI32,
}

#[derive(Clone)]
struct Started {
    urls: Vec<String>,
    after_task: i32,
    at: i64,
}

impl RestApi {
    pub const RUNNING: &str = "rest.running";
    pub const URL: &str = "rest.url";
    pub const NO_KEY: &str = "rest.noKey";
    pub const KEYS: &str = "rest.keys";
    pub const DEFAULT_URL: &str = "http://127.0.0.1:1337";

    pub fn new(ctx: &SuiteContext) -> Arc<RestApi> {
        Self::new_with_weak(ctx.downgrade(), ctx.settings())
    }

    pub(crate) fn new_with_weak(
        ctx: Weak<SuiteContextInner>,
        settings: Arc<Settings>,
    ) -> Arc<RestApi> {
        let api = Arc::new(RestApi {
            ctx,
            settings: Arc::clone(&settings),
            server: RwLock::new(None),
            bound_to: RwLock::new(String::new()),
            problem: RwLock::new(String::new()),
            sync_lock: Mutex::new(()),
            scans: Mutex::new(HashMap::new()),
            next_scan: AtomicI32::new(1),
        });
        let weak = Arc::downgrade(&api);
        settings.add_listener(Arc::new(move |key| {
            if key == Self::RUNNING || key == Self::URL {
                if let Some(api) = weak.upgrade() {
                    api.sync();
                }
            }
        }));
        api
    }

    /// Why the service is not running although asked to, or empty.
    pub fn problem(&self) -> String {
        self.problem.read().unwrap().clone()
    }

    pub fn running(&self) -> bool {
        self.server.read().unwrap().is_some()
    }

    /// Start, stop or move the service so that it is as the settings say.
    pub fn sync(self: &Arc<Self>) {
        let _guard = self.sync_lock.lock().unwrap();
        let want = self.settings.get_bool(Self::RUNNING, false);
        let url = self.settings.get(Self::URL, Self::DEFAULT_URL);
        if self.running() && (!want || url != *self.bound_to.read().unwrap()) {
            // Note: std has no ServerSocket.close. The nonblocking accept loop sleeps for
            // 10ms on WouldBlock and exits when its listener no longer matches this active slot.
            *self.server.write().unwrap() = None;
        }
        *self.problem.write().unwrap() = String::new();
        if !want || self.running() {
            return;
        }
        let attempt: Result<(), String> = (|| {
            let u = Url::parse(url.trim()).map_err(|e| e.to_string())?;
            let port = u.port().map(i32::from).unwrap_or(1337);
            let host = u.host_str().unwrap_or("127.0.0.1");
            let listener = TcpListener::bind((host, port as u16)).map_err(|e| e.to_string())?;
            listener
                .set_nonblocking(true)
                .map_err(|e| e.to_string())?;
            let listener = Arc::new(listener);
            *self.server.write().unwrap() = Some(Arc::clone(&listener));
            *self.bound_to.write().unwrap() = url.clone();
            let api = Arc::clone(self);
            let accepting = Arc::clone(&listener);
            thread::Builder::new()
                .name("rest-api".to_string())
                .spawn(move || api.accept(accepting))
                .map_err(|e| e.to_string())?;
            if let Some(ctx) = SuiteContext::from_weak(&self.ctx) {
                ctx.alert(Some("rest api"), Some(&format!("listening on {}", url)));
            }
            Ok(())
        })();
        if let Err(e) = attempt {
            *self.problem.write().unwrap() = e.clone();
            if let Some(ctx) = SuiteContext::from_weak(&self.ctx) {
                ctx.alert(
                    Some("rest api"),
                    Some(&format!("could not listen on {}: {}", url, e)),
                );
            }
        }
    }

    /// The port the service is listening on, or -1; a service URL with port 0 gets one from the system.
    pub fn port(&self) -> i32 {
        let server = self.server.read().unwrap();
        match server.as_ref() {
            None => -1,
            Some(s) => s.local_addr().map(|a| i32::from(a.port())).unwrap_or(-1),
        }
    }

    fn accept(self: Arc<Self>, listener: Arc<TcpListener>) {
        loop {
            let active = self.server.read().unwrap();
            if !active
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &listener))
            {
                return;
            }
            drop(active);
            match listener.accept() {
                Ok((stream, _)) => {
                    // Note: accepted Rust sockets must retain Java's blocking behavior.
                    let _ = stream.set_nonblocking(false);
                    let api = Arc::clone(&self);
                    let _ = thread::Builder::new()
                        .name("rest-api-request".to_string())
                        .spawn(move || api.serve(stream));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        }
    }

    fn serve(&self, mut stream: TcpStream) {
        let attempt: io::Result<()> = (|| {
            stream.set_read_timeout(Some(Duration::from_millis(15_000)))?;
            let mut head = Vec::new();
            let mut state = 0;
            let mut one = [0u8; 1];
            while state < 4 {
                if stream.read(&mut one)? == 0 {
                    break;
                }
                let b = one[0];
                head.push(b);
                state = if (b == b'\r' && (state == 0 || state == 2))
                    || (b == b'\n' && (state == 1 || state == 3))
                {
                    state + 1
                } else if b == b'\r' {
                    1
                } else {
                    0
                };
                if head.len() > 64 * 1024 {
                    break;
                }
            }
            let req = HttpMessage::new(head);
            let mut length = req
                .header("Content-Length")
                .unwrap_or_else(|| "null".to_string())
                .trim()
                .parse::<i32>()
                .unwrap_or(0);
            length = length.max(0).min(1024 * 1024);
            let mut body = Vec::new();
            {
                let mut input = (&mut stream).take(length as u64);
                input.read_to_end(&mut body)?;
            }
            let method = req.method();
            let target = req.request_target();
            let request_body = String::from_utf8_lossy(&body);
            let answer = self.handle(&method, Some(&target), &request_body);
            let out = answer[1].as_bytes();
            let mut h = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
                answer[0],
                out.len()
            );
            if answer.len() > 2 {
                h.push_str(&format!("Location: {}\r\n", answer[2]));
            }
            h.push_str("\r\n");
            stream.write_all(h.as_bytes())?;
            stream.write_all(out)?;
            stream.flush()?;
            Ok(())
        })();
        if let Err(e) = attempt {
            debug::error("rest api request failed", Some(&e.to_string()));
        }
    }

    /// One request: the status line's code and text, the JSON body, and for a new scan its Location.
    pub fn handle(&self, method: &str, target: Option<&str>, body: &str) -> Vec<String> {
        let ctx = SuiteContext::from_weak(&self.ctx).unwrap();
        let mut path = target.unwrap_or("/").to_string();
        let mut query = String::new();
        if let Some(q) = path.find('?') {
            query = path[q + 1..].to_string();
            path.truncate(q);
        }
        let mut parts: Vec<String> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();

        let open = self.settings.get_bool(Self::NO_KEY, false);
        if !parts.is_empty() && parts[0] != "v0.1" {
            if !open && !self.valid_key(&parts[0]) {
                return Self::error("401 Unauthorized", "The API key is not valid.");
            }
            parts.remove(0);
        } else if !open {
            return Self::error(
                "401 Unauthorized",
                "An API key is required: /<api key>/v0.1/...",
            );
        }
        if parts.is_empty() || parts[0] != "v0.1" {
            return Self::error(
                "404 Not Found",
                "Unknown path. The API is under /v0.1/.",
            );
        }
        parts.remove(0);
        let what = parts.join("/");
        let get = method.eq_ignore_ascii_case("GET");
        let post = method.eq_ignore_ascii_case("POST");

        if what.is_empty() {
            if !get {
                return Self::error("405 Method Not Allowed", "Use GET.");
            }
            return Self::ok("{\"version\":\"0.1\",\"endpoints\":[{\
                \"method\":\"GET\",\"path\":\"/v0.1/knowledge_base/issue_definitions\"},{\
                \"method\":\"POST\",\"path\":\"/v0.1/scan\"},{\
                \"method\":\"GET\",\"path\":\"/v0.1/scan/{task_id}\"},{\
                \"method\":\"GET\",\"path\":\"/v0.1/issues\"},{\
                \"method\":\"GET\",\"path\":\"/v0.1/history\"}]}"
                .to_string());
        }
        if what == "knowledge_base/issue_definitions" {
            if !get {
                return Self::error("405 Method Not Allowed", "Use GET.");
            }
            let mut seen = HashSet::new();
            let mut kinds = Vec::new();
            for issue in ctx.issues() {
                if seen.insert(issue.title().map(str::to_string)) {
                    kinds.push(issue);
                }
            }
            let mut sb = "[".to_string();
            for issue in kinds {
                if sb.len() > 1 {
                    sb.push(',');
                }
                sb.push_str(&format!(
                    "{{\"name\":{},\"issue_type_id\":{},\"description\":{},\"remediation\":{},\"references\":{}}}",
                    Self::str(issue.title()),
                    issue.module_id(),
                    Self::str(Some(issue.background())),
                    Self::str(Some(issue.remediation())),
                    Self::str(Some(issue.references()))
                ));
            }
            sb.push(']');
            return Self::ok(sb);
        }
        if what == "issues" {
            if !get {
                return Self::error("405 Method Not Allowed", "Use GET.");
            }
            return Self::ok(Self::issues(&ctx.issues()));
        }
        if what == "history" {
            if !get {
                return Self::error("405 Method Not Allowed", "Use GET.");
            }
            let mut limit = 100;
            let matcher = Regex::new(r"(?:^|&)limit=(\d{1,6})").unwrap();
            if let Some(m) = matcher.captures(&query) {
                limit = m[1].parse::<usize>().unwrap();
            }
            let all = ctx.store().all();
            let mut sb = "[".to_string();
            for e in all.iter().skip(all.len().saturating_sub(limit)) {
                if sb.len() > 1 {
                    sb.push(',');
                }
                let rq = e.request();
                let rp = e.response();
                let target = rq
                    .as_ref()
                    .map(HttpMessage::request_target)
                    .unwrap_or_default();
                let request_method = rq
                    .as_ref()
                    .map(HttpMessage::method)
                    .unwrap_or_default();
                sb.push_str(&format!(
                    "{{\"tool\":{},\"url\":{},\"method\":{},\"status\":{},\"length\":{},\"time\":{}}}",
                    Self::str(Some(e.tool())),
                    Self::str(Some(&format!("{}{}", e.service().url(), target))),
                    Self::str(Some(&request_method)),
                    rp.as_ref().map(HttpMessage::status_code).unwrap_or(0),
                    rp.as_ref().map(HttpMessage::length).unwrap_or(0),
                    e.time()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0)
                ));
            }
            sb.push(']');
            return Self::ok(sb);
        }
        if what == "scan" {
            if !post {
                return Self::error("405 Method Not Allowed", "Use POST.");
            }
            if !ctx.can_scan() {
                return Self::error("503 Service Unavailable", "The scanner is not ready yet.");
            }
            let mut urls = Vec::new();
            let list = Regex::new(r#"(?s)"urls"\s*:\s*\[(.*?)\]"#).unwrap();
            if let Some(list) = list.captures(body) {
                let one = Regex::new(r#""((?:[^"\\]|\\.)*)""#).unwrap();
                for one in one.captures_iter(&list[1]) {
                    urls.push(one[1].replace("\\/", "/"));
                }
            }
            if urls.is_empty() {
                return Self::error(
                    "400 Bad Request",
                    "Specify the URLs to scan: {\"urls\": [\"http://example.test/\"]}",
                );
            }
            for u in &urls {
                let lower = u.to_lowercase();
                if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                    return Self::error(
                        "400 Bad Request",
                        &format!("Not an http or https URL: {}", u),
                    );
                }
            }
            let audit = !Regex::new(r#""audit"\s*:\s*false"#)
                .unwrap()
                .is_match(body);
            let configuration = Self::field(
                Some(&Self::section(Some(body), "scan_configurations")),
                "name",
            );
            let logins = Self::section(Some(body), "application_logins");
            let username = Self::field(Some(&logins), "username");
            let password = Self::field(Some(&logins), "password");
            // Said before anything starts: a scan under another configuration than the one asked for is not what was asked for.
            if !configuration.trim().is_empty()
                && !ctx.knows_scan_configuration(Some(&configuration))
            {
                return Self::error(
                    "400 Bad Request",
                    &format!("There is no scan configuration called {}.", configuration),
                );
            }
            let mut after = 0;
            for task in ctx.tasks() {
                after = after.max(task.number);
            }
            let id = self.next_scan.fetch_add(1, Ordering::SeqCst);
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            self.scans.lock().unwrap().insert(
                id,
                Started {
                    urls: urls.clone(),
                    after_task: after,
                    at,
                },
            );
            if configuration.is_empty() && username.is_empty() {
                for u in &urls {
                    ctx.launch_scan(Some(u), audit);
                }
            } else {
                for u in &urls {
                    ctx.launch_scan_with(
                        Some(u),
                        audit,
                        Some(&configuration),
                        Some(&username),
                        Some(&password),
                    );
                }
            }
            return vec![
                "201 Created".to_string(),
                format!("{{\"task_id\":{}}}", id),
                id.to_string(),
            ];
        }
        if parts.len() == 2 && parts[0] == "scan" {
            if !get {
                return Self::error("405 Method Not Allowed", "Use GET.");
            }
            let started = parts[1]
                .parse::<i32>()
                .ok()
                .and_then(|id| self.scans.lock().unwrap().get(&id).cloned());
            let Some(started) = started else {
                return Self::error("404 Not Found", "No scan matches that task ID.");
            };
            let mut requests = 0;
            let mut total = 0;
            let mut done = 0;
            let mut any = false;
            let mut running = false;
            let mut paused = false;
            let mut failure = String::new();
            for task in ctx.tasks() {
                // A scan is one task: a crawl while it crawls, an audit once it goes on to audit.
                if task.number <= started.after_task || task.r#type() == Type::LIVE_PASSIVE {
                    continue;
                }
                any = true;
                requests += task.requests();
                total += task.items_total();
                done += task.items_done();
                running |= task.state() == State::RUNNING;
                paused |= task.state() == State::PAUSED;
                if failure.is_empty() {
                    failure = task.failure();
                }
            }
            // A scan that could not start has found nothing because it looked at nothing: that is not success.
            let status = if !any {
                "initializing"
            } else if running {
                "running"
            } else if paused {
                "paused"
            } else if failure.is_empty() {
                "succeeded"
            } else {
                "failed"
            };
            let mut found = Vec::new();
            for issue in ctx.issues() {
                if issue.time() < started.at {
                    continue;
                }
                for u in &started.urls {
                    let matches = Url::parse(u)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .is_some_and(|host| host.eq_ignore_ascii_case(issue.host()));
                    if matches {
                        found.push(issue);
                        break;
                    }
                }
            }
            let message = if status == "failed" {
                format!(",\"message\":{}", Self::str(Some(&failure)))
            } else {
                String::new()
            };
            return Self::ok(format!(
                "{{\"task_id\":{},\"scan_status\":{},\"scan_metrics\":{{\"audit_requests_made\":{},\"audit_queue_items_completed\":{},\"audit_queue_items_waiting\":{},\"issue_events\":{}}},\"issue_events\":{}{}}}",
                parts[1],
                Self::str(Some(status)),
                requests,
                done,
                (total - done).max(0),
                found.len(),
                Self::issues(&found),
                message
            ));
        }
        Self::error(
            "404 Not Found",
            "Unknown path. GET /v0.1/ lists the endpoints.",
        )
    }

    /// Where the value of the key called `name` starts in `json` when that value opens with
    /// `open`, looking from `from`; or None. The text is walked without a pattern.
    fn value_after(json: &str, name: &str, open: char, from: usize) -> Option<usize> {
        let key = format!("\"{}\"", name);
        let mut from = from;
        while let Some(relative) = json[from..].find(&key) {
            let at = from + relative;
            let mut i = at + key.len();
            while i < json.len() && json[i..].chars().next().unwrap().is_whitespace() {
                i += json[i..].chars().next().unwrap().len_utf8();
            }
            if i >= json.len() || json[i..].chars().next().unwrap() != ':' {
                from = at + 1;
                continue;
            }
            i += 1;
            while i < json.len() && json[i..].chars().next().unwrap().is_whitespace() {
                i += json[i..].chars().next().unwrap().len_utf8();
            }
            if i < json.len() && json[i..].chars().next().unwrap() == open {
                return Some(i + open.len_utf8());
            }
            from = at + 1;
        }
        None
    }

    /// The text of the array called `name` in a request body, or empty.
    pub fn section(body: Option<&str>, name: &str) -> String {
        let Some(body) = body else {
            return String::new();
        };
        let mut from = 0;
        loop {
            let Some(start) = Self::value_after(body, name, '[', from) else {
                return String::new();
            };
            let mut depth = 1;
            let mut quoted = false;
            let mut i = start;
            while i < body.len() {
                let c = body[i..].chars().next().unwrap();
                if quoted {
                    if c == '\\' {
                        i += c.len_utf8();
                        if i < body.len() {
                            i += body[i..].chars().next().unwrap().len_utf8();
                        }
                        continue;
                    } else if c == '"' {
                        quoted = false;
                    }
                } else if c == '"' {
                    quoted = true;
                } else if c == '[' {
                    depth += 1;
                } else if c == ']' {
                    depth -= 1;
                    if depth == 0 {
                        return body[start..i].to_string();
                    }
                }
                i += c.len_utf8();
            }
            from = start;
        }
    }

    /// The first string value called `name` in `json`, unescaped, or empty.
    pub fn field(json: Option<&str>, name: &str) -> String {
        let Some(json) = json else {
            return String::new();
        };
        let mut value = None;
        let mut from = 0;
        while value.is_none() {
            let Some(start) = Self::value_after(json, name, '"', from) else {
                return String::new();
            };
            let mut end = start;
            while end < json.len() {
                let c = json[end..].chars().next().unwrap();
                if c == '"' {
                    break;
                }
                end += c.len_utf8();
                if c == '\\' && end < json.len() {
                    end += json[end..].chars().next().unwrap().len_utf8();
                }
            }
            if end < json.len() {
                value = Some(json[start..end].to_string());
            } else {
                from = start;
            }
        }
        let chars: Vec<char> = value.unwrap().chars().collect();
        let mut sb = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c != '\\' || i + 1 >= chars.len() {
                sb.push(c);
                i += 1;
                continue;
            }
            i += 1;
            let n = chars[i];
            match n {
                'n' => sb.push('\n'),
                't' => sb.push('\t'),
                'r' => sb.push('\r'),
                'u' => {
                    if i + 4 < chars.len() {
                        let hex: String = chars[i + 1..i + 5].iter().collect();
                        match u32::from_str_radix(&hex, 16) {
                            Ok(code) => {
                                // Note: an unpaired UTF-16 surrogate has no Rust char.
                                sb.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                                i += 4;
                            }
                            Err(_) => sb.push('u'),
                        }
                    } else {
                        sb.push('u');
                    }
                }
                _ => sb.push(n),
            }
            i += 1;
        }
        sb
    }

    fn issues(list: &[Arc<Issue>]) -> String {
        let mut sb = "[".to_string();
        for issue in list {
            if sb.len() > 1 {
                sb.push(',');
            }
            let origin = issue.service().map(|service| service.url());
            sb.push_str(&format!(
                "{{\"name\":{},\"severity\":{},\"confidence\":{},\"origin\":{},\"path\":{},\"parameter\":{},\"description\":{},\"evidence\":{}}}",
                Self::str(issue.title()),
                Self::str(Some(&issue.severity().unwrap().label().to_lowercase())),
                Self::str(Some(&issue.confidence().unwrap().label().to_lowercase())),
                Self::str(origin.as_deref()),
                Self::str(Some(issue.path())),
                Self::str(issue.param()),
                Self::str(Some(issue.detail())),
                Self::str(Some(issue.evidence()))
            ));
        }
        sb.push(']');
        sb
    }

    fn ok(json: String) -> Vec<String> {
        vec!["200 OK".to_string(), json]
    }

    fn error(status: &str, message: &str) -> Vec<String> {
        vec![
            status.to_string(),
            format!("{{\"error\":{}}}", Self::str(Some(message))),
        ]
    }

    pub fn str(s: Option<&str>) -> String {
        let Some(s) = s else {
            return "\"\"".to_string();
        };
        let mut sb = "\"".to_string();
        for ch in s.chars() {
            match ch {
                '"' => sb.push_str("\\\""),
                '\\' => sb.push_str("\\\\"),
                '\n' => sb.push_str("\\n"),
                '\r' => sb.push_str("\\r"),
                '\t' => sb.push_str("\\t"),
                _ => {
                    if ch < '\u{20}' {
                        sb.push_str(&format!("\\u{:04x}", ch as u32));
                    } else {
                        sb.push(ch);
                    }
                }
            }
        }
        sb.push('"');
        sb
    }

    // ---- keys ----

    /// A new API key: 32 random characters. Only its hash is kept.
    pub fn new_key() -> String {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    pub fn hash(key: &str) -> String {
        let digest = Sha256::digest(key.as_bytes());
        let mut sb = String::new();
        for x in digest {
            sb.push_str(&format!("{:02x}", x));
        }
        sb
    }

    /// Rows of the key table are: enabled, name, created, hash of the key.
    fn valid_key(&self, key: &str) -> bool {
        let want = Self::hash(key).into_bytes();
        let mut valid = false;
        for line in self.settings.get(Self::KEYS, "").split('\n') {
            let cells: Vec<&str> = line.split('\t').collect();
            if cells.len() < 4 || cells[0] == "false" {
                continue;
            }
            // Compared in constant time, and every row is compared, so timing tells nothing about a key.
            let got = cells[3].as_bytes();
            let mut different = want.len() ^ got.len();
            for i in 0..want.len().max(got.len()) {
                different |= (want.get(i).copied().unwrap_or(0)
                    ^ got.get(i).copied().unwrap_or(0)) as usize;
            }
            valid |= different == 0;
        }
        valid
    }
}
