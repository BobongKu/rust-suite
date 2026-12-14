//! Shows the start page in every new tab of the built-in browser, as it is
//! shown in the first.
//!
//! The browser is started with a private control channel: two pipes that only
//! this process holds, never a network port. Over it Open Suite is told when
//! a tab opens on the browser's own new-tab page and sends that tab to the
//! start page instead.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::spider::cdp::{json_escape, JsonValue};

type Source<'a> = dyn FnMut() -> Option<String> + 'a;

pub struct NewTabPage;

impl NewTabPage {
    /// True for the addresses the browser gives its own new-tab page.
    pub fn is_new_tab(url: Option<&str>) -> bool {
        let Some(url) = url else {
            return false;
        };
        let u = url.trim().to_lowercase();
        u == "chrome://newtab/"
            || u == "chrome://newtab"
            || u.starts_with("chrome://new-tab-page")
            || u.starts_with("chrome-search://local-ntp")
    }

    /// The command that starts the browser with the two pipes on the descriptors it reads its control channel from.
    pub fn wrapped(cmd: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        out.push("/bin/sh".to_string());
        out.push("-c".to_string());
        out.push("exec \"$@\" 3<\"$OPENSUITE_PIPE_IN\" 4>\"$OPENSUITE_PIPE_OUT\"".to_string());
        out.push("sh".to_string());
        out.push(cmd[0].clone());
        out.push("--remote-debugging-pipe".to_string());
        out.extend(cmd[1..].iter().cloned());
        out
    }

    /// Start the browser with the channel, or return None when that cannot be
    /// done here, having started nothing.
    pub fn start(cmd: &[String], errors: &Path, start_page: &str) -> Option<Child> {
        if crate::core::os::WINDOWS {
            return Self::start_by_port(cmd, errors, start_page);
        }
        if !sh_executable() {
            return None;
        }
        let dir = std::env::temp_dir().join(format!(
            "opensuite-browser-pipe-{}-{}",
            std::process::id(),
            nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let input = dir.join("in");
        let output = dir.join("out");
        let status = Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&input)
            .arg(&output)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match status {
            Ok(s) if s.success() => {}
            _ => {
                tidy(&dir);
                return None;
            }
        }
        let err = match File::create(errors) {
            Ok(f) => f,
            Err(_) => {
                tidy(&dir);
                return None;
            }
        };
        let wrapped = Self::wrapped(cmd);
        let started = Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .env("OPENSUITE_PIPE_IN", &input)
            .env("OPENSUITE_PIPE_OUT", &output)
            .stdout(Stdio::null())
            .stderr(Stdio::from(err))
            .spawn();
        let child = match started {
            Ok(c) => c,
            Err(_) => {
                tidy(&dir);
                return None;
            }
        };
        let page = start_page.to_string();
        let used = dir.clone();
        thread::Builder::new()
            .name("opensuite-new-tab".to_string())
            .spawn(move || serve(&input, &output, &used, &page))
            .ok();
        Some(child)
    }

    /// Windows has no named pipes a shell could hand the browser, so there the
    /// channel is the browser's own debugging socket.
    fn start_by_port(_cmd: &[String], _errors: &Path, _start_page: &str) -> Option<Child> {
        // Note: the Windows debugging-port path needs java.net.http.WebSocket and the
        // Windows browser profile; this port keeps the Unix pipe path and reports the channel
        // unavailable on Windows rather than opening a network port.
        None
    }

    /// What the built-in browser holds in its storage for a site, where a
    /// single-page application keeps its login: names prefixed "local:" or
    /// "session:". Empty when the browser is not open, has no page of that site
    /// open, or does not answer.
    pub fn storage_of(site: Option<&str>) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let Some(site) = site else {
            return out;
        };
        let live = LIVE.lock().unwrap().clone();
        let Some(l) = live else {
            return out;
        };
        let page = {
            let pages = l.pages.lock().unwrap();
            pages
                .iter()
                .find(|(_, url)| *url == site || url.starts_with(&format!("{}/", site)))
                .map(|(id, _)| id.clone())
        };
        let Some(page) = page else {
            return out;
        };
        match Self::ask(&l, None, "Target.attachToTarget", &format!(
            "{{\"targetId\":\"{}\",\"flatten\":true}}",
            json_escape(&page)
        )) {
            Some(attached) => {
                let session = text(attached.get("sessionId"));
                let Some(session) = session else {
                    return out;
                };
                let expression = "JSON.stringify({l:Object.assign({},localStorage),s:Object.assign({},sessionStorage)})";
                if let Some(got) = Self::ask(
                    &l,
                    Some(&session),
                    "Runtime.evaluate",
                    &format!(
                        "{{\"returnByValue\":true,\"expression\":\"{}\"}}",
                        json_escape(expression)
                    ),
                ) {
                    let result = got.get("result");
                    if let Some(json) = result.and_then(|r| text(r.get("value"))) {
                        Self::read_storage(&json, &mut out);
                    }
                }
                write(
                    &l,
                    &format!(
                        "{{\"id\":{},\"method\":\"Target.detachFromTarget\",\"params\":{{\"sessionId\":\"{}\"}}}}",
                        l.ids.fetch_add(1, Ordering::SeqCst) + 1,
                        json_escape(&session)
                    ),
                );
            }
            None => {}
        }
        out
    }

    /// Read the browser's answer into names prefixed by which storage they came from.
    pub fn read_storage(json: &str, out: &mut HashMap<String, String>) {
        let Ok(v) = JsonValue::parse(json) else {
            return;
        };
        if !v.is_object() {
            return;
        }
        for (part, prefix) in [("l", "local:"), ("s", "session:")] {
            let Some(o) = v.get(part) else {
                continue;
            };
            if !o.is_object() {
                continue;
            }
            for k in o.keys() {
                if let Some(val) = text(o.get(&k)) {
                    out.insert(format!("{}{}", prefix, k), val);
                }
            }
        }
    }

    fn ask(
        l: &Arc<Live>,
        session: Option<&str>,
        method: &str,
        params: &str,
    ) -> Option<JsonValue> {
        let n = l.ids.fetch_add(1, Ordering::SeqCst) + 1;
        let waiter = Arc::new(Waiter {
            value: Mutex::new(None),
            cv: Condvar::new(),
        });
        l.asked.lock().unwrap().insert(n, Arc::clone(&waiter));
        let session_part = session
            .map(|s| format!(",\"sessionId\":\"{}\"", json_escape(s)))
            .unwrap_or_default();
        write(
            l,
            &format!(
                "{{\"id\":{}{},\"method\":\"{}\",\"params\":{}}}",
                n,
                session_part,
                method,
                params
            ),
        );
        let mut value = waiter.value.lock().unwrap();
        let (guard, _) = waiter
            .cv
            .wait_timeout_while(value, Duration::from_secs(3), |v| v.is_none())
            .unwrap();
        value = guard;
        let out = value.clone();
        drop(value);
        l.asked.lock().unwrap().remove(&n);
        out
    }
}

struct Waiter {
    value: Mutex<Option<JsonValue>>,
    cv: Condvar,
}

struct Live {
    to: Mutex<Box<dyn Write + Send>>,
    ids: AtomicI32,
    pages: Mutex<HashMap<String, String>>,
    asked: Mutex<HashMap<i32, Arc<Waiter>>>,
    titles: Mutex<HashMap<String, String>>,
    attaching: Mutex<HashMap<i32, String>>,
    go_to: Mutex<HashMap<String, String>>,
}

static LIVE: Mutex<Option<Arc<Live>>> = Mutex::new(None);

fn serve(input: &Path, output: &Path, dir: &Path, start_page: &str) {
    let Ok(to) = OpenOptions::new().write(true).open(input) else {
        return;
    };
    let Ok(mut from) = File::open(output) else {
        tidy(dir);
        return;
    };
    tidy(dir);
    let live = Arc::new(Live {
        to: Mutex::new(Box::new(to)),
        ids: AtomicI32::new(0),
        pages: Mutex::new(HashMap::new()),
        asked: Mutex::new(HashMap::new()),
        titles: Mutex::new(HashMap::new()),
        attaching: Mutex::new(HashMap::new()),
        go_to: Mutex::new(HashMap::new()),
    });
    *LIVE.lock().unwrap() = Some(Arc::clone(&live));
    let mut buf: Vec<u8> = Vec::new();
    let mut source = || loop {
        let mut b = [0u8; 1];
        match from.read(&mut b) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                if b[0] != 0 {
                    buf.push(b[0]);
                } else {
                    let msg = String::from_utf8_lossy(&buf).to_string();
                    buf.clear();
                    return Some(msg);
                }
            }
        }
    };
    pump(&live, &mut source, start_page);
    let mut guard = LIVE.lock().unwrap();
    if guard.as_ref().is_some_and(|l| Arc::ptr_eq(l, &live)) {
        *guard = None;
    }
    drop(guard);
    tidy(dir);
}

fn pump(live: &Arc<Live>, from: &mut Source<'_>, start_page: &str) {
    let mut sent: HashSet<String> = HashSet::new();
    write(
        live,
        &format!(
            "{{\"id\":{},\"method\":\"Target.setDiscoverTargets\",\"params\":{{\"discover\":true}}}}",
            live.ids.fetch_add(1, Ordering::SeqCst) + 1
        ),
    );
    while let Some(msg) = from() {
        handle(&msg, live, &mut sent, start_page);
    }
}

fn handle(msg: &str, live: &Arc<Live>, sent: &mut HashSet<String>, start_page: &str) {
    let Ok(m) = JsonValue::parse(msg) else {
        return;
    };
    if !m.is_object() {
        return;
    }
    if let Some(method) = m.get("method").filter(|v| v.is_string()) {
        let name = method.as_string().unwrap_or_default();
        let params = m.get("params");
        if name == "Target.targetDestroyed" {
            if let Some(gone) = params.and_then(|p| text(p.get("targetId"))) {
                live.pages.lock().unwrap().remove(&gone);
                live.titles.lock().unwrap().remove(&gone);
            }
            return;
        }
        if name != "Target.targetCreated" && name != "Target.targetInfoChanged" {
            return;
        }
        let Some(info) = params.and_then(|p| p.get("targetInfo")) else {
            return;
        };
        let id = text(info.get("targetId"));
        let url = text(info.get("url"));
        let kind = text(info.get("type"));
        let Some(id) = id else {
            return;
        };
        if kind.as_deref() != Some("page") {
            return;
        }
        if let Some(url) = &url {
            live.pages.lock().unwrap().insert(id.clone(), url.clone());
        }
        let title = text(info.get("title")).unwrap_or_default();
        live.titles.lock().unwrap().insert(id.clone(), title);
        if !NewTabPage::is_new_tab(url.as_deref()) {
            sent.remove(&id);
            return;
        }
        if !sent.insert(id.clone()) {
            return;
        }
        let n = live.ids.fetch_add(1, Ordering::SeqCst) + 1;
        live.attaching.lock().unwrap().insert(n, id.clone());
        write(
            live,
            &format!(
                "{{\"id\":{},\"method\":\"Target.attachToTarget\",\"params\":{{\"targetId\":\"{}\",\"flatten\":true}}}}",
                n,
                json_escape(&id)
            ),
        );
        return;
    }
    let Some(idv) = m.get("id").filter(|v| v.is_number()) else {
        return;
    };
    let id = idv.as_int();
    let waiter = live.asked.lock().unwrap().get(&id).cloned();
    if let Some(w) = waiter {
        *w.value.lock().unwrap() = m.get("result").cloned();
        w.cv.notify_all();
        return;
    }
    let Some(target) = live.attaching.lock().unwrap().remove(&id) else {
        return;
    };
    let session = text(m.get("result").and_then(|r| r.get("sessionId")));
    let Some(session) = session else {
        return;
    };
    let where_to = live.go_to.lock().unwrap().remove(&target);
    write(
        live,
        &format!(
            "{{\"id\":{},\"sessionId\":\"{}\",\"method\":\"Page.navigate\",\"params\":{{\"url\":\"{}\"}}}}",
            live.ids.fetch_add(1, Ordering::SeqCst) + 1,
            json_escape(&session),
            json_escape(where_to.as_deref().unwrap_or(start_page))
        ),
    );
    write(
        live,
        &format!(
            "{{\"id\":{},\"method\":\"Target.detachFromTarget\",\"params\":{{\"sessionId\":\"{}\"}}}}",
            live.ids.fetch_add(1, Ordering::SeqCst) + 1,
            json_escape(&session)
        ),
    );
}

// Note: Java private write(OutputStream, String); the output stream lives in Live.
fn write(live: &Arc<Live>, json: &str) {
    let mut to = live.to.lock().unwrap();
    let _ = to.write_all(json.as_bytes());
    let _ = to.write_all(&[0]);
    let _ = to.flush();
}

fn text(v: Option<&JsonValue>) -> Option<String> {
    v.filter(|v| v.is_string()).and_then(|v| v.as_string())
}

// Note: Java File.canExecute on /bin/sh.
fn sh_executable() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return std::fs::metadata("/bin/sh")
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn tidy(dir: &Path) {
    let _ = std::fs::remove_file(dir.join("in"));
    let _ = std::fs::remove_file(dir.join("out"));
    let _ = std::fs::remove_dir(dir);
}

// Note: temp folder uniqueness; Java Files.createTempDirectory does this internally.
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}
