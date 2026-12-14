//! Restarting the collaborator (start() again, as the Collaborator tab does when
//! the server is changed) must leave one poller running. stop() interrupts the
//! old poller, but if that interrupt lands while a poll request is in flight the
//! HttpClient turns it into an InterruptedException, which the poll loop catches
//! as an ordinary Exception: the interrupt is swallowed, the loop waits out its
//! interval, sees running == true (set by the new session) and keeps polling.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustsuite_core::core::settings::Settings;
use rustsuite_core::oast::collaborator::Collaborator;

// Note: com.sun.net.httpserver.HttpServer has no std equivalent; a minimal TcpListener
// serving /register and /poll with a thread per connection matches newCachedThreadPool().
struct HttpServer {
    port: u16,
    done: Arc<AtomicBool>,
}

impl HttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        thread::spawn(move || handle(stream));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        });
        Self { port, done }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn stop(&self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn handle(mut stream: TcpStream) {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(pos) = find(&data, b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    }
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    if path.starts_with("/register") {
        let b = b"{}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(b);
        let _ = stream.flush();
    } else if path.starts_with("/poll") {
        sleep(1500); // a slow server
        let b = b"{\"data\":[]}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(b);
        let _ = stream.flush();
    }
}

#[test]
fn restarting_while_a_poll_is_in_flight_leaves_a_single_poller_thread() {
    // Note: Java's test runner starts the JVM with -Dopensuite.test.inMemorySettings=true so
    // Settings stays in memory rather than touching the user's persisted preferences.
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");

    let srv = HttpServer::start();
    let s = Arc::new(Settings::new());
    s.set(
        Collaborator::SERVER_KEY,
        &format!("http://127.0.0.1:{}", srv.port()),
    );
    let c = Collaborator::new(Some(s));
    assert_eq!(c.start(), None, "first registration");
    sleep(400); // the first poll is now in flight
    assert_eq!(c.start(), None, "restart");
    sleep(400);
    assert_eq!(c.start(), None, "restart again");
    sleep(7000); // past the poll interval of the interrupted pollers
    assert_eq!(
        pollers(),
        1,
        "live oast-poller threads after two restarts"
    );
    c.stop();
    srv.stop();
}

// Note: Thread.getAllStackTraces().keySet() has no std equivalent; query the OS thread table
// of the current process and count live threads named "oast-poller".
#[cfg(target_os = "macos")]
fn pollers() -> usize {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    const PROC_PIDTHREADINFO: i32 = 5;
    const PROC_PIDLISTTHREADS: i32 = 6;
    const MAXTHREADNAMESIZE: usize = 64;

    #[repr(C)]
    struct ProcThreadInfo {
        pth_user_time: u64,
        pth_system_time: u64,
        pth_cpu_usage: i32,
        pth_policy: i32,
        pth_run_state: i32,
        pth_flags: i32,
        pth_sleep_time: i32,
        pth_curpri: i32,
        pth_priority: i32,
        pth_maxpriority: i32,
        pth_name: [u8; MAXTHREADNAMESIZE],
    }

    extern "C" {
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
    }

    let pid = std::process::id() as i32;
    let mut cap = 256usize;
    let tids = loop {
        let mut buf = vec![0u64; cap];
        let bytes = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTTHREADS,
                0,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<u64>()) as i32,
            )
        };
        if bytes <= 0 {
            return 0;
        }
        let count = (bytes as usize) / size_of::<u64>();
        if count < cap {
            buf.truncate(count);
            break buf;
        }
        cap *= 2;
    };

    let mut n = 0;
    for tid in tids {
        let mut info: ProcThreadInfo = unsafe { zeroed() };
        let ret = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTHREADINFO,
                tid,
                &mut info as *mut ProcThreadInfo as *mut c_void,
                size_of::<ProcThreadInfo>() as i32,
            )
        };
        if ret > 0 {
            let end = info
                .pth_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(info.pth_name.len());
            if std::str::from_utf8(&info.pth_name[..end]) == Ok("oast-poller") {
                n += 1;
            }
        }
    }
    n
}

#[cfg(target_os = "linux")]
fn pollers() -> usize {
    let mut n = 0;
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            if let Ok(name) = std::fs::read_to_string(entry.path().join("comm")) {
                if name.trim_end_matches('\n') == "oast-poller" {
                    n += 1;
                }
            }
        }
    }
    n
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn pollers() -> usize {
    unimplemented!("counting OS threads by name is only implemented for macOS and Linux")
}

// Note: Thread.sleep(ms); Rust has no InterruptedException, so the interrupt handler is gone.
fn sleep(ms: u64) {
    thread::sleep(Duration::from_millis(ms));
}
