//! The lifeline watchdog for systems with no shell to run the one in `ZapEngine` (Windows).
//! Run as a small process of its own:
//! `opensuite::engine::engine_guardian::main <engine command...>` with its input wired to a
//! pipe held by Open Suite.
//!
//! It starts the engine, then waits on its input. When Open Suite ends for any reason, a kill
//! included, the pipe closes: the guardian asks the engine to stop its browser crawl and shut
//! down, then ends the engine and every process it started. It does the same work, in the same
//! order, as the shell watchdog.

use std::io::{self, Read};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sysinfo::{Pid, ProcessesToUpdate, System};

// Note: Java's `private EngineGuardian() {}` constructor has no Rust counterpart; the type
// has no state.
pub struct EngineGuardian;

// Note: Java's `private static volatile boolean ending` is a module static in Rust;
// AtomicBool gives it the same visibility across the two threads. Rust statics sit outside the
// impl (the Java field is declared after main()).
static ENDING: AtomicBool = AtomicBool::new(false);

impl EngineGuardian {
    pub fn main(args: &[String]) -> io::Result<()> {
        if args.is_empty() {
            // Note: System.exit(2) is process::exit(2); Java's `return` after it only
            // satisfies the compiler.
            process::exit(2);
        }
        // The first line on the input is the engine's API key: it is never on a command line.
        let stdin = io::stdin();
        let mut input = stdin.lock();
        let key = EngineGuardian::first_line(&mut input)?;
        let mut port: Option<String> = None;
        let mut prev = String::new();
        for a in args {
            if prev == "-port" {
                port = Some(a.clone());
            }
            prev = a.clone();
        }
        // Note: ProcessBuilder(args) is Command (args[0] the program, the rest its
        // arguments); DISCARD on both output streams is Stdio::null(), and the default pipe
        // already given to the engine's input is Stdio::piped().
        let engine = Command::new(&args[0])
            .args(&args[1..])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::piped())
            .spawn()?;
        let engine_pid = engine.id();
        let engine = Arc::new(Mutex::new(engine));
        // An engine that ends by itself takes its guardian with it.
        // Note: Java's onExit() future is completed by the runtime as the engine ends; std
        // has no exit callback, and Child needs &mut for both wait and kill, so one thread polls
        // try_wait under a mutex shared with the main thread. The decision is the same.
        {
            let engine = Arc::clone(&engine);
            thread::spawn(move || loop {
                let status = engine.lock().unwrap_or_else(|e| e.into_inner()).try_wait();
                match status {
                    Ok(Some(status)) => {
                        if !ENDING.load(Ordering::SeqCst) {
                            // Note: ExitStatus::code() is None when a signal ended the
                            // engine; Java's Process.exitValue() is 128 + that signal there.
                            #[cfg(unix)]
                            let code = {
                                use std::os::unix::process::ExitStatusExt;
                                status
                                    .code()
                                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                            };
                            #[cfg(not(unix))]
                            let code = status.code().unwrap_or(0);
                            process::exit(code);
                        }
                        break;
                    }
                    _ => thread::sleep(Duration::from_millis(10)),
                }
            });
        }

        // Note: System.in.read() returns the byte or -1 at its end; std's read returns the
        // count (0 at the end) and the IOException the Java catch swallows becomes Err.
        let mut one = [0u8; 1];
        loop {
            match input.read(&mut one) {
                // nothing is ever sent; only the end matters
                Ok(n) if n > 0 => {}
                // the pipe broke: the same as its end
                Ok(_) | Err(_) => break,
            }
        }

        // Open Suite is gone.
        ENDING.store(true, Ordering::SeqCst);
        // Note: Java's LinkedHashSet<ProcessHandle> is an insertion-ordered Set of process
        // ids; std has no LinkedHashSet, so a Vec keeps that order and contains() gives add()'s
        // dedupe.
        let mut all: Vec<u32> = Vec::new();
        EngineGuardian::collect(engine_pid, &mut all);
        if let Some(port) = &port {
            EngineGuardian::get(&format!(
                "http://127.0.0.1:{}/JSON/ajaxSpider/action/stop/?apikey={}",
                port, key
            ));
            EngineGuardian::get(&format!(
                "http://127.0.0.1:{}/JSON/core/action/shutdown/?apikey={}",
                port, key
            ));
        }
        // The engine's browsers are recorded while it is still alive: once it has
        // gone they are no longer its descendants and could not be found.
        for _ in 0..8 {
            let running = engine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .try_wait()
                .map(|status| status.is_none())
                .unwrap_or(false);
            if !running {
                break;
            }
            EngineGuardian::collect(engine_pid, &mut all);
            // Note: Thread.sleep(1000) cannot be interrupted in std, so the Java
            // InterruptedException break cannot happen.
            thread::sleep(Duration::from_millis(1000));
        }
        let _ = engine.lock().unwrap_or_else(|e| e.into_inner()).kill();
        for handle in &all {
            if is_alive(*handle) {
                destroy_forcibly(*handle);
            }
        }
        process::exit(0);
    }

    /// Reads up to the first line feed, one byte at a time so nothing after it is taken.
    pub fn first_line(input: &mut dyn Read) -> io::Result<String> {
        let mut sb = String::new();
        let mut one = [0u8; 1];
        loop {
            if input.read(&mut one)? == 0 {
                break; // in.read() < 0: the input has ended
            }
            if one[0] == b'\n' {
                break;
            }
            if one[0] != b'\r' {
                sb.push(one[0] as char);
            }
        }
        Ok(sb)
    }

    // Note: ProcessHandle.descendants() has no std counterpart; sysinfo reads the same
    // process tree cross-platform and every id is added to the same ordered set, where repeats
    // collapse as they do in the Java Set.
    fn collect(pid: u32, into: &mut Vec<u32>) {
        // Note: the Java catch (RuntimeException ignore) around descendants().
        let Ok(mut system) = System::new_all() else {
            return;
        };
        system.refresh_processes(ProcessesToUpdate::All, true);
        let mut frontier = vec![Pid::from_u32(pid)];
        while let Some(parent) = frontier.pop() {
            for (child, process) in system.processes() {
                if process.parent() == Some(parent) {
                    let child = child.as_u32();
                    if !into.contains(&child) {
                        into.push(child);
                    }
                    frontier.push(Pid::from_u32(child));
                }
            }
        }
    }

    // Note: HttpURLConnection on the URL with Proxy.NO_PROXY is a ureq agent (ureq does not
    // take the environment's proxy unless asked); setConnectTimeout(2000) and
    // setReadTimeout(4000) are its connect and read timeouts, and readAllBytes() is reading the
    // body to its end.
    fn get(url: &str) {
        let http = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(2000))
            .timeout_read(Duration::from_millis(4000))
            .build();
        // best effort: the kill below is the guarantee
        if let Ok(response) = http.get(url).call() {
            let mut body: Vec<u8> = Vec::new();
            let _ = response.into_reader().read_to_end(&mut body);
        }
    }
}

// Note: ProcessHandle.isAlive() and destroyForcibly() have no std counterpart; sysinfo asks
// the same questions and sends the kill cross-platform. A missing process is the Java
// RuntimeException the class's loops ignore.
fn is_alive(pid: u32) -> bool {
    let Ok(mut system) = System::new_all() else {
        return false;
    };
    system.refresh_processes(ProcessesToUpdate::All, true);
    system.process(Pid::from_u32(pid)).is_some()
}

// Note: Java ProcessHandle.destroyForcibly() for an id this process does not own as a Child.
fn destroy_forcibly(pid: u32) {
    let Ok(mut system) = System::new_all() else {
        return;
    };
    system.refresh_processes(ProcessesToUpdate::All, true);
    if let Some(process) = system.process(Pid::from_u32(pid)) {
        let _ = process.kill();
    }
}
