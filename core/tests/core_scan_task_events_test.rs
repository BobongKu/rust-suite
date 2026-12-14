use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustsuite_core::core::scan_task::{ScanTask, Snapshot, Type};

/// A task's log lines each carry the time they were logged, and keep it through a saved project.

#[test]
fn each_line_has_its_own_time_in_order() {
    let t = ScanTask::new(Type::AUDIT, "t", "c");
    // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    t.log("one");
    thread::sleep(Duration::from_millis(15));
    t.log("two");
    let ev = t.events();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        ev.len() == 2,
        "two lines: expected <2> but was <{}>",
        ev.len()
    );
    assert!(
        ev[1].line == "two",
        "second line: expected <two> but was <{}>",
        ev[1].line
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(
        ev[0].at >= before,
        "expected first is timed when it was logged"
    );
    assert!(ev[1].at > ev[0].at, "expected second is later than first");
}

#[test]
fn times_survive_a_saved_project() {
    let t = ScanTask::new(Type::AUDIT, "t", "c");
    t.log("one");
    thread::sleep(Duration::from_millis(15));
    t.log("two");
    let was = t.events();
    let back = ScanTask::from_snapshot(t.snapshot()).events();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        back[0].at == was[0].at,
        "first time kept: expected <{}> but was <{}>",
        was[0].at,
        back[0].at
    );
    assert!(
        back[1].at == was[1].at,
        "second time kept: expected <{}> but was <{}>",
        was[1].at,
        back[1].at
    );
}

#[test]
fn a_project_saved_without_times_gives_its_lines_the_task_s_start() {
    let t = ScanTask::new(Type::AUDIT, "t", "c");
    t.log("one");
    let s = t.snapshot();
    // Note: Java's record constructor is Snapshot::new with the same component order; the
    // null times, rules and sites the test passes are None.
    let old = Snapshot::new(
        s.number,
        s.r#type,
        s.title.clone(),
        s.configuration.clone(),
        s.scope.clone(),
        s.high,
        s.medium,
        s.low,
        s.info,
        s.requests,
        s.items_total,
        s.items_done,
        s.discovered_locations,
        s.audit_items_total,
        12345,
        s.last_shot.clone(),
        s.log.clone(),
        None,
        None,
        None,
    );
    let at = ScanTask::from_snapshot(old).events()[0].at;
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        at == 12345,
        "the task's start: expected <12345> but was <{}>",
        at
    );
}

#[test]
fn the_log_keeps_its_newest_500_lines_and_their_times() {
    let t = ScanTask::new(Type::AUDIT, "t", "c");
    for i in 0..520 {
        t.log(&format!("line {}", i));
    }
    let ev = t.events();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        ev.len() == 500,
        "capped: expected <500> but was <{}>",
        ev.len()
    );
    assert!(
        ev[0].line == "line 20",
        "oldest kept: expected <line 20> but was <{}>",
        ev[0].line
    );
}
