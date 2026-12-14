use chrono::{Duration, NaiveDate, NaiveDateTime, NaiveTime};
use rustsuite_core::core::task_schedule::TaskSchedule;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> NaiveDateTime {
    NaiveDateTime::new(
        NaiveDate::from_ymd_opt(y, m, d).unwrap(),
        NaiveTime::from_hms_opt(h, min, s).unwrap(),
    )
}

#[test]
fn rows_are_read_from_the_stored_table_and_written_back_the_same() {
    let stored = "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/\n\t\t\nbad";
    let e = TaskSchedule::parse(Some(stored));
    assert_eq!(e.len(), 2, "blank and short rows dropped");
    assert!(e[0].daily(), "daily");
    assert!(!e[1].daily(), "once");
    assert_eq!(
        TaskSchedule::format(&e),
        "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/",
        "round trip"
    );
}

#[test]
fn a_row_falls_due_once_its_time_passes_and_only_then() {
    let e = TaskSchedule::parse(Some(
        "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\tResume tasks\n25:99\tOnce\tPause tasks",
    ));
    let a = dt(2026, 12, 1, 9, 29, 40);
    let b = dt(2026, 12, 1, 9, 30, 10);
    assert_eq!(TaskSchedule::due(&e, a, b).len(), 1, "the 09:30 row");
    assert_eq!(TaskSchedule::due(&e, a, b)[0].task(), "Pause tasks", "which one");
    assert_eq!(
        TaskSchedule::due(&e, b, b + Duration::seconds(30)).len(),
        0,
        "not twice"
    );
    assert_eq!(
        TaskSchedule::due(&e, dt(2026, 12, 1, 13, 59, 50), dt(2026, 12, 1, 14, 0, 20))[0].task(),
        "Resume tasks",
        "the dated row on its day"
    );
    assert_eq!(
        TaskSchedule::due(&e, dt(2026, 12, 2, 13, 59, 50), dt(2026, 12, 2, 14, 0, 20)).len(),
        0,
        "not on another day"
    );
    assert_eq!(
        TaskSchedule::due(&e, dt(2026, 12, 2, 23, 59, 50), dt(2026, 12, 3, 9, 30, 0)).len(),
        1,
        "a daily row across midnight"
    );
}

#[test]
fn a_row_that_does_not_repeat_is_spent_once_it_has_run() {
    let e = TaskSchedule::parse(Some(
        "09:30\tDaily\tPause tasks\n10:00\tOnce\tResume tasks",
    ));
    let left = TaskSchedule::remaining(&e, &e);
    assert_eq!(left.len(), 1, "one left");
    assert_eq!(left[0].repeat(), "Daily", "the daily one");
}
