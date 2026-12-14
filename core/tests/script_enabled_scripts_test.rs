//! Which scan checks are switched on: a check runs only while its script is
//! what the user switched on, so an import, a dropped-in file or an outside
//! edit under the same name leaves it off.

use std::collections::HashSet;
use std::sync::Arc;

use rustsuite_core::core::settings::Settings;
use rustsuite_core::script::enabled_scripts::{self, EnabledScripts};
use rustsuite_core::script::script_kind::ScriptKind;

fn fresh() -> EnabledScripts {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let s = Arc::new(Settings::new());
    s.remove(&enabled_scripts::key(&ScriptKind::ScanCheck));
    EnabledScripts::new(s, ScriptKind::ScanCheck)
}

#[test]
fn a_new_script_is_off_and_on_once_switched_on_with_that_text() {
    let e = fresh();
    assert!(
        !e.is_enabled("a-new-one", "return List.of();"),
        "off by default"
    );
    e.enable("a-new-one", "return List.of();");
    assert!(
        e.is_enabled("a-new-one", "return List.of();"),
        "on"
    );
    e.disable("a-new-one");
    assert!(
        !e.is_enabled("a-new-one", "return List.of();"),
        "off again"
    );
}

#[test]
fn a_changed_script_is_off_until_the_editor_saves_it() {
    let e = fresh();
    e.enable("chk", "v1");
    assert!(!e.is_enabled("chk", "v2"), "changed outside the editor: off");
    e.repin("chk", "v2");
    assert!(e.is_enabled("chk", "v2"), "saved from the editor: on");
    assert!(!e.is_enabled("chk", "v1"), "the old text is off");
}

#[test]
fn saving_a_script_that_was_never_switched_on_does_not_switch_it_on() {
    let e = fresh();
    e.repin("never", "v1");
    assert!(!e.is_enabled("never", "v1"), "still off");
}

#[test]
fn a_deleted_or_renamed_script_drops_out() {
    let e = fresh();
    e.enable("old", "v1");
    e.enable("kept", "v1");
    e.prune(&HashSet::from([
        "kept".to_string(),
        "renamed".to_string(),
    ]));
    assert!(!e.is_enabled("old", "v1"), "dropped");
    assert!(
        !e.is_enabled("renamed", "v1"),
        "a rename is a new script, off"
    );
    assert!(e.is_enabled("kept", "v1"), "kept");
}

#[test]
fn two_scripts_with_the_same_text_are_two_entries() {
    let e = fresh();
    e.enable("one", "same");
    assert!(!e.is_enabled("two", "same"), "the other is off");
    e.enable("two", "same");
    e.disable("one");
    assert!(e.is_enabled("two", "same"), "unaffected");
}

#[test]
fn odd_names_and_the_choice_survive_being_stored_and_read_again() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let s = Arc::new(Settings::new());
    let name = "Leaked \"key\" \u{e9} check";
    EnabledScripts::new(Arc::clone(&s), ScriptKind::ScanCheck).enable(name, "v1");
    let other = Arc::new(Settings::new());
    let snapshot = s.snapshot();
    other.restore(Some(&snapshot));
    assert!(
        EnabledScripts::new(Arc::clone(&other), ScriptKind::ScanCheck).is_enabled(name, "v1"),
        "kept"
    );
    assert!(
        s.snapshot()
            .contains_key(&enabled_scripts::key(&ScriptKind::ScanCheck)),
        "under an ext. key, which a project never carries"
    );
}
