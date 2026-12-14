use rustsuite_core::core::settings::Settings;

#[test]
fn test_mode_keeps_settings_in_the_test_process() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    assert!(Settings::using_test_store(), "test store enabled");
    let key = "test.settings.isolation";
    let first = Settings::new();
    first.set(key, "value");
    assert_eq!(
        Settings::new().get(key, "missing"),
        "value",
        "shared by settings instances"
    );
    first.remove(key);
}
