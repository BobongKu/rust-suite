pub const VERSION: &str = match option_env!("OPENSUITE_VERSION") {
    Some(v) => v,
    None => "dev",
};
