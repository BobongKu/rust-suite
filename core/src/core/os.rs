//! The few places the suite does something different on macOS or Windows ask here.

pub const MAC: bool = cfg!(target_os = "macos");
pub const WINDOWS: bool = cfg!(target_os = "windows");
