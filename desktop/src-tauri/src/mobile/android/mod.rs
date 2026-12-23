pub mod adb;
pub mod avd;
pub mod env;
pub mod images;
pub mod network;
pub mod repo;
pub mod sdk;
pub mod socket_map;

/// Console SDK tools run frequently in the desktop app. Keep their consoles hidden
/// on Windows without hiding the emulator's own graphical window.
fn sdk_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let command = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        let mut command = command;
        command.creation_flags(CREATE_NO_WINDOW);
        command
    }
    #[cfg(not(windows))]
    command
}
