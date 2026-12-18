//! Send the macOS application menu and Command-Q through the same close
//! request as Command-W. The predefined Quit item calls AppKit terminate:
//! directly, which can skip both CloseRequested and ExitRequested.
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    Builder, Manager, Wry,
};

const QUIT: &str = "project.quit";

pub(crate) fn with_quit_menu(builder: Builder<Wry>) -> Builder<Wry> {
    builder
        .menu(|app| {
            let menu = Menu::default(app)?;
            let title = PredefinedMenuItem::quit(app, None)?.text()?;
            if let Some(application) = menu.items()?.first().and_then(|item| item.as_submenu()) {
                for (index, item) in application.items()?.iter().enumerate() {
                    if let Some(entry) = item.as_predefined_menuitem() {
                        if entry.text()? == title {
                            let quit = MenuItem::with_id(app, QUIT, &title, true, Some("Cmd+Q"))?;
                            application.remove_at(index)?;
                            application.insert(&quit, index)?;
                            break;
                        }
                    }
                }
            }
            Ok(menu)
        })
        .on_menu_event(|app, event| {
            if event.id() == QUIT {
                if let Some(window) = app.get_webview_window("main") {
                    if let Err(err) = window.close() {
                        eprintln!("Could not request document close: {err}");
                    }
                } else {
                    app.exit(0);
                }
            }
        })
}
