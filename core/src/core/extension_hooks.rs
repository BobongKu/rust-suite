//! What an extension can add to the suite's own screens and traffic, besides a
//! tool of its own: a tab in the message editor, items in the right-click
//! menus, and a handler that sees every request and response the suite sends.

use std::sync::Arc;

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;

// Note: UI is frozen; Swing's JComponent is an opaque type here so the hook
// contract can be ported without implementing Swing. No renderer is created.
#[derive(Clone, Copy, Debug, Default)]
pub struct JComponent;

pub struct ExtensionHooks;

impl ExtensionHooks {
    /// How long the message editor waits for an extension's tab.
    pub const EDITOR_MILLIS: i64 = 2000;
    /// How long a right-click menu waits for an extension's items.
    pub const MENU_MILLIS: i64 = 1000;
    /// How long a request or response waits for an extension's handler.
    pub const TRAFFIC_MILLIS: i64 = 5000;
}

/// Makes the tab an extension adds to each message editor.
pub trait EditorTabFactory: Send + Sync {
    /// A tab for one new editor: an editor of requests or of responses, and
    /// whether the user can change what it shows. None adds no tab to it.
    fn create(&self, request: bool, editable: bool) -> Option<Box<dyn EditorTab>>;
}

/// An extension's tab in one message editor, beside Pretty, Raw and Hex.
pub trait EditorTab: Send + Sync {
    /// The tab's caption. Read once, when the tab is made.
    fn caption(&self) -> String;

    /// What the tab shows. Read once, when the tab is made.
    // Note: Java returns javax.swing.JComponent; UI is frozen and JComponent is opaque.
    fn component(&self) -> JComponent;

    /// Whether the tab is offered for this message. Asked each time the editor is given a message.
    fn enabled_for(&self, service: &HttpService, message: &HttpMessage) -> bool;

    /// The message the editor holds, given each time the tab is chosen. The tab may keep it.
    fn set_message(&mut self, service: &HttpService, message: &HttpMessage);

    /// The message as changed in the tab, or None when it was not changed.
    fn edited(&mut self) -> Option<HttpMessage>;
}

/// Adds items to the right-click menus of the history, the site map and the message editors.
pub trait MenuItemsProvider: Send + Sync {
    /// The items to show for what was right-clicked; empty for none.
    fn menu_items(&self, context: &MenuContext) -> Vec<MenuItem>;
}

/// One item in a right-click menu. Its action runs on the extension's thread when the item is chosen.
pub struct MenuItem {
    pub label: String,
    pub action: Arc<dyn Fn() + Send + Sync>,
}

/// What a right-click menu was opened on: the tool, the history items chosen
/// (empty in a message editor), and in a message editor the message it holds
/// and the selection in the view shown (start equal to end when there is none).
pub struct MenuContext {
    pub tool: String,
    pub selected: Vec<LogEntry>,
    pub service: Option<HttpService>,
    pub message: Option<HttpMessage>,
    pub selection_start: i32,
    pub selection_end: i32,
}

impl MenuContext {
    /// For items chosen in a table.
    pub fn of_items(tool: Option<&str>, selected: Option<Vec<LogEntry>>) -> Self {
        Self {
            tool: tool.unwrap_or("").to_string(),
            selected: selected.unwrap_or_default(),
            service: None,
            message: None,
            selection_start: 0,
            selection_end: 0,
        }
    }

    /// For a message editor.
    pub fn of_editor(
        tool: &str,
        service: Option<HttpService>,
        message: Option<&HttpMessage>,
        start: i32,
        end: i32,
    ) -> Self {
        Self {
            tool: tool.to_string(),
            selected: Vec::new(),
            service,
            message: message.map(|m| m.copy()),
            selection_start: start,
            selection_end: end,
        }
    }
}

/// Sees each request the suite sends, from any tool, the proxy included, and
/// each response that comes back, and may change them. Returning None leaves
/// the message as it was.
pub trait TrafficHandler: Send + Sync {
    /// The request about to be sent; the one to send instead, or None to send it unchanged.
    fn request(
        &self,
        _tool: &str,
        _service: &HttpService,
        _request: &HttpMessage,
    ) -> Option<HttpMessage> {
        None
    }

    /// The response that came back; the one to use instead, or None to keep it.
    fn response(
        &self,
        _tool: &str,
        _service: &HttpService,
        _request: &HttpMessage,
        _response: &HttpMessage,
    ) -> Option<HttpMessage> {
        None
    }
}

/// One extension's items for one menu, under its name.
pub struct MenuGroup {
    pub owner: String,
    pub items: Vec<MenuItem>,
}
