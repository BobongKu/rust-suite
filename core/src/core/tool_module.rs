use std::sync::Arc;

use crate::core::extension_hooks::JComponent;
use crate::core::suite_context::{MessageSink, SuiteContext};

/// Menus contributed to the suite menu bar. Swing is frozen, so this is opaque.
#[derive(Clone, Copy, Debug, Default)]
pub struct JMenu;

/// A tab inside a tool: a title and the component to show.
pub struct Tab {
    pub title: String,
    pub component: JComponent,
}

/// The contract every tool implements.
pub trait ToolModule: Send + Sync {
    /// Lower-case display name used on the tab and in "send to" menus.
    fn name(&self) -> String;

    /// Tabs shown inside this tool. One entry means no inner tab bar.
    fn tabs(&self) -> Vec<Tab>;

    /// Menus contributed to the suite menu bar, or None for none.
    fn menus(&self) -> Option<Vec<JMenu>> {
        None
    }

    /// Force an inner tab bar even with a single tab.
    fn always_tabbed(&self) -> bool {
        false
    }

    /// Where messages sent to this tool from a "send to" menu go.
    fn sink(&self) -> Option<Arc<dyn MessageSink>> {
        None
    }

    /// Called once after every tool is registered and the context is live.
    fn init(&self, _ctx: &SuiteContext) {}

    /// Called when the suite is shutting down.
    fn shutdown(&self) {}

    /// A serialisable snapshot of this tool's working state.
    fn save_state(&self) -> Option<serde_json::Value> {
        None
    }

    /// Restore a snapshot previously produced by `save_state`.
    fn restore_state(&self, _state: serde_json::Value) {}
}
