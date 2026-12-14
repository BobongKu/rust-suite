use std::sync::Arc;

use crate::core::http_mode::HttpMode;

use super::hold::Hold;
use super::last_byte_release::LastByteRelease;
use super::rendezvous::Rendezvous;
use super::start_together::StartTogether;

/// One way of making several requests leave together. A strategy only decides how one request waits at
/// the rendezvous and what it does at the release; the runner, the client and the windows do not
/// know which strategy is in use, so a new one is a new class added to `all()`.
///
/// Contract, checked for every strategy by `ReleaseStrategyContractTest`: the whole request is
/// written exactly once and in order; a request waits no longer than the rendezvous allows; a party that
/// withdraws never leaves another waiting; `supports` is honest.
// Note: strategies are shared with request threads, as Java's references are, so the trait
// requires Send + Sync and is held behind Arc. Methods take &self because Java strategies have no
// mutable fields.
pub trait ReleaseStrategy: Send + Sync {
    /// A stable name for saving the choice.
    fn id(&self) -> &'static str;

    /// The label shown to the user.
    fn title(&self) -> &'static str;

    /// One sentence saying what it does and what it cannot do.
    fn help(&self) -> &'static str;

    fn supports(&self, mode: HttpMode) -> bool;

    /// Whether the spread of the release is the spread of the requests reaching the wire; false when it is not (they connect afterwards).
    fn measures_release(&self) -> bool {
        true
    }

    /// The hold for request `index` of the run that meets at `rendezvous`. Used for one send.
    // Note: Arc<Rendezvous> is the shared Java reference captured by each returned hold.
    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold;
}

/// Every strategy, in the order the dialog offers them; the first is the default.
// Note: Rust traits cannot expose a dispatch-free static method callable as
// ReleaseStrategy::all(), so Java's static interface method lives at module scope. Arc supplies
// the shared trait references and Vec preserves List.of's order.
pub fn all() -> Vec<Arc<dyn ReleaseStrategy>> {
    vec![Arc::new(LastByteRelease), Arc::new(StartTogether)]
}
