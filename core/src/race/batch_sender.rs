use super::race_request::RaceRequest;
use super::round::Round;

/// A way of sending a whole group at once, on one connection, instead of giving every request its
/// own hold. `RaceRunner` tries it before the per-request `ReleaseStrategy`; when it declines before
/// writing anything, the group is sent the ordinary way instead.
// Note: RaceRunner can call cancel while send is running on another thread, so the shared
// trait requires Send + Sync and its instance methods take &self.
pub trait BatchSender: Send + Sync {
    /// Send every request in one batch. Returns `None` when this group cannot be sent this way and
    /// nothing was written, so the runner may fall back. Once any request has been written a
    /// result is returned, never `None`.
    // Note: Java's nullable Round return is Option<Round>, and List<RaceRequest> is a
    // borrowed slice because send only reads the list.
    fn send(&self, number: i32, requests: &[RaceRequest], answer_millis: i64) -> Option<Round>;

    /// End a batch still in progress, as `RaceRunner::cancel` asks.
    fn cancel(&self) {}

    /// Why the last `send` declined, for the note a fallback leaves; empty when it did not.
    fn refusal(&self) -> String {
        String::new()
    }
}
