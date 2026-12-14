use std::sync::Arc;

use crate::core::request_writer::RequestWriter;
use crate::core::start_gate::StartGate;

/// What one request of a run is given so that it waits for the others: either part may be null.
///
/// Java record `Hold(RequestWriter writer, StartGate gate)`.
// Note: the record's accessors writer() and gate() are the public fields, and its generated
// canonical constructor is the struct literal. Both parts are nullable references in Java, so
// Option; the record shares the one writer or gate with the options of the send, so Arc keeps
// that shared identity.
pub struct Hold {
    // Note: RaceRunner moves these hooks into request threads, and HttpClient.Options already
    // requires the same bounds; the concrete strategy hooks are Send + Sync.
    pub writer: Option<Arc<dyn RequestWriter + Send + Sync>>,
    pub gate: Option<Arc<dyn StartGate + Send + Sync>>,
}

impl Hold {
    // Note: Java's `public static final Hold NONE = new Hold(null, null)` is one shared
    // instance; Hold has no state to mutate, so a const of the same value serves every use.
    pub const NONE: Hold = Hold {
        writer: None,
        gate: None,
    };
}
