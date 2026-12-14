use crate::core::http_client;

/// What became of one request in one round. `result` is `None` when nothing came back, and then
/// `error` says why. `order` is the rank in which answers arrived (1 is first), 0 for none.
///
/// Java record `Outcome(int round, int index, String label, HttpClient.Result result, String error, int order, long millis)`.
// Note: the record's accessors round(), index(), label(), result(), error(), order() and
// millis() are the public fields, and its generated canonical constructor is the struct literal.
// `result` and `error` are nullable references in Java, so Option.
pub struct Outcome {
    pub round: i32,
    pub index: i32,
    pub label: String,
    pub result: Option<http_client::Result>,
    pub error: Option<String>,
    pub order: i32,
    pub millis: i64,
}

impl Outcome {
    pub fn answered(&self) -> bool {
        self.result.as_ref().is_some_and(|r| r.ok())
    }
}
