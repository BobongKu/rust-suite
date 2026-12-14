use std::sync::Arc;

use crate::core::http_client::{self, HttpClient};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

/// Sends one request and returns what came back; the real one is `HttpClient`, tests give a fake.
// Note: Java's Sender is shared across worker threads in RaceRunner, so the trait requires
// Send + Sync; instance methods take &self as in the other ported traits.
pub trait Sender: Send + Sync {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        options: &http_client::Options,
    ) -> http_client::Result;
}

// Note: Java's @FunctionalInterface lets any matching lambda stand in for a Sender; this
// blanket impl preserves that for callers and tests without inventing wrapper structs.
impl<F> Sender for F
where
    F: Fn(&HttpService, &HttpMessage, &http_client::Options) -> http_client::Result + Send + Sync,
{
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        options: &http_client::Options,
    ) -> http_client::Result {
        self(service, request, options)
    }
}

// Note: Rust traits cannot expose a dispatch-free static factory callable as `Sender::http()`,
// so Java's `static Sender http()` lives at module scope and returns `Arc<dyn Sender>` so one
// sender can be shared across threads as Java's reference is.
pub fn http() -> Arc<dyn Sender> {
    Arc::new(
        |svc: &HttpService, req: &HttpMessage, opt: &http_client::Options| {
            HttpClient::default().send(svc, req, opt)
        },
    )
}
