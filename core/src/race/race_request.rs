use crate::core::http_client;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

/// One request of a run: what to call it, where it goes, what is sent and with which options (a template, copied per send).
///
/// Java record `RaceRequest(String label, HttpService service, HttpMessage request, HttpClient.Options options)`.
// Note: the record's accessors label(), service(), request() and options() are the public
// fields, and its generated canonical constructor is the struct literal. Java's record also
// generates equals/hashCode, but HttpMessage and HttpClient.Options keep Object's identity
// equality and have no PartialEq in Rust, so no PartialEq/Eq is derived here.
pub struct RaceRequest {
    pub label: String,
    pub service: HttpService,
    pub request: HttpMessage,
    pub options: http_client::Options,
}
