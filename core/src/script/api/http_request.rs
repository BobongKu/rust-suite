//! A request as a script sees it. It never changes: each `with...` method
//! returns a new request, so a script that fails half way has changed nothing.
//! A request that is not changed keeps its exact bytes.

use std::sync::Arc;

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::param::Param;
use crate::script::api::messages;

// Note: Java holds a reference to the same immutable HttpService in every copy the
// with-methods make; Arc<HttpService> gives that same sharing (HttpService is not Clone).
pub struct HttpRequest {
    service: Option<Arc<HttpService>>,
    message: HttpMessage,
}

// Note: a script can hold a changed request before putting it back, so the value is copied
// into the run's table; Java passes the object itself and never copies. HttpMessage carries its own
// copy(), so that is what a copy of the request is made with.
impl Clone for HttpRequest {
    fn clone(&self) -> Self {
        HttpRequest {
            service: self.service.clone(),
            message: self.message.copy(),
        }
    }
}

impl HttpRequest {
    // Note: Java's private HttpRequest(HttpService, HttpMessage) constructor; Rust has no
    // constructor access modifiers, so it is the module-private associated function new.
    fn new(service: Option<Arc<HttpService>>, message: HttpMessage) -> HttpRequest {
        HttpRequest { service, message }
    }

    /// A request over a copy of `m`.
    pub fn of(service: Option<HttpService>, m: Option<HttpMessage>) -> HttpRequest {
        HttpRequest::new(
            service.map(Arc::new),
            match m {
                None => HttpMessage::new(Vec::new()),
                Some(m) => m.copy(),
            },
        )
    }

    /// A copy of the request's bytes.
    pub fn message(&self) -> HttpMessage {
        self.message.copy()
    }

    /// Where the request is sent; null when there is no target yet.
    // Note: Java returns null for an absent service; Option carries that here.
    pub fn service(&self) -> Option<&HttpService> {
        self.service.as_deref()
    }

    pub fn method(&self) -> String {
        self.message.method()
    }

    /// The path, without the query string.
    pub fn path(&self) -> String {
        self.message.path()
    }

    /// The query string without its "?", or "".
    pub fn query(&self) -> String {
        self.message.query()
    }

    pub fn url(&self) -> String {
        let target = self.message.request_target();
        if target.starts_with("http://") || target.starts_with("https://") {
            return target;
        }
        format!(
            "{}{}",
            match &self.service {
                None => String::new(),
                Some(s) => s.url(),
            },
            target
        )
    }

    /// The first header with this name (any case), or null.
    // Note: Java returns null for an absent header; Option carries that here.
    pub fn header(&self, name: &str) -> Option<String> {
        self.message.header(name)
    }

    /// The header lines, without the request line.
    pub fn headers(&self) -> Vec<String> {
        messages::headers(&self.message)
    }

    /// The body's exact bytes.
    pub fn body(&self) -> Vec<u8> {
        self.message.body()
    }

    /// The body as text, in the declared charset or else UTF-8.
    pub fn body_text(&self) -> String {
        messages::body_text(&self.message)
    }

    /// The whole request as text, request line and headers included, one character for each byte.
    pub fn text(&self) -> String {
        // Note: new String(raw, ISO_8859_1) maps every byte to the char with the same value,
        // 0..=255; neither the BOM nor any other byte is interpreted.
        self.message.raw().iter().map(|&b| b as char).collect()
    }

    pub fn parameters(&self) -> Vec<Param> {
        self.message.parameters()
    }

    /// This request with the header set, replacing any of that name.
    pub fn with_header(&self, name: &str, value: &str) -> HttpRequest {
        self.edit(|m| m.set_header(name, value))
    }

    pub fn with_removed_header(&self, name: &str) -> HttpRequest {
        self.edit(|m| m.remove_header(name))
    }

    /// This request with a new body and a matching Content-Length.
    // Note: Rust has no overloading, so Java's withBody(byte[]) keeps the with_body name and
    // withBody(String) becomes with_body_text; Java's null body is None.
    pub fn with_body(&self, body: Option<Vec<u8>>) -> HttpRequest {
        self.edit(|m| {
            // Note: Java's body.clone() keeps the caller's array untouched; set_body copies
            // the bytes into the raw message, so the clone is already implied.
            let body = body.unwrap_or_default();
            m.set_body(&body);
            m.update_content_length();
        })
    }

    /// This request with a new body as text, encoded as `body_text()` decodes.
    // Note: Rust has no overloading, so Java's withBody(String) is with_body_text.
    pub fn with_body_text(&self, body: Option<String>) -> HttpRequest {
        // Note: Java's String.getBytes(Charset) replaces an unmappable char with the charset's
        // replacement byte ('?'); encoding_rs's encode emits numeric character references instead.
        // Both are exact for UTF-8, which is the fallback and the usual declared charset, and
        // encoding_rs never reports a failure that Java would throw for (getBytes does not throw).
        let encoded = messages::charset(&self.message)
            .encode(&body.unwrap_or_default())
            .0
            .into_owned();
        self.with_body(Some(encoded))
    }

    pub fn with_method(&self, method: &str) -> HttpRequest {
        self.edit(|m| m.set_method(method))
    }

    /// This request with a new path; the query string is kept unless `path` has one.
    pub fn with_path(&self, path: &str) -> HttpRequest {
        let q = self.message.query();
        self.edit(|m| {
            m.set_request_target(&if path.contains('?') || q.is_empty() {
                path.to_string()
            } else {
                format!("{}?{}", path, q)
            })
        })
    }

    // Note: Java's edit(Consumer<HttpMessage>) takes the functional argument as impl FnOnce,
    // called once with the copy Java's lambda also receives.
    fn edit(&self, change: impl FnOnce(&mut HttpMessage)) -> HttpRequest {
        let mut m = self.message.copy();
        change(&mut m);
        HttpRequest::new(self.service.clone(), m)
    }
}
