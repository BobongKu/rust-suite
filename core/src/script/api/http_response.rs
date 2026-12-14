//! A response as a script sees it: read only, over a copy of the shown response.

use crate::core::http_message::HttpMessage;
use crate::script::api::messages;

pub struct HttpResponse {
    message: HttpMessage,
}

impl HttpResponse {
    // Note: Java's private constructor; Rust has no constructor access modifiers, so it is a
    // module-private associated function.
    fn new(message: HttpMessage) -> HttpResponse {
        HttpResponse { message }
    }

    /// A response over a copy of `m`.
    // Note: Java's `m == null` check maps to Option<&HttpMessage>; a Rust reference cannot be null.
    pub fn of(m: Option<&HttpMessage>) -> HttpResponse {
        HttpResponse::new(match m {
            None => HttpMessage::new(Vec::new()),
            Some(m) => m.copy(),
        })
    }

    pub fn status_code(&self) -> i32 {
        self.message.status_code()
    }

    /// The first header with this name (any case), or null.
    // Note: Java's null for a missing header is Option::None.
    pub fn header(&self, name: &str) -> Option<String> {
        self.message.header(name)
    }

    /// The header lines, without the status line.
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

    /// The whole response as text, status line and headers included, one character for each byte.
    pub fn text(&self) -> String {
        // Note: new String(raw, StandardCharsets.ISO_8859_1) maps each byte to the character
        // of the same value; u8 as char does exactly that, with no UTF-8 validation.
        self.message.raw().iter().map(|&b| b as char).collect()
    }

    /// The body's type in the history's terms, such as "json" or "html".
    pub fn mime_type(&self) -> String {
        self.message.mime_type()
    }
}
