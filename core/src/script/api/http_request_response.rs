//! What a custom action is run on: the request being edited and, when there is
//! one, the response shown beside it. An action changes the request by handing
//! a new one to [`HttpRequestResponse::set_request`]; it takes effect only if
//! the action ends without an error.

use crate::script::api::http_request::HttpRequest;
use crate::script::api::http_response::HttpResponse;

// Note: Java stores the three as plain references, so each can be null and the class never
// checks them; Option carries that null. The constructor leaves `replacement` null as Java does.
pub struct HttpRequestResponse {
    request: Option<HttpRequest>,
    response: Option<HttpResponse>,
    replacement: Option<HttpRequest>,
}

impl HttpRequestResponse {
    pub fn new(
        request: Option<HttpRequest>,
        response: Option<HttpResponse>,
    ) -> HttpRequestResponse {
        HttpRequestResponse {
            request,
            response,
            replacement: None,
        }
    }

    pub fn request(&self) -> Option<&HttpRequest> {
        self.request.as_ref()
    }

    /// The response, or null when there is none yet.
    pub fn response(&self) -> Option<&HttpResponse> {
        self.response.as_ref()
    }

    pub fn has_response(&self) -> bool {
        self.response.is_some()
    }

    /// Put `changed` in place of the request being edited, once the action has ended.
    pub fn set_request(&mut self, changed: Option<HttpRequest>) {
        self.replacement = changed;
    }

    /// The request handed to [`HttpRequestResponse::set_request`], or null.
    pub fn replacement(&self) -> Option<&HttpRequest> {
        self.replacement.as_ref()
    }
}
