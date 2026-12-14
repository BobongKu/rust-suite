use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::utilities::Utilities;

/// A compiled filter script: the script's body is the body of [`FilterFn::matches`]; true keeps
/// the item on show.
// Note: Java interface instance methods take &self, as in core::session_hook. `throws
// Exception` becomes the boxed Result error; the trait stays object-safe because the parameter
// types are fixed references and nothing is generic.
pub trait FilterFn {
    fn matches(
        &self,
        request_response: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>>;
}
