use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::utilities::Utilities;

/// A compiled custom action: the script's body is the body of [`CustomActionFn::action`].
// Note: the Java interface becomes an object-safe trait so ScriptEngine can hold one as
// `Box<dyn CustomActionFn>` and call it as `c.fn().action(rr, utilities)` does.
// Note: `throws Exception` becomes the boxed error in the Result, which is the Throwable the
// runner reports; Java passes both objects by reference, and `set_request` mutates the request
// response, so that parameter is `&mut` while Utilities is shared as `&`.
// Note: ScriptRunner::call moves the compiled action onto its 'static worker thread.
pub trait CustomActionFn: Send {
    fn action(
        &self,
        request_response: &mut HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}
