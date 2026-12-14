use crate::script::api::http_request_response::HttpRequestResponse;
use crate::script::api::utilities::Utilities;

/// A custom column's body: the value to show for one request and response.
// Note: Java interface → object-safe Rust trait; a Java TableColumnFn reference is a
// &dyn TableColumnFn, and a holder keeps it as a Box<dyn TableColumnFn>.
// Note: `throws Exception` becomes the boxed error of the Result, so a body that fails reports
// it the way Java's throw does.
// Note: Java's `Object` return is opaque here: it is carried as Box<dyn std::any::Any + Send>
// so the column value keeps its original type instead of being flattened into a JSON value.
// Note: Java hands the same HttpRequestResponse and Utilities references; `column` only reads
// them, so both are plain shared references. If a caller ever needs the body to mutate the request
// (Java's setRequest), that caller's parameter becomes &mut as CustomActionFn does.
pub trait TableColumnFn {
    fn column(
        &self,
        request_response: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<Box<dyn std::any::Any + Send>, Box<dyn std::error::Error + Send + Sync>>;
}
