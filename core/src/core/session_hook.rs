use super::http_message::HttpMessage;
use super::http_service::HttpService;

/// An optional hook the `HttpClient` consults around each send, so session
/// handling can run for any tool without the client knowing what a session is.
///
/// Defined in core and implemented in the session package, mirroring how the
/// context already reaches the out-of-band collaborator: core owns the contract,
/// the feature owns the logic.
pub trait SessionHook {
    /// Mutate the outgoing request before it goes on the wire (e.g. add cookies).
    // Note: Java interface instance methods take &self; nullable String/reference
    // parameters map to Option<&str>/Option<&...>, and &mut lets beforeSend mutate the request.
    fn before_send(&self, tool: Option<&str>, svc: Option<&HttpService>, req: Option<&mut HttpMessage>);

    /// Learn from the response (e.g. store Set-Cookie), and decide whether the
    /// request should be sent again once. Returning true asks the client to
    /// re-run `before_send` and resend, which is how a rule re-authenticates
    /// after detecting an expired session.
    // Note: Option<&...> preserves Java's nullable response/request parameters.
    fn after_response(
        &self,
        tool: Option<&str>,
        svc: Option<&HttpService>,
        req: Option<&HttpMessage>,
        resp: Option<&HttpMessage>,
    ) -> bool;
}
