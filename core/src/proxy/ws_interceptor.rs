use crate::core::web_socket_message::WebSocketMessage;

/// Lets the WebSocket tool pause a frame the proxy is relaying so the tester can
/// edit or drop it. The relay thread blocks on this call until the UI resolves.
pub trait WsInterceptor {
    /// Called on the relay thread for each text/binary frame while interception is on.
    fn intercept(&self, frame: &WebSocketMessage) -> Decision;
}

// Note: Rust has no nested class declarations; WsInterceptor.Decision is the
// module-level Decision.
pub struct Decision {
    pub drop: bool,
    // Java's byte[] is nullable; None is the null that means "forward unchanged".
    pub payload: Option<Vec<u8>>,
}

impl Decision {
    // Note: Java's private constructor is reachable only through the factories;
    // Rust has no private constructor alongside public fields, so the public final
    // fields stay public and this is that same constructor.
    fn new(drop: bool, payload: Option<Vec<u8>>) -> Decision {
        Decision { drop, payload }
    }

    pub fn forward() -> Decision {
        Decision::new(false, None)
    }

    // Note: Java's edit(null) would carry the null that means "forward unchanged";
    // an edited payload is never null, so the parameter is the bytes themselves.
    pub fn edit(payload: Vec<u8>) -> Decision {
        Decision::new(false, Some(payload))
    }

    pub fn drop() -> Decision {
        Decision::new(true, None)
    }
}
