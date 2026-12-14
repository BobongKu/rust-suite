//! A response as a check reads it: the body decoded and never beyond a size
//! limit. The decoding is [`http_client::decode_body`], the one the rest of the
//! suite uses; what is added here is the copy, so that the stored response is
//! never changed, and the limit.

use crate::core::debug;
use crate::core::http_client::{self, BodyTooLarge};
use crate::core::http_message::HttpMessage;

/// The response, and whether its body, decoded, is over the limit; the message is then not to be checked.
pub struct Decoded {
    pub message: HttpMessage,
    pub too_large: bool,
}

// Note: Java's BodyDecoder is a package-private final class with a private constructor and one
// static method; the port keeps the same single entry point on a unit type, as HttpClient does.
pub struct BodyDecoder;

impl BodyDecoder {
    /// The response itself, copied, when there is nothing to decode, or a decoded copy without
    /// Content-Encoding. A body that will not decode is given as received.
    // Note: Java returns the same HttpMessage instance where nothing is decoded and lets the
    // caller copy what it keeps; an owned copy is returned here so the stored one is never changed.
    pub fn decode(response: &HttpMessage, max_bytes: i32) -> Decoded {
        // without copying the body
        let length = (response.length() - response.body_offset()) as i64;
        if length <= 0 {
            // nothing to decode: a HEAD reply, a 304
            return Decoded {
                message: response.copy(),
                too_large: false,
            };
        }
        let body = response.body();
        match http_client::decode_body(
            response.header("Content-Encoding").as_deref(),
            &body,
            max_bytes,
        ) {
            Ok(Some(plain)) => {
                let mut copy = response.copy();
                copy.remove_header("Content-Encoding");
                copy.set_body(&plain);
                copy.set_header("Content-Length", &plain.len().to_string());
                Decoded {
                    message: copy,
                    too_large: false,
                }
            }
            Ok(None) => Decoded {
                message: response.copy(),
                too_large: length > max_bytes as i64,
            },
            // Note: Java catches HttpClient.BodyTooLarge by type; it is carried inside the io
            // error here, so that is what is looked for.
            Err(e)
                if e.get_ref()
                    .is_some_and(|inner| inner.downcast_ref::<BodyTooLarge>().is_some()) =>
            {
                Decoded {
                    message: response.copy(),
                    too_large: true,
                }
            }
            Err(e) => {
                debug::log(&format!(
                    "a response body could not be decoded for the checks: {e}"
                ));
                Decoded {
                    message: response.copy(),
                    too_large: length > max_bytes as i64,
                }
            }
        }
    }
}
