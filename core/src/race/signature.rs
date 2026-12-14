use sha2::{Digest, Sha256};

use crate::core::http_client::Result as HttpClientResult;

/// Decides which answers count as "the same": the key groups them, the label names the group.
// Note: Java's nullable HttpClient.Result parameter maps to Option<&HttpClientResult>
// because both key and label explicitly branch on `r == null`.
pub trait Signature {
    fn key(&self, result: Option<&HttpClientResult>) -> String;

    fn label(&self, result: Option<&HttpClientResult>) -> String;
}

/// Same status, same length and same body; an error is its own group by message.
// Note: Java's static interface method `Signature.statusLengthBody()` becomes this
// module-level function returning a boxed trait object backed by a private unit struct in place
// of Java's anonymous class.
pub fn status_length_body() -> Box<dyn Signature> {
    struct StatusLengthBody;

    impl Signature for StatusLengthBody {
        fn key(&self, r: Option<&HttpClientResult>) -> String {
            let Some(r) = r else {
                return "error:".to_string();
            };
            if !r.ok() {
                return format!("error:{}", r.error);
            }
            let response = r.response.as_ref().unwrap();
            format!(
                "{}|{}|{}",
                response.status_code(),
                response.length(),
                digest(&response.body())
            )
        }

        fn label(&self, r: Option<&HttpClientResult>) -> String {
            let Some(r) = r else {
                return "no answer".to_string();
            };
            if !r.ok() {
                return if r.error.is_empty() {
                    "no answer".to_string()
                } else {
                    r.error.clone()
                };
            }
            let response = r.response.as_ref().unwrap();
            format!("{}, {} bytes", response.status_code(), response.length())
        }
    }

    Box::new(StatusLengthBody)
}

fn digest(body: &[u8]) -> String {
    // Note: MessageDigest.getInstance("SHA-256") is sha2::Sha256 (infallible, so Java's
    // unreachable NoSuchAlgorithmException -> IllegalStateException catch has no Rust counterpart).
    let d = Sha256::digest(body);
    let mut sb = String::new();
    for i in 0..8 {
        sb.push_str(&format!("{:02x}", d[i]));
    }
    sb
}
