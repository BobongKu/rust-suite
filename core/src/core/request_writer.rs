use std::io::Write;

/// How the bytes of an HTTP/1 request go onto the connection. The default writes them all at once.
pub trait RequestWriter {
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> std::io::Result<()>;
}
