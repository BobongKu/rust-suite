//! A single RFC 6455 WebSocket frame. Reading unmasks the payload; encoding masks
//! it again when sending client-to-server, so a frame can be parsed, inspected or
//! edited and put back on the wire correctly in either direction.

use std::io::{self, Read};

use rand::rngs::OsRng;
use rand::RngCore;

pub struct WebSocketFrame {
    pub fin: bool,
    pub opcode: i32,
    pub payload: Vec<u8>,
}

/// The largest payload one frame may declare. Longer messages are sent as several frames.
pub const MAX_PAYLOAD: i64 = 64i64 << 20;

impl WebSocketFrame {
    /// The no-arg constructor Java supplies implicitly: fin false, opcode 0, an empty payload.
    pub fn new() -> WebSocketFrame {
        WebSocketFrame {
            fin: false,
            opcode: 0,
            payload: Vec::new(),
        }
    }

    /// Read one frame, returning None at end of stream. Payload is returned unmasked.
    pub fn read<R: Read>(input: &mut R) -> io::Result<Option<WebSocketFrame>> {
        let mut first = [0u8; 1];
        // Note: Java's InputStream.read() returns -1 at end of stream; std::io::Read returns 0.
        if input.read(&mut first)? == 0 {
            return Ok(None);
        }
        let b0 = first[0] as i32;
        let b1 = read_byte(input)?;
        let mut f = WebSocketFrame::new();
        f.fin = (b0 & 0x80) != 0;
        f.opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let mut len: i64 = (b1 & 0x7F) as i64;
        if len == 126 {
            len = ((read_byte(input)? << 8) | read_byte(input)?) as i64;
        } else if len == 127 {
            len = 0;
            for _ in 0..8 {
                len = (len << 8) | read_byte(input)? as i64;
            }
        }
        // The length is the sender's word alone, and room is made for it before a byte of it arrives.
        if len < 0 || len > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("frame too large: it declares {} bytes", len),
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            read_fully(input, &mut mask)?;
        }
        let mut p = vec![0u8; len as usize];
        read_fully(input, &mut p)?;
        if masked {
            for i in 0..p.len() {
                p[i] ^= mask[i & 3];
            }
        }
        f.payload = p;
        Ok(Some(f))
    }

    /// Encode a frame, masking the payload when `mask` is true (client-to-server).
    pub fn encode(fin: bool, opcode: i32, payload: Option<&[u8]>, mask: bool) -> Vec<u8> {
        // Note: Java's `payload == null` is carried by Option; a null payload becomes empty.
        let payload: &[u8] = match payload {
            Some(p) => p,
            None => &[],
        };
        let mut o: Vec<u8> = Vec::new();
        o.push((((if fin { 0x80 } else { 0 }) | (opcode & 0x0F)) & 0xFF) as u8);
        let len_code: usize = if payload.len() < 126 {
            payload.len()
        } else if payload.len() <= 0xFFFF {
            126
        } else {
            127
        };
        o.push((((if mask { 0x80 } else { 0 }) | len_code) & 0xFF) as u8);
        if len_code == 126 {
            o.push(((payload.len() >> 8) & 0xFF) as u8);
            o.push((payload.len() & 0xFF) as u8);
        } else if len_code == 127 {
            for i in (0..=7).rev() {
                o.push((((payload.len() as i64) >> (8 * i)) & 0xFF) as u8);
            }
        }
        if mask {
            let mut key = [0u8; 4];
            // Note: Java's new SecureRandom().nextBytes(key) maps to rand's OsRng.
            OsRng.fill_bytes(&mut key);
            o.extend_from_slice(&key);
            for i in 0..payload.len() {
                o.push(payload[i] ^ key[i & 3]);
            }
        } else {
            o.extend_from_slice(payload);
        }
        o
    }
}

fn read_byte<R: Read>(input: &mut R) -> io::Result<i32> {
    let mut b = [0u8; 1];
    // Note: Java's InputStream.read() returns -1 at end of stream; std::io::Read returns 0.
    if input.read(&mut b)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "unexpected end of WebSocket stream",
        ));
    }
    Ok(b[0] as i32)
}

fn read_fully<R: Read>(input: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let k = input.read(&mut buf[off..])?;
        // Note: Java's read returns -1 at end of stream; std::io::Read returns 0.
        if k == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "unexpected end of WebSocket stream",
            ));
        }
        off += k;
    }
    Ok(())
}
