//! The single-file, log-structured project store (issue #37). One file holds the
//! whole session and is written in place as traffic is recorded, so opening is a
//! seek rather than an unpack and saving is a flush rather than a repack.
//!
//! Layout: an 8 byte header (magic + format version), then a sequence of
//! length-prefixed, CRC-checked records. Each record is `[int payloadLen]`
//! `[int crc32][byte type][data...]`; the offset returned by [`ProjectStore::append`]
//! points at the length field, and `payloadLen` counts the type byte and the data.
//! Record types:
//!
//! - [`BODY`]: raw request or response bytes, referenced by offset from an index
//!   entry. Read back on demand through [`ProjectStore::read_body`].
//! - [`ENTRY`]: one history entry's index (its metadata and the offsets of its
//!   bodies), appended as the entry is recorded so the index is durable per
//!   exchange, not only at a periodic save.
//! - [`WS`]: one WebSocket frame's index (its metadata and the offset of its
//!   payload), appended as the frame is relayed.
//! - [`SNAPSHOT`]: the small mutable session state (scope, settings, findings,
//!   tool states, tasks), appended when it changes or on save.
//! - [`TOMBSTONE`]: marks an earlier entry removed.
//!
//! The latest ENTRY for a given number and the latest SNAPSHOT win; superseded
//! records are dead space a compaction reclaims. [`ProjectStore::new`] rebuilds by
//! scanning the record headers, reading only the small index and snapshot
//! payloads and seeking over the bodies, and a torn tail from a crash mid-write
//! is detected by the framing and truncated, costing at most the last record.
//!
//! Reads and the single writer use positional channel I/O, serialised by the
//! platform per record, so a detail-view read never blocks behind the writer.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use crc32fast::Hasher;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use sha2::{Digest, Sha256};

use super::debug;

pub const BODY: u8 = 1;
pub const ENTRY: u8 = 2;
pub const SNAPSHOT: u8 = 3;
pub const TOMBSTONE: u8 = 4;
pub const WS: u8 = 5;
/// A body or a snapshot stored deflated. Written when that is smaller; read back as the plain kind.
// Note: package-private in Java; pub so the integration tests outside the crate can use it.
pub const BODY_Z: u8 = 6;
// Note: package-private in Java; pub so the integration tests outside the crate can use it.
pub const SNAPSHOT_Z: u8 = 7;

// Note: Java guards these fields with `lock` and orders its cache by access with
// `LinkedHashMap<>(256, 0.75f, true)`, which std does not provide; one mutex-guarded
// struct holds them, and the cache is a Vec kept in the same access order.
struct State {
    // How much of the file is snapshots, and how much of that is the latest one: the rest is dead space.
    snapshot_bytes: i64,
    last_snapshot_bytes: i64,
    last_snapshot_hash: Option<Vec<u8>>,
    end: i64,
    dirty: bool,
    cache: Vec<(i64, Vec<u8>)>,
    cache_bytes: i64,
}

impl ProjectStore {
    /// Bytes taken by snapshots that a later one has replaced.
    pub fn dead_snapshot_bytes(&self) -> i64 {
        let st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        st.snapshot_bytes - st.last_snapshot_bytes
    }

    /// The size of the file as written so far.
    pub fn size(&self) -> i64 {
        let st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        st.end
    }
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut d = ZlibEncoder::new(
        Vec::with_capacity(std::cmp::max(64, data.len() / 3)),
        Compression::new(1),
    );
    d.write_all(data).unwrap();
    d.finish().unwrap()
}

// Note: package-private in Java; pub so the integration tests outside the crate can use it.
pub fn inflate(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut in_ = Decompress::new(true);
    let mut out: Vec<u8> = Vec::with_capacity(data.len() * 3);
    let mut buf = vec![0u8; 8192];
    loop {
        let before_out = in_.total_out();
        let before_in = in_.total_in() as usize;
        let status = match in_.decompress(&data[before_in..], &mut buf, FlushDecompress::None) {
            Ok(status) => status,
            // Note: Java folds a DataFormatException into
            // IOException("corrupt compressed record", e); io::Error cannot carry the
            // cause, so the message is the same without it.
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "corrupt compressed record",
                ))
            }
        };
        let n = (in_.total_out() - before_out) as i64;
        if n == 0
            && status != Status::StreamEnd
            && (in_.total_in() as usize >= data.len() || status == Status::BufError)
        {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "corrupt compressed record",
            ));
        }
        // A record never unpacks past the largest one a project may hold,
        // so a small file cannot expand until memory runs out.
        if out.len() as i64 + n > unpack_limit() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "compressed record unpacks past its limit",
            ));
        }
        out.extend_from_slice(&buf[..n as usize]);
        if status == Status::StreamEnd {
            return Ok(out);
        }
    }
}

fn hash(data: &[u8]) -> Vec<u8> {
    // Note: Java's hash() returns null on NoSuchAlgorithmException; SHA-256 is
    // always present here, so the catch has no counterpart.
    let mut digest = Sha256::new();
    digest.update(data);
    digest.finalize().to_vec()
}

impl ProjectStore {
    /// Append a snapshot unless it is the same as the last one written, which
    /// most are while nothing but traffic is changing. Returns whether it was written.
    pub fn append_snapshot(&self, data: &[u8]) -> io::Result<bool> {
        let h = hash(data);
        {
            let st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            // Java: h != null && lastSnapshotHash != null && Arrays.equals(h, lastSnapshotHash)
            if let Some(last) = st.last_snapshot_hash.as_deref() {
                if last == h.as_slice() {
                    return Ok(false);
                }
            }
        }
        self.append(SNAPSHOT, data)?;
        {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.last_snapshot_hash = Some(h);
        }
        Ok(true)
    }
}

const MAGIC: i32 = 0x4F545231; // "OTR1"
const VERSION: i32 = 1;
// Note: package-private in Java; pub so the integration tests outside the crate can use it.
pub const HEADER: i32 = 8; // magic(4) + version(4)
// Note: package-private in Java; pub so the integration tests outside the crate can use it.
pub const FRAME: i32 = 8; // payloadLen(4) + crc32(4)
const MAX_RECORD: i32 = 512 * 1024 * 1024;
/// The most one compressed record unpacks to: a record's limit, or a quarter of the memory there is.
// Note: Java starts this at min(MAX_RECORD, Runtime.getRuntime().maxMemory() / 4). Rust has
// no JVM max heap to divide, and on a JVM maxMemory/4 exceeds the record cap, so the min is the
// record cap; it stays mutable so a caller can lower it as the Java field allows.
pub static UNPACK_LIMIT: AtomicI64 = AtomicI64::new(MAX_RECORD as i64);

fn unpack_limit() -> i64 {
    UNPACK_LIMIT.load(Ordering::SeqCst)
}

pub struct ProjectStore {
    ch: Mutex<File>,
    path: PathBuf,
    lock: Mutex<State>,
    cache_cap: i64,
}

/// One record seen during [`ProjectStore::scan`]. `data` is null for a body (skipped for speed).
pub trait Visitor {
    fn record(&mut self, type_: u8, offset: i64, data: Option<&[u8]>);
}

impl ProjectStore {
    pub fn new(path: &Path, cache_cap_bytes: i64) -> io::Result<ProjectStore> {
        let ch = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let store = ProjectStore {
            ch: Mutex::new(ch),
            path: path.to_path_buf(),
            lock: Mutex::new(State {
                snapshot_bytes: 0,
                last_snapshot_bytes: 0,
                last_snapshot_hash: None,
                end: 0,
                dirty: false,
                cache: Vec::with_capacity(256),
                cache_bytes: 0,
            }),
            cache_cap: cache_cap_bytes,
        };
        let header_size = {
            let ch = store.ch.lock().unwrap_or_else(|e| e.into_inner());
            ch.metadata()?.len()
        };
        if header_size < HEADER as u64 {
            let mut h = vec![0u8; HEADER as usize];
            h[0..4].copy_from_slice(&MAGIC.to_be_bytes());
            h[4..8].copy_from_slice(&VERSION.to_be_bytes());
            store.write_fully(&h, 0)?;
            {
                let mut st = store.lock.lock().unwrap_or_else(|e| e.into_inner());
                st.end = HEADER as i64;
            }
            {
                let ch = store.ch.lock().unwrap_or_else(|e| e.into_inner());
                ch.sync_all()?;
            }
        } else {
            let mut h = vec![0u8; HEADER as usize];
            store.read_fully(&mut h, 0)?;
            if i32::from_be_bytes([h[0], h[1], h[2], h[3]]) != MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "not an Open Suite project file",
                ));
            }
            let _version = i32::from_be_bytes([h[4], h[5], h[6], h[7]]); // read forward-compatibly
            // real end set by scan(); until then, append after everything
            let size = {
                let ch = store.ch.lock().unwrap_or_else(|e| e.into_inner());
                ch.metadata()?.len()
            };
            let mut st = store.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.end = size as i64;
        }
        Ok(store)
    }

    /// True when this file already holds records beyond the header.
    pub fn has_records(&self) -> bool {
        let st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        st.end > HEADER as i64
    }

    /// The file this store is open on.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `file` begins with the project-store magic.
    pub fn looks_like_store(file: &Path) -> bool {
        match File::open(file) {
            Ok(mut f) => {
                let mut b = [0u8; 4];
                match f.read_exact(&mut b) {
                    Ok(()) => i32::from_be_bytes(b) == MAGIC,
                    Err(_) => false,
                }
            }
            Err(_) => false,
        }
    }

    /// Append a record of `type` carrying `data`; return its offset.
    pub fn append(&self, type_: u8, data: &[u8]) -> io::Result<i64> {
        // Java: if (data == null) data = new byte[0]; — a Rust slice is never null.
        let plain: Vec<u8> = data.to_vec();
        let mut data: Vec<u8> = plain.clone();
        let mut type_ = type_;
        // Bodies and snapshots are text for the most part: stored deflated when that is smaller.
        if (type_ == BODY || type_ == SNAPSHOT) && data.len() >= 256 {
            let z = deflate(&data);
            if z.len() < data.len() * 9 / 10 {
                data = z;
                type_ = if type_ == BODY { BODY_Z } else { SNAPSHOT_Z };
            }
        }
        let plen = 1 + data.len() as i32;
        let off;
        {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            off = st.end;
            st.end += (FRAME + plen) as i64;
        }
        let mut rec = vec![0u8; (FRAME + plen) as usize];
        rec[FRAME as usize] = type_;
        rec[FRAME as usize + 1..].copy_from_slice(&data);
        let mut c = Hasher::new();
        c.update(&rec[FRAME as usize..]);
        rec[0..4].copy_from_slice(&plen.to_be_bytes());
        rec[4..8].copy_from_slice(&(c.finalize() as i32).to_be_bytes());
        self.write_fully(&rec, off as u64)?;
        {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.dirty = true;
        }
        if type_ == BODY || type_ == BODY_Z {
            self.cache_put(off, plain);
        }
        if type_ == SNAPSHOT || type_ == SNAPSHOT_Z {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.snapshot_bytes += (FRAME + plen) as i64;
            st.last_snapshot_bytes = (FRAME + plen) as i64;
        }
        Ok(off)
    }

    /// Read the body record at `off`; `len` is a hint, the frame is authoritative.
    pub fn read_body(&self, off: i64, _len: i32) -> io::Result<Vec<u8>> {
        if off < 0 {
            return Ok(Vec::new());
        }
        {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = st.cache.iter().position(|(k, _)| *k == off) {
                // Note: Java's access-ordered LinkedHashMap.get marks the entry
                // most-recently-used; the Vec keeps the same access order.
                let e = st.cache.remove(i);
                let hit = e.1.clone();
                st.cache.push(e);
                return Ok(hit);
            }
        }
        let data = self.read_record(off, BODY)?;
        self.cache_put(off, data.clone());
        Ok(data)
    }

    /// Read one record's data at `off`, checking its type and checksum.
    fn read_record(&self, off: i64, expect_type: u8) -> io::Result<Vec<u8>> {
        let mut f = vec![0u8; FRAME as usize];
        self.read_fully(&mut f, off as u64)?;
        let plen = i32::from_be_bytes([f[0], f[1], f[2], f[3]]);
        let crc = i32::from_be_bytes([f[4], f[5], f[6], f[7]]);
        if plen < 1 || plen > MAX_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("corrupt record length at {}", off),
            ));
        }
        let mut p = vec![0u8; plen as usize];
        self.read_fully(&mut p, (off + FRAME as i64) as u64)?;
        let payload = p.as_slice();
        let mut c = Hasher::new();
        c.update(payload);
        if c.finalize() as i32 != crc {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("corrupt record (bad checksum) at {}", off),
            ));
        }
        let packed = payload[0] == BODY_Z || payload[0] == SNAPSHOT_Z;
        let kind = if payload[0] == BODY_Z {
            BODY
        } else if payload[0] == SNAPSHOT_Z {
            SNAPSHOT
        } else {
            payload[0]
        };
        if expect_type != 0 && kind != expect_type {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "record at {} is type {}, expected {}",
                    off, payload[0] as i8, expect_type as i8
                ),
            ));
        }
        let data = payload[1..].to_vec();
        if packed {
            inflate(&data)
        } else {
            Ok(data)
        }
    }

    /// Walk every intact record from the start, in write order, calling `v`.
    /// Body records are reported with null data (their payload is seeked over, not
    /// read, so a large project opens quickly); other records are read and
    /// checksum-verified. A damaged record in the middle (bad checksum, bad
    /// compression, or a bad length) is logged and stepped over to the next
    /// record that checks out, so one flipped bit costs one record, not the rest
    /// of the project. Only a torn tail, with nothing intact after it, is cut off.
    /// Sets the append point to the end of the intact records.
    pub fn scan(&self, v: Option<&mut dyn Visitor>) -> io::Result<()> {
        self.scan_with(v, true)
    }

    /// As [`ProjectStore::scan`]; with `repair` false the file is never changed.
    // Note: Java overloads scan(Visitor) and scan(Visitor, boolean); Rust has no
    // overloading, so the two-argument form takes a distinct name.
    pub fn scan_with(&self, mut v: Option<&mut dyn Visitor>, repair: bool) -> io::Result<()> {
        let mut pos: i64 = HEADER as i64;
        let size: i64 = {
            let ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
            ch.metadata()?.len() as i64
        };
        while pos + FRAME as i64 <= size {
            let mut f = vec![0u8; FRAME as usize];
            self.read_fully(&mut f, pos as u64)?;
            let plen = i32::from_be_bytes([f[0], f[1], f[2], f[3]]);
            let crc = i32::from_be_bytes([f[4], f[5], f[6], f[7]]);
            let fits = plen >= 1 && plen <= MAX_RECORD && pos + FRAME as i64 + plen as i64 <= size;
            let mut good = false;
            if fits {
                let mut tb = vec![0u8; 1];
                self.read_fully(&mut tb, (pos + FRAME as i64) as u64)?;
                let mut type_ = tb[0];
                if type_ == BODY || type_ == BODY_Z {
                    if let Some(visitor) = v.as_mut() {
                        visitor.record(BODY, pos, None); // skip the payload, just note it
                    }
                    good = true;
                } else {
                    let mut p = vec![0u8; plen as usize];
                    self.read_fully(&mut p, (pos + FRAME as i64) as u64)?;
                    let payload = p.as_slice();
                    let mut c = Hasher::new();
                    c.update(payload);
                    if c.finalize() as i32 == crc {
                        let mut data: Option<Vec<u8>> = Some(payload[1..].to_vec());
                        if type_ == SNAPSHOT_Z {
                            match inflate(&payload[1..]) {
                                Ok(plain) => {
                                    data = Some(plain);
                                    type_ = SNAPSHOT;
                                }
                                Err(_) => {
                                    data = None;
                                }
                            }
                        }
                        if let Some(d) = data {
                            if type_ == SNAPSHOT {
                                let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                                st.snapshot_bytes += (FRAME + plen) as i64;
                                st.last_snapshot_bytes = (FRAME + plen) as i64;
                            }
                            if let Some(visitor) = v.as_mut() {
                                visitor.record(type_, pos, Some(&d));
                            }
                            good = true;
                        }
                    }
                }
            }
            if good {
                pos += FRAME as i64 + plen as i64;
                continue;
            }

            // A damaged record. The length may be the damaged part, so the frame's own end
            // is only trusted when a record that checks out starts there.
            let mut next: i64 = -1;
            if fits {
                let after = pos + FRAME as i64 + plen as i64;
                if after == size || self.valid_at(after, size)? {
                    next = after;
                }
            }
            // A sound length that runs past the end of the file is a record cut short by a crash:
            // the torn tail, as before. Searching on from there would read the inside of that
            // record, and a body is stored as the website sent it, so a website could plant a
            // record there for the project to read as its own.
            let torn = plen >= 1 && plen <= MAX_RECORD && pos + FRAME as i64 + plen as i64 > size;
            if next < 0 && !torn {
                next = self.find_valid(pos + 1, size)?;
            }
            if next >= 0 {
                debug::error(
                    &format!(
                        "project file: skipping a damaged record at {} ({} bytes)",
                        pos,
                        next - pos
                    ),
                    None,
                );
                pos = next;
                continue;
            }
            if fits && pos + FRAME as i64 + plen as i64 == size {
                // A whole frame and then nothing: damaged rather than torn. Keep it instead of guessing.
                debug::error(
                    &format!(
                        "project file: the last record at {} is damaged; left in place",
                        pos
                    ),
                    None,
                );
                pos = size;
            }
            break; // torn tail
        }
        {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.end = pos;
        }
        if repair
            && pos
                < {
                    let ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
                    ch.metadata()?.len() as i64
                }
        {
            let ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
            ch.set_len(pos as u64)?;
        }
        Ok(())
    }

    /// Whether a whole record whose checksum matches starts at `q`.
    fn valid_at(&self, q: i64, size: i64) -> io::Result<bool> {
        if q + FRAME as i64 + 1 > size {
            return Ok(false);
        }
        let mut f = vec![0u8; FRAME as usize + 1];
        self.read_fully(&mut f, q as u64)?;
        let plen = i32::from_be_bytes([f[0], f[1], f[2], f[3]]);
        let crc = i32::from_be_bytes([f[4], f[5], f[6], f[7]]);
        let type_ = f[FRAME as usize];
        if type_ < BODY
            || type_ > SNAPSHOT_Z
            || plen < 1
            || plen > MAX_RECORD
            || q + FRAME as i64 + plen as i64 > size
        {
            return Ok(false);
        }
        let mut p = vec![0u8; plen as usize];
        self.read_fully(&mut p, (q + FRAME as i64) as u64)?;
        let mut c = Hasher::new();
        c.update(&p);
        Ok(c.finalize() as i32 == crc)
    }

    /// The first offset from `from` on where a record that checks out starts, or -1.
    fn find_valid(&self, from: i64, size: i64) -> io::Result<i64> {
        let mut w = vec![0u8; 1 << 20];
        let mut ws: i64 = -1;
        let mut wl: i64 = 0;
        let mut q = from;
        while q + FRAME as i64 + 1 <= size {
            if ws < 0 || q < ws || q + FRAME as i64 + 1 > ws + wl {
                let limit = std::cmp::min(w.len() as i64, size - q) as usize;
                self.read_fully(&mut w[..limit], q as u64)?;
                ws = q;
                wl = limit as i64;
                if wl < FRAME as i64 + 1 {
                    return Ok(-1);
                }
            }
            let i = (q - ws) as usize;
            let type_ = w[i + FRAME as usize];
            if type_ < BODY || type_ > SNAPSHOT_Z {
                q += 1;
                continue;
            }
            let plen = i32::from_be_bytes([w[i], w[i + 1], w[i + 2], w[i + 3]]);
            if plen < 1 || plen > MAX_RECORD || q + FRAME as i64 + plen as i64 > size {
                q += 1;
                continue;
            }
            if self.valid_at(q, size)? {
                return Ok(q);
            }
            q += 1;
        }
        Ok(-1)
    }

    /// Flush buffered writes to disk. Called on an interval and before a save.
    pub fn sync(&self) -> io::Result<()> {
        let dirty = {
            let st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.dirty
        };
        if dirty {
            {
                let ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
                ch.sync_data()?;
            }
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.dirty = false;
        }
        Ok(())
    }

    fn cache_put(&self, off: i64, b: Vec<u8>) {
        let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        // Note: Java's access-ordered LinkedHashMap.put keeps an existing key (moving it
        // last as an access); the Vec holds the entries in that access order.
        if let Some(i) = st.cache.iter().position(|(k, _)| *k == off) {
            st.cache.remove(i);
        }
        st.cache_bytes += b.len() as i64;
        st.cache.push((off, b));
        while st.cache_bytes > self.cache_cap && st.cache.len() > 1 {
            let (_, eldest) = st.cache.remove(0);
            st.cache_bytes -= eldest.len() as i64;
        }
    }

    fn write_fully(&self, b: &[u8], pos: u64) -> io::Result<()> {
        // Note: Java uses positional FileChannel writes; a mutex-held File with a seek
        // serialises each record's write the same way.
        let mut ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
        ch.seek(SeekFrom::Start(pos))?;
        let mut rest = b;
        while !rest.is_empty() {
            let n = ch.write(rest)?;
            rest = &rest[n..];
        }
        Ok(())
    }

    fn read_fully(&self, b: &mut [u8], pos: u64) -> io::Result<()> {
        // Note: Java uses positional FileChannel reads; a mutex-held File with a seek
        // serialises each record's read the same way.
        let mut ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
        ch.seek(SeekFrom::Start(pos))?;
        let mut filled = 0usize;
        while filled < b.len() {
            let n = ch.read(&mut b[filled..])?;
            if n == 0 {
                // Java: if (n < 0) throw new IOException("short read at " + pos);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("short read at {}", pos + filled as u64),
                ));
            }
            filled += n;
        }
        Ok(())
    }

    pub fn close(&self) -> io::Result<()> {
        // Note: Java's close() flushes with force(true), swallows that IOException, then
        // closes the channel. std closes a File when it is dropped, so only the flush is done
        // here; the store's File closes when the store is dropped.
        let _st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let ch = self.ch.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ch.sync_all();
        Ok(())
    }
}

impl Drop for ProjectStore {
    fn drop(&mut self) {
        // Note: Java closes through Closeable (try-with-resources); std File closes when
        // the store is dropped, so the same flush happens here.
        let _ = self.close();
    }
}
