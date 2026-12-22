//! Pure-Rust JDWP (Java Debug Wire Protocol) client for Non-Frida Android ART tracing.
//!
//! Connects strictly over `127.0.0.1` loopback (e.g. `adb forward tcp:<port> jdwp:<pid>`).
//! Uses `SuspendPolicy::NONE` (0) so target app threads are observed without pausing them.

use super::{now_timestamp_pair, ActiveProbeHandle, EventCallback, EventSink, ProbeEngine};
use super::super::android::adb;
use super::super::types::{
    parse_return_override, ActiveProbeDto, DeclarativeProbeSpec, JdwpReturnOverride,
    MobileSymbolItemDto, ProbeBackendKind, ProbeStatusState, ProbeType, RuntimeProbeEventDto,
};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const JDWP_HANDSHAKE: &[u8; 14] = b"JDWP-Handshake";
const FLAG_REPLY: u8 = 0x80;

// Command sets / commands
const CS_VM: u8 = 1;
const CMD_VM_ALL_CLASSES: u8 = 3;
const CMD_VM_ID_SIZES: u8 = 7;
const CMD_VM_RESUME: u8 = 9;
const CMD_VM_CREATE_STRING: u8 = 11;

const CS_REF_TYPE: u8 = 2;
const CMD_REF_TYPE_METHODS: u8 = 5;

const CS_METHOD: u8 = 6;
const CMD_METHOD_BYTECODES: u8 = 3;

const CS_THREAD_REF: u8 = 11;
const CMD_THREAD_RESUME: u8 = 3;
const CMD_THREAD_FRAMES: u8 = 6;

const CS_EVENT_REQ: u8 = 15;
const CMD_EVENT_REQ_SET: u8 = 1;
const CMD_EVENT_REQ_CLEAR: u8 = 2;

const CS_STACK_FRAME: u8 = 16;
const CMD_STACK_FRAME_SET_VALUES: u8 = 2;

const CS_EVENT: u8 = 64;
const CMD_EVENT_COMPOSITE: u8 = 100;

// Event kinds
pub const EVENT_BREAKPOINT: u8 = 2;
pub const EVENT_CLASS_PREPARE: u8 = 8;
pub const EVENT_METHOD_ENTRY: u8 = 40;
pub const EVENT_METHOD_EXIT_WITH_RET: u8 = 42;

// Suspend policies
const SUSPEND_NONE: u8 = 0;
const SUSPEND_EVENT_THREAD: u8 = 1;

// Modifiers
const MOD_CLASS_MATCH: u8 = 5;
const MOD_LOCATION_ONLY: u8 = 7;

// JDWP error codes
const ERR_TYPE_MISMATCH: u16 = 34;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DexReturnKind {
    Single, // 0x0f return vAA
    Wide,   // 0x10 return-wide vAA
    Object, // 0x11 return-object vAA
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DexReturnSite {
    pub code_index: u64,
    pub slot: u32,
    pub kind: DexReturnKind,
}

fn dalvik_opcode_units(op: u8) -> usize {
    match op {
        0x00 | 0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d | 0x1e | 0x21 | 0x27 | 0x28 => 1,
        0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x1a | 0x1c | 0x1f | 0x20 | 0x22 | 0x23
        | 0x29 => 2,
        0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1b | 0x24..=0x26 | 0x2a..=0x2c => 3,
        0x18 => 5,
        0x2d..=0x3d => 2,
        0x3e..=0x43 => 1,
        0x44..=0x6d => 2,
        0x6e..=0x72 | 0x74..=0x78 => 3,
        0x73 | 0x79 | 0x7a => 1,
        0x7b..=0x8f => 1,
        0x90..=0xaf => 2,
        0xb0..=0xcf => 1,
        0xd0..=0xe2 => 2,
        0xe3..=0xf9 => 1,
        0xfa | 0xfb => 4,
        0xfc | 0xfd => 3,
        0xfe | 0xff => 2,
    }
}

/// Scans little-endian Dalvik/DEX bytecode units returned by JDWP `Method.Bytecodes`
/// to locate every `return`, `return-wide`, and `return-object` instruction and its register slot.
pub fn scan_dex_return_sites(bytecodes: &[u8]) -> Vec<DexReturnSite> {
    let unit_count = bytecodes.len() / 2;
    let mut units = Vec::with_capacity(unit_count);
    for i in 0..unit_count {
        units.push(u16::from_le_bytes([bytecodes[i * 2], bytecodes[i * 2 + 1]]));
    }

    let mut sites = Vec::new();
    let mut pc = 0usize;
    while pc < units.len() {
        let u = units[pc];
        if u == 0x0100 {
            // packed-switch-payload: size at pc+1, total = size * 2 + 4
            let size = units.get(pc + 1).copied().unwrap_or(0) as usize;
            let width = size.saturating_mul(2).saturating_add(4);
            pc = pc.saturating_add(width.max(1));
            continue;
        }
        if u == 0x0200 {
            // sparse-switch-payload: size at pc+1, total = size * 4 + 2
            let size = units.get(pc + 1).copied().unwrap_or(0) as usize;
            let width = size.saturating_mul(4).saturating_add(2);
            pc = pc.saturating_add(width.max(1));
            continue;
        }
        if u == 0x0300 {
            // fill-array-data-payload: elem_width at pc+1, size u32 at pc+2..4
            let elem_w = units.get(pc + 1).copied().unwrap_or(0) as usize;
            let lo = units.get(pc + 2).copied().unwrap_or(0) as usize;
            let hi = units.get(pc + 3).copied().unwrap_or(0) as usize;
            let cnt = lo | (hi << 16);
            let width = cnt
                .saturating_mul(elem_w)
                .saturating_add(1)
                .div_ceil(2)
                .saturating_add(4);
            pc = pc.saturating_add(width.max(1));
            continue;
        }

        let op = (u & 0x00ff) as u8;
        let aa = ((u >> 8) & 0x00ff) as u32;
        match op {
            0x0f => sites.push(DexReturnSite {
                code_index: pc as u64,
                slot: aa,
                kind: DexReturnKind::Single,
            }),
            0x10 => sites.push(DexReturnSite {
                code_index: pc as u64,
                slot: aa,
                kind: DexReturnKind::Wide,
            }),
            0x11 => sites.push(DexReturnSite {
                code_index: pc as u64,
                slot: aa,
                kind: DexReturnKind::Object,
            }),
            _ => {}
        }
        pc = pc.saturating_add(dalvik_opcode_units(op).max(1));
    }
    sites
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct JdwpIdSizes {
    pub field_id_size: usize,
    pub method_id_size: usize,
    pub object_id_size: usize,
    pub ref_type_id_size: usize,
    pub frame_id_size: usize,
}

impl Default for JdwpIdSizes {
    fn default() -> Self {
        Self {
            field_id_size: 8,
            method_id_size: 8,
            object_id_size: 8,
            ref_type_id_size: 8,
            frame_id_size: 8,
        }
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct JdwpClassInfo {
    pub ref_type_tag: u8,
    pub type_id: u64,
    pub signature: String,
    pub class_name: String,
    pub status: i32,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct JdwpMethodInfo {
    pub method_id: u64,
    pub name: String,
    pub signature: String,
    pub mod_bits: i32,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct JdwpPacket {
    id: u32,
    flags: u8,
    cmd_set_or_err: u16,
    cmd: u8,
    data: Vec<u8>,
}

pub fn jni_sig_to_class_name(sig: &str) -> String {
    let trimmed = sig.trim();
    if let Some(inner) = trimmed.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".")
    } else {
        trimmed.to_string()
    }
}

fn read_id(data: &[u8], pos: &mut usize, size: usize) -> Result<u64, String> {
    if *pos + size > data.len() {
        return Err("Unexpected EOF reading JDWP ID.".to_string());
    }
    let mut val: u64 = 0;
    for i in 0..size {
        val = (val << 8) | (data[*pos + i] as u64);
    }
    *pos += size;
    Ok(val)
}

fn write_id(out: &mut Vec<u8>, val: u64, size: usize) {
    let be = val.to_be_bytes();
    out.extend_from_slice(&be[8 - size.min(8)..]);
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > data.len() {
        return Err("Unexpected EOF reading JDWP u32.".to_string());
    }
    let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_i32(data: &[u8], pos: &mut usize) -> Result<i32, String> {
    Ok(read_u32(data, pos)? as i32)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8, String> {
    if *pos >= data.len() {
        return Err("Unexpected EOF reading JDWP u8.".to_string());
    }
    let v = data[*pos];
    *pos += 1;
    Ok(v)
}

fn read_jdwp_string(data: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = read_u32(data, pos)? as usize;
    if len > 4 * 1024 * 1024 || *pos + len > data.len() {
        return Err("Invalid JDWP string length.".to_string());
    }
    let s = String::from_utf8_lossy(&data[*pos..*pos + len]).to_string();
    *pos += len;
    Ok(s)
}

fn write_jdwp_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn read_packet(stream: &mut TcpStream) -> Result<JdwpPacket, String> {
    let mut header = [0u8; 11];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("JDWP read header failed: {e}"))?;
    let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if length < 11 || length > 32 * 1024 * 1024 {
        return Err(format!("Invalid JDWP packet length: {length}"));
    }
    let id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let flags = header[8];
    let cmd_set_or_err = u16::from_be_bytes([header[9], header[10]]);
    let cmd = header[10];
    let payload_len = length - 11;
    let mut data = vec![0u8; payload_len];
    if payload_len > 0 {
        stream
            .read_exact(&mut data)
            .map_err(|e| format!("JDWP read payload failed: {e}"))?;
    }
    Ok(JdwpPacket {
        id,
        flags,
        cmd_set_or_err,
        cmd,
        data,
    })
}

fn write_command(
    stream: &mut TcpStream,
    id: u32,
    cmd_set: u8,
    cmd: u8,
    data: &[u8],
) -> Result<(), String> {
    let length = (11 + data.len()) as u32;
    let mut buf = Vec::with_capacity(length as usize);
    buf.extend_from_slice(&length.to_be_bytes());
    buf.extend_from_slice(&id.to_be_bytes());
    buf.push(0); // command flags
    buf.push(cmd_set);
    buf.push(cmd);
    buf.extend_from_slice(data);
    stream
        .write_all(&buf)
        .map_err(|e| format!("JDWP write command failed: {e}"))?;
    let _ = stream.flush();
    Ok(())
}

pub struct JdwpClient {
    stream: TcpStream,
    next_id: AtomicU32,
    pub id_sizes: JdwpIdSizes,
    pending_events: VecDeque<JdwpPacket>,
}

impl JdwpClient {
    pub fn connect(port: u16, timeout: Duration) -> Result<Self, String> {
        let addr: SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|e| format!("Invalid loopback JDWP addr: {e}"))?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("Failed connecting to JDWP at {addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);

        stream
            .write_all(JDWP_HANDSHAKE)
            .map_err(|e| format!("JDWP handshake write failed: {e}"))?;
        let _ = stream.flush();
        let mut reply = [0u8; 14];
        stream
            .read_exact(&mut reply)
            .map_err(|e| format!("JDWP handshake read failed: {e}"))?;
        if &reply != JDWP_HANDSHAKE {
            return Err("Invalid JDWP handshake response from target.".to_string());
        }

        let mut client = Self {
            stream,
            next_id: AtomicU32::new(1),
            id_sizes: JdwpIdSizes::default(),
            pending_events: VecDeque::new(),
        };
        client.id_sizes = client.fetch_id_sizes()?;
        Ok(client)
    }

    fn request_raw(&mut self, cmd_set: u8, cmd: u8, data: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        write_command(&mut self.stream, id, cmd_set, cmd, data)?;
        loop {
            let pkt = read_packet(&mut self.stream)?;
            if pkt.flags & FLAG_REPLY != 0 && pkt.id == id {
                return Ok((pkt.cmd_set_or_err, pkt.data));
            }
            if pkt.flags & FLAG_REPLY == 0 {
                // Preserve asynchronous events (crucial when a thread is suspended!).
                self.pending_events.push_back(pkt);
            }
        }
    }

    fn request(&mut self, cmd_set: u8, cmd: u8, data: &[u8]) -> Result<Vec<u8>, String> {
        let (err, body) = self.request_raw(cmd_set, cmd, data)?;
        if err != 0 {
            return Err(format!("JDWP command ({cmd_set},{cmd}) returned error code {err}."));
        }
        Ok(body)
    }

    pub fn fetch_id_sizes(&mut self) -> Result<JdwpIdSizes, String> {
        let data = self.request(CS_VM, CMD_VM_ID_SIZES, &[])?;
        let mut pos = 0;
        let field_id_size = read_i32(&data, &mut pos)? as usize;
        let method_id_size = read_i32(&data, &mut pos)? as usize;
        let object_id_size = read_i32(&data, &mut pos)? as usize;
        let ref_type_id_size = read_i32(&data, &mut pos)? as usize;
        let frame_id_size = read_i32(&data, &mut pos)? as usize;
        if [field_id_size, method_id_size, object_id_size, ref_type_id_size, frame_id_size]
            .iter()
            .any(|&s| s == 0 || s > 8)
        {
            return Err("JDWP returned out-of-range ID sizes.".to_string());
        }
        Ok(JdwpIdSizes {
            field_id_size,
            method_id_size,
            object_id_size,
            ref_type_id_size,
            frame_id_size,
        })
    }

    pub fn all_classes(&mut self, filter: Option<&str>, limit: usize) -> Result<Vec<JdwpClassInfo>, String> {
        let data = self.request(CS_VM, CMD_VM_ALL_CLASSES, &[])?;
        let mut pos = 0;
        let count = read_u32(&data, &mut pos)? as usize;
        let pat = filter.map(|s| s.trim().trim_matches('*').to_ascii_lowercase()).unwrap_or_default();
        let mut out = Vec::new();
        for _ in 0..count {
            let ref_type_tag = read_u8(&data, &mut pos)?;
            let type_id = read_id(&data, &mut pos, self.id_sizes.ref_type_id_size)?;
            let signature = read_jdwp_string(&data, &mut pos)?;
            let status = read_i32(&data, &mut pos)?;
            let class_name = jni_sig_to_class_name(&signature);
            if pat.is_empty() || class_name.to_ascii_lowercase().contains(&pat) {
                out.push(JdwpClassInfo {
                    ref_type_tag,
                    type_id,
                    signature,
                    class_name,
                    status,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn methods(&mut self, ref_type_id: u64) -> Result<Vec<JdwpMethodInfo>, String> {
        let mut req = Vec::with_capacity(self.id_sizes.ref_type_id_size);
        write_id(&mut req, ref_type_id, self.id_sizes.ref_type_id_size);
        let data = self.request(CS_REF_TYPE, CMD_REF_TYPE_METHODS, &req)?;
        let mut pos = 0;
        let count = read_u32(&data, &mut pos)? as usize;
        let mut out = Vec::with_capacity(count.min(2048));
        for _ in 0..count {
            let method_id = read_id(&data, &mut pos, self.id_sizes.method_id_size)?;
            let name = read_jdwp_string(&data, &mut pos)?;
            let signature = read_jdwp_string(&data, &mut pos)?;
            let mod_bits = read_i32(&data, &mut pos)?;
            out.push(JdwpMethodInfo {
                method_id,
                name,
                signature,
                mod_bits,
            });
        }
        Ok(out)
    }

    pub fn set_event_request(
        &mut self,
        event_kind: u8,
        class_match_pattern: Option<&str>,
    ) -> Result<i32, String> {
        self.set_event_request_with_suspend(event_kind, SUSPEND_NONE, class_match_pattern)
    }

    pub fn set_event_request_with_suspend(
        &mut self,
        event_kind: u8,
        suspend_policy: u8,
        class_match_pattern: Option<&str>,
    ) -> Result<i32, String> {
        let mut req = Vec::new();
        req.push(event_kind);
        req.push(suspend_policy);
        if let Some(pat) = class_match_pattern.filter(|p| !p.trim().is_empty()) {
            req.extend_from_slice(&1u32.to_be_bytes());
            req.push(MOD_CLASS_MATCH);
            write_jdwp_string(&mut req, pat.trim());
        } else {
            req.extend_from_slice(&0u32.to_be_bytes());
        }
        let data = self.request(CS_EVENT_REQ, CMD_EVENT_REQ_SET, &req)?;
        let mut pos = 0;
        read_i32(&data, &mut pos)
    }

    pub fn method_bytecodes(&mut self, ref_type_id: u64, method_id: u64) -> Result<Vec<u8>, String> {
        let mut req = Vec::with_capacity(self.id_sizes.ref_type_id_size + self.id_sizes.method_id_size);
        write_id(&mut req, ref_type_id, self.id_sizes.ref_type_id_size);
        write_id(&mut req, method_id, self.id_sizes.method_id_size);
        let data = self.request(CS_METHOD, CMD_METHOD_BYTECODES, &req)?;
        let mut pos = 0;
        let len = read_u32(&data, &mut pos)? as usize;
        if pos + len > data.len() {
            return Err("Invalid JDWP Method.Bytecodes length.".to_string());
        }
        Ok(data[pos..pos + len].to_vec())
    }

    pub fn set_breakpoint_request(
        &mut self,
        ref_type_tag: u8,
        type_id: u64,
        method_id: u64,
        code_index: u64,
    ) -> Result<i32, String> {
        let mut req = Vec::new();
        req.push(EVENT_BREAKPOINT);
        req.push(SUSPEND_EVENT_THREAD);
        req.extend_from_slice(&1u32.to_be_bytes());
        req.push(MOD_LOCATION_ONLY);
        req.push(ref_type_tag);
        write_id(&mut req, type_id, self.id_sizes.ref_type_id_size);
        write_id(&mut req, method_id, self.id_sizes.method_id_size);
        req.extend_from_slice(&code_index.to_be_bytes());
        let data = self.request(CS_EVENT_REQ, CMD_EVENT_REQ_SET, &req)?;
        let mut pos = 0;
        read_i32(&data, &mut pos)
    }

    pub fn thread_top_frame(&mut self, thread_id: u64) -> Result<u64, String> {
        let mut req = Vec::with_capacity(self.id_sizes.object_id_size + 8);
        write_id(&mut req, thread_id, self.id_sizes.object_id_size);
        req.extend_from_slice(&0i32.to_be_bytes()); // startFrame = 0
        req.extend_from_slice(&1i32.to_be_bytes()); // length = 1
        let data = self.request(CS_THREAD_REF, CMD_THREAD_FRAMES, &req)?;
        let mut pos = 0;
        let count = read_u32(&data, &mut pos)?;
        if count == 0 {
            return Err("Suspended thread reported 0 frames.".to_string());
        }
        read_id(&data, &mut pos, self.id_sizes.frame_id_size)
    }

    pub fn create_string(&mut self, text: &str) -> Result<u64, String> {
        let mut req = Vec::with_capacity(4 + text.len());
        write_jdwp_string(&mut req, text);
        let data = self.request(CS_VM, CMD_VM_CREATE_STRING, &req)?;
        let mut pos = 0;
        read_id(&data, &mut pos, self.id_sizes.object_id_size)
    }

    pub fn stack_frame_set_override(
        &mut self,
        thread_id: u64,
        frame_id: u64,
        slot: u32,
        val: &JdwpReturnOverride,
    ) -> Result<(), String> {
        let send_one = |client: &mut Self, tag: u8, bytes: &[u8]| -> Result<u16, String> {
            let mut req = Vec::with_capacity(
                client.id_sizes.object_id_size
                    + client.id_sizes.frame_id_size
                    + 9
                    + bytes.len(),
            );
            write_id(&mut req, thread_id, client.id_sizes.object_id_size);
            write_id(&mut req, frame_id, client.id_sizes.frame_id_size);
            req.extend_from_slice(&1u32.to_be_bytes());
            req.extend_from_slice(&(slot as i32).to_be_bytes());
            req.push(tag);
            req.extend_from_slice(bytes);
            let (err, _) = client.request_raw(CS_STACK_FRAME, CMD_STACK_FRAME_SET_VALUES, &req)?;
            Ok(err)
        };

        let err = match val {
            JdwpReturnOverride::Bool(b) => {
                let first = send_one(self, b'Z', &[u8::from(*b)])?;
                if first == ERR_TYPE_MISMATCH {
                    send_one(self, b'I', &(i32::from(*b)).to_be_bytes())?
                } else {
                    first
                }
            }
            JdwpReturnOverride::Int(v) => send_one(self, b'I', &v.to_be_bytes())?,
            JdwpReturnOverride::Long(v) => send_one(self, b'J', &v.to_be_bytes())?,
            JdwpReturnOverride::Null => {
                let zeros = vec![0u8; self.id_sizes.object_id_size];
                send_one(self, b'L', &zeros)?
            }
            JdwpReturnOverride::StringVal(s) => {
                let str_id = self.create_string(s)?;
                let mut id_bytes = Vec::with_capacity(self.id_sizes.object_id_size);
                write_id(&mut id_bytes, str_id, self.id_sizes.object_id_size);
                send_one(self, b's', &id_bytes)?
            }
        };
        if err != 0 {
            return Err(format!(
                "JDWP StackFrame.SetValues failed with error code {err} (slot v{slot})."
            ));
        }
        Ok(())
    }

    pub fn thread_resume(&mut self, thread_id: u64) {
        let mut req = Vec::with_capacity(self.id_sizes.object_id_size);
        write_id(&mut req, thread_id, self.id_sizes.object_id_size);
        let _ = self.request_raw(CS_THREAD_REF, CMD_THREAD_RESUME, &req);
    }

    pub fn vm_resume(&mut self) {
        let _ = self.request_raw(CS_VM, CMD_VM_RESUME, &[]);
    }

    #[allow(dead_code)]
    pub fn clear_event_request(&mut self, event_kind: u8, request_id: i32) {
        let mut req = Vec::with_capacity(5);
        req.push(event_kind);
        req.extend_from_slice(&request_id.to_be_bytes());
        let _ = self.request_raw(CS_EVENT_REQ, CMD_EVENT_REQ_CLEAR, &req);
    }

    fn pop_event_or_read(&mut self, timeout: Duration) -> Result<Option<JdwpPacket>, String> {
        if let Some(pkt) = self.pending_events.pop_front() {
            return Ok(Some(pkt));
        }
        let _ = self.stream.set_read_timeout(Some(timeout));
        let mut hdr = [0u8; 11];
        match self.stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            Err(e) => return Err(format!("JDWP read header failed: {e}")),
        }
        let length = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if length < 11 || length > 32 * 1024 * 1024 {
            return Err(format!("Invalid JDWP packet length: {length}"));
        }
        let id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let flags = hdr[8];
        let cmd_set_or_err = u16::from_be_bytes([hdr[9], hdr[10]]);
        let cmd = hdr[10];
        let payload_len = length - 11;
        let mut data = vec![0u8; payload_len];
        if payload_len > 0 {
            let _ = self.stream.set_read_timeout(Some(Duration::from_secs(3)));
            self.stream
                .read_exact(&mut data)
                .map_err(|e| format!("JDWP read payload failed: {e}"))?;
        }
        Ok(Some(JdwpPacket {
            id,
            flags,
            cmd_set_or_err,
            cmd,
            data,
        }))
    }

    pub fn into_stream(self) -> (TcpStream, JdwpIdSizes) {
        (self.stream, self.id_sizes)
    }
}

pub fn list_symbols_via_jdwp(
    adb_bin: &str,
    serial: &str,
    pid: u32,
    class_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<MobileSymbolItemDto>, String> {
    let local_port = crate::browser_cdp::pick_ephemeral_loopback_port()?;
    adb::forward_tcp(adb_bin, serial, local_port, &format!("jdwp:{pid}"))?;
    let res = (|| -> Result<Vec<MobileSymbolItemDto>, String> {
        let mut client = JdwpClient::connect(local_port, Duration::from_secs(6))?;
        let classes = client.all_classes(class_filter, limit.min(200))?;
        let mut items = Vec::new();
        for cls in classes {
            items.push(MobileSymbolItemDto {
                kind: "class".to_string(),
                owner: cls.class_name.clone(),
                name: cls.class_name.clone(),
                signature: cls.signature.clone(),
            });
            if items.len() >= limit {
                break;
            }
            if let Ok(methods) = client.methods(cls.type_id) {
                for m in methods {
                    items.push(MobileSymbolItemDto {
                        kind: "method".to_string(),
                        owner: cls.class_name.clone(),
                        name: m.name,
                        signature: m.signature,
                    });
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            if items.len() >= limit {
                break;
            }
        }
        Ok(items)
    })();
    adb::remove_forward(adb_bin, serial, local_port);
    res
}

fn parse_composite_events(
    data: &[u8],
    sizes: JdwpIdSizes,
    class_map: &HashMap<u64, String>,
    method_map: &HashMap<(u64, u64), String>,
    symbol_filter: &[String],
) -> Vec<RuntimeProbeEventDto> {
    let mut pos = 0;
    let Ok(_suspend_policy) = read_u8(data, &mut pos) else {
        return Vec::new();
    };
    let Ok(count) = read_u32(data, &mut pos) else {
        return Vec::new();
    };
    let mut events = Vec::new();
    let (ts_ms, time) = now_timestamp_pair();

    for _ in 0..count.min(128) {
        let Ok(kind) = read_u8(data, &mut pos) else {
            break;
        };
        let Ok(req_id) = read_i32(data, &mut pos) else {
            break;
        };
        let Ok(thread_id) = read_id(data, &mut pos, sizes.object_id_size) else {
            break;
        };

        match kind {
            EVENT_CLASS_PREPARE => {
                let Ok(_tag) = read_u8(data, &mut pos) else {
                    break;
                };
                let Ok(type_id) = read_id(data, &mut pos, sizes.ref_type_id_size) else {
                    break;
                };
                let Ok(sig) = read_jdwp_string(data, &mut pos) else {
                    break;
                };
                let Ok(status) = read_i32(data, &mut pos) else {
                    break;
                };
                let cls_name = jni_sig_to_class_name(&sig);
                events.push(RuntimeProbeEventDto {
                    id: 0,
                    timestamp_ms: ts_ms,
                    time: time.clone(),
                    device_id: String::new(),
                    probe_id: String::new(),
                    backend: ProbeBackendKind::JdwpArt,
                    probe_type: ProbeType::ArtClassLoad,
                    app_id: None,
                    pid: None,
                    tid: Some((thread_id & 0xffff_ffff) as u32),
                    symbol: cls_name.clone(),
                    direction: Some("event".to_string()),
                    summary: format!("ClassPrepare {cls_name} (status={status})"),
                    args_json: Some(serde_json::json!({
                        "requestId": req_id,
                        "typeId": format!("0x{type_id:x}"),
                        "signature": sig,
                        "status": status,
                    })),
                    payload_utf8: None,
                    payload_hex: None,
                    payload_bytes: 0,
                    backtrace: Vec::new(),
                    correlated_http_ids: Vec::new(),
                    correlated_tcp_ids: Vec::new(),
                });
            }
            EVENT_METHOD_ENTRY | EVENT_METHOD_EXIT_WITH_RET => {
                let Ok(_type_tag) = read_u8(data, &mut pos) else {
                    break;
                };
                let Ok(class_id) = read_id(data, &mut pos, sizes.ref_type_id_size) else {
                    break;
                };
                let Ok(method_id) = read_id(data, &mut pos, sizes.method_id_size) else {
                    break;
                };
                if pos + 8 > data.len() {
                    break;
                }
                let code_idx = u64::from_be_bytes([
                    data[pos], data[pos + 1], data[pos + 2], data[pos + 3],
                    data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7],
                ]);
                pos += 8;

                let cls_name = class_map
                    .get(&class_id)
                    .cloned()
                    .unwrap_or_else(|| format!("class#0x{class_id:x}"));
                let method_name = method_map
                    .get(&(class_id, method_id))
                    .cloned()
                    .unwrap_or_else(|| format!("method#0x{method_id:x}"));
                let full_sym = format!("{cls_name}.{method_name}");

                if !symbol_filter.is_empty()
                    && !symbol_filter
                        .iter()
                        .any(|f| full_sym.to_ascii_lowercase().contains(&f.to_ascii_lowercase()))
                {
                    if kind == EVENT_METHOD_EXIT_WITH_RET {
                        break; // Variable-length tagged value follows; stop parsing this composite safely.
                    }
                    continue;
                }

                let direction = if kind == EVENT_METHOD_ENTRY {
                    "enter"
                } else {
                    "exit"
                };

                events.push(RuntimeProbeEventDto {
                    id: 0,
                    timestamp_ms: ts_ms,
                    time: time.clone(),
                    device_id: String::new(),
                    probe_id: String::new(),
                    backend: ProbeBackendKind::JdwpArt,
                    probe_type: ProbeType::ArtMethodTrace,
                    app_id: None,
                    pid: None,
                    tid: Some((thread_id & 0xffff_ffff) as u32),
                    symbol: full_sym.clone(),
                    direction: Some(direction.to_string()),
                    summary: format!("{direction} {full_sym} @ {code_idx}"),
                    args_json: Some(serde_json::json!({
                        "requestId": req_id,
                        "classId": format!("0x{class_id:x}"),
                        "methodId": format!("0x{method_id:x}"),
                        "codeIndex": code_idx,
                    })),
                    payload_utf8: None,
                    payload_hex: None,
                    payload_bytes: 0,
                    backtrace: Vec::new(),
                    correlated_http_ids: Vec::new(),
                    correlated_tcp_ids: Vec::new(),
                });

                if kind == EVENT_METHOD_EXIT_WITH_RET {
                    break;
                }
            }
            _ => break,
        }
    }
    events
}

pub struct JdwpArtEngine;

impl ProbeEngine for JdwpArtEngine {
    fn kind(&self) -> ProbeBackendKind {
        ProbeBackendKind::JdwpArt
    }

    fn description(&self) -> &'static str {
        "Pure-Rust JDWP client for non-blocking Android ART class/method tracing."
    }
}

pub fn attach_jdwp_probe(
    probe_id: String,
    adb_bin: String,
    serial: String,
    pid: u32,
    spec: &DeclarativeProbeSpec,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    let local_port = crate::browser_cdp::pick_ephemeral_loopback_port()?;
    adb::forward_tcp(&adb_bin, &serial, local_port, &format!("jdwp:{pid}"))?;
    let handle = attach_jdwp_to_loopback_port(probe_id, local_port, Some((adb_bin, serial)), spec, emit);
    match handle {
        Ok(h) => Ok(h),
        Err(e) => {
            // Forward cleanup already handled inside on failure if needed.
            Err(e)
        }
    }
}

#[derive(Clone, Debug)]
struct OverrideBreakpointMeta {
    req_id: i32,
    class_name: String,
    method_name: String,
    code_index: u64,
    slot: u32,
}

fn return_sig_compatible(method_sig: &str, ov: &JdwpReturnOverride) -> bool {
    let Some(ret) = method_sig.split(')').nth(1) else {
        return false;
    };
    match ov {
        JdwpReturnOverride::Bool(_) => ret == "Z",
        JdwpReturnOverride::Int(_) => matches!(ret, "I" | "B" | "S" | "C"),
        JdwpReturnOverride::Long(_) => ret == "J",
        JdwpReturnOverride::Null => ret.starts_with('L') || ret.starts_with('['),
        JdwpReturnOverride::StringVal(_) => {
            ret == "Ljava/lang/String;" || ret == "Ljava/lang/CharSequence;" || ret == "Ljava/lang/Object;"
        }
    }
}

fn method_matches_override_symbol(class_name: &str, m: &JdwpMethodInfo, symbols: &[String]) -> bool {
    let name_and_sig = format!("{}{}", m.name, m.signature);
    let fq_suffix = format!(".{}", m.name);
    symbols.iter().any(|s| {
        let trimmed = s.trim();
        trimmed == m.name
            || trimmed == name_and_sig
            || trimmed == format!("{class_name}.{}", m.name)
            || trimmed.ends_with(&fq_suffix) && format!("{class_name}.{}", m.name) == trimmed
    })
}

fn install_override_breakpoints_for_class(
    client: &mut JdwpClient,
    ref_type_tag: u8,
    type_id: u64,
    class_name: &str,
    symbols: &[String],
    override_val: &JdwpReturnOverride,
    bp_map: &mut HashMap<i32, OverrideBreakpointMeta>,
) -> usize {
    let Ok(methods) = client.methods(type_id) else {
        return 0;
    };
    let mut added = 0usize;
    for m in methods {
        if !method_matches_override_symbol(class_name, &m, symbols) {
            continue;
        }
        if !return_sig_compatible(&m.signature, override_val) {
            continue;
        }
        let Ok(bytecodes) = client.method_bytecodes(type_id, m.method_id) else {
            continue;
        };
        let sites = scan_dex_return_sites(&bytecodes);
        for site in sites {
            let kind_ok = match override_val {
                JdwpReturnOverride::Long(_) => site.kind == DexReturnKind::Wide,
                JdwpReturnOverride::Null | JdwpReturnOverride::StringVal(_) => {
                    site.kind == DexReturnKind::Object
                }
                JdwpReturnOverride::Bool(_) | JdwpReturnOverride::Int(_) => {
                    site.kind == DexReturnKind::Single
                }
            };
            if !kind_ok {
                continue;
            }
            if let Ok(req_id) =
                client.set_breakpoint_request(ref_type_tag, type_id, m.method_id, site.code_index)
            {
                bp_map.insert(
                    req_id,
                    OverrideBreakpointMeta {
                        req_id,
                        class_name: class_name.to_string(),
                        method_name: m.name.clone(),
                        code_index: site.code_index,
                        slot: site.slot,
                    },
                );
                added += 1;
            }
        }
    }
    added
}

fn attach_jdwp_override_to_client(
    probe_id: String,
    local_port: u16,
    adb_cleanup: Option<(String, String)>,
    mut client: JdwpClient,
    spec: &DeclarativeProbeSpec,
    raw_override: String,
    override_val: JdwpReturnOverride,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    let mut bp_map: HashMap<i32, OverrideBreakpointMeta> = HashMap::new();
    let class_filter = spec.class_filter.as_deref().unwrap_or("");
    if let Ok(classes) = client.all_classes(Some(class_filter), 250) {
        for cls in classes {
            let _ = install_override_breakpoints_for_class(
                &mut client,
                cls.ref_type_tag,
                cls.type_id,
                &cls.class_name,
                &spec.symbols,
                &override_val,
                &mut bp_map,
            );
        }
    }

    let class_prepare_req =
        client.set_event_request_with_suspend(EVENT_CLASS_PREPARE, SUSPEND_EVENT_THREAD, Some(class_filter));
    let class_prepare_req_id = class_prepare_req.ok();

    if bp_map.is_empty() && class_prepare_req_id.is_none() {
        if let Some((adb_bin, serial)) = adb_cleanup {
            adb::remove_forward(&adb_bin, &serial, local_port);
        }
        return Err(format!(
            "Failed to install any JDWP return-override breakpoints for class '{}' and symbols {:?}.",
            class_filter, spec.symbols
        ));
    }

    let initial_sites = bp_map.len();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let event_count = Arc::new(AtomicU64::new(0));
    let dropped_count = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Mutex::new(ProbeStatusState::Running));
    let last_error = Arc::new(Mutex::new(None));

    let sink = EventSink::new(
        probe_id.clone(),
        spec,
        ProbeBackendKind::JdwpArt,
        Arc::clone(&event_count),
        Arc::clone(&dropped_count),
        Arc::clone(&state),
        Arc::clone(&last_error),
        emit,
    );

    let stop_clone = Arc::clone(&stop_flag);
    let symbols = spec.symbols.clone();
    let started_at = now_timestamp_pair().1;
    let summary = format!(
        "JDWP override={} sites={} filter={} symbols={}",
        raw_override,
        initial_sites,
        class_filter,
        symbols.join(",")
    );

    let join = thread::Builder::new()
        .name(format!("rustsuite-jdwp-ov-{probe_id}"))
        .spawn(move || {
            let sizes = client.id_sizes;
            while !stop_clone.load(Ordering::Relaxed) {
                let pkt = match client.pop_event_or_read(Duration::from_millis(200)) {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(e) => {
                        if !stop_clone.load(Ordering::Relaxed) {
                            sink.set_error(format!("JDWP override connection closed: {e}"));
                        }
                        break;
                    }
                };
                if pkt.flags & FLAG_REPLY != 0
                    || ((pkt.cmd_set_or_err >> 8) as u8) != CS_EVENT
                    || pkt.cmd != CMD_EVENT_COMPOSITE
                {
                    continue;
                }

                let data = &pkt.data;
                let mut pos = 0usize;
                let Ok(_suspend_policy) = read_u8(data, &mut pos) else {
                    continue;
                };
                let Ok(count) = read_u32(data, &mut pos) else {
                    continue;
                };
                let (ts_ms, time) = now_timestamp_pair();
                let mut threads_to_resume: Vec<u64> = Vec::new();

                for _ in 0..count.min(64) {
                    let Ok(kind) = read_u8(data, &mut pos) else {
                        break;
                    };
                    let Ok(req_id) = read_i32(data, &mut pos) else {
                        break;
                    };
                    let Ok(thread_id) = read_id(data, &mut pos, sizes.object_id_size) else {
                        break;
                    };
                    if !threads_to_resume.contains(&thread_id) {
                        threads_to_resume.push(thread_id);
                    }

                    match kind {
                        EVENT_BREAKPOINT => {
                            let Ok(_type_tag) = read_u8(data, &mut pos) else {
                                break;
                            };
                            let Ok(_class_id) = read_id(data, &mut pos, sizes.ref_type_id_size) else {
                                break;
                            };
                            let Ok(_method_id) = read_id(data, &mut pos, sizes.method_id_size) else {
                                break;
                            };
                            if pos + 8 > data.len() {
                                break;
                            }
                            let _code_idx = u64::from_be_bytes([
                                data[pos], data[pos + 1], data[pos + 2], data[pos + 3],
                                data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7],
                            ]);
                            pos += 8;

                            if let Some(meta) = bp_map.get(&req_id).cloned() {
                                let res = client.thread_top_frame(thread_id).and_then(|frame_id| {
                                    client.stack_frame_set_override(
                                        thread_id,
                                        frame_id,
                                        meta.slot,
                                        &override_val,
                                    )
                                });
                                let full_sym = format!("{}.{}", meta.class_name, meta.method_name);
                                match res {
                                    Ok(()) => {
                                        sink.try_emit(RuntimeProbeEventDto {
                                            id: 0,
                                            timestamp_ms: ts_ms,
                                            time: time.clone(),
                                            device_id: String::new(),
                                            probe_id: String::new(),
                                            backend: ProbeBackendKind::JdwpArt,
                                            probe_type: ProbeType::ArtMethodTrace,
                                            app_id: None,
                                            pid: None,
                                            tid: Some((thread_id & 0xffff_ffff) as u32),
                                            symbol: full_sym,
                                            direction: Some("override".to_string()),
                                            summary: format!(
                                                "BYPASS return -> {} (slot v{} @ pc={})",
                                                raw_override, meta.slot, meta.code_index
                                            ),
                                            args_json: Some(serde_json::json!({
                                                "requestId": req_id,
                                                "slot": meta.slot,
                                                "codeIndex": meta.code_index,
                                                "returnOverride": raw_override,
                                            })),
                                            payload_utf8: None,
                                            payload_hex: None,
                                            payload_bytes: 0,
                                            backtrace: Vec::new(),
                                            correlated_http_ids: Vec::new(),
                                            correlated_tcp_ids: Vec::new(),
                                        });
                                    }
                                    Err(e) => {
                                        sink.try_emit(RuntimeProbeEventDto {
                                            id: 0,
                                            timestamp_ms: ts_ms,
                                            time: time.clone(),
                                            device_id: String::new(),
                                            probe_id: String::new(),
                                            backend: ProbeBackendKind::JdwpArt,
                                            probe_type: ProbeType::ArtMethodTrace,
                                            app_id: None,
                                            pid: None,
                                            tid: Some((thread_id & 0xffff_ffff) as u32),
                                            symbol: full_sym,
                                            direction: Some("error".to_string()),
                                            summary: format!("BYPASS FAILED: {e}"),
                                            args_json: None,
                                            payload_utf8: None,
                                            payload_hex: None,
                                            payload_bytes: 0,
                                            backtrace: Vec::new(),
                                            correlated_http_ids: Vec::new(),
                                            correlated_tcp_ids: Vec::new(),
                                        });
                                    }
                                }
                            }
                        }
                        EVENT_CLASS_PREPARE => {
                            let Ok(tag) = read_u8(data, &mut pos) else {
                                break;
                            };
                            let Ok(type_id) = read_id(data, &mut pos, sizes.ref_type_id_size) else {
                                break;
                            };
                            let Ok(sig) = read_jdwp_string(data, &mut pos) else {
                                break;
                            };
                            let Ok(_status) = read_i32(data, &mut pos) else {
                                break;
                            };
                            let cls_name = jni_sig_to_class_name(&sig);
                            let added = install_override_breakpoints_for_class(
                                &mut client,
                                tag,
                                type_id,
                                &cls_name,
                                &symbols,
                                &override_val,
                                &mut bp_map,
                            );
                            if added > 0 {
                                sink.try_emit(RuntimeProbeEventDto {
                                    id: 0,
                                    timestamp_ms: ts_ms,
                                    time: time.clone(),
                                    device_id: String::new(),
                                    probe_id: String::new(),
                                    backend: ProbeBackendKind::JdwpArt,
                                    probe_type: ProbeType::ArtClassLoad,
                                    app_id: None,
                                    pid: None,
                                    tid: Some((thread_id & 0xffff_ffff) as u32),
                                    symbol: cls_name.clone(),
                                    direction: Some("event".to_string()),
                                    summary: format!(
                                        "ClassPrepare {cls_name} -> installed {added} bypass breakpoint(s)"
                                    ),
                                    args_json: Some(serde_json::json!({
                                        "requestId": req_id,
                                        "installedBreakpoints": added,
                                    })),
                                    payload_utf8: None,
                                    payload_hex: None,
                                    payload_bytes: 0,
                                    backtrace: Vec::new(),
                                    correlated_http_ids: Vec::new(),
                                    correlated_tcp_ids: Vec::new(),
                                });
                            }
                        }
                        _ => break,
                    }
                }

                // Unconditionally resume every suspended thread so the app never freezes.
                for tid in threads_to_resume {
                    client.thread_resume(tid);
                }
            }

            // Cleanly remove all breakpoints & class-prepare requests and resume VM before closing.
            for meta in bp_map.values() {
                client.clear_event_request(EVENT_BREAKPOINT, meta.req_id);
            }
            if let Some(cp_id) = class_prepare_req_id {
                client.clear_event_request(EVENT_CLASS_PREPARE, cp_id);
            }
            client.vm_resume();
            drop(client);
            if let Some((adb_bin, serial)) = adb_cleanup {
                adb::remove_forward(&adb_bin, &serial, local_port);
            }
            sink.set_stopped();
        })
        .map_err(|e| format!("Failed spawning JDWP override thread: {e}"))?;

    Ok(ActiveProbeHandle {
        stop_flag,
        cancel: None, // read timeout is 200ms so stop_flag cleanly triggers Clear + vm_resume!
        join: Some(join),
        local_forward_port: Some(local_port),
        event_count,
        dropped_count,
        state,
        last_error,
        initial_dto: ActiveProbeDto {
            id: probe_id,
            device_id: spec.device_id.clone(),
            app_id: spec.app_id.clone(),
            pid: spec.pid,
            backend: ProbeBackendKind::JdwpArt,
            probe_type: spec.probe_type,
            state: ProbeStatusState::Running,
            started_at,
            event_count: 0,
            dropped_count: 0,
            last_error: None,
            summary,
        },
    })
}

/// Lower-level entrypoint connecting directly to any loopback JDWP port (also used by unit tests).
pub fn attach_jdwp_to_loopback_port(
    probe_id: String,
    local_port: u16,
    adb_cleanup: Option<(String, String)>,
    spec: &DeclarativeProbeSpec,
    emit: EventCallback,
) -> Result<ActiveProbeHandle, String> {
    let mut client = match JdwpClient::connect(local_port, Duration::from_secs(6)) {
        Ok(c) => c,
        Err(e) => {
            if let Some((adb_bin, serial)) = adb_cleanup {
                adb::remove_forward(&adb_bin, &serial, local_port);
            }
            return Err(e);
        }
    };

    if let Some(ref raw_ov) = spec.return_override {
        let ov = match parse_return_override(raw_ov) {
            Ok(v) => v,
            Err(e) => {
                if let Some((adb_bin, serial)) = adb_cleanup {
                    adb::remove_forward(&adb_bin, &serial, local_port);
                }
                return Err(e);
            }
        };
        return attach_jdwp_override_to_client(
            probe_id,
            local_port,
            adb_cleanup,
            client,
            spec,
            raw_ov.clone(),
            ov,
            emit,
        );
    }

    // Build initial class/method name cache so events resolve human-readable names.
    let mut class_map: HashMap<u64, String> = HashMap::new();
    let mut method_map: HashMap<(u64, u64), String> = HashMap::new();
    if let Ok(classes) = client.all_classes(spec.class_filter.as_deref(), 250) {
        for cls in classes {
            class_map.insert(cls.type_id, cls.class_name.clone());
            if let Ok(methods) = client.methods(cls.type_id) {
                for m in methods {
                    method_map.insert((cls.type_id, m.method_id), m.name);
                }
            }
        }
    }

    let event_kind = match spec.probe_type {
        ProbeType::ArtClassLoad => EVENT_CLASS_PREPARE,
        _ => EVENT_METHOD_ENTRY,
    };
    let req_id = match client.set_event_request(event_kind, spec.class_filter.as_deref()) {
        Ok(id) => id,
        Err(e) => {
            if let Some((adb_bin, serial)) = adb_cleanup {
                adb::remove_forward(&adb_bin, &serial, local_port);
            }
            return Err(e);
        }
    };

    let (mut stream, sizes) = client.into_stream();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let cancel_stream = stream.try_clone().ok();
    let cancel: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(ref s) = cancel_stream {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let event_count = Arc::new(AtomicU64::new(0));
    let dropped_count = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Mutex::new(ProbeStatusState::Running));
    let last_error = Arc::new(Mutex::new(None));

    let sink = EventSink::new(
        probe_id.clone(),
        spec,
        ProbeBackendKind::JdwpArt,
        Arc::clone(&event_count),
        Arc::clone(&dropped_count),
        Arc::clone(&state),
        Arc::clone(&last_error),
        emit,
    );

    let stop_clone = Arc::clone(&stop_flag);
    let symbols = spec.symbols.clone();
    let started_at = now_timestamp_pair().1;
    let summary = format!(
        "JDWP {} filter={} (req #{})",
        spec.probe_type.as_str(),
        spec.class_filter.as_deref().unwrap_or("*"),
        req_id
    );

    fn read_exact_interruptible(
        stream: &mut TcpStream,
        buf: &mut [u8],
        stop: &AtomicBool,
    ) -> Result<(), std::io::Error> {
        let mut filled = 0;
        while filled < buf.len() {
            if stop.load(Ordering::Relaxed) {
                return Err(std::io::Error::new(ErrorKind::Interrupted, "stopped"));
            }
            match stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "JDWP EOF",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    let join = thread::Builder::new()
        .name(format!("rustsuite-jdwp-{probe_id}"))
        .spawn(move || {
            let mut clear_id = 900_000u32;
            while !stop_clone.load(Ordering::Relaxed) {
                let mut hdr = [0u8; 11];
                match read_exact_interruptible(&mut stream, &mut hdr, &stop_clone) {
                    Ok(()) => {
                        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                        if len < 11 || len > 16 * 1024 * 1024 {
                            sink.set_error(format!("Invalid JDWP event packet length: {len}"));
                            break;
                        }
                        let mut data = vec![0u8; len - 11];
                        if !data.is_empty()
                            && read_exact_interruptible(&mut stream, &mut data, &stop_clone).is_err()
                        {
                            if !stop_clone.load(Ordering::Relaxed) {
                                sink.set_error("JDWP stream closed while reading event body.".to_string());
                            }
                            break;
                        }
                        if hdr[8] & FLAG_REPLY == 0 && hdr[9] == CS_EVENT && hdr[10] == CMD_EVENT_COMPOSITE {
                            for ev in parse_composite_events(&data, sizes, &class_map, &method_map, &symbols) {
                                sink.try_emit(ev);
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => break,
                    Err(e) => {
                        if !stop_clone.load(Ordering::Relaxed) {
                            sink.set_error(format!("JDWP connection closed: {e}"));
                        }
                        break;
                    }
                }
            }
            // Best-effort clean EventRequest.Clear before closing socket.
            let mut req = Vec::with_capacity(5);
            req.push(event_kind);
            req.extend_from_slice(&req_id.to_be_bytes());
            clear_id = clear_id.wrapping_add(1);
            let _ = write_command(&mut stream, clear_id, CS_EVENT_REQ, CMD_EVENT_REQ_CLEAR, &req);
            drop(stream);
            if let Some((adb_bin, serial)) = adb_cleanup {
                adb::remove_forward(&adb_bin, &serial, local_port);
            }
            sink.set_stopped();
        })
        .map_err(|e| format!("Failed spawning JDWP reader thread: {e}"))?;

    Ok(ActiveProbeHandle {
        stop_flag,
        cancel: Some(cancel),
        join: Some(join),
        local_forward_port: Some(local_port),
        event_count,
        dropped_count,
        state,
        last_error,
        initial_dto: ActiveProbeDto {
            id: probe_id,
            device_id: spec.device_id.clone(),
            app_id: spec.app_id.clone(),
            pid: spec.pid,
            backend: ProbeBackendKind::JdwpArt,
            probe_type: spec.probe_type,
            state: ProbeStatusState::Running,
            started_at,
            event_count: 0,
            dropped_count: 0,
            last_error: None,
            summary,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn send_reply(stream: &mut TcpStream, id: u32, payload: &[u8]) {
        let len = (11 + payload.len()) as u32;
        let mut buf = Vec::with_capacity(len as usize);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&id.to_be_bytes());
        buf.push(FLAG_REPLY);
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(payload);
        stream.write_all(&buf).unwrap();
    }

    #[test]
    fn jdwp_handshake_catalog_and_method_entry_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hs = [0u8; 14];
            sock.read_exact(&mut hs).unwrap();
            assert_eq!(&hs, JDWP_HANDSHAKE);
            sock.write_all(JDWP_HANDSHAKE).unwrap();

            // 1) IDSizes
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!((pkt.cmd_set_or_err >> 8) as u8, CS_VM);
            let mut id_sizes = Vec::new();
            for _ in 0..5 {
                id_sizes.extend_from_slice(&8i32.to_be_bytes());
            }
            send_reply(&mut sock, pkt.id, &id_sizes);

            // 2) AllClasses
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_VM_ALL_CLASSES);
            let mut cls_data = Vec::new();
            cls_data.extend_from_slice(&1u32.to_be_bytes());
            cls_data.push(1); // class tag
            cls_data.extend_from_slice(&0x1001u64.to_be_bytes());
            write_jdwp_string(&mut cls_data, "Lcom/example/ApiClient;");
            cls_data.extend_from_slice(&7i32.to_be_bytes());
            send_reply(&mut sock, pkt.id, &cls_data);

            // 3) Methods
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_REF_TYPE_METHODS);
            let mut m_data = Vec::new();
            m_data.extend_from_slice(&1u32.to_be_bytes());
            m_data.extend_from_slice(&0x2002u64.to_be_bytes());
            write_jdwp_string(&mut m_data, "signRequest");
            write_jdwp_string(&mut m_data, "(Ljava/lang/String;)Ljava/lang/String;");
            m_data.extend_from_slice(&1i32.to_be_bytes());
            send_reply(&mut sock, pkt.id, &m_data);

            // 4) EventRequest.Set
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_EVENT_REQ_SET);
            send_reply(&mut sock, pkt.id, &42i32.to_be_bytes());

            // Emit one METHOD_ENTRY composite event
            let mut ev = Vec::new();
            ev.push(SUSPEND_NONE);
            ev.extend_from_slice(&1u32.to_be_bytes());
            ev.push(EVENT_METHOD_ENTRY);
            ev.extend_from_slice(&42i32.to_be_bytes());
            ev.extend_from_slice(&777u64.to_be_bytes()); // threadId
            ev.push(1); // typeTag
            ev.extend_from_slice(&0x1001u64.to_be_bytes()); // classId
            ev.extend_from_slice(&0x2002u64.to_be_bytes()); // methodId
            ev.extend_from_slice(&0u64.to_be_bytes()); // codeIndex
            let _ = write_command(&mut sock, 99, CS_EVENT, CMD_EVENT_COMPOSITE, &ev);

            // Wait for Clear or disconnect
            let _ = read_packet(&mut sock);
        });

        let collected = Arc::new(Mutex::new(Vec::<RuntimeProbeEventDto>::new()));
        let col_clone = Arc::clone(&collected);
        let spec = DeclarativeProbeSpec {
            device_id: "adb:emulator-5554".to_string(),
            app_id: Some("com.example.demo".to_string()),
            pid: Some(1234),
            backend: ProbeBackendKind::JdwpArt,
            probe_type: ProbeType::ArtMethodTrace,
            class_filter: Some("com.example.*".to_string()),
            module_filter: None,
            capture_mode: None,
            symbols: vec!["signRequest".to_string()],
            categories: Vec::new(),
            return_override: None,
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: false,
        };

        let mut handle = attach_jdwp_to_loopback_port(
            "probe-1".to_string(),
            port,
            None,
            &spec,
            Arc::new(move |ev| col_clone.lock().unwrap().push(ev)),
        )
        .expect("attach jdwp");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while collected.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }

        handle.stop_flag.store(true, Ordering::Relaxed);
        if let Some(j) = handle.join.take() {
            let _ = j.join();
        }
        let _ = server.join();

        let events = collected.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].symbol, "com.example.ApiClient.signRequest");
        assert_eq!(events[0].direction.as_deref(), Some("enter"));
        assert_eq!(events[0].backend, ProbeBackendKind::JdwpArt);
    }

    #[test]
    fn scans_dex_return_sites_from_real_art_bytecodes() {
        let decode = |hex: &str| -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        };
        let is_debuggable = decode("6300520e0f00");
        assert_eq!(
            scan_dex_return_sites(&is_debuggable),
            vec![DexReturnSite {
                code_index: 2,
                slot: 0,
                kind: DexReturnKind::Single
            }]
        );
        let is_64 = decode("71103bf501000a000f00");
        assert_eq!(
            scan_dex_return_sites(&is_64),
            vec![DexReturnSite {
                code_index: 4,
                slot: 0,
                kind: DexReturnKind::Single
            }]
        );
        let is_consistent_prefix = decode("6300540e1211380003000f01");
        assert_eq!(
            scan_dex_return_sites(&is_consistent_prefix),
            vec![DexReturnSite {
                code_index: 5,
                slot: 1,
                kind: DexReturnKind::Single
            }]
        );
    }

    #[test]
    fn jdwp_return_override_sets_stack_frame_and_resumes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let set_val_capture = Arc::new(Mutex::new(Vec::<u8>::new()));
        let set_val_cap_srv = Arc::clone(&set_val_capture);

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hs = [0u8; 14];
            sock.read_exact(&mut hs).unwrap();
            sock.write_all(JDWP_HANDSHAKE).unwrap();

            // 1) IDSizes
            let pkt = read_packet(&mut sock).unwrap();
            let mut id_sizes = Vec::new();
            for _ in 0..5 {
                id_sizes.extend_from_slice(&8i32.to_be_bytes());
            }
            send_reply(&mut sock, pkt.id, &id_sizes);

            // 2) AllClasses
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_VM_ALL_CLASSES);
            let mut cls_data = Vec::new();
            cls_data.extend_from_slice(&1u32.to_be_bytes());
            cls_data.push(1);
            cls_data.extend_from_slice(&0x1001u64.to_be_bytes());
            write_jdwp_string(&mut cls_data, "Lcom/rustsuite/secprobe/SecurityChecker;");
            cls_data.extend_from_slice(&7i32.to_be_bytes());
            send_reply(&mut sock, pkt.id, &cls_data);

            // 3) Methods
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_REF_TYPE_METHODS);
            let mut m_data = Vec::new();
            m_data.extend_from_slice(&1u32.to_be_bytes());
            m_data.extend_from_slice(&0x2002u64.to_be_bytes());
            write_jdwp_string(&mut m_data, "hasSuBinary");
            write_jdwp_string(&mut m_data, "()Z");
            m_data.extend_from_slice(&9i32.to_be_bytes());
            send_reply(&mut sock, pkt.id, &m_data);

            // 4) Method.Bytecodes -> sget-boolean v0, ...; return v0 (pc=2, slot=0)
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!((pkt.cmd_set_or_err >> 8) as u8, CS_METHOD);
            assert_eq!(pkt.cmd, CMD_METHOD_BYTECODES);
            let bc = [0x63u8, 0x00, 0x52, 0x0e, 0x0f, 0x00];
            let mut bc_reply = Vec::new();
            bc_reply.extend_from_slice(&(bc.len() as u32).to_be_bytes());
            bc_reply.extend_from_slice(&bc);
            send_reply(&mut sock, pkt.id, &bc_reply);

            // 5) EventRequest.Set (BREAKPOINT)
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_EVENT_REQ_SET);
            assert_eq!(pkt.data[0], EVENT_BREAKPOINT);
            assert_eq!(pkt.data[1], SUSPEND_EVENT_THREAD);
            send_reply(&mut sock, pkt.id, &77i32.to_be_bytes());

            // 6) EventRequest.Set (CLASS_PREPARE)
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!(pkt.cmd, CMD_EVENT_REQ_SET);
            assert_eq!(pkt.data[0], EVENT_CLASS_PREPARE);
            send_reply(&mut sock, pkt.id, &78i32.to_be_bytes());

            // Emit breakpoint composite event
            let mut ev = Vec::new();
            ev.push(SUSPEND_EVENT_THREAD);
            ev.extend_from_slice(&1u32.to_be_bytes());
            ev.push(EVENT_BREAKPOINT);
            ev.extend_from_slice(&77i32.to_be_bytes());
            ev.extend_from_slice(&999u64.to_be_bytes()); // threadId
            ev.push(1);
            ev.extend_from_slice(&0x1001u64.to_be_bytes());
            ev.extend_from_slice(&0x2002u64.to_be_bytes());
            ev.extend_from_slice(&2u64.to_be_bytes());
            write_command(&mut sock, 200, CS_EVENT, CMD_EVENT_COMPOSITE, &ev).unwrap();

            // 7) ThreadReference.Frames
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!((pkt.cmd_set_or_err >> 8) as u8, CS_THREAD_REF);
            assert_eq!(pkt.cmd, CMD_THREAD_FRAMES);
            let mut fr = Vec::new();
            fr.extend_from_slice(&1u32.to_be_bytes());
            fr.extend_from_slice(&0x5555u64.to_be_bytes()); // frameId
            fr.push(1);
            fr.extend_from_slice(&0x1001u64.to_be_bytes());
            fr.extend_from_slice(&0x2002u64.to_be_bytes());
            fr.extend_from_slice(&2u64.to_be_bytes());
            send_reply(&mut sock, pkt.id, &fr);

            // 8) StackFrame.SetValues
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!((pkt.cmd_set_or_err >> 8) as u8, CS_STACK_FRAME);
            assert_eq!(pkt.cmd, CMD_STACK_FRAME_SET_VALUES);
            *set_val_cap_srv.lock().unwrap() = pkt.data.clone();
            send_reply(&mut sock, pkt.id, &[]);

            // 9) ThreadReference.Resume
            let pkt = read_packet(&mut sock).unwrap();
            assert_eq!((pkt.cmd_set_or_err >> 8) as u8, CS_THREAD_REF);
            assert_eq!(pkt.cmd, CMD_THREAD_RESUME);
            send_reply(&mut sock, pkt.id, &[]);

            // Drain Clear + VM.Resume on detach
            for _ in 0..3 {
                if let Ok(p) = read_packet(&mut sock) {
                    send_reply(&mut sock, p.id, &[]);
                } else {
                    break;
                }
            }
        });

        let collected = Arc::new(Mutex::new(Vec::<RuntimeProbeEventDto>::new()));
        let col_clone = Arc::clone(&collected);
        let spec = DeclarativeProbeSpec {
            device_id: "adb:emulator-5554".to_string(),
            app_id: Some("com.rustsuite.secprobe".to_string()),
            pid: Some(4321),
            backend: ProbeBackendKind::JdwpArt,
            probe_type: ProbeType::ArtMethodTrace,
            class_filter: Some("com.rustsuite.secprobe.SecurityChecker".to_string()),
            module_filter: None,
            capture_mode: None,
            symbols: vec!["hasSuBinary".to_string()],
            categories: Vec::new(),
            return_override: Some("false".to_string()),
            max_bytes_per_event: 4096,
            rate_limit_per_sec: 100,
            capture_backtrace: false,
            correlate_with_proxy: false,
        };

        let mut handle = attach_jdwp_to_loopback_port(
            "probe-ov-1".to_string(),
            port,
            None,
            &spec,
            Arc::new(move |ev| col_clone.lock().unwrap().push(ev)),
        )
        .expect("attach jdwp override");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while collected.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }

        handle.stop_flag.store(true, Ordering::Relaxed);
        if let Some(j) = handle.join.take() {
            let _ = j.join();
        }
        let _ = server.join();

        let captured = set_val_capture.lock().unwrap();
        // thread(8) + frame(8) + count(4=1) + slot(4=0) + tag(1='Z') + val(1=0)
        assert_eq!(captured.len(), 26);
        assert_eq!(&captured[20..26], &[0, 0, 0, 0, b'Z', 0]);

        let events = collected.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].direction.as_deref(), Some("override"));
        assert_eq!(events[0].symbol, "com.rustsuite.secprobe.SecurityChecker.hasSuBinary");
    }
}
