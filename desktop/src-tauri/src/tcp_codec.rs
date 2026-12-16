use crate::protocols::{self, ProtocolInspectionDto};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use base64::Engine as _;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use regex::Regex;
use rhai::{Blob, Dynamic, Engine, Map, Scope};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, OnceLock};

type HmacSha256 = Hmac<Sha256>;

const MAX_DECOMPRESS_BYTES: usize = 16 * 1024 * 1024;
const MAX_RHAI_STRING_BYTES: usize = 4 * 1024 * 1024;
const MAX_RHAI_BLOB_BYTES: usize = 4 * 1024 * 1024;
const MAX_RHAI_MAP_SIZE: usize = 4096;
const MAX_PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_PBKDF2_CACHE_ENTRIES: usize = 128;
const MAX_RHAI_AST_CACHE_ENTRIES: usize = 64;
const MAX_FRAMING_PADDING_BYTES: usize = 16 * 1024 * 1024;
const MAX_IV_ALLOC_BYTES: usize = 65_536;

fn default_utf8() -> String {
    "utf8".to_string()
}
fn default_fixed() -> String {
    "fixed".to_string()
}
fn default_pkcs7() -> String {
    "pkcs7".to_string()
}
fn default_append() -> String {
    "append".to_string()
}
fn default_packet() -> String {
    "packet".to_string()
}
fn default_whole() -> String {
    "whole".to_string()
}
fn default_none() -> String {
    "none".to_string()
}
fn default_header_and_body() -> String {
    "header_and_body".to_string()
}
fn default_s2c() -> String {
    "S->C".to_string()
}
fn default_json_field() -> String {
    "json_field".to_string()
}
fn default_hex() -> String {
    "hex".to_string()
}
fn default_pipeline_mode() -> String {
    "pipeline".to_string()
}
fn default_iv_len() -> usize {
    16
}
fn default_pbkdf2_iters() -> u32 {
    10_000
}
fn default_kdf_len() -> usize {
    16
}
fn default_one_u64() -> u64 {
    1
}
fn default_true() -> bool {
    true
}

pub fn default_rhai_script() -> String {
    r#"// Custom TCP Codec Script (Rhai)
// Return decrypted Blob from decrypt(bytes, ctx) and re-encrypted Blob from encrypt(bytes, ctx).
// Available helpers:
//   to_utf8, from_utf8, to_hex, from_hex, base64_encode, base64_decode,
//   xor_bytes, rc4, aes_cbc_decrypt, aes_cbc_encrypt, aes_ecb_decrypt, aes_ecb_encrypt,
//   aes_ctr, aes_gcm_decrypt, aes_gcm_encrypt, zlib_decompress, zlib_compress,
//   gzip_decompress, gzip_compress, crc32_be, sha256, hmac_sha256,
//   slice_bytes, concat_bytes, u16_be, u32_be, read_u16_be, read_u32_be
// ctx fields: direction ("C->S"|"S->C"), connection_id, packet_seq, target, session (Map)

fn decrypt(bytes, ctx) {
    let key = from_utf8("secret-key");
    if bytes.len() <= 2 {
        return bytes;
    }
    let body = slice_bytes(bytes, 2, bytes.len());
    xor_bytes(body, key)
}

fn encrypt(plaintext, ctx) {
    let key = from_utf8("secret-key");
    let body = xor_bytes(plaintext, key);
    concat_bytes(u16_be(body.len()), body)
}
"#
    .to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpKeyValueDto {
    pub value: String,
    #[serde(default = "default_utf8")]
    pub encoding: String, // "utf8" | "hex" | "base64"
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecStageDto {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "aes-cbc" | "aes-ecb" | "aes-ctr" | "aes-cfb" | "aes-gcm"
    /// | "xor" | "rc4" | "gzip" | "zlib" | "deflate" | "brotli"
    /// | "base64" | "base64url" | "hex" | "reverse"
    pub kind: String,
    #[serde(default)]
    pub key: String,
    /// "utf8" | "hex" | "base64" | "sha256" | "pbkdf2"
    #[serde(default = "default_utf8")]
    pub key_encoding: String,
    #[serde(default)]
    pub kdf_salt: String,
    #[serde(default = "default_pbkdf2_iters")]
    pub kdf_iterations: u32,
    #[serde(default = "default_kdf_len")]
    pub kdf_key_len: usize,
    #[serde(default)]
    pub key_var: String,

    /// "fixed" | "prepend" | "append" | "offset"
    #[serde(default = "default_fixed")]
    pub iv_mode: String,
    #[serde(default)]
    pub iv: String,
    /// "utf8" | "hex" | "base64"
    #[serde(default = "default_utf8")]
    pub iv_encoding: String,
    #[serde(default)]
    pub iv_offset: usize,
    #[serde(default = "default_iv_len")]
    pub iv_len: usize,
    #[serde(default)]
    pub iv_var: String,

    /// "pkcs7" | "zero" | "none"
    #[serde(default = "default_pkcs7")]
    pub padding: String,
    /// "append" | "prepend"
    #[serde(default = "default_append")]
    pub gcm_tag_mode: String,
    #[serde(default)]
    pub gcm_aad: String,
    #[serde(default = "default_utf8")]
    pub gcm_aad_encoding: String,
    /// "packet" | "connection"
    #[serde(default = "default_packet")]
    pub stream_scope: String,
}

impl Default for TcpCodecStageDto {
    fn default() -> Self {
        Self {
            id: "stage-1".to_string(),
            enabled: true,
            kind: "aes-cbc".to_string(),
            key: String::new(),
            key_encoding: "utf8".to_string(),
            kdf_salt: String::new(),
            kdf_iterations: 10_000,
            kdf_key_len: 16,
            key_var: String::new(),
            iv_mode: "fixed".to_string(),
            iv: String::new(),
            iv_encoding: "utf8".to_string(),
            iv_offset: 0,
            iv_len: 16,
            iv_var: String::new(),
            padding: "pkcs7".to_string(),
            gcm_tag_mode: "append".to_string(),
            gcm_aad: String::new(),
            gcm_aad_encoding: "utf8".to_string(),
            stream_scope: "packet".to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpFramingRuleDto {
    /// "whole" | "offset" | "delimiter" | "mqtt_payload" | "json_field" | "protobuf_field"
    #[serde(default = "default_whole")]
    pub target_scope: String,
    #[serde(default)]
    pub skip_prefix_bytes: usize,
    #[serde(default)]
    pub skip_suffix_bytes: usize,
    #[serde(default)]
    pub delimiter_start: String,
    #[serde(default)]
    pub delimiter_end: String,
    #[serde(default)]
    pub json_field_path: String,
    #[serde(default = "default_one_u32")]
    pub protobuf_field_number: u32,

    /// "none" | "u16_be" | "u16_le" | "u32_be" | "u32_le"
    #[serde(default = "default_none")]
    pub length_field_kind: String,
    #[serde(default)]
    pub length_field_offset: usize,
    #[serde(default)]
    pub length_includes_header: bool,

    /// "none" | "crc32_be" | "crc32_le" | "md5" | "sha1" | "sha256" | "hmac_sha256"
    #[serde(default = "default_none")]
    pub checksum_kind: String,
    /// "body" | "header_and_body"
    #[serde(default = "default_header_and_body")]
    pub checksum_scope: String,
    #[serde(default)]
    pub checksum_key: String,
    #[serde(default = "default_utf8")]
    pub checksum_key_encoding: String,
}

fn default_one_u32() -> u32 {
    1
}

impl Default for TcpFramingRuleDto {
    fn default() -> Self {
        Self {
            target_scope: "whole".to_string(),
            skip_prefix_bytes: 0,
            skip_suffix_bytes: 0,
            delimiter_start: String::new(),
            delimiter_end: String::new(),
            json_field_path: String::new(),
            protobuf_field_number: 1,
            length_field_kind: "none".to_string(),
            length_field_offset: 0,
            length_includes_header: false,
            checksum_kind: "none".to_string(),
            checksum_scope: "header_and_body".to_string(),
            checksum_key: String::new(),
            checksum_key_encoding: "utf8".to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpMatchRuleDto {
    #[serde(default)]
    pub target_filter: String,
    #[serde(default)]
    pub min_bytes: usize,
    #[serde(default)]
    pub magic_prefix_hex: String,
    #[serde(default)]
    pub start_after_packet: u64,
    #[serde(default)]
    pub skip_if_plaintext: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpDynamicKeyRuleDto {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub var_name: String,
    /// "any" | "C->S" | "S->C"
    #[serde(default = "default_s2c")]
    pub direction: String,
    /// 0 = any packet; 1 = first packet in that connection
    #[serde(default = "default_one_u64")]
    pub packet_seq: u64,
    /// "offset" | "json_field" | "regex"
    #[serde(default = "default_json_field")]
    pub extract_mode: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_iv_len")]
    pub length: usize,
    #[serde(default)]
    pub json_path: String,
    #[serde(default)]
    pub regex_pattern: String,
    /// "raw" | "utf8" | "hex" | "base64"
    #[serde(default = "default_hex")]
    pub value_encoding: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecDirectionPipelineDto {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub stages: Vec<TcpCodecStageDto>,
    #[serde(default)]
    pub framing: TcpFramingRuleDto,
    #[serde(default)]
    pub match_rule: TcpMatchRuleDto,
}

impl Default for TcpCodecDirectionPipelineDto {
    fn default() -> Self {
        Self {
            enabled: true,
            stages: vec![TcpCodecStageDto::default()],
            framing: TcpFramingRuleDto::default(),
            match_rule: TcpMatchRuleDto::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecConfigDto {
    #[serde(default)]
    pub enabled: bool,
    /// "pipeline" | "script"
    #[serde(default = "default_pipeline_mode")]
    pub mode: String,
    #[serde(default)]
    pub split_directions: bool,
    #[serde(default)]
    pub both: TcpCodecDirectionPipelineDto,
    #[serde(default)]
    pub c2s: TcpCodecDirectionPipelineDto,
    #[serde(default)]
    pub s2c: TcpCodecDirectionPipelineDto,
    #[serde(default)]
    pub dynamic_key_rules: Vec<TcpDynamicKeyRuleDto>,
    #[serde(default = "default_rhai_script")]
    pub rhai_script: String,
}

impl Default for TcpCodecConfigDto {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "pipeline".to_string(),
            split_directions: false,
            both: TcpCodecDirectionPipelineDto::default(),
            c2s: TcpCodecDirectionPipelineDto::default(),
            s2c: TcpCodecDirectionPipelineDto::default(),
            dynamic_key_rules: Vec::new(),
            rhai_script: default_rhai_script(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecProfileDto {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub codec: TcpCodecConfigDto,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpByteSpanDto {
    pub start: usize,
    pub end: usize,
    /// "header" | "length" | "iv" | "ciphertext" | "tag" | "trailer" | "checksum" | "delimiter"
    pub kind: String,
    pub label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpStageTraceDto {
    pub index: usize,
    pub kind: String,
    pub input_len: usize,
    pub output_len: usize,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCodecDecryptResultDto {
    pub ok: bool,
    pub skipped: bool,
    pub skip_reason: Option<String>,
    pub algorithm: String,
    pub plaintext_base64: String,
    pub parsed: ProtocolInspectionDto,
    pub byte_spans: Vec<TcpByteSpanDto>,
    pub stage_traces: Vec<TcpStageTraceDto>,
    pub round_trip_ok: Option<bool>,
    pub round_trip_note: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PacketMeta<'a> {
    pub connection_id: u64,
    pub packet_seq: u64,
    pub direction: &'a str,
    pub target: &'a str,
}

#[derive(Clone, Debug)]
struct Rc4State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4State {
    fn new(key: &[u8]) -> Result<Self, String> {
        if key.is_empty() {
            return Err("RC4 key cannot be empty".to_string());
        }
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Ok(Self { s, i: 0, j: 0 })
    }

    fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            out.push(b ^ k);
        }
        out
    }
}

#[derive(Clone, Debug)]
struct AesCtrState {
    key: Vec<u8>,
    counter: [u8; 16],
    keystream_block: [u8; 16],
    keystream_pos: usize,
}

impl AesCtrState {
    fn new(key: Vec<u8>, iv: [u8; 16]) -> Result<Self, String> {
        validate_aes_key_len(&key)?;
        Ok(Self {
            key,
            counter: iv,
            keystream_block: [0u8; 16],
            keystream_pos: 16,
        })
    }

    fn apply(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            if self.keystream_pos >= 16 {
                self.keystream_block = aes_encrypt_block(&self.key, &self.counter)?;
                increment_be128(&mut self.counter);
                self.keystream_pos = 0;
            }
            out.push(b ^ self.keystream_block[self.keystream_pos]);
            self.keystream_pos += 1;
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
struct AesCfbState {
    key: Vec<u8>,
    feedback: [u8; 16],
    keystream_block: [u8; 16],
    pos: usize,
}

impl AesCfbState {
    fn new(key: Vec<u8>, iv: [u8; 16]) -> Result<Self, String> {
        validate_aes_key_len(&key)?;
        Ok(Self {
            key,
            feedback: iv,
            keystream_block: [0u8; 16],
            pos: 16,
        })
    }

    fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(data.len());
        for &c in data {
            if self.pos >= 16 {
                self.keystream_block = aes_encrypt_block(&self.key, &self.feedback)?;
                self.pos = 0;
            }
            let p = c ^ self.keystream_block[self.pos];
            self.feedback[self.pos] = c;
            self.pos += 1;
            out.push(p);
        }
        Ok(out)
    }

    fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(data.len());
        for &p in data {
            if self.pos >= 16 {
                self.keystream_block = aes_encrypt_block(&self.key, &self.feedback)?;
                self.pos = 0;
            }
            let c = p ^ self.keystream_block[self.pos];
            self.feedback[self.pos] = c;
            self.pos += 1;
            out.push(c);
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
enum StreamCipherState {
    Rc4(Rc4State),
    AesCtr(AesCtrState),
    AesCfb(AesCfbState),
}

#[derive(Default, Clone, Debug)]
pub struct CodecRuntimeState {
    /// connection_id -> (var_name -> raw bytes)
    pub vars: HashMap<u64, HashMap<String, Vec<u8>>>,
    /// connection_id -> Rhai session map (persisted across packets in that connection)
    pub script_sessions: HashMap<u64, Map>,
    /// (connection_id, direction, stage_index) -> stateful stream cipher
    stream_states: HashMap<(u64, String, usize), StreamCipherState>,
}

impl CodecRuntimeState {
    pub fn apply_manual_overrides(
        &mut self,
        overrides: &HashMap<u64, BTreeMap<String, TcpKeyValueDto>>,
    ) {
        for (&conn_id, map) in overrides {
            let entry = self.vars.entry(conn_id).or_default();
            for (k, kv) in map {
                if let Ok(bytes) = decode_encoded_bytes(&kv.value, &kv.encoding) {
                    entry.insert(k.clone(), bytes);
                }
            }
        }
    }

    pub fn clear_connection_streams(&mut self, connection_id: u64) {
        self.stream_states
            .retain(|(cid, _, _), _| *cid != connection_id);
    }

    pub fn clear_all_streams(&mut self) {
        self.stream_states.clear();
    }

    pub fn clone_for_connection(&self, connection_id: u64) -> Self {
        let mut vars = HashMap::new();
        if let Some(m) = self.vars.get(&connection_id) {
            vars.insert(connection_id, m.clone());
        }
        let mut script_sessions = HashMap::new();
        if let Some(s) = self.script_sessions.get(&connection_id) {
            script_sessions.insert(connection_id, s.clone());
        }
        let stream_states = self
            .stream_states
            .iter()
            .filter(|((cid, _, _), _)| *cid == connection_id)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Self {
            vars,
            script_sessions,
            stream_states,
        }
    }

    pub fn merge_connection_state(&mut self, other: &Self, connection_id: u64) {
        self.clear_connection_streams(connection_id);
        for ((cid, dir, idx), st) in &other.stream_states {
            if *cid == connection_id {
                self.stream_states
                    .insert((*cid, dir.clone(), *idx), st.clone());
            }
        }
        if let Some(v) = other.vars.get(&connection_id) {
            self.vars.insert(connection_id, v.clone());
        } else {
            self.vars.remove(&connection_id);
        }
        if let Some(s) = other.script_sessions.get(&connection_id) {
            self.script_sessions.insert(connection_id, s.clone());
        } else {
            self.script_sessions.remove(&connection_id);
        }
    }
}

pub fn codec_summary_label(cfg: &TcpCodecConfigDto) -> String {
    if !cfg.enabled {
        return String::new();
    }
    if cfg.mode == "script" {
        return "Rhai Script".to_string();
    }
    if cfg.split_directions {
        let c = pipeline_short_label(&cfg.c2s);
        let s = pipeline_short_label(&cfg.s2c);
        if !c.is_empty() && !s.is_empty() {
            return format!("C->S {} / S->C {}", c, s);
        }
        if !c.is_empty() {
            return format!("C->S {}", c);
        }
        if !s.is_empty() {
            return format!("S->C {}", s);
        }
        return String::new();
    }
    pipeline_short_label(&cfg.both)
}

fn pipeline_short_label(p: &TcpCodecDirectionPipelineDto) -> String {
    if !p.enabled {
        return String::new();
    }
    let names: Vec<String> = p
        .stages
        .iter()
        .filter(|s| s.enabled && !s.kind.trim().is_empty())
        .map(|s| s.kind.to_uppercase())
        .collect();
    if names.is_empty() {
        return String::new();
    }
    let joined = names.join(" -> ");
    if p.framing.target_scope == "mqtt_payload" {
        format!("MQTT {}", joined)
    } else if p.framing.target_scope == "json_field" && !p.framing.json_field_path.is_empty() {
        format!("JSON({}) {}", p.framing.json_field_path, joined)
    } else if p.framing.target_scope == "offset" && p.framing.skip_prefix_bytes > 0 {
        format!("{} (+{}B)", joined, p.framing.skip_prefix_bytes)
    } else {
        joined
    }
}

// =========================================================================
// Low-level cryptographic primitives (NIST verified, zero unapproved crates)
// =========================================================================

fn validate_aes_key_len(key: &[u8]) -> Result<(), String> {
    match key.len() {
        16 | 24 | 32 => Ok(()),
        n => Err(format!(
            "AES key must be 16, 24, or 32 bytes (got {} B)",
            n
        )),
    }
}

fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let mut b = *block;
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.encrypt_block((&mut b).into());
            Ok(b)
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.encrypt_block((&mut b).into());
            Ok(b)
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.encrypt_block((&mut b).into());
            Ok(b)
        }
        n => Err(format!(
            "AES key must be 16, 24, or 32 bytes (got {} B)",
            n
        )),
    }
}

fn aes_decrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let mut b = *block;
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.decrypt_block((&mut b).into());
            Ok(b)
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.decrypt_block((&mut b).into());
            Ok(b)
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).map_err(|e| e.to_string())?;
            cipher.decrypt_block((&mut b).into());
            Ok(b)
        }
        n => Err(format!(
            "AES key must be 16, 24, or 32 bytes (got {} B)",
            n
        )),
    }
}

fn increment_be128(counter: &mut [u8; 16]) {
    for byte in counter.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

fn increment_be32_tail(counter: &mut [u8; 16]) {
    let val = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let next = val.wrapping_add(1).to_be_bytes();
    counter[12..16].copy_from_slice(&next);
}

fn apply_padding(data: &[u8], padding: &str) -> Result<Vec<u8>, String> {
    match padding {
        "none" => {
            if data.len() % 16 != 0 {
                return Err(format!(
                    "NoPadding requires input length multiple of 16 B (got {} B)",
                    data.len()
                ));
            }
            Ok(data.to_vec())
        }
        "zero" => {
            let mut out = data.to_vec();
            let rem = out.len() % 16;
            if rem != 0 {
                out.resize(out.len() + (16 - rem), 0u8);
            }
            Ok(out)
        }
        _ => {
            // PKCS#7
            let pad_len = 16 - (data.len() % 16);
            let mut out = Vec::with_capacity(data.len() + pad_len);
            out.extend_from_slice(data);
            out.resize(data.len() + pad_len, pad_len as u8);
            Ok(out)
        }
    }
}

fn strip_padding(data: &[u8], padding: &str) -> Result<Vec<u8>, String> {
    match padding {
        "none" => Ok(data.to_vec()),
        "zero" => {
            let mut end = data.len();
            while end > 0 && data[end - 1] == 0 {
                end -= 1;
            }
            Ok(data[..end].to_vec())
        }
        _ => {
            // PKCS#7
            if data.is_empty() || data.len() % 16 != 0 {
                return Err(format!(
                    "Invalid block length for PKCS#7 unpadding ({} B)",
                    data.len()
                ));
            }
            let pad = *data.last().unwrap() as usize;
            if pad == 0 || pad > 16 || pad > data.len() {
                return Err(format!("Invalid PKCS#7 padding byte 0x{:02x}", pad));
            }
            if !data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
                return Err("PKCS#7 padding verification failed (wrong key or IV)".to_string());
            }
            Ok(data[..data.len() - pad].to_vec())
        }
    }
}

pub fn aes_ecb_encrypt(key: &[u8], plaintext: &[u8], padding: &str) -> Result<Vec<u8>, String> {
    validate_aes_key_len(key)?;
    let padded = apply_padding(plaintext, padding)?;
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        let enc = aes_encrypt_block(key, &blk)?;
        out.extend_from_slice(&enc);
    }
    Ok(out)
}

pub fn aes_ecb_decrypt(key: &[u8], ciphertext: &[u8], padding: &str) -> Result<Vec<u8>, String> {
    validate_aes_key_len(key)?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(format!(
            "AES-ECB ciphertext must be a non-empty multiple of 16 B (got {} B)",
            ciphertext.len()
        ));
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        let dec = aes_decrypt_block(key, &blk)?;
        out.extend_from_slice(&dec);
    }
    strip_padding(&out, padding)
}

pub fn aes_cbc_encrypt(
    key: &[u8],
    iv: &[u8; 16],
    plaintext: &[u8],
    padding: &str,
) -> Result<Vec<u8>, String> {
    validate_aes_key_len(key)?;
    let padded = apply_padding(plaintext, padding)?;
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.chunks_exact(16) {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let enc = aes_encrypt_block(key, &blk)?;
        out.extend_from_slice(&enc);
        prev = enc;
    }
    Ok(out)
}

pub fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
    padding: &str,
) -> Result<Vec<u8>, String> {
    validate_aes_key_len(key)?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(format!(
            "AES-CBC ciphertext must be a non-empty multiple of 16 B (got {} B)",
            ciphertext.len()
        ));
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for chunk in ciphertext.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        let dec = aes_decrypt_block(key, &blk)?;
        for i in 0..16 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = blk;
    }
    strip_padding(&out, padding)
}

/// GF(2^128) multiplication for AES-GCM GHASH (NIST SP 800-38D Algorithm 1)
fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = 0u128;
    let mut v = u128::from_be_bytes(*y);
    let x_u = u128::from_be_bytes(*x);
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    for i in 0..128 {
        if (x_u >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
    }
    z.to_be_bytes()
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut absorb = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            for i in 0..16 {
                y[i] ^= blk[i];
            }
            y = gf128_mul(&y, h);
        }
    };
    absorb(aad);
    absorb(ciphertext);
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        y[i] ^= len_blk[i];
    }
    gf128_mul(&y, h)
}

fn gcm_j0(h: &[u8; 16], nonce: &[u8]) -> [u8; 16] {
    if nonce.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        j0
    } else {
        ghash(h, &[], nonce)
    }
}

fn gctr(key: &[u8], icb: &[u8; 16], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut cb = *icb;
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks(16) {
        let ks = aes_encrypt_block(key, &cb)?;
        increment_be32_tail(&mut cb);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    Ok(out)
}

pub fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), String> {
    validate_aes_key_len(key)?;
    if nonce.is_empty() {
        return Err("AES-GCM nonce cannot be empty (12 B recommended)".to_string());
    }
    let h = aes_encrypt_block(key, &[0u8; 16])?;
    let j0 = gcm_j0(&h, nonce);
    let mut icb = j0;
    increment_be32_tail(&mut icb);
    let ciphertext = gctr(key, &icb, plaintext)?;
    let s = ghash(&h, aad, &ciphertext);
    let ej0 = aes_encrypt_block(key, &j0)?;
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    Ok((ciphertext, tag))
}

pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, String> {
    validate_aes_key_len(key)?;
    if nonce.is_empty() {
        return Err("AES-GCM nonce cannot be empty (12 B recommended)".to_string());
    }
    if tag.len() != 16 {
        return Err(format!(
            "AES-GCM authentication tag must be 16 bytes (got {} B)",
            tag.len()
        ));
    }
    let h = aes_encrypt_block(key, &[0u8; 16])?;
    let j0 = gcm_j0(&h, nonce);
    let s = ghash(&h, aad, ciphertext);
    let ej0 = aes_encrypt_block(key, &j0)?;
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (s[i] ^ ej0[i]) ^ tag[i];
    }
    if diff != 0 {
        return Err("AES-GCM authentication tag mismatch (wrong key, nonce, AAD, or tampered bytes)".to_string());
    }
    let mut icb = j0;
    increment_be32_tail(&mut icb);
    gctr(key, &icb, ciphertext)
}

fn xor_bytes_slice(data: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    if key.is_empty() {
        return Err("XOR key cannot be empty".to_string());
    }
    Ok(data
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect())
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let iters = iterations.clamp(1, MAX_PBKDF2_ITERATIONS);
    let out_len = dk_len.clamp(1, 64);

    static PBKDF2_CACHE: OnceLock<Mutex<HashMap<(Vec<u8>, Vec<u8>, u32, usize), Vec<u8>>>> =
        OnceLock::new();
    let cache = PBKDF2_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let cache_key = (password.to_vec(), salt.to_vec(), iters, out_len);
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.get(&cache_key) {
            return cached.clone();
        }
    }

    let mut dk = Vec::with_capacity(out_len);
    let blocks = (out_len + 31) / 32;
    for block_idx in 1..=(blocks as u32) {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iters {
            let mut mac_i = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
            mac_i.update(&u);
            u = mac_i.finalize().into_bytes();
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(out_len);

    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_PBKDF2_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(cache_key, dk.clone());
    }
    dk
}

pub fn decode_encoded_bytes(val: &str, encoding: &str) -> Result<Vec<u8>, String> {
    match encoding.to_lowercase().as_str() {
        "hex" => protocols::hex_to_bytes(val),
        "base64" => {
            let cleaned: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
                .map_err(|e| format!("Invalid Base64 key/IV: {}", e))
        }
        _ => Ok(val.as_bytes().to_vec()),
    }
}

fn resolve_stage_key(
    stage: &TcpCodecStageDto,
    conn_vars: Option<&HashMap<String, Vec<u8>>>,
) -> Result<Vec<u8>, String> {
    let var = stage.key_var.trim();
    if !var.is_empty() {
        if let Some(bytes) = conn_vars.and_then(|m| m.get(var)) {
            return Ok(bytes.clone());
        }
    }
    match stage.key_encoding.to_lowercase().as_str() {
        "sha256" => {
            let digest = Sha256::digest(stage.key.as_bytes());
            let len = stage.kdf_key_len.clamp(1, 32);
            Ok(digest[..len].to_vec())
        }
        "pbkdf2" => Ok(pbkdf2_hmac_sha256(
            stage.key.as_bytes(),
            stage.kdf_salt.as_bytes(),
            stage.kdf_iterations,
            stage.kdf_key_len.clamp(1, 64),
        )),
        other => decode_encoded_bytes(&stage.key, other),
    }
}

fn resolve_stage_iv(
    stage: &TcpCodecStageDto,
    conn_vars: Option<&HashMap<String, Vec<u8>>>,
) -> Result<Vec<u8>, String> {
    let var = stage.iv_var.trim();
    if !var.is_empty() {
        if let Some(bytes) = conn_vars.and_then(|m| m.get(var)) {
            return Ok(bytes.clone());
        }
    }
    decode_encoded_bytes(&stage.iv, &stage.iv_encoding)
}

fn to_iv16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = bytes.len().min(16);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

// =========================================================================
// Dynamic Handshake Key Extraction
// =========================================================================

pub fn extract_dynamic_keys(
    raw: &[u8],
    parsed: &ProtocolInspectionDto,
    meta: &PacketMeta<'_>,
    rules: &[TcpDynamicKeyRuleDto],
    runtime: &mut CodecRuntimeState,
) {
    for rule in rules {
        if !rule.enabled || rule.var_name.trim().is_empty() {
            continue;
        }
        if rule.direction != "any" && !rule.direction.eq_ignore_ascii_case(meta.direction) {
            continue;
        }
        if rule.packet_seq > 0 && meta.packet_seq != rule.packet_seq {
            continue;
        }
        let extracted_opt: Option<Vec<u8>> = match rule.extract_mode.as_str() {
            "offset" => {
                if rule.length > 0 {
                    if let Some(slice) = rule
                        .offset
                        .checked_add(rule.length)
                        .and_then(|end| raw.get(rule.offset..end))
                    {
                        if rule.value_encoding == "raw" {
                            Some(slice.to_vec())
                        } else {
                            let s = String::from_utf8_lossy(slice);
                            decode_encoded_bytes(s.trim(), &rule.value_encoding).ok()
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            "json_field" => {
                let text = parsed
                    .mqtt
                    .as_ref()
                    .and_then(|m| m.payload_utf8.as_deref())
                    .unwrap_or(&parsed.text_utf8);
                serde_json::from_str::<serde_json::Value>(text.trim())
                    .ok()
                    .and_then(|v| lookup_json_path(&v, &rule.json_path).cloned())
                    .and_then(|v| v.as_str().map(|s| s.to_string()))
                    .and_then(|s| decode_encoded_bytes(&s, &rule.value_encoding).ok())
            }
            "regex" => {
                let text = &parsed.text_utf8;
                Regex::new(&rule.regex_pattern)
                    .ok()
                    .and_then(|re| re.captures(text))
                    .and_then(|caps| caps.get(1).or_else(|| caps.get(0)))
                    .and_then(|m| decode_encoded_bytes(m.as_str(), &rule.value_encoding).ok())
            }
            _ => None,
        };

        if let Some(bytes) = extracted_opt {
            if !bytes.is_empty() {
                runtime
                    .vars
                    .entry(meta.connection_id)
                    .or_default()
                    .insert(rule.var_name.trim().to_string(), bytes);
            }
        }
    }
}

fn lookup_json_path<'a>(val: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = val;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn set_json_path(val: &mut serde_json::Value, path: &str, new_val: serde_json::Value) -> bool {
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    let mut cur = val;
    for &p in &parts[..parts.len() - 1] {
        match cur.get_mut(p) {
            Some(next) => cur = next,
            None => return false,
        }
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.insert(parts[parts.len() - 1].to_string(), new_val);
        true
    } else {
        false
    }
}

// =========================================================================
// Match Rules
// =========================================================================

fn check_match_rule(
    raw: &[u8],
    parsed: &ProtocolInspectionDto,
    meta: &PacketMeta<'_>,
    rule: &TcpMatchRuleDto,
) -> Option<String> {
    let tf = rule.target_filter.trim();
    if !tf.is_empty() && !meta.target.to_lowercase().contains(&tf.to_lowercase()) {
        return Some(format!("Target '{}' does not match filter '{}'", meta.target, tf));
    }
    if rule.min_bytes > 0 && raw.len() < rule.min_bytes {
        return Some(format!(
            "Packet {} B < minBytes {} B",
            raw.len(),
            rule.min_bytes
        ));
    }
    if rule.start_after_packet > 0 && meta.packet_seq <= rule.start_after_packet {
        return Some(format!(
            "Packet seq #{} <= startAfterPacket #{}",
            meta.packet_seq, rule.start_after_packet
        ));
    }
    let magic = rule.magic_prefix_hex.trim();
    if !magic.is_empty() {
        if let Ok(prefix) = protocols::hex_to_bytes(magic) {
            if !prefix.is_empty() && !raw.starts_with(&prefix) {
                return Some(format!("Does not start with magic prefix {}", magic));
            }
        }
    }
    if rule.skip_if_plaintext {
        if let Some(m) = &parsed.mqtt {
            if m.packet_type == "CONNECT" || m.packet_type == "CONNACK" || m.packet_type == "PINGREQ" || m.packet_type == "PINGRESP" {
                return Some(format!("Skipped plaintext MQTT {} control frame", m.packet_type));
            }
        }
        let trimmed = parsed.text_utf8.trim();
        if !trimmed.is_empty()
            && raw
                .iter()
                .all(|&b| b == b'\r' || b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
            && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                || trimmed.starts_with("HTTP/")
                || trimmed.starts_with("PING")
                || trimmed.starts_with("PONG"))
        {
            return Some("Skipped already-plaintext JSON/control payload".to_string());
        }
    }
    None
}

// =========================================================================
// Framing & Partial Payload Extraction + Reassembly (Length & Checksum)
// =========================================================================

struct ExtractedTarget {
    payload: Vec<u8>,
    payload_offset_in_raw: usize,
    spans: Vec<TcpByteSpanDto>,
}

fn checksum_byte_len(kind: &str) -> usize {
    match kind {
        "crc32_be" | "crc32_le" => 4,
        "md5" => 16,
        "sha1" => 20,
        "sha256" | "hmac_sha256" => 32,
        _ => 0,
    }
}

fn length_field_width(kind: &str) -> usize {
    match kind {
        "u16_be" | "u16_le" => 2,
        "u32_be" | "u32_le" => 4,
        _ => 0,
    }
}

fn compute_checksum(kind: &str, data: &[u8], key: &str, key_enc: &str) -> Result<Vec<u8>, String> {
    match kind {
        "crc32_be" => Ok(crc32fast::hash(data).to_be_bytes().to_vec()),
        "crc32_le" => Ok(crc32fast::hash(data).to_le_bytes().to_vec()),
        "md5" => Ok(Md5::digest(data).to_vec()),
        "sha1" => Ok(Sha1::digest(data).to_vec()),
        "sha256" => Ok(Sha256::digest(data).to_vec()),
        "hmac_sha256" => {
            let k = decode_encoded_bytes(key, key_enc)?;
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&k).map_err(|e| e.to_string())?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        _ => Ok(Vec::new()),
    }
}

fn read_bounded_decompress<R: Read>(
    reader: R,
    limit: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut limited = reader.take((limit as u64).saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("{} decompress failed: {}", label, e))?;
    if out.len() > limit {
        return Err(format!(
            "{} decompressed payload exceeds maximum allowed size ({} B)",
            label, limit
        ));
    }
    Ok(out)
}

fn pb_read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn pb_write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn extract_protobuf_field_raw(
    raw: &[u8],
    is_grpc_hint: bool,
    target_field: u32,
) -> Result<(Vec<u8>, usize, bool), String> {
    if target_field == 0 || target_field > 536_870_911 {
        return Err(format!("Invalid protobuf field number {}", target_field));
    }
    let is_grpc = is_grpc_hint
        || (raw.len() >= 5 && protocols::grpc_frame_length(raw) == Some(raw.len()));
    let (pb_offset, pb_slice) = if is_grpc {
        if raw.len() < 5 {
            return Err("Incomplete gRPC frame header".to_string());
        }
        if raw[0] == 1 {
            return Err(
                "gRPC frame is compressed; decompress before protobuf_field extraction".to_string(),
            );
        }
        let msg_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        let end = 5usize
            .checked_add(msg_len)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| "Incomplete gRPC frame payload".to_string())?;
        (5usize, &raw[5..end])
    } else {
        (0usize, raw)
    };

    let mut pos = 0usize;
    let mut field_count = 0usize;
    while pos < pb_slice.len() {
        let tag = pb_read_varint(pb_slice, &mut pos)
            .ok_or_else(|| "Invalid protobuf wire tag".to_string())?;
        let wire_type = (tag & 0x07) as u8;
        let field_num_u64 = tag >> 3;
        if field_num_u64 == 0 || field_num_u64 > 536_870_911 {
            return Err("Invalid protobuf field number in packet".to_string());
        }
        let field_num = field_num_u64 as u32;
        match wire_type {
            0 => {
                let _ = pb_read_varint(pb_slice, &mut pos)
                    .ok_or_else(|| "Truncated protobuf varint".to_string())?;
                if field_num == target_field {
                    return Err(format!(
                        "Protobuf field #{} is not length-delimited bytes/string",
                        target_field
                    ));
                }
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| "Truncated protobuf fixed64".to_string())?;
                if field_num == target_field {
                    return Err(format!(
                        "Protobuf field #{} is not length-delimited bytes/string",
                        target_field
                    ));
                }
            }
            2 => {
                let len_u64 = pb_read_varint(pb_slice, &mut pos)
                    .ok_or_else(|| "Truncated protobuf length varint".to_string())?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| "Protobuf field length overflow".to_string())?;
                let val_start = pos;
                let val_end = pos
                    .checked_add(len)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| "Truncated protobuf length-delimited field".to_string())?;
                pos = val_end;
                if field_num == target_field {
                    return Ok((
                        pb_slice[val_start..val_end].to_vec(),
                        pb_offset + val_start,
                        is_grpc,
                    ));
                }
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| "Truncated protobuf fixed32".to_string())?;
                if field_num == target_field {
                    return Err(format!(
                        "Protobuf field #{} is not length-delimited bytes/string",
                        target_field
                    ));
                }
            }
            other => {
                return Err(format!("Unsupported protobuf wire type {}", other));
            }
        }
        field_count += 1;
        if field_count > 10_000 {
            return Err("Protobuf field count limit exceeded".to_string());
        }
    }
    Err(format!(
        "Protobuf field #{} not found in packet",
        target_field
    ))
}

fn rewrite_protobuf_field_raw(
    orig: &[u8],
    target_field: u32,
    new_value: &[u8],
) -> Result<Vec<u8>, String> {
    if target_field == 0 || target_field > 536_870_911 {
        return Err(format!("Invalid protobuf field number {}", target_field));
    }
    let is_grpc = orig.len() >= 5 && protocols::grpc_frame_length(orig) == Some(orig.len());
    let pb_slice = if is_grpc {
        if orig[0] == 1 {
            return Err("Cannot rewrite fields inside compressed gRPC frame".to_string());
        }
        let msg_len = u32::from_be_bytes([orig[1], orig[2], orig[3], orig[4]]) as usize;
        let end = 5usize
            .checked_add(msg_len)
            .filter(|&e| e <= orig.len())
            .ok_or_else(|| "Incomplete gRPC frame payload".to_string())?;
        &orig[5..end]
    } else {
        orig
    };

    let mut pos = 0usize;
    let mut out_pb = Vec::with_capacity(pb_slice.len().saturating_add(new_value.len()));
    let mut replaced = false;
    let mut field_count = 0usize;

    while pos < pb_slice.len() {
        let field_start = pos;
        let tag = pb_read_varint(pb_slice, &mut pos)
            .ok_or_else(|| "Original packet is not valid protobuf wire bytes".to_string())?;
        let wire_type = (tag & 0x07) as u8;
        let field_num_u64 = tag >> 3;
        if field_num_u64 == 0 || field_num_u64 > 536_870_911 {
            return Err("Invalid protobuf field number in original packet".to_string());
        }
        let field_num = field_num_u64 as u32;
        match wire_type {
            0 => {
                let _ = pb_read_varint(pb_slice, &mut pos)
                    .ok_or_else(|| "Truncated protobuf varint in original packet".to_string())?;
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| "Truncated protobuf fixed64 in original packet".to_string())?;
            }
            2 => {
                let len_u64 = pb_read_varint(pb_slice, &mut pos)
                    .ok_or_else(|| "Truncated protobuf length in original packet".to_string())?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| "Protobuf field length overflow".to_string())?;
                pos = pos
                    .checked_add(len)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| {
                        "Truncated protobuf length-delimited field in original packet".to_string()
                    })?;
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|&e| e <= pb_slice.len())
                    .ok_or_else(|| "Truncated protobuf fixed32 in original packet".to_string())?;
            }
            other => {
                return Err(format!("Unsupported protobuf wire type {}", other));
            }
        }
        let field_end = pos;

        if field_num == target_field && !replaced {
            let new_tag = ((target_field as u64) << 3) | 2;
            pb_write_varint(&mut out_pb, new_tag);
            pb_write_varint(&mut out_pb, new_value.len() as u64);
            out_pb.extend_from_slice(new_value);
            replaced = true;
        } else {
            out_pb.extend_from_slice(&pb_slice[field_start..field_end]);
        }

        field_count += 1;
        if field_count > 10_000 {
            return Err("Protobuf field count limit exceeded".to_string());
        }
    }

    if !replaced {
        let new_tag = ((target_field as u64) << 3) | 2;
        pb_write_varint(&mut out_pb, new_tag);
        pb_write_varint(&mut out_pb, new_value.len() as u64);
        out_pb.extend_from_slice(new_value);
    }

    if is_grpc {
        let len_u32 = u32::try_from(out_pb.len())
            .map_err(|_| "gRPC payload exceeds 4GB limit".to_string())?;
        let mut frame = Vec::with_capacity(5 + out_pb.len());
        frame.push(0u8);
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&out_pb);
        Ok(frame)
    } else {
        Ok(out_pb)
    }
}

fn extract_target_payload(
    raw: &[u8],
    parsed: &ProtocolInspectionDto,
    framing: &TcpFramingRuleDto,
) -> Result<ExtractedTarget, String> {
    let mut spans = Vec::new();
    match framing.target_scope.as_str() {
        "mqtt_payload" => {
            let m = parsed
                .mqtt
                .as_ref()
                .ok_or_else(|| "Packet is not an MQTT frame".to_string())?;
            if m.packet_type != "PUBLISH" {
                return Err(format!("MQTT {} has no application payload", m.packet_type));
            }
            if m.total_length > raw.len() || m.payload_len > m.total_length {
                return Err("Incomplete MQTT PUBLISH payload".to_string());
            }
            let start = m.total_length - m.payload_len;
            if start > 0 {
                spans.push(TcpByteSpanDto {
                    start: 0,
                    end: start,
                    kind: "header".to_string(),
                    label: format!("MQTT Header ({} B)", start),
                });
            }
            Ok(ExtractedTarget {
                payload: raw[start..m.total_length].to_vec(),
                payload_offset_in_raw: start,
                spans,
            })
        }
        "json_field" => {
            let path = framing.json_field_path.trim();
            if path.is_empty() {
                return Err("JSON field path is empty".to_string());
            }
            let val: serde_json::Value = serde_json::from_slice(raw)
                .map_err(|e| format!("Packet is not valid JSON: {}", e))?;
            let target_str = lookup_json_path(&val, path)
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("JSON string field '{}' not found", path))?;
            Ok(ExtractedTarget {
                payload: target_str.as_bytes().to_vec(),
                payload_offset_in_raw: 0,
                spans,
            })
        }
        "protobuf_field" => {
            let (bytes, val_offset, is_grpc) =
                extract_protobuf_field_raw(raw, parsed.grpc.is_some(), framing.protobuf_field_number)?;
            if is_grpc && raw.len() >= 5 {
                spans.push(TcpByteSpanDto {
                    start: 0,
                    end: 5,
                    kind: "header".to_string(),
                    label: "gRPC Frame (5 B)".to_string(),
                });
            }
            Ok(ExtractedTarget {
                payload: bytes,
                payload_offset_in_raw: val_offset,
                spans,
            })
        }
        "delimiter" => {
            let start_delim = framing.delimiter_start.as_bytes();
            let end_delim = framing.delimiter_end.as_bytes();
            let start_pos = if start_delim.is_empty() {
                0
            } else {
                raw.windows(start_delim.len())
                    .position(|w| w == start_delim)
                    .map(|p| p + start_delim.len())
                    .ok_or_else(|| {
                        format!(
                            "Start delimiter '{}' not found in packet",
                            framing.delimiter_start
                        )
                    })?
            };
            let end_pos = if end_delim.is_empty() {
                raw.len()
            } else {
                raw[start_pos..]
                    .windows(end_delim.len())
                    .position(|w| w == end_delim)
                    .map(|p| start_pos + p)
                    .unwrap_or(raw.len())
            };
            if start_pos > 0 {
                spans.push(TcpByteSpanDto {
                    start: 0,
                    end: start_pos,
                    kind: "delimiter".to_string(),
                    label: format!("Prefix / Delim ({} B)", start_pos),
                });
            }
            if end_pos < raw.len() {
                spans.push(TcpByteSpanDto {
                    start: end_pos,
                    end: raw.len(),
                    kind: "delimiter".to_string(),
                    label: format!("Suffix / Delim ({} B)", raw.len() - end_pos),
                });
            }
            Ok(ExtractedTarget {
                payload: raw[start_pos..end_pos].to_vec(),
                payload_offset_in_raw: start_pos,
                spans,
            })
        }
        "offset" | _ => {
            let prefix = framing.skip_prefix_bytes;
            let suffix = if framing.skip_suffix_bytes > 0 {
                framing.skip_suffix_bytes
            } else {
                checksum_byte_len(&framing.checksum_kind)
            };
            let total_overhead = prefix.checked_add(suffix).ok_or_else(|| {
                format!(
                    "Framing prefix ({} B) + suffix ({} B) overflows",
                    prefix, suffix
                )
            })?;
            if raw.len() <= total_overhead {
                return Err(format!(
                    "Packet ({} B) too short for prefix ({} B) + suffix ({} B)",
                    raw.len(),
                    prefix,
                    suffix
                ));
            }
            let len_w = length_field_width(&framing.length_field_kind);
            if prefix > 0 {
                if len_w > 0 {
                    if let Some(len_end) = framing
                        .length_field_offset
                        .checked_add(len_w)
                        .filter(|&end| end <= prefix)
                    {
                        if framing.length_field_offset > 0 {
                            spans.push(TcpByteSpanDto {
                                start: 0,
                                end: framing.length_field_offset,
                                kind: "header".to_string(),
                                label: format!("Header ({} B)", framing.length_field_offset),
                            });
                        }
                        spans.push(TcpByteSpanDto {
                            start: framing.length_field_offset,
                            end: len_end,
                            kind: "length".to_string(),
                            label: format!("Length ({})", framing.length_field_kind),
                        });
                        if len_end < prefix {
                            spans.push(TcpByteSpanDto {
                                start: len_end,
                                end: prefix,
                                kind: "header".to_string(),
                                label: format!("Header ({} B)", prefix - len_end),
                            });
                        }
                    } else {
                        spans.push(TcpByteSpanDto {
                            start: 0,
                            end: prefix,
                            kind: "header".to_string(),
                            label: format!("Plaintext Header ({} B)", prefix),
                        });
                    }
                } else {
                    spans.push(TcpByteSpanDto {
                        start: 0,
                        end: prefix,
                        kind: "header".to_string(),
                        label: format!("Plaintext Header ({} B)", prefix),
                    });
                }
            }
            let body_end = raw.len() - suffix;
            if suffix > 0 {
                let is_ck = framing.checksum_kind != "none" && !framing.checksum_kind.is_empty();
                spans.push(TcpByteSpanDto {
                    start: body_end,
                    end: raw.len(),
                    kind: if is_ck { "checksum" } else { "trailer" }.to_string(),
                    label: if is_ck {
                        format!("Checksum ({}, {} B)", framing.checksum_kind.to_uppercase(), suffix)
                    } else {
                        format!("Trailer ({} B)", suffix)
                    },
                });
            }
            let payload = raw
                .get(prefix..body_end)
                .ok_or_else(|| "Framing slice out of bounds".to_string())?
                .to_vec();
            Ok(ExtractedTarget {
                payload,
                payload_offset_in_raw: prefix,
                spans,
            })
        }
    }
}

fn reassemble_packet(
    encrypted_body: Vec<u8>,
    original_raw: Option<&[u8]>,
    framing: &TcpFramingRuleDto,
) -> Result<Vec<u8>, String> {
    match framing.target_scope.as_str() {
        "mqtt_payload" => {
            if let Some(orig) = original_raw {
                let parsed = protocols::inspect_payload(orig, "mqtt");
                if let Some(m) = parsed.mqtt {
                    if m.packet_type == "PUBLISH" {
                        return Ok(protocols::build_mqtt_publish(
                            m.topic.as_deref().unwrap_or(""),
                            &encrypted_body,
                            m.qos,
                            m.retain,
                            m.dup,
                            m.packet_id,
                        ));
                    }
                }
            }
            Ok(encrypted_body)
        }
        "json_field" => {
            if let Some(orig) = original_raw {
                let mut val: serde_json::Value = serde_json::from_slice(orig)
                    .map_err(|e| format!("Original JSON invalid: {}", e))?;
                let text = std::str::from_utf8(&encrypted_body)
                    .map_err(|_| "Re-encrypted JSON field output is not valid UTF-8 (add Base64/Hex stage)".to_string())?
                    .to_string();
                if set_json_path(&mut val, &framing.json_field_path, serde_json::Value::String(text)) {
                    return serde_json::to_vec(&val).map_err(|e| e.to_string());
                }
            }
            Ok(encrypted_body)
        }
        "protobuf_field" => {
            if let Some(orig) = original_raw {
                return rewrite_protobuf_field_raw(
                    orig,
                    framing.protobuf_field_number,
                    &encrypted_body,
                );
            }
            Ok(encrypted_body)
        }
        "delimiter" => {
            if let Some(orig) = original_raw {
                let sd = framing.delimiter_start.as_bytes();
                let ed = framing.delimiter_end.as_bytes();
                let start_pos = if sd.is_empty() {
                    0
                } else {
                    orig.windows(sd.len())
                        .position(|w| w == sd)
                        .map(|p| p + sd.len())
                        .unwrap_or(0)
                };
                let end_pos = if ed.is_empty() {
                    orig.len()
                } else {
                    orig[start_pos..]
                        .windows(ed.len())
                        .position(|w| w == ed)
                        .map(|p| start_pos + p)
                        .unwrap_or(orig.len())
                };
                let mut out = Vec::with_capacity(start_pos + encrypted_body.len() + (orig.len() - end_pos));
                out.extend_from_slice(&orig[..start_pos]);
                out.extend_from_slice(&encrypted_body);
                out.extend_from_slice(&orig[end_pos..]);
                return Ok(out);
            }
            let mut out = Vec::new();
            out.extend_from_slice(framing.delimiter_start.as_bytes());
            out.extend_from_slice(&encrypted_body);
            out.extend_from_slice(framing.delimiter_end.as_bytes());
            Ok(out)
        }
        _ => {
            let prefix_len = framing.skip_prefix_bytes;
            let ck_len = checksum_byte_len(&framing.checksum_kind);
            let suffix_len = if framing.skip_suffix_bytes > 0 {
                framing.skip_suffix_bytes
            } else {
                ck_len
            };
            if prefix_len > MAX_FRAMING_PADDING_BYTES || suffix_len > MAX_FRAMING_PADDING_BYTES {
                return Err(format!(
                    "Framing prefix ({} B) or suffix ({} B) exceeds maximum allowed size",
                    prefix_len, suffix_len
                ));
            }

            let mut header = if prefix_len > 0 {
                if let Some(orig) = original_raw {
                    if let Some(slice) = orig.get(..prefix_len) {
                        slice.to_vec()
                    } else {
                        vec![0u8; prefix_len]
                    }
                } else {
                    vec![0u8; prefix_len]
                }
            } else {
                Vec::new()
            };

            let len_w = length_field_width(&framing.length_field_kind);
            if len_w > 0 {
                if let Some(end) = framing
                    .length_field_offset
                    .checked_add(len_w)
                    .filter(|&end| end <= header.len())
                {
                    let len_val = if framing.length_includes_header {
                        header
                            .len()
                            .checked_add(encrypted_body.len())
                            .and_then(|v| v.checked_add(suffix_len))
                            .ok_or_else(|| "Reassembled packet length overflow".to_string())?
                    } else {
                        encrypted_body.len()
                    };
                    let off = framing.length_field_offset;
                    if let Some(slot) = header.get_mut(off..end) {
                        match framing.length_field_kind.as_str() {
                            "u16_be" => slot.copy_from_slice(&(len_val as u16).to_be_bytes()),
                            "u16_le" => slot.copy_from_slice(&(len_val as u16).to_le_bytes()),
                            "u32_be" => slot.copy_from_slice(&(len_val as u32).to_be_bytes()),
                            "u32_le" => slot.copy_from_slice(&(len_val as u32).to_le_bytes()),
                            _ => {}
                        }
                    }
                }
            }

            let total_cap = header
                .len()
                .checked_add(encrypted_body.len())
                .and_then(|v| v.checked_add(suffix_len))
                .ok_or_else(|| "Reassembled packet size overflow".to_string())?;
            let mut out = Vec::with_capacity(total_cap);
            out.extend_from_slice(&header);
            out.extend_from_slice(&encrypted_body);

            if ck_len > 0 {
                let ck_input: &[u8] = if framing.checksum_scope == "body" {
                    &encrypted_body
                } else {
                    &out
                };
                let ck = compute_checksum(
                    &framing.checksum_kind,
                    ck_input,
                    &framing.checksum_key,
                    &framing.checksum_key_encoding,
                )?;
                out.extend_from_slice(&ck);
                if suffix_len > ck.len() {
                    if let Some(orig) = original_raw {
                        let extra = suffix_len - ck.len();
                        if orig.len() >= extra {
                            out.extend_from_slice(&orig[orig.len() - extra..]);
                        }
                    }
                }
            } else if suffix_len > 0 {
                if let Some(orig) = original_raw {
                    if orig.len() >= suffix_len {
                        out.extend_from_slice(&orig[orig.len() - suffix_len..]);
                    } else {
                        out.resize(out.len() + suffix_len, 0u8);
                    }
                } else {
                    out.resize(out.len() + suffix_len, 0u8);
                }
            }

            Ok(out)
        }
    }
}

// =========================================================================
// Stage Execution (Forward = Decrypt, Reverse = Encrypt)
// =========================================================================

fn split_iv_and_data<'a>(
    input: &'a [u8],
    stage: &TcpCodecStageDto,
    default_len: usize,
    conn_vars: Option<&HashMap<String, Vec<u8>>>,
    base_offset_in_raw: Option<usize>,
    spans: &mut Vec<TcpByteSpanDto>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let iv_len = if stage.iv_len > 0 { stage.iv_len } else { default_len };
    match stage.iv_mode.as_str() {
        "prepend" => {
            if input.len() <= iv_len {
                return Err(format!(
                    "Payload ({} B) too short for prepended {}-byte IV/Nonce",
                    input.len(),
                    iv_len
                ));
            }
            if let Some(base) = base_offset_in_raw {
                if let Some(span_end) = base.checked_add(iv_len) {
                    spans.push(TcpByteSpanDto {
                        start: base,
                        end: span_end,
                        kind: "iv".to_string(),
                        label: format!("IV/Nonce ({} B)", iv_len),
                    });
                }
            }
            Ok((input[..iv_len].to_vec(), input[iv_len..].to_vec()))
        }
        "append" => {
            if input.len() <= iv_len {
                return Err(format!(
                    "Payload ({} B) too short for appended {}-byte IV/Nonce",
                    input.len(),
                    iv_len
                ));
            }
            let split = input.len() - iv_len;
            if let Some(base) = base_offset_in_raw {
                if let (Some(span_start), Some(span_end)) =
                    (base.checked_add(split), base.checked_add(input.len()))
                {
                    spans.push(TcpByteSpanDto {
                        start: span_start,
                        end: span_end,
                        kind: "iv".to_string(),
                        label: format!("IV/Nonce ({} B)", iv_len),
                    });
                }
            }
            Ok((input[split..].to_vec(), input[..split].to_vec()))
        }
        "offset" => {
            let iv_end = stage.iv_offset.checked_add(iv_len).ok_or_else(|| {
                format!(
                    "IV offset {} + len {} overflows",
                    stage.iv_offset, iv_len
                )
            })?;
            let iv_slice = input.get(stage.iv_offset..iv_end).ok_or_else(|| {
                format!(
                    "IV offset {} + len {} exceeds payload length {} B",
                    stage.iv_offset,
                    iv_len,
                    input.len()
                )
            })?;
            if let Some(base) = base_offset_in_raw {
                if let (Some(span_start), Some(span_end)) =
                    (base.checked_add(stage.iv_offset), base.checked_add(iv_end))
                {
                    spans.push(TcpByteSpanDto {
                        start: span_start,
                        end: span_end,
                        kind: "iv".to_string(),
                        label: format!("IV @{} ({} B)", stage.iv_offset, iv_len),
                    });
                }
            }
            let iv = iv_slice.to_vec();
            let mut rest = Vec::with_capacity(input.len() - iv_len);
            rest.extend_from_slice(&input[..stage.iv_offset]);
            rest.extend_from_slice(&input[iv_end..]);
            Ok((iv, rest))
        }
        _ => {
            let iv = resolve_stage_iv(stage, conn_vars)?;
            Ok((iv, input.to_vec()))
        }
    }
}

fn decrypt_stage(
    input: &[u8],
    stage: &TcpCodecStageDto,
    stage_idx: usize,
    meta: &PacketMeta<'_>,
    runtime: &mut CodecRuntimeState,
    base_offset_in_raw: Option<usize>,
    spans: &mut Vec<TcpByteSpanDto>,
) -> Result<Vec<u8>, String> {
    let conn_vars = runtime.vars.get(&meta.connection_id).cloned();
    match stage.kind.to_lowercase().as_str() {
        "base64" => {
            let s = String::from_utf8_lossy(input);
            let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .map_err(|e| format!("Base64 decode failed: {}", e))
        }
        "base64url" => {
            let s = String::from_utf8_lossy(input);
            let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(cleaned.as_bytes())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(cleaned.as_bytes()))
                .map_err(|e| format!("Base64URL decode failed: {}", e))
        }
        "hex" => {
            let s = String::from_utf8_lossy(input);
            protocols::hex_to_bytes(&s)
        }
        "reverse" => Ok(input.iter().rev().copied().collect()),
        "gzip" => read_bounded_decompress(GzDecoder::new(input), MAX_DECOMPRESS_BYTES, "Gzip"),
        "zlib" => read_bounded_decompress(ZlibDecoder::new(input), MAX_DECOMPRESS_BYTES, "Zlib"),
        "deflate" => {
            read_bounded_decompress(DeflateDecoder::new(input), MAX_DECOMPRESS_BYTES, "Raw Deflate")
        }
        "brotli" => read_bounded_decompress(
            brotli::Decompressor::new(input, 4096),
            MAX_DECOMPRESS_BYTES,
            "Brotli",
        ),
        "xor" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            xor_bytes_slice(input, &key)
        }
        "rc4" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            if stage.stream_scope == "connection" {
                let state_key = (meta.connection_id, meta.direction.to_string(), stage_idx);
                if !runtime.stream_states.contains_key(&state_key) {
                    runtime
                        .stream_states
                        .insert(state_key.clone(), StreamCipherState::Rc4(Rc4State::new(&key)?));
                }
                if let Some(StreamCipherState::Rc4(st)) = runtime.stream_states.get_mut(&state_key) {
                    return Ok(st.apply(input));
                }
            }
            let mut st = Rc4State::new(&key)?;
            Ok(st.apply(input))
        }
        "aes-ecb" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            aes_ecb_decrypt(&key, input, &stage.padding)
        }
        "aes-cbc" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            let (iv_bytes, ct) = split_iv_and_data(
                input,
                stage,
                16,
                conn_vars.as_ref(),
                base_offset_in_raw,
                spans,
            )?;
            aes_cbc_decrypt(&key, &to_iv16(&iv_bytes), &ct, &stage.padding)
        }
        "aes-ctr" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            if stage.stream_scope == "connection" {
                let state_key = (meta.connection_id, meta.direction.to_string(), stage_idx);
                if !runtime.stream_states.contains_key(&state_key) {
                    let (iv_bytes, ct) = split_iv_and_data(
                        input,
                        stage,
                        16,
                        conn_vars.as_ref(),
                        base_offset_in_raw,
                        spans,
                    )?;
                    let mut st = AesCtrState::new(key, to_iv16(&iv_bytes))?;
                    let out = st.apply(&ct)?;
                    runtime
                        .stream_states
                        .insert(state_key, StreamCipherState::AesCtr(st));
                    return Ok(out);
                }
                if let Some(StreamCipherState::AesCtr(st)) = runtime.stream_states.get_mut(&state_key) {
                    return st.apply(input);
                }
            }
            let (iv_bytes, ct) = split_iv_and_data(
                input,
                stage,
                16,
                conn_vars.as_ref(),
                base_offset_in_raw,
                spans,
            )?;
            let mut st = AesCtrState::new(key, to_iv16(&iv_bytes))?;
            st.apply(&ct)
        }
        "aes-cfb" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            if stage.stream_scope == "connection" {
                let state_key = (meta.connection_id, meta.direction.to_string(), stage_idx);
                if !runtime.stream_states.contains_key(&state_key) {
                    let (iv_bytes, ct) = split_iv_and_data(
                        input,
                        stage,
                        16,
                        conn_vars.as_ref(),
                        base_offset_in_raw,
                        spans,
                    )?;
                    let mut st = AesCfbState::new(key, to_iv16(&iv_bytes))?;
                    let out = st.decrypt(&ct)?;
                    runtime
                        .stream_states
                        .insert(state_key, StreamCipherState::AesCfb(st));
                    return Ok(out);
                }
                if let Some(StreamCipherState::AesCfb(st)) = runtime.stream_states.get_mut(&state_key) {
                    return st.decrypt(input);
                }
            }
            let (iv_bytes, ct) = split_iv_and_data(
                input,
                stage,
                16,
                conn_vars.as_ref(),
                base_offset_in_raw,
                spans,
            )?;
            let mut st = AesCfbState::new(key, to_iv16(&iv_bytes))?;
            st.decrypt(&ct)
        }
        "aes-gcm" => {
            let key = resolve_stage_key(stage, conn_vars.as_ref())?;
            let (nonce, rest) = split_iv_and_data(
                input,
                stage,
                12,
                conn_vars.as_ref(),
                base_offset_in_raw,
                spans,
            )?;
            if rest.len() < 16 {
                return Err(format!(
                    "AES-GCM ciphertext+tag ({} B) shorter than 16 B tag",
                    rest.len()
                ));
            }
            let aad = decode_encoded_bytes(&stage.gcm_aad, &stage.gcm_aad_encoding)?;
            let (ct, tag) = if stage.gcm_tag_mode == "prepend" {
                if let Some(base) = base_offset_in_raw {
                    let iv_shift = if stage.iv_mode == "prepend" { nonce.len() } else { 0 };
                    if let Some(span_start) = base.checked_add(iv_shift) {
                        if let Some(span_end) = span_start.checked_add(16) {
                            spans.push(TcpByteSpanDto {
                                start: span_start,
                                end: span_end,
                                kind: "tag".to_string(),
                                label: "GCM Tag (16 B)".to_string(),
                            });
                        }
                    }
                }
                (&rest[16..], &rest[..16])
            } else {
                let split = rest.len() - 16;
                if let Some(base) = base_offset_in_raw {
                    let iv_shift = if stage.iv_mode == "prepend" { nonce.len() } else { 0 };
                    if let Some(s0) = base.checked_add(iv_shift) {
                        if let (Some(span_start), Some(span_end)) =
                            (s0.checked_add(split), s0.checked_add(rest.len()))
                        {
                            spans.push(TcpByteSpanDto {
                                start: span_start,
                                end: span_end,
                                kind: "tag".to_string(),
                                label: "GCM Tag (16 B)".to_string(),
                            });
                        }
                    }
                }
                (&rest[..split], &rest[split..])
            };
            aes_gcm_decrypt(&key, &nonce, &aad, ct, tag)
        }
        other => Err(format!("Unsupported codec stage '{}'", other)),
    }
}

fn encrypt_stage(
    input: &[u8],
    stage: &TcpCodecStageDto,
    conn_vars: Option<&HashMap<String, Vec<u8>>>,
    deterministic_iv_source: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let pick_iv = |default_len: usize| -> Result<Vec<u8>, String> {
        let len = if stage.iv_len > 0 { stage.iv_len } else { default_len };
        match stage.iv_mode.as_str() {
            "prepend" => {
                if let Some(src) = deterministic_iv_source {
                    if let Some(slice) = src.get(..len) {
                        return Ok(slice.to_vec());
                    }
                }
                if len > MAX_IV_ALLOC_BYTES {
                    return Err(format!("IV length {} exceeds limit", len));
                }
                let mut v = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut v);
                Ok(v)
            }
            "append" => {
                if let Some(src) = deterministic_iv_source {
                    if let Some(start) = src.len().checked_sub(len) {
                        if let Some(slice) = src.get(start..) {
                            return Ok(slice.to_vec());
                        }
                    }
                }
                if len > MAX_IV_ALLOC_BYTES {
                    return Err(format!("IV length {} exceeds limit", len));
                }
                let mut v = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut v);
                Ok(v)
            }
            "offset" => {
                if let Some(src) = deterministic_iv_source {
                    if let Some(slice) = stage
                        .iv_offset
                        .checked_add(len)
                        .and_then(|end| src.get(stage.iv_offset..end))
                    {
                        return Ok(slice.to_vec());
                    }
                }
                if len > MAX_IV_ALLOC_BYTES {
                    return Err(format!("IV length {} exceeds limit", len));
                }
                let mut v = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut v);
                Ok(v)
            }
            _ => resolve_stage_iv(stage, conn_vars),
        }
    };

    let wrap_iv = |iv: &[u8], ct: Vec<u8>| -> Vec<u8> {
        match stage.iv_mode.as_str() {
            "prepend" => {
                let mut out = Vec::with_capacity(iv.len() + ct.len());
                out.extend_from_slice(iv);
                out.extend_from_slice(&ct);
                out
            }
            "append" => {
                let mut out = Vec::with_capacity(ct.len() + iv.len());
                out.extend_from_slice(&ct);
                out.extend_from_slice(iv);
                out
            }
            "offset" => {
                let pos = stage.iv_offset.min(ct.len());
                let mut out = Vec::with_capacity(ct.len() + iv.len());
                out.extend_from_slice(&ct[..pos]);
                out.extend_from_slice(iv);
                out.extend_from_slice(&ct[pos..]);
                out
            }
            _ => ct,
        }
    };

    match stage.kind.to_lowercase().as_str() {
        "base64" => Ok(base64::engine::general_purpose::STANDARD
            .encode(input)
            .into_bytes()),
        "base64url" => Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(input)
            .into_bytes()),
        "hex" => Ok(input
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
            .into_bytes()),
        "reverse" => Ok(input.iter().rev().copied().collect()),
        "gzip" => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        "zlib" => {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        "deflate" => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        "brotli" => {
            let mut out = Vec::new();
            {
                let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
                enc.write_all(input).map_err(|e| e.to_string())?;
            }
            Ok(out)
        }
        "xor" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            xor_bytes_slice(input, &key)
        }
        "rc4" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            let mut st = Rc4State::new(&key)?;
            Ok(st.apply(input))
        }
        "aes-ecb" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            aes_ecb_encrypt(&key, input, &stage.padding)
        }
        "aes-cbc" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            let iv = pick_iv(16)?;
            let ct = aes_cbc_encrypt(&key, &to_iv16(&iv), input, &stage.padding)?;
            Ok(wrap_iv(&iv, ct))
        }
        "aes-ctr" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            let iv = pick_iv(16)?;
            let mut st = AesCtrState::new(key, to_iv16(&iv))?;
            let ct = st.apply(input)?;
            Ok(wrap_iv(&iv, ct))
        }
        "aes-cfb" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            let iv = pick_iv(16)?;
            let mut st = AesCfbState::new(key, to_iv16(&iv))?;
            let ct = st.encrypt(input)?;
            Ok(wrap_iv(&iv, ct))
        }
        "aes-gcm" => {
            let key = resolve_stage_key(stage, conn_vars)?;
            let nonce = pick_iv(12)?;
            let aad = decode_encoded_bytes(&stage.gcm_aad, &stage.gcm_aad_encoding)?;
            let (ct, tag) = aes_gcm_encrypt(&key, &nonce, &aad, input)?;
            let mut combined = Vec::with_capacity(ct.len() + 16);
            if stage.gcm_tag_mode == "prepend" {
                combined.extend_from_slice(&tag);
                combined.extend_from_slice(&ct);
            } else {
                combined.extend_from_slice(&ct);
                combined.extend_from_slice(&tag);
            }
            Ok(wrap_iv(&nonce, combined))
        }
        other => Err(format!("Unsupported codec stage '{}'", other)),
    }
}

// =========================================================================
// Rhai Custom Script Engine
// =========================================================================

fn build_rhai_engine() -> Engine {
    let mut engine = Engine::new();
    engine.set_module_resolver(rhai::module_resolvers::DummyModuleResolver::new());
    engine.disable_symbol("eval");
    engine.set_max_operations(500_000);
    engine.set_max_expr_depths(64, 64);
    engine.set_max_call_levels(32);
    engine.set_max_modules(0);
    engine.set_max_string_size(MAX_RHAI_STRING_BYTES);
    engine.set_max_array_size(MAX_RHAI_BLOB_BYTES);
    engine.set_max_map_size(MAX_RHAI_MAP_SIZE);

    engine.register_fn("to_utf8", |b: Blob| String::from_utf8_lossy(&b).to_string());
    engine.register_fn("from_utf8", |s: &str| s.as_bytes().to_vec());
    engine.register_fn("to_hex", |b: Blob| {
        b.iter().map(|x| format!("{:02x}", x)).collect::<String>()
    });
    engine.register_fn("from_hex", |s: &str| {
        protocols::hex_to_bytes(s).unwrap_or_default()
    });
    engine.register_fn("base64_encode", |b: Blob| {
        base64::engine::general_purpose::STANDARD.encode(&b)
    });
    engine.register_fn("base64_decode", |s: &str| {
        let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .unwrap_or_default()
    });
    engine.register_fn("xor_bytes", |data: Blob, key: Blob| {
        xor_bytes_slice(&data, &key).unwrap_or(data)
    });
    engine.register_fn("rc4", |data: Blob, key: Blob| {
        Rc4State::new(&key)
            .map(|mut s| s.apply(&data))
            .unwrap_or(data)
    });
    engine.register_fn("aes_cbc_decrypt", |data: Blob, key: Blob, iv: Blob| {
        aes_cbc_decrypt(&key, &to_iv16(&iv), &data, "pkcs7").unwrap_or_default()
    });
    engine.register_fn("aes_cbc_encrypt", |data: Blob, key: Blob, iv: Blob| {
        aes_cbc_encrypt(&key, &to_iv16(&iv), &data, "pkcs7").unwrap_or_default()
    });
    engine.register_fn("aes_ecb_decrypt", |data: Blob, key: Blob| {
        aes_ecb_decrypt(&key, &data, "pkcs7").unwrap_or_default()
    });
    engine.register_fn("aes_ecb_encrypt", |data: Blob, key: Blob| {
        aes_ecb_encrypt(&key, &data, "pkcs7").unwrap_or_default()
    });
    engine.register_fn("aes_ctr", |data: Blob, key: Blob, iv: Blob| {
        AesCtrState::new(key, to_iv16(&iv))
            .and_then(|mut s| s.apply(&data))
            .unwrap_or_default()
    });
    engine.register_fn(
        "aes_gcm_decrypt",
        |data: Blob, key: Blob, nonce: Blob, aad: Blob| {
            if data.len() < 16 {
                return Vec::new();
            }
            let split = data.len() - 16;
            aes_gcm_decrypt(&key, &nonce, &aad, &data[..split], &data[split..]).unwrap_or_default()
        },
    );
    engine.register_fn(
        "aes_gcm_encrypt",
        |data: Blob, key: Blob, nonce: Blob, aad: Blob| {
            aes_gcm_encrypt(&key, &nonce, &aad, &data)
                .map(|(mut ct, tag)| {
                    ct.extend_from_slice(&tag);
                    ct
                })
                .unwrap_or_default()
        },
    );
    engine.register_fn(
        "zlib_decompress",
        |data: Blob| -> Result<Blob, Box<rhai::EvalAltResult>> {
            read_bounded_decompress(
                ZlibDecoder::new(data.as_slice()),
                MAX_RHAI_BLOB_BYTES,
                "Zlib",
            )
            .map_err(|e| e.into())
        },
    );
    engine.register_fn("zlib_compress", |data: Blob| {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(&data);
        enc.finish().unwrap_or_default()
    });
    engine.register_fn(
        "gzip_decompress",
        |data: Blob| -> Result<Blob, Box<rhai::EvalAltResult>> {
            read_bounded_decompress(GzDecoder::new(data.as_slice()), MAX_RHAI_BLOB_BYTES, "Gzip")
                .map_err(|e| e.into())
        },
    );
    engine.register_fn("gzip_compress", |data: Blob| {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(&data);
        enc.finish().unwrap_or_default()
    });
    engine.register_fn("crc32_be", |data: Blob| {
        crc32fast::hash(&data).to_be_bytes().to_vec()
    });
    engine.register_fn("sha256", |data: Blob| Sha256::digest(&data).to_vec());
    engine.register_fn("hmac_sha256", |key: Blob, data: Blob| {
        <HmacSha256 as Mac>::new_from_slice(&key)
            .map(|mut m| {
                m.update(&data);
                m.finalize().into_bytes().to_vec()
            })
            .unwrap_or_default()
    });
    engine.register_fn("slice_bytes", |data: Blob, start: i64, end: i64| {
        let s = (start.max(0) as usize).min(data.len());
        let e = (end.max(0) as usize).min(data.len());
        if s >= e {
            Vec::new()
        } else {
            data[s..e].to_vec()
        }
    });
    engine.register_fn(
        "concat_bytes",
        |mut a: Blob, b: Blob| -> Result<Blob, Box<rhai::EvalAltResult>> {
            if a.len().saturating_add(b.len()) > MAX_RHAI_BLOB_BYTES {
                return Err(format!(
                    "concat_bytes output exceeds maximum allowed size ({} B)",
                    MAX_RHAI_BLOB_BYTES
                )
                .into());
            }
            a.extend_from_slice(&b);
            Ok(a)
        },
    );
    engine.register_fn("u16_be", |n: i64| (n as u16).to_be_bytes().to_vec());
    engine.register_fn("u32_be", |n: i64| (n as u32).to_be_bytes().to_vec());
    engine.register_fn("read_u16_be", |data: Blob, off: i64| -> i64 {
        let Ok(o) = usize::try_from(off) else {
            return 0;
        };
        if let Some(s) = o.checked_add(2).and_then(|end| data.get(o..end)) {
            u16::from_be_bytes([s[0], s[1]]) as i64
        } else {
            0
        }
    });
    engine.register_fn("read_u32_be", |data: Blob, off: i64| -> i64 {
        let Ok(o) = usize::try_from(off) else {
            return 0;
        };
        if let Some(s) = o.checked_add(4).and_then(|end| data.get(o..end)) {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as i64
        } else {
            0
        }
    });
    engine
}

fn shared_rhai_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(build_rhai_engine)
}

fn compiled_rhai_ast(script: &str) -> Result<Arc<rhai::AST>, String> {
    static AST_CACHE: OnceLock<Mutex<HashMap<String, Arc<rhai::AST>>>> = OnceLock::new();
    let cache = AST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ast) = guard.get(script) {
            return Ok(Arc::clone(ast));
        }
    }
    let ast = shared_rhai_engine()
        .compile(script)
        .map_err(|e| format!("Rhai compile error: {}", e))?;
    let arc = Arc::new(ast);
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_RHAI_AST_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(script.to_string(), Arc::clone(&arc));
    }
    Ok(arc)
}

fn run_rhai_hook(
    script: &str,
    fn_name: &str,
    input: &[u8],
    meta: &PacketMeta<'_>,
    runtime: &mut CodecRuntimeState,
) -> Result<Vec<u8>, String> {
    let engine = shared_rhai_engine();
    let ast = compiled_rhai_ast(script)?;
    let mut scope = Scope::new();
    let mut ctx = Map::new();
    ctx.insert("direction".into(), Dynamic::from(meta.direction.to_string()));
    ctx.insert("connection_id".into(), Dynamic::from(meta.connection_id as i64));
    ctx.insert("packet_seq".into(), Dynamic::from(meta.packet_seq as i64));
    ctx.insert("target".into(), Dynamic::from(meta.target.to_string()));
    let sess = runtime
        .script_sessions
        .get(&meta.connection_id)
        .cloned()
        .unwrap_or_default();
    ctx.insert("session".into(), Dynamic::from(sess));

    // Share ctx so in-place mutations to ctx.session inside Rhai persist back to runtime.
    let ctx_shared = Dynamic::from(ctx).into_shared();
    let res: Dynamic = engine
        .call_fn(&mut scope, &ast, fn_name, (input.to_vec(), ctx_shared.clone()))
        .map_err(|e| format!("Rhai {}() runtime error: {}", fn_name, e))?;

    if let Ok(ctx_map) = ctx_shared.as_map_ref() {
        if let Some(sess_val) = ctx_map.get("session") {
            if let Ok(updated_session) = sess_val.as_map_ref() {
                runtime
                    .script_sessions
                    .insert(meta.connection_id, (*updated_session).clone());
            }
        }
    }

    if res.is_blob() {
        Ok(res.into_blob().unwrap())
    } else if res.is_string() {
        Ok(res.into_string().unwrap().into_bytes())
    } else {
        Err(format!(
            "Rhai {}() must return Blob (bytes) or String",
            fn_name
        ))
    }
}

// =========================================================================
// High-Level Public Decrypt / Encrypt / Preview API
// =========================================================================

pub fn select_pipeline<'a>(
    cfg: &'a TcpCodecConfigDto,
    direction: &str,
) -> &'a TcpCodecDirectionPipelineDto {
    if !cfg.split_directions {
        &cfg.both
    } else if direction.eq_ignore_ascii_case("S->C") {
        &cfg.s2c
    } else {
        &cfg.c2s
    }
}

pub fn decrypt_packet_detailed(
    raw: &[u8],
    parsed: &ProtocolInspectionDto,
    meta: &PacketMeta<'_>,
    cfg: &TcpCodecConfigDto,
    runtime: &mut CodecRuntimeState,
    verify_round_trip: bool,
) -> TcpCodecDecryptResultDto {
    let empty_parsed = protocols::inspect_payload(&[], "auto");
    let algo_label = codec_summary_label(cfg);

    if !cfg.enabled {
        return TcpCodecDecryptResultDto {
            ok: false,
            skipped: true,
            skip_reason: Some("Codec disabled".to_string()),
            algorithm: String::new(),
            plaintext_base64: String::new(),
            parsed: empty_parsed,
            byte_spans: Vec::new(),
            stage_traces: Vec::new(),
            round_trip_ok: None,
            round_trip_note: None,
            error: None,
        };
    }

    // 1. Always attempt dynamic handshake key extraction first
    if !cfg.dynamic_key_rules.is_empty() {
        extract_dynamic_keys(raw, parsed, meta, &cfg.dynamic_key_rules, runtime);
    }

    // 2. Script mode escape hatch
    if cfg.mode == "script" {
        match run_rhai_hook(&cfg.rhai_script, "decrypt", raw, meta, runtime) {
            Ok(pt) => {
                let pt_parsed = protocols::inspect_payload(&pt, "auto");
                let (rt_ok, rt_note) = if verify_round_trip {
                    let mut verify_rt = runtime.clone();
                    match run_rhai_hook(&cfg.rhai_script, "encrypt", &pt, meta, &mut verify_rt) {
                        Ok(re) => {
                            if re == raw {
                                (Some(true), Some(format!("Exact wire match ({} B)", re.len())))
                            } else {
                                (
                                    Some(false),
                                    Some(format!(
                                        "Re-encrypted {} B vs original {} B (may differ if random IV/padding)",
                                        re.len(),
                                        raw.len()
                                    )),
                                )
                            }
                        }
                        Err(e) => (Some(false), Some(e)),
                    }
                } else {
                    (None, None)
                };
                return TcpCodecDecryptResultDto {
                    ok: true,
                    skipped: false,
                    skip_reason: None,
                    algorithm: "Rhai Script".to_string(),
                    plaintext_base64: base64::engine::general_purpose::STANDARD.encode(&pt),
                    parsed: pt_parsed,
                    byte_spans: vec![TcpByteSpanDto {
                        start: 0,
                        end: raw.len(),
                        kind: "ciphertext".to_string(),
                        label: format!("Script Input ({} B)", raw.len()),
                    }],
                    stage_traces: vec![TcpStageTraceDto {
                        index: 0,
                        kind: "rhai::decrypt".to_string(),
                        input_len: raw.len(),
                        output_len: pt.len(),
                        ok: true,
                        error: None,
                    }],
                    round_trip_ok: rt_ok,
                    round_trip_note: rt_note,
                    error: None,
                };
            }
            Err(err) => {
                return TcpCodecDecryptResultDto {
                    ok: false,
                    skipped: false,
                    skip_reason: None,
                    algorithm: "Rhai Script".to_string(),
                    plaintext_base64: String::new(),
                    parsed: empty_parsed,
                    byte_spans: Vec::new(),
                    stage_traces: vec![TcpStageTraceDto {
                        index: 0,
                        kind: "rhai::decrypt".to_string(),
                        input_len: raw.len(),
                        output_len: 0,
                        ok: false,
                        error: Some(err.clone()),
                    }],
                    round_trip_ok: None,
                    round_trip_note: None,
                    error: Some(err),
                };
            }
        }
    }

    // 3. Standard Pipeline Mode (unified or split C->S / S->C)
    let pipeline = select_pipeline(cfg, meta.direction);
    let dir_label = pipeline_short_label(pipeline);
    let active_stages: Vec<(usize, &TcpCodecStageDto)> = pipeline
        .stages
        .iter()
        .enumerate()
        .filter(|(_, s)| s.enabled && !s.kind.trim().is_empty())
        .collect();

    if !pipeline.enabled || active_stages.is_empty() {
        return TcpCodecDecryptResultDto {
            ok: false,
            skipped: true,
            skip_reason: Some(format!("No active stages for {}", meta.direction)),
            algorithm: algo_label,
            plaintext_base64: String::new(),
            parsed: empty_parsed,
            byte_spans: Vec::new(),
            stage_traces: Vec::new(),
            round_trip_ok: None,
            round_trip_note: None,
            error: None,
        };
    }

    if let Some(reason) = check_match_rule(raw, parsed, meta, &pipeline.match_rule) {
        return TcpCodecDecryptResultDto {
            ok: false,
            skipped: true,
            skip_reason: Some(reason),
            algorithm: dir_label,
            plaintext_base64: String::new(),
            parsed: empty_parsed,
            byte_spans: Vec::new(),
            stage_traces: Vec::new(),
            round_trip_ok: None,
            round_trip_note: None,
            error: None,
        };
    }

    let extracted = match extract_target_payload(raw, parsed, &pipeline.framing) {
        Ok(e) => e,
        Err(err) => {
            return TcpCodecDecryptResultDto {
                ok: false,
                skipped: false,
                skip_reason: None,
                algorithm: dir_label,
                plaintext_base64: String::new(),
                parsed: empty_parsed,
                byte_spans: Vec::new(),
                stage_traces: Vec::new(),
                round_trip_ok: None,
                round_trip_note: None,
                error: Some(err),
            };
        }
    };

    let mut spans = extracted.spans;
    let payload_len = extracted.payload.len();
    let payload_start = extracted.payload_offset_in_raw;
    let can_map_spans = matches!(
        pipeline.framing.target_scope.as_str(),
        "whole" | "offset" | "delimiter" | "mqtt_payload"
    );

    let mut current = extracted.payload;
    let mut stage_traces = Vec::new();
    let mut stage_inputs: Vec<Vec<u8>> = Vec::new();

    for (pos, (stage_idx, stage)) in active_stages.iter().enumerate() {
        stage_inputs.push(current.clone());
        let in_len = current.len();
        let base_off = if can_map_spans && pos == 0 {
            Some(payload_start)
        } else {
            None
        };
        match decrypt_stage(&current, stage, *stage_idx, meta, runtime, base_off, &mut spans) {
            Ok(next) => {
                stage_traces.push(TcpStageTraceDto {
                    index: pos,
                    kind: stage.kind.clone(),
                    input_len: in_len,
                    output_len: next.len(),
                    ok: true,
                    error: None,
                });
                current = next;
            }
            Err(err) => {
                stage_traces.push(TcpStageTraceDto {
                    index: pos,
                    kind: stage.kind.clone(),
                    input_len: in_len,
                    output_len: 0,
                    ok: false,
                    error: Some(err.clone()),
                });
                if can_map_spans {
                    fill_ciphertext_span(&mut spans, payload_start, payload_start + payload_len);
                }
                return TcpCodecDecryptResultDto {
                    ok: false,
                    skipped: false,
                    skip_reason: None,
                    algorithm: dir_label,
                    plaintext_base64: String::new(),
                    parsed: empty_parsed,
                    byte_spans: spans,
                    stage_traces,
                    round_trip_ok: None,
                    round_trip_note: None,
                    error: Some(format!("Stage #{} ({}): {}", pos + 1, stage.kind.to_uppercase(), err)),
                };
            }
        }
    }

    if can_map_spans {
        fill_ciphertext_span(&mut spans, payload_start, payload_start + payload_len);
    }

    let pt_parsed = protocols::inspect_payload(&current, "auto");

    let (rt_ok, rt_note) = if verify_round_trip {
        match encrypt_packet_internal(&current, Some(raw), meta, cfg, runtime, Some(&stage_inputs)) {
            Ok(re) => {
                if re == raw {
                    (Some(true), Some(format!("Exact wire match ({} B)", re.len())))
                } else {
                    // Check if decrypting re-encrypted output yields identical plaintext
                    let mut tmp_rt = runtime.clone();
                    tmp_rt.clear_all_streams();
                    let re_parsed = protocols::inspect_payload(&re, "auto");
                    let check = decrypt_packet_detailed(&re, &re_parsed, meta, cfg, &mut tmp_rt, false);
                    let pt_b64 = base64::engine::general_purpose::STANDARD.encode(&current);
                    if check.ok && check.plaintext_base64 == pt_b64 {
                        (
                            Some(true),
                            Some(format!(
                                "Semantic round-trip OK ({} B; compression/framing bytes differ slightly)",
                                re.len()
                            )),
                        )
                    } else {
                        (
                            Some(false),
                            Some(format!(
                                "Round-trip mismatch: re-encrypted {} B vs original {} B",
                                re.len(),
                                raw.len()
                            )),
                        )
                    }
                }
            }
            Err(e) => (Some(false), Some(format!("Re-encrypt error: {}", e))),
        }
    } else {
        (None, None)
    };

    TcpCodecDecryptResultDto {
        ok: true,
        skipped: false,
        skip_reason: None,
        algorithm: dir_label,
        plaintext_base64: base64::engine::general_purpose::STANDARD.encode(&current),
        parsed: pt_parsed,
        byte_spans: spans,
        stage_traces,
        round_trip_ok: rt_ok,
        round_trip_note: rt_note,
        error: None,
    }
}

fn fill_ciphertext_span(spans: &mut Vec<TcpByteSpanDto>, payload_start: usize, payload_end: usize) {
    if payload_start >= payload_end {
        return;
    }
    let mut covered: Vec<(usize, usize)> = spans
        .iter()
        .filter(|s| s.start >= payload_start && s.end <= payload_end)
        .map(|s| (s.start, s.end))
        .collect();
    covered.sort_by_key(|x| x.0);
    let mut cursor = payload_start;
    for (s, e) in covered {
        if cursor < s {
            spans.push(TcpByteSpanDto {
                start: cursor,
                end: s,
                kind: "ciphertext".to_string(),
                label: format!("Ciphertext ({} B)", s - cursor),
            });
        }
        cursor = cursor.max(e);
    }
    if cursor < payload_end {
        spans.push(TcpByteSpanDto {
            start: cursor,
            end: payload_end,
            kind: "ciphertext".to_string(),
            label: format!("Ciphertext ({} B)", payload_end - cursor),
        });
    }
    spans.sort_by_key(|s| s.start);
}

fn encrypt_packet_internal(
    plaintext: &[u8],
    original_raw: Option<&[u8]>,
    meta: &PacketMeta<'_>,
    cfg: &TcpCodecConfigDto,
    runtime: &mut CodecRuntimeState,
    deterministic_stage_inputs: Option<&[Vec<u8>]>,
) -> Result<Vec<u8>, String> {
    if !cfg.enabled {
        return Ok(plaintext.to_vec());
    }
    if cfg.mode == "script" {
        return run_rhai_hook(&cfg.rhai_script, "encrypt", plaintext, meta, runtime);
    }
    let pipeline = select_pipeline(cfg, meta.direction);
    if !pipeline.enabled {
        return Ok(plaintext.to_vec());
    }
    let active_stages: Vec<&TcpCodecStageDto> = pipeline
        .stages
        .iter()
        .filter(|s| s.enabled && !s.kind.trim().is_empty())
        .collect();
    if active_stages.is_empty() {
        return Ok(plaintext.to_vec());
    }

    let conn_vars = runtime.vars.get(&meta.connection_id);
    let mut current = plaintext.to_vec();
    // Re-encrypt in REVERSE stage order!
    for (rev_idx, stage) in active_stages.iter().enumerate().rev() {
        let det_src = deterministic_stage_inputs.and_then(|v| v.get(rev_idx)).map(|v| v.as_slice());
        current = encrypt_stage(&current, stage, conn_vars, det_src)?;
    }

    reassemble_packet(current, original_raw, &pipeline.framing)
}

pub fn encrypt_packet(
    plaintext: &[u8],
    original_raw: Option<&[u8]>,
    meta: &PacketMeta<'_>,
    cfg: &TcpCodecConfigDto,
    runtime: &mut CodecRuntimeState,
) -> Result<Vec<u8>, String> {
    encrypt_packet_internal(plaintext, original_raw, meta, cfg, runtime, None)
}

// =========================================================================
// Unit Tests covering ALL 8 Real-World Scenarios + NIST AES-GCM Vectors
// =========================================================================

#[cfg(test)]
mod tcp_codec_tests {
    use super::*;

    #[test]
    fn aes_gcm_nist_sp_800_38d_test_case_3_and_4() {
        // NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD)
        let key = protocols::hex_to_bytes("feffe9928665731c6d6a8f9467308308").unwrap();
        let iv = protocols::hex_to_bytes("cafebabefacedbaddecaf888").unwrap();
        let pt = protocols::hex_to_bytes(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let aad = protocols::hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let expected_ct = protocols::hex_to_bytes(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        )
        .unwrap();
        let expected_tag = protocols::hex_to_bytes("5bc94fbc3221a5db94fae95ae7121a47").unwrap();

        let (ct, tag) = aes_gcm_encrypt(&key, &iv, &aad, &pt).unwrap();
        assert_eq!(ct, expected_ct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let dec = aes_gcm_decrypt(&key, &iv, &aad, &ct, &tag).unwrap();
        assert_eq!(dec, pt);

        // Tampered tag must fail
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert!(aes_gcm_decrypt(&key, &iv, &aad, &ct, &bad_tag).is_err());
    }

    #[test]
    fn multi_stage_pipeline_framing_length_and_crc32_round_trip() {
        // Scenario 2 & 3: [Magic 2B][Len 2B BE][Prepend 12B Nonce + AES-GCM(Zlib(JSON)) + 16B Tag][CRC32 4B BE]
        let stage_gcm = TcpCodecStageDto {
            id: "s1".to_string(),
            enabled: true,
            kind: "aes-gcm".to_string(),
            key: "0123456789abcdef".to_string(),
            key_encoding: "utf8".to_string(),
            iv_mode: "prepend".to_string(),
            iv_len: 12,
            gcm_tag_mode: "append".to_string(),
            ..TcpCodecStageDto::default()
        };
        let stage_zlib = TcpCodecStageDto {
            id: "s2".to_string(),
            enabled: true,
            kind: "zlib".to_string(),
            ..TcpCodecStageDto::default()
        };
        let mut cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            split_directions: false,
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![stage_gcm, stage_zlib],
                framing: TcpFramingRuleDto {
                    target_scope: "offset".to_string(),
                    skip_prefix_bytes: 4,
                    skip_suffix_bytes: 4,
                    length_field_kind: "u16_be".to_string(),
                    length_field_offset: 2,
                    length_includes_header: false,
                    checksum_kind: "crc32_be".to_string(),
                    checksum_scope: "header_and_body".to_string(),
                    ..TcpFramingRuleDto::default()
                },
                match_rule: TcpMatchRuleDto {
                    magic_prefix_hex: "aa 55".to_string(),
                    ..TcpMatchRuleDto::default()
                },
            },
            ..TcpCodecConfigDto::default()
        };

        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 1,
            packet_seq: 1,
            direction: "C->S",
            target: "game.internal:9100",
        };
        let template = vec![0xaa, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let pt = br#"{"cmd":"BUY_ITEM","itemId":99,"price":500}"#;
        let wire = encrypt_packet(pt, Some(&template), &meta, &cfg, &mut rt).unwrap();
        assert_eq!(&wire[0..2], &[0xaa, 0x55]);
        let body_len = wire.len() - 8;
        assert_eq!(u16::from_be_bytes([wire[2], wire[3]]) as usize, body_len);
        let expected_crc = crc32fast::hash(&wire[..wire.len() - 4]).to_be_bytes();
        assert_eq!(&wire[wire.len() - 4..], &expected_crc);

        let parsed = protocols::inspect_payload(&wire, "auto");
        let dec = decrypt_packet_detailed(&wire, &parsed, &meta, &cfg, &mut rt, true);
        assert!(dec.ok, "decrypt failed: {:?}", dec.error);
        assert_eq!(dec.parsed.text_utf8, String::from_utf8_lossy(pt));
        assert_eq!(dec.round_trip_ok, Some(true));
        assert!(dec.byte_spans.iter().any(|s| s.kind == "length"));
        assert!(dec.byte_spans.iter().any(|s| s.kind == "iv"));
        assert!(dec.byte_spans.iter().any(|s| s.kind == "tag"));
        assert!(dec.byte_spans.iter().any(|s| s.kind == "checksum"));

        // Non-matching magic packet is cleanly skipped
        let other_wire = b"PING\r\n";
        let other_parsed = protocols::inspect_payload(other_wire, "auto");
        let skipped = decrypt_packet_detailed(other_wire, &other_parsed, &meta, &cfg, &mut rt, false);
        assert!(skipped.skipped);

        // Split-direction test (Scenario 1): C->S XOR, S->C Gzip
        cfg.split_directions = true;
        cfg.c2s = TcpCodecDirectionPipelineDto {
            enabled: true,
            stages: vec![TcpCodecStageDto {
                kind: "xor".to_string(),
                key: "c2s-key".to_string(),
                ..TcpCodecStageDto::default()
            }],
            ..TcpCodecDirectionPipelineDto::default()
        };
        cfg.s2c = TcpCodecDirectionPipelineDto {
            enabled: true,
            stages: vec![TcpCodecStageDto {
                kind: "gzip".to_string(),
                ..TcpCodecStageDto::default()
            }],
            ..TcpCodecDirectionPipelineDto::default()
        };
        let c2s_wire = encrypt_packet(b"hello-c2s", None, &meta, &cfg, &mut rt).unwrap();
        let c2s_dec = decrypt_packet_detailed(
            &c2s_wire,
            &protocols::inspect_payload(&c2s_wire, "auto"),
            &meta,
            &cfg,
            &mut rt,
            true,
        );
        assert_eq!(c2s_dec.parsed.text_utf8, "hello-c2s");

        let s2c_meta = PacketMeta {
            direction: "S->C",
            ..meta
        };
        let s2c_wire = encrypt_packet(b"hello-s2c-gz", None, &s2c_meta, &cfg, &mut rt).unwrap();
        let s2c_dec = decrypt_packet_detailed(
            &s2c_wire,
            &protocols::inspect_payload(&s2c_wire, "auto"),
            &s2c_meta,
            &cfg,
            &mut rt,
            true,
        );
        assert_eq!(s2c_dec.parsed.text_utf8, "hello-s2c-gz");
    }

    #[test]
    fn stateful_rc4_stream_and_handshake_dynamic_key_and_rhai_script() {
        // Scenario 5 & 6: Handshake packet #1 sends session_key in JSON, packets #2 and #3 use stateful RC4!
        let cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "rc4".to_string(),
                    key_var: "session_key".to_string(),
                    stream_scope: "connection".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                match_rule: TcpMatchRuleDto {
                    start_after_packet: 1,
                    ..TcpMatchRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            dynamic_key_rules: vec![TcpDynamicKeyRuleDto {
                id: "dk1".to_string(),
                enabled: true,
                var_name: "session_key".to_string(),
                direction: "S->C".to_string(),
                packet_seq: 1,
                extract_mode: "json_field".to_string(),
                offset: 0,
                length: 16,
                json_path: "sessionKey".to_string(),
                regex_pattern: String::new(),
                value_encoding: "hex".to_string(),
            }],
            ..TcpCodecConfigDto::default()
        };

        let mut rt = CodecRuntimeState::default();
        let hs = br#"{"type":"HANDSHAKE","sessionKey":"deadbeefcafebabe"}"#;
        let m1 = PacketMeta {
            connection_id: 7,
            packet_seq: 1,
            direction: "S->C",
            target: "srv:9000",
        };
        let d1 = decrypt_packet_detailed(hs, &protocols::inspect_payload(hs, "auto"), &m1, &cfg, &mut rt, false);
        assert!(d1.skipped);
        assert_eq!(
            rt.vars.get(&7).unwrap().get("session_key").unwrap(),
            &protocols::hex_to_bytes("deadbeefcafebabe").unwrap()
        );

        // Encrypt two consecutive packets using a CONTINUOUS RC4 stream!
        let mut sender_rc4 = Rc4State::new(&protocols::hex_to_bytes("deadbeefcafebabe").unwrap()).unwrap();
        let c2 = sender_rc4.apply(b"PACKET-TWO");
        let c3 = sender_rc4.apply(b"PACKET-THREE");

        let m2 = PacketMeta {
            connection_id: 7,
            packet_seq: 2,
            direction: "C->S",
            target: "srv:9000",
        };
        let m3 = PacketMeta {
            connection_id: 7,
            packet_seq: 3,
            direction: "C->S",
            target: "srv:9000",
        };
        let d2 = decrypt_packet_detailed(&c2, &protocols::inspect_payload(&c2, "auto"), &m2, &cfg, &mut rt, false);
        let d3 = decrypt_packet_detailed(&c3, &protocols::inspect_payload(&c3, "auto"), &m3, &cfg, &mut rt, false);
        assert!(d2.ok && d2.parsed.text_utf8 == "PACKET-TWO");
        assert!(d3.ok && d3.parsed.text_utf8 == "PACKET-THREE");

        // Scenario 8: Rhai script custom protocol round-trip
        let rhai_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: default_rhai_script(),
            ..TcpCodecConfigDto::default()
        };
        let wire = encrypt_packet(b"CUSTOM-RHAI-BODY", None, &m2, &rhai_cfg, &mut rt).unwrap();
        let dec = decrypt_packet_detailed(
            &wire,
            &protocols::inspect_payload(&wire, "auto"),
            &m2,
            &rhai_cfg,
            &mut rt,
            true,
        );
        assert!(dec.ok, "Rhai decrypt error: {:?}", dec.error);
        assert_eq!(dec.parsed.text_utf8, "CUSTOM-RHAI-BODY");
        assert_eq!(dec.round_trip_ok, Some(true));
    }

    #[test]
    fn json_field_scope_decrypts_and_reassembles_nested_field() {
        // Scenario 4: JSON packet where only `body.enc` is Base64 + AES-ECB encrypted
        let cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![
                    TcpCodecStageDto {
                        kind: "base64".to_string(),
                        ..TcpCodecStageDto::default()
                    },
                    TcpCodecStageDto {
                        kind: "aes-ecb".to_string(),
                        key: "0123456789abcdef".to_string(),
                        ..TcpCodecStageDto::default()
                    },
                ],
                framing: TcpFramingRuleDto {
                    target_scope: "json_field".to_string(),
                    json_field_path: "body.enc".to_string(),
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };

        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 9,
            packet_seq: 1,
            direction: "C->S",
            target: "api:9200",
        };
        let template = br#"{"ver":1,"body":{"enc":""}}"#;
        let wire = encrypt_packet(b"secret-inner-value", Some(template), &meta, &cfg, &mut rt).unwrap();
        let dec = decrypt_packet_detailed(
            &wire,
            &protocols::inspect_payload(&wire, "auto"),
            &meta,
            &cfg,
            &mut rt,
            true,
        );
        assert!(dec.ok, "json_field decrypt failed: {:?}", dec.error);
        assert_eq!(dec.parsed.text_utf8, "secret-inner-value");
        assert_eq!(dec.round_trip_ok, Some(true));
    }

    #[test]
    fn rhai_sandbox_rejects_import_eval_caps_concat_and_persists_session() {
        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 55,
            packet_seq: 1,
            direction: "C->S",
            target: "srv:9000",
        };
        let sample = b"hello";
        let parsed = protocols::inspect_payload(sample, "auto");

        // 1. Rejects `import` (DummyModuleResolver + max_modules=0)
        let import_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: r#"
                import "nonexistent_local_file" as m;
                fn decrypt(bytes, ctx) {
                    bytes
                }
            "#
            .to_string(),
            ..TcpCodecConfigDto::default()
        };
        let r_imp = decrypt_packet_detailed(sample, &parsed, &meta, &import_cfg, &mut rt, false);
        assert!(!r_imp.ok, "import must be rejected in Rhai sandbox");
        assert!(r_imp.error.is_some());

        // 2. Rejects `eval(...)`
        let eval_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: r#"
                fn decrypt(bytes, ctx) {
                    let x = eval("1 + 1");
                    bytes
                }
            "#
            .to_string(),
            ..TcpCodecConfigDto::default()
        };
        let r_eval = decrypt_packet_detailed(sample, &parsed, &meta, &eval_cfg, &mut rt, false);
        assert!(!r_eval.ok, "eval must be disabled in Rhai sandbox");
        assert!(r_eval.error.is_some());

        // 3. Caps `concat_bytes` output size to prevent OOM bomb
        let concat_bomb_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: r#"
                fn decrypt(bytes, ctx) {
                    let b = from_utf8("0123456789abcdef");
                    for i in 0..20 {
                        b = concat_bytes(b, b);
                    }
                    b
                }
            "#
            .to_string(),
            ..TcpCodecConfigDto::default()
        };
        let r_bomb =
            decrypt_packet_detailed(sample, &parsed, &meta, &concat_bomb_cfg, &mut rt, false);
        assert!(!r_bomb.ok, "concat_bytes OOM bomb must be rejected");
        assert!(r_bomb.error.is_some());

        // 4. Persists `ctx.session` mutations across packets on the same connection
        let sess_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: r#"
                fn decrypt(bytes, ctx) {
                    let n = if ctx.session.contains("count") { ctx.session["count"] } else { 0 };
                    ctx.session["count"] = n + 1;
                    from_utf8("seen:" + (n + 1).to_string())
                }
                fn encrypt(pt, ctx) { pt }
            "#
            .to_string(),
            ..TcpCodecConfigDto::default()
        };
        let d1 = decrypt_packet_detailed(sample, &parsed, &meta, &sess_cfg, &mut rt, false);
        assert!(d1.ok, "session decrypt #1 failed: {:?}", d1.error);
        assert_eq!(d1.parsed.text_utf8, "seen:1");

        let meta2 = PacketMeta {
            packet_seq: 2,
            ..meta
        };
        let d2 = decrypt_packet_detailed(sample, &parsed, &meta2, &sess_cfg, &mut rt, false);
        assert!(d2.ok, "session decrypt #2 failed: {:?}", d2.error);
        assert_eq!(d2.parsed.text_utf8, "seen:2");

        let other_conn = PacketMeta {
            connection_id: 56,
            packet_seq: 1,
            ..meta
        };
        let d_other =
            decrypt_packet_detailed(sample, &parsed, &other_conn, &sess_cfg, &mut rt, false);
        assert!(d_other.ok);
        assert_eq!(d_other.parsed.text_utf8, "seen:1");
    }

    #[test]
    fn decompression_bomb_rejected_in_stages_and_rhai() {
        // Compress (MAX_DECOMPRESS_BYTES + 4096) zero bytes into a tiny gzip bomb
        let zeros = vec![0u8; MAX_DECOMPRESS_BYTES + 4096];
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::fast());
        gz_enc.write_all(&zeros).unwrap();
        let gz_bomb = gz_enc.finish().unwrap();

        let gz_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "gzip".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 60,
            packet_seq: 1,
            direction: "S->C",
            target: "srv:9000",
        };
        let res = decrypt_packet_detailed(
            &gz_bomb,
            &protocols::inspect_payload(&gz_bomb, "auto"),
            &meta,
            &gz_cfg,
            &mut rt,
            false,
        );
        assert!(!res.ok, "gzip decompression bomb must be rejected");
        assert!(
            res.error.as_deref().unwrap_or("").contains("exceeds"),
            "unexpected error: {:?}",
            res.error
        );

        // Rhai zlib_decompress bomb (> MAX_RHAI_BLOB_BYTES)
        let rhai_zeros = vec![0u8; MAX_RHAI_BLOB_BYTES + 4096];
        let mut zl_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        zl_enc.write_all(&rhai_zeros).unwrap();
        let zl_bomb = zl_enc.finish().unwrap();
        let rhai_cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "script".to_string(),
            rhai_script: "fn decrypt(bytes, ctx) { zlib_decompress(bytes) }".to_string(),
            ..TcpCodecConfigDto::default()
        };
        let res_rhai = decrypt_packet_detailed(
            &zl_bomb,
            &protocols::inspect_payload(&zl_bomb, "auto"),
            &meta,
            &rhai_cfg,
            &mut rt,
            false,
        );
        assert!(!res_rhai.ok, "Rhai zlib decompression bomb must be rejected");
    }

    #[test]
    fn unchecked_usize_overflow_rejected_cleanly_without_panic() {
        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 70,
            packet_seq: 1,
            direction: "C->S",
            target: "srv:9000",
        };
        let raw = b"0123456789abcdef0123456789abcdef";
        let parsed = protocols::inspect_payload(raw, "auto");

        // 1. Dynamic key offset + length overflow
        let bad_dk = vec![TcpDynamicKeyRuleDto {
            id: "ov".to_string(),
            enabled: true,
            var_name: "k".to_string(),
            direction: "any".to_string(),
            packet_seq: 0,
            extract_mode: "offset".to_string(),
            offset: usize::MAX - 4,
            length: 16,
            json_path: String::new(),
            regex_pattern: String::new(),
            value_encoding: "raw".to_string(),
        }];
        extract_dynamic_keys(raw, &parsed, &meta, &bad_dk, &mut rt);
        assert!(rt.vars.get(&70).is_none());

        // 2. Framing prefix + suffix overflow
        let cfg_frame_ov = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "xor".to_string(),
                    key: "k".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                framing: TcpFramingRuleDto {
                    target_scope: "offset".to_string(),
                    skip_prefix_bytes: usize::MAX - 2,
                    skip_suffix_bytes: 8,
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let r_ov = decrypt_packet_detailed(raw, &parsed, &meta, &cfg_frame_ov, &mut rt, false);
        assert!(!r_ov.ok);
        assert!(r_ov.error.is_some());

        // 3. Length field offset + width overflow in extract & reassemble
        let cfg_len_ov = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "xor".to_string(),
                    key: "k".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                framing: TcpFramingRuleDto {
                    target_scope: "offset".to_string(),
                    skip_prefix_bytes: 4,
                    length_field_kind: "u32_be".to_string(),
                    length_field_offset: usize::MAX - 1,
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let r_len = decrypt_packet_detailed(raw, &parsed, &meta, &cfg_len_ov, &mut rt, true);
        assert!(r_len.ok);

        // 4. IV offset + len overflow in decrypt & encrypt
        let cfg_iv_ov = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "aes-cbc".to_string(),
                    key: "0123456789abcdef".to_string(),
                    iv_mode: "offset".to_string(),
                    iv_offset: usize::MAX - 4,
                    iv_len: 16,
                    ..TcpCodecStageDto::default()
                }],
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };
        let r_iv = decrypt_packet_detailed(raw, &parsed, &meta, &cfg_iv_ov, &mut rt, false);
        assert!(!r_iv.ok);
        assert!(r_iv.error.is_some());
        let enc_iv = encrypt_packet(b"hello-world-test", Some(raw), &meta, &cfg_iv_ov, &mut rt);
        assert!(enc_iv.is_ok());
    }

    #[test]
    fn protobuf_field_large_binary_and_fixed_types_round_trip() {
        let key = b"0123456789abcdef";
        let iv: [u8; 16] = *b"abcdef0123456789";
        // >128 byte plaintext -> AES-CBC ciphertext is >128 bytes of non-UTF-8 binary
        let long_pt = "PAYLOAD-BLOCK-".repeat(20);
        assert!(long_pt.len() > 200);
        let ct = aes_cbc_encrypt(key, &iv, long_pt.as_bytes(), "pkcs7").unwrap();
        assert!(ct.len() > 200);

        let edits = vec![
            protocols::ProtobufFieldEditDto {
                field_number: 1,
                wire_type: "fixed32".to_string(),
                value: "305419896".to_string(), // 0x12345678
                value_encoding: None,
                nested: None,
            },
            protocols::ProtobufFieldEditDto {
                field_number: 2,
                wire_type: "fixed64".to_string(),
                value: "1311768467463790320".to_string(), // 0x123456789abcdef0
                value_encoding: None,
                nested: None,
            },
            protocols::ProtobufFieldEditDto {
                field_number: 3,
                wire_type: "length_delimited".to_string(),
                value: protocols::bytes_to_hex(&ct, ct.len()),
                value_encoding: Some("hex".to_string()),
                nested: None,
            },
            protocols::ProtobufFieldEditDto {
                field_number: 4,
                wire_type: "varint".to_string(),
                value: "42".to_string(),
                value_encoding: None,
                nested: None,
            },
        ];
        let grpc_wire = protocols::encode_grpc_frame(false, &edits).unwrap();
        let pb_wire = protocols::encode_protobuf_fields(&edits).unwrap();

        let cfg = TcpCodecConfigDto {
            enabled: true,
            mode: "pipeline".to_string(),
            both: TcpCodecDirectionPipelineDto {
                enabled: true,
                stages: vec![TcpCodecStageDto {
                    kind: "aes-cbc".to_string(),
                    key: "0123456789abcdef".to_string(),
                    iv_mode: "fixed".to_string(),
                    iv: "abcdef0123456789".to_string(),
                    ..TcpCodecStageDto::default()
                }],
                framing: TcpFramingRuleDto {
                    target_scope: "protobuf_field".to_string(),
                    protobuf_field_number: 3,
                    ..TcpFramingRuleDto::default()
                },
                ..TcpCodecDirectionPipelineDto::default()
            },
            ..TcpCodecConfigDto::default()
        };

        let mut rt = CodecRuntimeState::default();
        let meta = PacketMeta {
            connection_id: 80,
            packet_seq: 1,
            direction: "C->S",
            target: "grpc.internal:50051",
        };

        // 1. gRPC 5-byte framed round-trip
        let grpc_parsed = protocols::inspect_payload(&grpc_wire, "grpc");
        let dec_grpc =
            decrypt_packet_detailed(&grpc_wire, &grpc_parsed, &meta, &cfg, &mut rt, true);
        assert!(dec_grpc.ok, "gRPC protobuf_field decrypt failed: {:?}", dec_grpc.error);
        assert_eq!(dec_grpc.parsed.text_utf8, long_pt);
        assert_eq!(dec_grpc.round_trip_ok, Some(true));

        // Re-encrypt modified plaintext and confirm fixed32/fixed64/varint survived verbatim
        let new_pt = "TAMPERED-LARGE-".repeat(16);
        let rewritten =
            encrypt_packet(new_pt.as_bytes(), Some(&grpc_wire), &meta, &cfg, &mut rt).unwrap();
        let rw_parsed = protocols::inspect_payload(&rewritten, "grpc");
        let rw_fields = &rw_parsed.grpc.as_ref().expect("valid gRPC frame").fields;
        assert_eq!(rw_fields[0].int_value.as_deref(), Some("305419896"));
        assert_eq!(rw_fields[1].int_value.as_deref(), Some("1311768467463790320"));
        assert_eq!(rw_fields[3].int_value.as_deref(), Some("42"));
        let dec_rw = decrypt_packet_detailed(&rewritten, &rw_parsed, &meta, &cfg, &mut rt, true);
        assert!(dec_rw.ok);
        assert_eq!(dec_rw.parsed.text_utf8, new_pt);

        // 2. Raw protobuf (no gRPC header) round-trip
        let pb_parsed = protocols::inspect_payload(&pb_wire, "protobuf");
        let dec_pb = decrypt_packet_detailed(&pb_wire, &pb_parsed, &meta, &cfg, &mut rt, true);
        assert!(dec_pb.ok, "raw protobuf_field decrypt failed: {:?}", dec_pb.error);
        assert_eq!(dec_pb.parsed.text_utf8, long_pt);
        assert_eq!(dec_pb.round_trip_ok, Some(true));
    }
}
