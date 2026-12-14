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

type HmacSha256 = Hmac<Sha256>;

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
    let iters = iterations.max(1);
    let out_len = dk_len.clamp(1, 64);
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
                if rule.offset + rule.length <= raw.len() && rule.length > 0 {
                    let slice = &raw[rule.offset..rule.offset + rule.length];
                    if rule.value_encoding == "raw" {
                        Some(slice.to_vec())
                    } else {
                        let s = String::from_utf8_lossy(slice);
                        decode_encoded_bytes(s.trim(), &rule.value_encoding).ok()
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
            let is_grpc = parsed.grpc.is_some();
            let fields = parsed
                .grpc
                .as_ref()
                .map(|g| &g.fields)
                .or(parsed.protobuf.as_ref())
                .ok_or_else(|| "Packet has no parsed Protobuf fields".to_string())?;
            let f = fields
                .iter()
                .find(|f| f.field_number == framing.protobuf_field_number)
                .ok_or_else(|| {
                    format!(
                        "Protobuf field #{} not found in packet",
                        framing.protobuf_field_number
                    )
                })?;
            let bytes = if let Some(s) = &f.string_value {
                s.as_bytes().to_vec()
            } else if let Some(h) = &f.hex_value {
                protocols::hex_to_bytes(h)?
            } else {
                return Err(format!(
                    "Protobuf field #{} is not length-delimited bytes/string",
                    framing.protobuf_field_number
                ));
            };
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
                payload_offset_in_raw: 0,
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
            if raw.len() <= prefix + suffix {
                return Err(format!(
                    "Packet ({} B) too short for prefix ({} B) + suffix ({} B)",
                    raw.len(),
                    prefix,
                    suffix
                ));
            }
            let len_w = length_field_width(&framing.length_field_kind);
            if prefix > 0 {
                if len_w > 0 && framing.length_field_offset + len_w <= prefix {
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
                        end: framing.length_field_offset + len_w,
                        kind: "length".to_string(),
                        label: format!("Length ({})", framing.length_field_kind),
                    });
                    if framing.length_field_offset + len_w < prefix {
                        spans.push(TcpByteSpanDto {
                            start: framing.length_field_offset + len_w,
                            end: prefix,
                            kind: "header".to_string(),
                            label: format!(
                                "Header ({} B)",
                                prefix - (framing.length_field_offset + len_w)
                            ),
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
            Ok(ExtractedTarget {
                payload: raw[prefix..body_end].to_vec(),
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
                let parsed = protocols::inspect_payload(orig, "auto");
                let is_grpc = parsed.grpc.is_some();
                let compressed = parsed.grpc.as_ref().map(|g| g.compressed).unwrap_or(false);
                let fields = parsed
                    .grpc
                    .as_ref()
                    .map(|g| &g.fields)
                    .or(parsed.protobuf.as_ref());
                if let Some(fs) = fields {
                    let edits: Vec<protocols::ProtobufFieldEditDto> = fs
                        .iter()
                        .map(|f| {
                            if f.field_number == framing.protobuf_field_number {
                                protocols::ProtobufFieldEditDto {
                                    field_number: f.field_number,
                                    wire_type: "length_delimited".to_string(),
                                    value: protocols::bytes_to_hex(&encrypted_body, encrypted_body.len()),
                                    value_encoding: Some("hex".to_string()),
                                    nested: None,
                                }
                            } else if let Some(s) = &f.string_value {
                                protocols::ProtobufFieldEditDto {
                                    field_number: f.field_number,
                                    wire_type: f.wire_type.clone(),
                                    value: s.clone(),
                                    value_encoding: Some("utf8".to_string()),
                                    nested: None,
                                }
                            } else if let Some(h) = &f.hex_value {
                                protocols::ProtobufFieldEditDto {
                                    field_number: f.field_number,
                                    wire_type: f.wire_type.clone(),
                                    value: h.clone(),
                                    value_encoding: Some("hex".to_string()),
                                    nested: None,
                                }
                            } else {
                                protocols::ProtobufFieldEditDto {
                                    field_number: f.field_number,
                                    wire_type: f.wire_type.clone(),
                                    value: f.int_value.clone().unwrap_or_else(|| "0".to_string()),
                                    value_encoding: Some("utf8".to_string()),
                                    nested: None,
                                }
                            }
                        })
                        .collect();
                    return if is_grpc {
                        protocols::encode_grpc_frame(compressed, &edits)
                    } else {
                        protocols::encode_protobuf_fields(&edits)
                    };
                }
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

            let mut header = if prefix_len > 0 {
                if let Some(orig) = original_raw {
                    if orig.len() >= prefix_len {
                        orig[..prefix_len].to_vec()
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
            if len_w > 0 && framing.length_field_offset + len_w <= header.len() {
                let len_val = if framing.length_includes_header {
                    header.len() + encrypted_body.len() + suffix_len
                } else {
                    encrypted_body.len()
                };
                let off = framing.length_field_offset;
                match framing.length_field_kind.as_str() {
                    "u16_be" => header[off..off + 2].copy_from_slice(&(len_val as u16).to_be_bytes()),
                    "u16_le" => header[off..off + 2].copy_from_slice(&(len_val as u16).to_le_bytes()),
                    "u32_be" => header[off..off + 4].copy_from_slice(&(len_val as u32).to_be_bytes()),
                    "u32_le" => header[off..off + 4].copy_from_slice(&(len_val as u32).to_le_bytes()),
                    _ => {}
                }
            }

            let mut out = Vec::with_capacity(header.len() + encrypted_body.len() + suffix_len);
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
                spans.push(TcpByteSpanDto {
                    start: base,
                    end: base + iv_len,
                    kind: "iv".to_string(),
                    label: format!("IV/Nonce ({} B)", iv_len),
                });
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
                spans.push(TcpByteSpanDto {
                    start: base + split,
                    end: base + input.len(),
                    kind: "iv".to_string(),
                    label: format!("IV/Nonce ({} B)", iv_len),
                });
            }
            Ok((input[split..].to_vec(), input[..split].to_vec()))
        }
        "offset" => {
            if stage.iv_offset + iv_len > input.len() {
                return Err(format!(
                    "IV offset {} + len {} exceeds payload length {} B",
                    stage.iv_offset,
                    iv_len,
                    input.len()
                ));
            }
            if let Some(base) = base_offset_in_raw {
                spans.push(TcpByteSpanDto {
                    start: base + stage.iv_offset,
                    end: base + stage.iv_offset + iv_len,
                    kind: "iv".to_string(),
                    label: format!("IV @{} ({} B)", stage.iv_offset, iv_len),
                });
            }
            let iv = input[stage.iv_offset..stage.iv_offset + iv_len].to_vec();
            let mut rest = Vec::with_capacity(input.len() - iv_len);
            rest.extend_from_slice(&input[..stage.iv_offset]);
            rest.extend_from_slice(&input[stage.iv_offset + iv_len..]);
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
        "gzip" => {
            let mut dec = GzDecoder::new(input);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("Gzip decompress failed: {}", e))?;
            Ok(out)
        }
        "zlib" => {
            let mut dec = ZlibDecoder::new(input);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("Zlib decompress failed: {}", e))?;
            Ok(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(input);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("Raw Deflate decompress failed: {}", e))?;
            Ok(out)
        }
        "brotli" => {
            let mut dec = brotli::Decompressor::new(input, 4096);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("Brotli decompress failed: {}", e))?;
            Ok(out)
        }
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
                    spans.push(TcpByteSpanDto {
                        start: base + iv_shift,
                        end: base + iv_shift + 16,
                        kind: "tag".to_string(),
                        label: "GCM Tag (16 B)".to_string(),
                    });
                }
                (&rest[16..], &rest[..16])
            } else {
                let split = rest.len() - 16;
                if let Some(base) = base_offset_in_raw {
                    let iv_shift = if stage.iv_mode == "prepend" { nonce.len() } else { 0 };
                    spans.push(TcpByteSpanDto {
                        start: base + iv_shift + split,
                        end: base + iv_shift + rest.len(),
                        kind: "tag".to_string(),
                        label: "GCM Tag (16 B)".to_string(),
                    });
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
                    if src.len() >= len {
                        return Ok(src[..len].to_vec());
                    }
                }
                let mut v = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut v);
                Ok(v)
            }
            "append" => {
                if let Some(src) = deterministic_iv_source {
                    if src.len() >= len {
                        return Ok(src[src.len() - len..].to_vec());
                    }
                }
                let mut v = vec![0u8; len];
                rand::rngs::OsRng.fill_bytes(&mut v);
                Ok(v)
            }
            "offset" => {
                if let Some(src) = deterministic_iv_source {
                    if stage.iv_offset + len <= src.len() {
                        return Ok(src[stage.iv_offset..stage.iv_offset + len].to_vec());
                    }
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
    engine.set_max_operations(500_000);
    engine.set_max_expr_depths(64, 64);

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
    engine.register_fn("zlib_decompress", |data: Blob| {
        let mut dec = ZlibDecoder::new(data.as_slice());
        let mut out = Vec::new();
        let _ = dec.read_to_end(&mut out);
        out
    });
    engine.register_fn("zlib_compress", |data: Blob| {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(&data);
        enc.finish().unwrap_or_default()
    });
    engine.register_fn("gzip_decompress", |data: Blob| {
        let mut dec = GzDecoder::new(data.as_slice());
        let mut out = Vec::new();
        let _ = dec.read_to_end(&mut out);
        out
    });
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
    engine.register_fn("concat_bytes", |mut a: Blob, b: Blob| {
        a.extend_from_slice(&b);
        a
    });
    engine.register_fn("u16_be", |n: i64| (n as u16).to_be_bytes().to_vec());
    engine.register_fn("u32_be", |n: i64| (n as u32).to_be_bytes().to_vec());
    engine.register_fn("read_u16_be", |data: Blob, off: i64| -> i64 {
        let o = off.max(0) as usize;
        if o + 2 <= data.len() {
            u16::from_be_bytes([data[o], data[o + 1]]) as i64
        } else {
            0
        }
    });
    engine.register_fn("read_u32_be", |data: Blob, off: i64| -> i64 {
        let o = off.max(0) as usize;
        if o + 4 <= data.len() {
            u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as i64
        } else {
            0
        }
    });
    engine
}

fn run_rhai_hook(
    script: &str,
    fn_name: &str,
    input: &[u8],
    meta: &PacketMeta<'_>,
    runtime: &mut CodecRuntimeState,
) -> Result<Vec<u8>, String> {
    let engine = build_rhai_engine();
    let ast = engine
        .compile(script)
        .map_err(|e| format!("Rhai compile error: {}", e))?;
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

    let res: Dynamic = engine
        .call_fn(&mut scope, &ast, fn_name, (input.to_vec(), ctx))
        .map_err(|e| format!("Rhai {}() runtime error: {}", fn_name, e))?;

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
                    match run_rhai_hook(&cfg.rhai_script, "encrypt", &pt, meta, runtime) {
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
}
