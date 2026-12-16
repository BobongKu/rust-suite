use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttTopicFilterDto {
    pub topic: String,
    pub qos: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttPacketDto {
    pub packet_type: String,
    pub packet_type_code: u8,
    pub dup: bool,
    pub qos: u8,
    pub retain: bool,
    pub remaining_length: usize,
    pub total_length: usize,
    pub protocol_name: Option<String>,
    pub protocol_level: Option<u8>,
    pub clean_session: Option<bool>,
    pub keep_alive: Option<u16>,
    pub client_id: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub topic: Option<String>,
    pub packet_id: Option<u16>,
    pub return_code: Option<u8>,
    pub return_code_label: Option<String>,
    pub topics: Vec<MqttTopicFilterDto>,
    pub payload_utf8: Option<String>,
    pub payload_hex: Option<String>,
    pub payload_len: usize,
    pub payload_is_json: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtobufFieldDto {
    pub field_number: u32,
    pub wire_type: String, // "varint" | "fixed64" | "length_delimited" | "fixed32"
    pub wire_type_code: u8,
    pub int_value: Option<String>,
    pub signed_value: Option<String>,
    pub float_value: Option<f64>,
    pub string_value: Option<String>,
    pub hex_value: Option<String>,
    pub byte_len: Option<usize>,
    pub nested: Option<Vec<ProtobufFieldDto>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcFrameDto {
    pub compressed: bool,
    pub frame_length: usize,
    pub total_length: usize,
    pub fields: Vec<ProtobufFieldDto>,
    pub raw_payload_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolFieldDto {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub kind: Option<String>, // "meta" | "highlight" | "code" | "secret" | "hex"
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolMetaDto {
    pub protocol_id: String,
    pub display_name: String,
    pub category: String,   // "transport" | "web" | "database" | "messaging" | "infra" | "serialization" | "raw"
    pub signature: String,  // Wire signature / magic bytes that matched
    pub confidence: String, // "high" | "medium" | "low"
    pub fields: Vec<ProtocolFieldDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolInspectionDto {
    pub detected_protocol: String,
    pub summary: String,
    pub byte_len: usize,
    pub hex_preview: String,
    pub text_utf8: String,
    pub text_euckr: String,
    pub mqtt: Option<MqttPacketDto>,
    pub grpc: Option<GrpcFrameDto>,
    pub protobuf: Option<Vec<ProtobufFieldDto>>,
    #[serde(default)]
    pub meta: Option<ProtocolMetaDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtobufFieldEditDto {
    pub field_number: u32,
    pub wire_type: String, // "varint" | "fixed64" | "length_delimited" | "fixed32"
    pub value: String,
    #[serde(default)]
    pub value_encoding: Option<String>, // "utf8" | "hex" | "base64" for length_delimited
    #[serde(default)]
    pub nested: Option<Vec<ProtobufFieldEditDto>>,
}

pub fn bytes_to_hex(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 3);
    for (i, b) in bytes[..take].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > take {
        out.push_str(&format!(" ... (+{} B)", bytes.len() - take));
    }
    out
}

pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = hex
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 2 != 0 {
        return Err("Hex input must have an even number of digits".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|e| e.to_string())?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("Invalid hex byte '{}'", pair))?;
        out.push(val);
    }
    Ok(out)
}

pub fn is_mostly_printable_utf8(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut total = 0usize;
    let mut bad = 0usize;
    for ch in s.chars() {
        total += 1;
        if ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t' {
            bad += 1;
        }
    }
    total > 0 && bad * 20 <= total
}

pub fn decode_euckr_preview(bytes: &[u8]) -> String {
    let limit = bytes.len().min(16 * 1024);
    let (decoded, _, _) = encoding_rs::EUC_KR.decode(&bytes[..limit]);
    decoded.into_owned()
}

pub fn decode_utf8_preview(bytes: &[u8]) -> String {
    let limit = bytes.len().min(16 * 1024);
    String::from_utf8_lossy(&bytes[..limit]).into_owned()
}

// =========================================================================
// 1. MQTT v3.1.1 / v5.0 Wire Parser & Packet Builder
// =========================================================================

fn read_mqtt_vlq(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut multiplier: usize = 1;
    let mut value: usize = 0;
    let mut idx = start;
    for _ in 0..4 {
        let b = *bytes.get(idx)?;
        idx += 1;
        value += ((b & 0x7f) as usize) * multiplier;
        if (b & 0x80) == 0 {
            return Some((value, idx));
        }
        multiplier = multiplier.checked_mul(128)?;
    }
    None
}

fn write_mqtt_vlq(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut encoded = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            encoded |= 0x80;
        }
        out.push(encoded);
        if value == 0 {
            break;
        }
    }
}

fn read_mqtt_utf8(bytes: &[u8], pos: &mut usize, end: usize) -> Option<String> {
    if *pos + 2 > end {
        return None;
    }
    let len = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > end {
        return None;
    }
    let s = std::str::from_utf8(&bytes[*pos..*pos + len]).ok()?.to_string();
    *pos += len;
    Some(s)
}

fn read_mqtt_bin(bytes: &[u8], pos: &mut usize, end: usize) -> Option<Vec<u8>> {
    if *pos + 2 > end {
        return None;
    }
    let len = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > end {
        return None;
    }
    let out = bytes[*pos..*pos + len].to_vec();
    *pos += len;
    Some(out)
}

fn write_mqtt_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&b[..len as usize]);
}

pub fn mqtt_packet_type_name(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("CONNECT"),
        2 => Some("CONNACK"),
        3 => Some("PUBLISH"),
        4 => Some("PUBACK"),
        5 => Some("PUBREC"),
        6 => Some("PUBREL"),
        7 => Some("PUBCOMP"),
        8 => Some("SUBSCRIBE"),
        9 => Some("SUBACK"),
        10 => Some("UNSUBSCRIBE"),
        11 => Some("UNSUBACK"),
        12 => Some("PINGREQ"),
        13 => Some("PINGRESP"),
        14 => Some("DISCONNECT"),
        15 => Some("AUTH"),
        _ => None,
    }
}

fn mqtt_connack_label(code: u8) -> &'static str {
    match code {
        0 => "Connection Accepted",
        1 => "Unacceptable Protocol Version",
        2 => "Identifier Rejected",
        3 => "Server Unavailable",
        4 => "Bad User Name or Password",
        5 => "Not Authorized",
        _ => "Unknown Return Code",
    }
}

/// Checks if a buffer begins with a valid complete MQTT control packet, returning its full byte length.
pub fn mqtt_frame_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 {
        return None;
    }
    let first = bytes[0];
    let ptype = first >> 4;
    let flags = first & 0x0f;
    mqtt_packet_type_name(ptype)?;
    // Validate fixed-header reserved flags per MQTT spec to prevent false positives on arbitrary binary
    match ptype {
        1 | 2 | 4 | 5 | 7 | 9 | 11 | 12 | 13 | 14 | 15 => {
            if flags != 0 {
                return None;
            }
        }
        6 | 8 | 10 => {
            if flags != 0x02 {
                return None;
            }
        }
        3 => {
            let qos = (flags >> 1) & 0x03;
            if qos == 3 {
                return None;
            }
        }
        _ => return None,
    }
    let (rem_len, hdr_end) = read_mqtt_vlq(bytes, 1)?;
    let total = hdr_end.checked_add(rem_len)?;
    if total > bytes.len() {
        return None;
    }
    Some(total)
}

pub fn parse_mqtt_packet(bytes: &[u8]) -> Option<MqttPacketDto> {
    let total_len = mqtt_frame_length(bytes)?;
    let first = bytes[0];
    let ptype = first >> 4;
    let flags = first & 0x0f;
    let packet_type = mqtt_packet_type_name(ptype)?.to_string();
    let (rem_len, hdr_end) = read_mqtt_vlq(bytes, 1)?;
    let end = hdr_end + rem_len;
    let mut pos = hdr_end;

    let dup = ptype == 3 && ((flags & 0x08) != 0);
    let qos = if ptype == 3 { (flags >> 1) & 0x03 } else { 0 };
    let retain = ptype == 3 && ((flags & 0x01) != 0);

    let mut dto = MqttPacketDto {
        packet_type,
        packet_type_code: ptype,
        dup,
        qos,
        retain,
        remaining_length: rem_len,
        total_length: total_len,
        protocol_name: None,
        protocol_level: None,
        clean_session: None,
        keep_alive: None,
        client_id: None,
        username: None,
        password: None,
        topic: None,
        packet_id: None,
        return_code: None,
        return_code_label: None,
        topics: Vec::new(),
        payload_utf8: None,
        payload_hex: None,
        payload_len: 0,
        payload_is_json: false,
    };

    match ptype {
        1 => {
            // CONNECT
            let proto = read_mqtt_utf8(bytes, &mut pos, end)?;
            if proto != "MQTT" && proto != "MQIsdp" {
                return None;
            }
            if pos + 4 > end {
                return None;
            }
            let level = bytes[pos];
            let connect_flags = bytes[pos + 1];
            let keep_alive = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
            pos += 4;
            // MQTT v5.0 CONNECT properties block
            if level == 5 {
                let (prop_len, next_pos) = read_mqtt_vlq(bytes, pos)?;
                if next_pos + prop_len > end {
                    return None;
                }
                pos = next_pos + prop_len;
            }
            let client_id = read_mqtt_utf8(bytes, &mut pos, end)?;
            let will_flag = (connect_flags & 0x04) != 0;
            let password_flag = (connect_flags & 0x40) != 0;
            let username_flag = (connect_flags & 0x80) != 0;
            if will_flag {
                if level == 5 {
                    let (wprop_len, next_pos) = read_mqtt_vlq(bytes, pos)?;
                    if next_pos + wprop_len > end {
                        return None;
                    }
                    pos = next_pos + wprop_len;
                }
                let _will_topic = read_mqtt_utf8(bytes, &mut pos, end)?;
                let _will_msg = read_mqtt_bin(bytes, &mut pos, end)?;
            }
            if username_flag {
                dto.username = read_mqtt_utf8(bytes, &mut pos, end);
            }
            if password_flag {
                if let Some(pw) = read_mqtt_bin(bytes, &mut pos, end) {
                    dto.password = Some(String::from_utf8_lossy(&pw).into_owned());
                }
            }
            dto.protocol_name = Some(proto);
            dto.protocol_level = Some(level);
            dto.clean_session = Some((connect_flags & 0x02) != 0);
            dto.keep_alive = Some(keep_alive);
            dto.client_id = Some(client_id);
        }
        2 => {
            // CONNACK
            if rem_len < 2 || pos + 2 > end {
                return None;
            }
            let ack_flags = bytes[pos];
            let rc = bytes[pos + 1];
            if (ack_flags & 0xfe) != 0 {
                return None;
            }
            dto.clean_session = Some((ack_flags & 0x01) != 0);
            dto.return_code = Some(rc);
            dto.return_code_label = Some(mqtt_connack_label(rc).to_string());
        }
        3 => {
            // PUBLISH
            let topic = read_mqtt_utf8(bytes, &mut pos, end)?;
            if topic.is_empty() || topic.chars().any(|c| c.is_control()) {
                return None;
            }
            if qos > 0 {
                if pos + 2 > end {
                    return None;
                }
                dto.packet_id = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
                pos += 2;
            }
            let payload = &bytes[pos..end];
            dto.topic = Some(topic);
            dto.payload_len = payload.len();
            dto.payload_hex = Some(bytes_to_hex(payload, 256));
            let text = String::from_utf8_lossy(payload).into_owned();
            let trimmed = text.trim();
            dto.payload_is_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'));
            dto.payload_utf8 = Some(text);
        }
        4 | 5 | 6 | 7 | 11 => {
            // PUBACK / PUBREC / PUBREL / PUBCOMP / UNSUBACK
            if rem_len < 2 || pos + 2 > end {
                return None;
            }
            dto.packet_id = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        }
        8 => {
            // SUBSCRIBE
            if pos + 2 > end {
                return None;
            }
            dto.packet_id = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
            while pos < end {
                let topic = read_mqtt_utf8(bytes, &mut pos, end)?;
                if pos >= end {
                    return None;
                }
                let req_qos = bytes[pos];
                pos += 1;
                if req_qos > 2 {
                    return None;
                }
                dto.topics.push(MqttTopicFilterDto { topic, qos: req_qos });
            }
            if dto.topics.is_empty() {
                return None;
            }
        }
        9 => {
            // SUBACK
            if pos + 3 > end {
                return None;
            }
            dto.packet_id = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
            let first_rc = bytes[pos];
            dto.return_code = Some(first_rc);
            dto.payload_len = end - pos;
            dto.payload_hex = Some(bytes_to_hex(&bytes[pos..end], 64));
        }
        10 => {
            // UNSUBSCRIBE
            if pos + 2 > end {
                return None;
            }
            dto.packet_id = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
            while pos < end {
                let topic = read_mqtt_utf8(bytes, &mut pos, end)?;
                dto.topics.push(MqttTopicFilterDto { topic, qos: 0 });
            }
            if dto.topics.is_empty() {
                return None;
            }
        }
        12 | 13 => {
            // PINGREQ / PINGRESP
            if rem_len != 0 {
                return None;
            }
        }
        14 => {
            // DISCONNECT
            if rem_len > 0 && pos < end {
                dto.return_code = Some(bytes[pos]);
            }
        }
        _ => {}
    }

    Some(dto)
}

pub fn build_mqtt_publish(
    topic: &str,
    payload: &[u8],
    qos: u8,
    retain: bool,
    dup: bool,
    packet_id: Option<u16>,
) -> Vec<u8> {
    let clamped_qos = qos.min(2);
    let mut body = Vec::with_capacity(topic.len() + payload.len() + 6);
    write_mqtt_str(&mut body, topic);
    if clamped_qos > 0 {
        let pid = packet_id.unwrap_or(1);
        body.extend_from_slice(&pid.to_be_bytes());
    }
    body.extend_from_slice(payload);

    let flags = (if dup { 0x08 } else { 0 })
        | ((clamped_qos & 0x03) << 1)
        | (if retain { 0x01 } else { 0 });
    let mut out = Vec::with_capacity(5 + body.len());
    out.push((3u8 << 4) | flags);
    write_mqtt_vlq(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

pub fn build_mqtt_connect(
    client_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    keep_alive: u16,
    clean_session: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    write_mqtt_str(&mut body, "MQTT");
    body.push(4); // MQTT 3.1.1
    let mut flags = 0u8;
    if clean_session {
        flags |= 0x02;
    }
    if username.is_some_and(|u| !u.is_empty()) {
        flags |= 0x80;
    }
    if password.is_some_and(|p| !p.is_empty()) {
        flags |= 0x40;
    }
    body.push(flags);
    body.extend_from_slice(&keep_alive.to_be_bytes());
    write_mqtt_str(&mut body, client_id);
    if let Some(u) = username.filter(|u| !u.is_empty()) {
        write_mqtt_str(&mut body, u);
    }
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        write_mqtt_str(&mut body, p);
    }

    let mut out = Vec::with_capacity(5 + body.len());
    out.push(1u8 << 4);
    write_mqtt_vlq(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

pub fn build_mqtt_subscribe(packet_id: u16, topic: &str, qos: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    write_mqtt_str(&mut body, topic);
    body.push(qos.min(2));

    let mut out = Vec::with_capacity(5 + body.len());
    out.push((8u8 << 4) | 0x02);
    write_mqtt_vlq(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

// =========================================================================
// 2. Protobuf & gRPC Wire-Format Decoder & Re-Encoder (Zero .proto needed)
// =========================================================================

fn read_pb_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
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

fn write_pb_varint(out: &mut Vec<u8>, mut val: u64) {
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

fn zigzag_decode(n: u64) -> i64 {
    ((n >> 1) as i64) ^ (-((n & 1) as i64))
}

pub fn parse_protobuf_fields(bytes: &[u8], depth: usize) -> Option<Vec<ProtobufFieldDto>> {
    if bytes.is_empty() || depth > 5 {
        return None;
    }
    let mut pos = 0usize;
    let mut fields = Vec::new();
    while pos < bytes.len() {
        let tag = read_pb_varint(bytes, &mut pos)?;
        let wire_type_code = (tag & 0x07) as u8;
        let field_number_u64 = tag >> 3;
        if field_number_u64 == 0 || field_number_u64 > 536_870_911 {
            return None;
        }
        let field_number = field_number_u64 as u32;
        match wire_type_code {
            0 => {
                // Varint
                let val = read_pb_varint(bytes, &mut pos)?;
                let signed = zigzag_decode(val);
                fields.push(ProtobufFieldDto {
                    field_number,
                    wire_type: "varint".to_string(),
                    wire_type_code,
                    int_value: Some(val.to_string()),
                    signed_value: Some(signed.to_string()),
                    float_value: None,
                    string_value: None,
                    hex_value: None,
                    byte_len: None,
                    nested: None,
                });
            }
            1 => {
                // 64-bit fixed
                if pos + 8 > bytes.len() {
                    return None;
                }
                let arr: [u8; 8] = bytes[pos..pos + 8].try_into().ok()?;
                pos += 8;
                let u = u64::from_le_bytes(arr);
                let f = f64::from_le_bytes(arr);
                fields.push(ProtobufFieldDto {
                    field_number,
                    wire_type: "fixed64".to_string(),
                    wire_type_code,
                    int_value: Some(u.to_string()),
                    signed_value: Some((u as i64).to_string()),
                    float_value: if f.is_finite() { Some(f) } else { None },
                    string_value: None,
                    hex_value: Some(bytes_to_hex(&arr, 8)),
                    byte_len: Some(8),
                    nested: None,
                });
            }
            2 => {
                // Length-delimited (string, bytes, or embedded message)
                let len_u64 = read_pb_varint(bytes, &mut pos)?;
                let len = usize::try_from(len_u64).ok()?;
                if pos.checked_add(len)? > bytes.len() {
                    return None;
                }
                let slice = &bytes[pos..pos + len];
                pos += len;

                let printable = is_mostly_printable_utf8(slice);
                let nested = if !printable && slice.len() >= 2 && depth < 4 {
                    parse_protobuf_fields(slice, depth + 1)
                } else {
                    None
                };
                let string_value = if printable {
                    Some(String::from_utf8_lossy(slice).into_owned())
                } else {
                    None
                };

                fields.push(ProtobufFieldDto {
                    field_number,
                    wire_type: "length_delimited".to_string(),
                    wire_type_code,
                    int_value: None,
                    signed_value: None,
                    float_value: None,
                    string_value,
                    hex_value: Some(bytes_to_hex(slice, 128)),
                    byte_len: Some(len),
                    nested,
                });
            }
            5 => {
                // 32-bit fixed
                if pos + 4 > bytes.len() {
                    return None;
                }
                let arr: [u8; 4] = bytes[pos..pos + 4].try_into().ok()?;
                pos += 4;
                let u = u32::from_le_bytes(arr);
                let f = f32::from_le_bytes(arr) as f64;
                fields.push(ProtobufFieldDto {
                    field_number,
                    wire_type: "fixed32".to_string(),
                    wire_type_code,
                    int_value: Some(u.to_string()),
                    signed_value: Some((u as i32).to_string()),
                    float_value: if f.is_finite() { Some(f) } else { None },
                    string_value: None,
                    hex_value: Some(bytes_to_hex(&arr, 4)),
                    byte_len: Some(4),
                    nested: None,
                });
            }
            _ => return None,
        }
        if fields.len() > 512 {
            return None;
        }
    }
    if fields.is_empty() {
        return None;
    }
    Some(fields)
}

/// Checks if a buffer begins with a complete 5-byte gRPC Length-Prefixed Message frame.
pub fn grpc_frame_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 5 {
        return None;
    }
    let comp = bytes[0];
    if comp != 0 && comp != 1 {
        return None;
    }
    let msg_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if msg_len == 0 || msg_len > 16 * 1024 * 1024 {
        return None;
    }
    let total = 5usize.checked_add(msg_len)?;
    if total > bytes.len() {
        return None;
    }
    Some(total)
}

pub fn parse_grpc_frame(bytes: &[u8]) -> Option<GrpcFrameDto> {
    let total_length = grpc_frame_length(bytes)?;
    let compressed = bytes[0] == 1;
    let payload = &bytes[5..total_length];
    let fields = if compressed {
        Vec::new()
    } else {
        parse_protobuf_fields(payload, 0)?
    };
    Some(GrpcFrameDto {
        compressed,
        frame_length: payload.len(),
        total_length,
        fields,
        raw_payload_hex: bytes_to_hex(payload, 256),
    })
}

pub fn encode_protobuf_fields(fields: &[ProtobufFieldEditDto]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for f in fields {
        if f.field_number == 0 || f.field_number > 536_870_911 {
            return Err(format!("Invalid protobuf field number {}", f.field_number));
        }
        match f.wire_type.as_str() {
            "varint" => {
                let tag = ((f.field_number as u64) << 3) | 0;
                write_pb_varint(&mut out, tag);
                let parsed: u64 = if let Ok(u) = f.value.trim().parse::<u64>() {
                    u
                } else if let Ok(i) = f.value.trim().parse::<i64>() {
                    i as u64
                } else {
                    return Err(format!(
                        "Field #{} varint requires integer value, got '{}'",
                        f.field_number, f.value
                    ));
                };
                write_pb_varint(&mut out, parsed);
            }
            "fixed64" => {
                let tag = ((f.field_number as u64) << 3) | 1;
                write_pb_varint(&mut out, tag);
                let val: u64 = f
                    .value
                    .trim()
                    .parse::<u64>()
                    .or_else(|_| f.value.trim().parse::<f64>().map(|x| x.to_bits()))
                    .map_err(|_| format!("Field #{} invalid fixed64 value", f.field_number))?;
                out.extend_from_slice(&val.to_le_bytes());
            }
            "fixed32" => {
                let tag = ((f.field_number as u64) << 3) | 5;
                write_pb_varint(&mut out, tag);
                let val: u32 = f
                    .value
                    .trim()
                    .parse::<u32>()
                    .or_else(|_| f.value.trim().parse::<f32>().map(|x| x.to_bits()))
                    .map_err(|_| format!("Field #{} invalid fixed32 value", f.field_number))?;
                out.extend_from_slice(&val.to_le_bytes());
            }
            "length_delimited" => {
                let tag = ((f.field_number as u64) << 3) | 2;
                write_pb_varint(&mut out, tag);
                let payload = if let Some(ref nested) = f.nested {
                    encode_protobuf_fields(nested)?
                } else {
                    match f.value_encoding.as_deref().unwrap_or("utf8") {
                        "hex" => hex_to_bytes(&f.value)?,
                        "base64" => base64::engine::general_purpose::STANDARD
                            .decode(f.value.trim().as_bytes())
                            .map_err(|e| format!("Invalid base64: {}", e))?,
                        _ => f.value.as_bytes().to_vec(),
                    }
                };
                write_pb_varint(&mut out, payload.len() as u64);
                out.extend_from_slice(&payload);
            }
            other => {
                return Err(format!("Unsupported wire_type '{}'", other));
            }
        }
    }
    Ok(out)
}

pub fn encode_grpc_frame(
    compressed: bool,
    fields: &[ProtobufFieldEditDto],
) -> Result<Vec<u8>, String> {
    let payload = encode_protobuf_fields(fields)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "gRPC payload exceeds 4GB limit".to_string())?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(if compressed { 1 } else { 0 });
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

// =========================================================================
// 3. Wire-Signature Auto-Detection (DPI) & Unified Inspection Helpers
// =========================================================================

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", collected)
    } else {
        collected
    }
}

fn pf(label: &str, value: impl Into<String>) -> ProtocolFieldDto {
    ProtocolFieldDto {
        label: label.to_string(),
        value: value.into(),
        kind: None,
    }
}

fn pf_kind(label: &str, value: impl Into<String>, kind: &str) -> ProtocolFieldDto {
    ProtocolFieldDto {
        label: label.to_string(),
        value: value.into(),
        kind: Some(kind.to_string()),
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, max_items: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(4096) {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    let trimmed = s.trim();
                    if trimmed.len() >= min_len {
                        out.push(truncate_chars(trimmed, 48));
                        if out.len() >= max_items {
                            return out;
                        }
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len && out.len() < max_items {
        if let Ok(s) = std::str::from_utf8(&cur) {
            let trimmed = s.trim();
            if trimmed.len() >= min_len {
                out.push(truncate_chars(trimmed, 48));
            }
        }
    }
    out
}

fn summarize_mqtt(m: &MqttPacketDto) -> String {
    match m.packet_type.as_str() {
        "CONNECT" => {
            let cid = m.client_id.as_deref().unwrap_or("");
            let user = m
                .username
                .as_deref()
                .map(|u| format!(" user={}", u))
                .unwrap_or_default();
            format!("MQTT CONNECT client=\"{}\"{}", cid, user)
        }
        "CONNACK" => format!(
            "MQTT CONNACK rc={} ({})",
            m.return_code.unwrap_or(0),
            m.return_code_label.as_deref().unwrap_or("")
        ),
        "PUBLISH" => {
            let topic = m.topic.as_deref().unwrap_or("");
            let ret = if m.retain { " retain" } else { "" };
            format!(
                "MQTT PUBLISH qos={}{} topic=\"{}\" ({} B)",
                m.qos, ret, topic, m.payload_len
            )
        }
        "SUBSCRIBE" => {
            let list: Vec<String> = m
                .topics
                .iter()
                .map(|t| format!("{} (qos={})", t.topic, t.qos))
                .collect();
            format!("MQTT SUBSCRIBE [{}]", list.join(", "))
        }
        "UNSUBSCRIBE" => {
            let list: Vec<&str> = m.topics.iter().map(|t| t.topic.as_str()).collect();
            format!("MQTT UNSUBSCRIBE [{}]", list.join(", "))
        }
        other => {
            if let Some(pid) = m.packet_id {
                format!("MQTT {} id={}", other, pid)
            } else {
                format!("MQTT {}", other)
            }
        }
    }
}

fn mqtt_meta(m: &MqttPacketDto) -> ProtocolMetaDto {
    let mut fields = vec![
        pf_kind("Packet Type", m.packet_type.clone(), "highlight"),
        pf("Length", format!("{} B (remaining {})", m.total_length, m.remaining_length)),
    ];
    if let Some(ref proto) = m.protocol_name {
        fields.push(pf("Protocol", format!("{} v{}", proto, m.protocol_level.unwrap_or(4))));
    }
    if let Some(ref cid) = m.client_id {
        fields.push(pf_kind("Client ID", cid.clone(), "code"));
    }
    if let Some(ref u) = m.username {
        fields.push(pf_kind("Username", u.clone(), "secret"));
    }
    if let Some(ref p) = m.password {
        fields.push(pf_kind("Password", p.clone(), "secret"));
    }
    if let Some(ref t) = m.topic {
        fields.push(pf_kind("Topic", format!("{} (QoS {}{})", t, m.qos, if m.retain { ", retain" } else { "" }), "highlight"));
    }
    if let Some(ref payload) = m.payload_utf8 {
        fields.push(pf_kind("Payload", truncate_chars(payload, 512), "code"));
    }
    ProtocolMetaDto {
        protocol_id: "mqtt".to_string(),
        display_name: "MQTT".to_string(),
        category: "messaging".to_string(),
        signature: format!("Fixed Header 0x{:02x} (MQTT {})", m.packet_type_code << 4, m.packet_type),
        confidence: "high".to_string(),
        fields,
    }
}

fn detect_tls_record(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 5 {
        return None;
    }
    let rec_type = bytes[0];
    if !matches!(rec_type, 0x14..=0x17) || bytes[1] != 0x03 || bytes[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    if rec_len == 0 || rec_len > 18432 {
        return None;
    }
    let ver = match bytes[2] {
        0x00 => "SSL 3.0",
        0x01 => "TLS 1.0",
        0x02 => "TLS 1.1",
        0x03 => "TLS 1.2 / 1.3",
        0x04 => "TLS 1.3",
        _ => "TLS",
    };
    let rec_name = match rec_type {
        0x14 => "ChangeCipherSpec",
        0x15 => "Alert",
        0x16 => match bytes.get(5).copied() {
            Some(0x01) => "ClientHello",
            Some(0x02) => "ServerHello",
            Some(0x0b) => "Certificate",
            Some(0x0c) => "ServerKeyExchange",
            Some(0x10) => "ClientKeyExchange",
            _ => "Handshake",
        },
        0x17 => "ApplicationData",
        _ => "Record",
    };
    let sni = if rec_type == 0x16 {
        extract_tls_sni(bytes)
    } else {
        None
    };
    let alpn = if rec_type == 0x16 {
        extract_tls_alpn(bytes)
    } else {
        Vec::new()
    };
    let mut fields = vec![
        pf_kind("Record", format!("{} ({})", rec_name, ver), "highlight"),
        pf("Record Length", format!("{} B", rec_len)),
    ];
    if let Some(ref host) = sni {
        fields.push(pf_kind("SNI", host.clone(), "highlight"));
    }
    if !alpn.is_empty() {
        fields.push(pf("ALPN", alpn.join(", ")));
    }
    let summary = if let Some(ref host) = sni {
        format!("TLS {} SNI={} ({} B)", rec_name, host, bytes.len())
    } else {
        format!("TLS {} {} ({} B)", ver, rec_name, bytes.len())
    };
    Some((
        summary,
        ProtocolMetaDto {
            protocol_id: "tls".to_string(),
            display_name: "TLS / SSL".to_string(),
            category: "transport".to_string(),
            signature: format!("Magic 0x{:02x} 0x03 0x{:02x} ({})", rec_type, bytes[2], rec_name),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_http2(bytes: &[u8], sticky: bool) -> Option<(String, ProtocolMetaDto)> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if bytes.starts_with(H2_PREFACE) {
        let mut fields = vec![pf_kind("Preface", "PRI * HTTP/2.0 SM", "highlight")];
        if bytes.len() >= H2_PREFACE.len() + 9 {
            let f = &bytes[H2_PREFACE.len()..];
            let ftype = h2_frame_type_name(f[3]);
            let flen = ((f[0] as usize) << 16) | ((f[1] as usize) << 8) | (f[2] as usize);
            let sid = u32::from_be_bytes([f[5] & 0x7f, f[6], f[7], f[8]]);
            fields.push(pf("First Frame", format!("{} stream={} ({} B)", ftype, sid, flen)));
        }
        return Some((
            format!("HTTP/2 Connection Preface ({} B)", bytes.len()),
            ProtocolMetaDto {
                protocol_id: "http2".to_string(),
                display_name: "HTTP/2".to_string(),
                category: "web".to_string(),
                signature: "Magic PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n".to_string(),
                confidence: "high".to_string(),
                fields,
            },
        ));
    }
    if sticky && bytes.len() >= 9 {
        let flen = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
        let ftype_code = bytes[3];
        if ftype_code <= 0x09 && flen <= 16 * 1024 * 1024 {
            let ftype = h2_frame_type_name(ftype_code);
            let flags = bytes[4];
            let sid = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
            let fields = vec![
                pf_kind("Frame Type", ftype, "highlight"),
                pf("Stream ID", sid.to_string()),
                pf("Flags", format!("0x{:02x}", flags)),
                pf("Payload Length", format!("{} B", flen)),
            ];
            return Some((
                format!("HTTP/2 {} stream={} ({} B)", ftype, sid, flen),
                ProtocolMetaDto {
                    protocol_id: "http2".to_string(),
                    display_name: "HTTP/2".to_string(),
                    category: "web".to_string(),
                    signature: format!("H2 Frame Header type=0x{:02x} ({})", ftype_code, ftype),
                    confidence: "high".to_string(),
                    fields,
                },
            ));
        }
    }
    None
}

fn h2_frame_type_name(code: u8) -> &'static str {
    match code {
        0x00 => "DATA",
        0x01 => "HEADERS",
        0x02 => "PRIORITY",
        0x03 => "RST_STREAM",
        0x04 => "SETTINGS",
        0x05 => "PUSH_PROMISE",
        0x06 => "PING",
        0x07 => "GOAWAY",
        0x08 => "WINDOW_UPDATE",
        0x09 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

fn detect_http1(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    let head_window = &bytes[..bytes.len().min(8192)];
    // Inspect ONLY the HTTP header section so binary bodies (gzip/PNG/protobuf) or coalesced
    // post-101 WebSocket binary frames never cause `from_utf8` to reject valid HTTP/1.x headers.
    let header_slice = head_window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &head_window[..i])
        .or_else(|| {
            head_window
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|i| &head_window[..i])
        })
        .unwrap_or(head_window);
    let text = std::str::from_utf8(header_slice).ok()?;
    let first_line = text.lines().next()?.trim_end_matches('\r');
    let is_resp = first_line.starts_with("HTTP/1.0 ") || first_line.starts_with("HTTP/1.1 ");
    let is_req = !is_resp
        && (first_line.starts_with("GET ")
            || first_line.starts_with("POST ")
            || first_line.starts_with("PUT ")
            || first_line.starts_with("DELETE ")
            || first_line.starts_with("PATCH ")
            || first_line.starts_with("HEAD ")
            || first_line.starts_with("OPTIONS ")
            || first_line.starts_with("CONNECT ")
            || first_line.starts_with("TRACE "))
        && first_line.contains(" HTTP/1.");
    if !is_req && !is_resp {
        return None;
    }
    let mut fields = vec![pf_kind(
        if is_req { "Request Line" } else { "Status Line" },
        truncate_chars(first_line, 128),
        "highlight",
    )];
    let mut host = None;
    let mut content_type = None;
    let mut is_ws_upgrade = false;
    let mut header_count = 0usize;
    for line in text.lines().skip(1) {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            break;
        }
        header_count += 1;
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "host" => host = Some(vt.to_string()),
                "content-type" => content_type = Some(vt.to_string()),
                "upgrade" if vt.eq_ignore_ascii_case("websocket") => is_ws_upgrade = true,
                "authorization" | "cookie" => {
                    fields.push(pf_kind(k.trim(), truncate_chars(vt, 96), "secret"));
                }
                _ => {}
            }
        }
    }
    if let Some(h) = host {
        fields.push(pf("Host", h));
    }
    if let Some(ct) = content_type {
        fields.push(pf("Content-Type", ct));
    }
    if is_ws_upgrade {
        fields.push(pf_kind("Upgrade", "websocket", "highlight"));
    }
    fields.push(pf("Headers", header_count.to_string()));
    let proto_id = if is_ws_upgrade { "websocket" } else { "http" };
    let display = if is_ws_upgrade { "WebSocket (Upgrade)" } else { "HTTP/1.x" };
    Some((
        truncate_chars(first_line, 72),
        ProtocolMetaDto {
            protocol_id: proto_id.to_string(),
            display_name: display.to_string(),
            category: "web".to_string(),
            signature: if is_req {
                "HTTP/1.x Request Line".to_string()
            } else {
                "HTTP/1.x Status Line".to_string()
            },
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_websocket_frame(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 2 {
        return None;
    }
    let fin = (bytes[0] & 0x80) != 0;
    let rsv = (bytes[0] >> 4) & 0x07;
    if rsv != 0 {
        return None;
    }
    let opcode = bytes[0] & 0x0f;
    let op_name = match opcode {
        0x0 => "CONTINUATION",
        0x1 => "TEXT",
        0x2 => "BINARY",
        0x8 => "CLOSE",
        0x9 => "PING",
        0xA => "PONG",
        _ => return None,
    };
    let masked = (bytes[1] & 0x80) != 0;
    let mut len = (bytes[1] & 0x7f) as usize;
    let mut pos = 2usize;
    if len == 126 {
        if bytes.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        pos = 4;
    } else if len == 127 {
        if bytes.len() < 10 {
            return None;
        }
        len = u64::from_be_bytes(bytes[2..10].try_into().ok()?) as usize;
        pos = 10;
    }
    let mask = if masked {
        if pos + 4 > bytes.len() {
            return None;
        }
        let m = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };
    let avail = bytes.len().saturating_sub(pos).min(len).min(1024);
    let mut payload = bytes[pos..pos + avail].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    let mut fields = vec![
        pf_kind("Opcode", op_name, "highlight"),
        pf("FIN / Masked", format!("fin={} masked={}", fin, masked)),
        pf("Payload Length", format!("{} B", len)),
    ];
    if opcode == 0x1 || is_mostly_printable_utf8(&payload) {
        fields.push(pf_kind(
            "Payload",
            truncate_chars(&String::from_utf8_lossy(&payload), 256),
            "code",
        ));
    }
    Some((
        format!("WS {} ({} B)", op_name, len),
        ProtocolMetaDto {
            protocol_id: "websocket".to_string(),
            display_name: "WebSocket".to_string(),
            category: "web".to_string(),
            signature: format!("RFC 6455 Frame 0x{:02x} ({})", bytes[0], op_name),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_smb(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    let off = if bytes.len() >= 8 && bytes[0] == 0x00 && (&bytes[4..8] == b"\xfeSMB" || &bytes[4..8] == b"\xffSMB") {
        4usize
    } else if bytes.len() >= 4 && (&bytes[0..4] == b"\xfeSMB" || &bytes[0..4] == b"\xffSMB") {
        0usize
    } else {
        return None;
    };
    let is_smb2 = &bytes[off..off + 4] == b"\xfeSMB";
    let mut fields = vec![pf_kind(
        "Version",
        if is_smb2 { "SMB2 / SMB3" } else { "SMB1" },
        "highlight",
    )];
    let summary = if is_smb2 && bytes.len() >= off + 64 {
        let cmd = u16::from_le_bytes([bytes[off + 12], bytes[off + 13]]);
        let cmd_name = match cmd {
            0x00 => "NEGOTIATE",
            0x01 => "SESSION_SETUP",
            0x02 => "LOGOFF",
            0x03 => "TREE_CONNECT",
            0x04 => "TREE_DISCONNECT",
            0x05 => "CREATE",
            0x06 => "CLOSE",
            0x08 => "READ",
            0x09 => "WRITE",
            0x0e => "QUERY_DIRECTORY",
            0x10 => "QUERY_INFO",
            _ => "COMMAND",
        };
        let msg_id = u64::from_le_bytes(bytes[off + 24..off + 32].try_into().ok()?);
        let sess_id = u64::from_le_bytes(bytes[off + 40..off + 48].try_into().ok()?);
        fields.push(pf_kind("Command", format!("{} (0x{:04x})", cmd_name, cmd), "highlight"));
        fields.push(pf("Message ID", msg_id.to_string()));
        fields.push(pf("Session ID", format!("0x{:016x}", sess_id)));
        format!("SMB2 {} msg_id={} ({} B)", cmd_name, msg_id, bytes.len())
    } else {
        format!(
            "{} packet ({} B)",
            if is_smb2 { "SMB2" } else { "SMB1" },
            bytes.len()
        )
    };
    Some((
        summary,
        ProtocolMetaDto {
            protocol_id: "smb".to_string(),
            display_name: "SMB".to_string(),
            category: "infra".to_string(),
            signature: if is_smb2 {
                "Magic \\xfeSMB (SMB2/3)".to_string()
            } else {
                "Magic \\xffSMB (SMB1)".to_string()
            },
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_amqp(bytes: &[u8], sticky: bool) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() >= 8 && &bytes[0..4] == b"AMQP" {
        let ver = format!("{}.{}.{}.{}", bytes[4], bytes[5], bytes[6], bytes[7]);
        let fields = vec![
            pf_kind("Header", "AMQP Protocol Header", "highlight"),
            pf("Version", ver.clone()),
        ];
        return Some((
            format!("AMQP Header v{}", ver),
            ProtocolMetaDto {
                protocol_id: "amqp".to_string(),
                display_name: "AMQP".to_string(),
                category: "messaging".to_string(),
                signature: format!("Magic AMQP {}", ver),
                confidence: "high".to_string(),
                fields,
            },
        ));
    }
    if sticky && bytes.len() >= 8 {
        let ftype = bytes[0];
        let channel = u16::from_be_bytes([bytes[1], bytes[2]]);
        let size = u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]) as usize;
        if matches!(ftype, 1 | 2 | 3 | 8) && bytes.get(7 + size).copied() == Some(0xce) {
            let fname = match ftype {
                1 => "METHOD",
                2 => "HEADER",
                3 => "BODY",
                8 => "HEARTBEAT",
                _ => "FRAME",
            };
            let fields = vec![
                pf_kind("Frame Type", fname, "highlight"),
                pf("Channel", channel.to_string()),
                pf("Payload Size", format!("{} B", size)),
            ];
            return Some((
                format!("AMQP {} ch={} ({} B)", fname, channel, size),
                ProtocolMetaDto {
                    protocol_id: "amqp".to_string(),
                    display_name: "AMQP".to_string(),
                    category: "messaging".to_string(),
                    signature: format!("AMQP Frame type={} end=0xCE", ftype),
                    confidence: "high".to_string(),
                    fields,
                },
            ));
        }
    }
    None
}

fn detect_ssh(bytes: &[u8], sticky: bool) -> Option<(String, ProtocolMetaDto)> {
    if bytes.starts_with(b"SSH-2.0-") || bytes.starts_with(b"SSH-1.99-") || bytes.starts_with(b"SSH-1.5-") {
        let line = String::from_utf8_lossy(bytes).lines().next().unwrap_or("").trim().to_string();
        let fields = vec![pf_kind("Banner", line.clone(), "highlight")];
        return Some((
            truncate_chars(&line, 72),
            ProtocolMetaDto {
                protocol_id: "ssh".to_string(),
                display_name: "SSH".to_string(),
                category: "infra".to_string(),
                signature: "Banner SSH-2.0-".to_string(),
                confidence: "high".to_string(),
                fields,
            },
        ));
    }
    if sticky && bytes.len() >= 6 {
        let pkt_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let pad_len = bytes[4];
        let msg_code = bytes[5];
        let msg_name = match msg_code {
            1 => "DISCONNECT",
            20 => "KEXINIT",
            21 => "NEWKEYS",
            30..=49 => "KEX_METHOD",
            50 => "USERAUTH_REQUEST",
            51 => "USERAUTH_FAILURE",
            52 => "USERAUTH_SUCCESS",
            _ => "ENCRYPTED_OR_TRANSPORT",
        };
        let fields = vec![
            pf_kind("Message", format!("{} ({})", msg_name, msg_code), "highlight"),
            pf("Packet Length", format!("{} B (pad {})", pkt_len, pad_len)),
        ];
        return Some((
            format!("SSH {} ({} B)", msg_name, bytes.len()),
            ProtocolMetaDto {
                protocol_id: "ssh".to_string(),
                display_name: "SSH".to_string(),
                category: "infra".to_string(),
                signature: "SSH Binary Packet (sticky)".to_string(),
                confidence: "medium".to_string(),
                fields,
            },
        ));
    }
    None
}

fn detect_postgres(bytes: &[u8], sticky: bool) -> Option<(String, ProtocolMetaDto)> {
    // SSLRequest: 00 00 00 08 04 d2 16 2f
    if bytes == [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f] {
        return Some((
            "PostgreSQL SSLRequest".to_string(),
            ProtocolMetaDto {
                protocol_id: "postgres".to_string(),
                display_name: "PostgreSQL".to_string(),
                category: "database".to_string(),
                signature: "Magic 0x04d2162f (PG SSLRequest)".to_string(),
                confidence: "high".to_string(),
                fields: vec![pf_kind("Message", "SSLRequest (80877103)", "highlight")],
            },
        ));
    }
    // CancelRequest: len=16, code=80877102 (0x04d2162e)
    if bytes.len() == 16 && bytes[0..8] == [0x00, 0x00, 0x00, 0x10, 0x04, 0xd2, 0x16, 0x2e] {
        let pid = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        return Some((
            format!("PostgreSQL CancelRequest pid={}", pid),
            ProtocolMetaDto {
                protocol_id: "postgres".to_string(),
                display_name: "PostgreSQL".to_string(),
                category: "database".to_string(),
                signature: "Magic 0x04d2162e (PG CancelRequest)".to_string(),
                confidence: "high".to_string(),
                fields: vec![pf_kind("Message", "CancelRequest", "highlight"), pf("Backend PID", pid.to_string())],
            },
        ));
    }
    // StartupMessage: [len:4 BE][0x00 0x03 0x00 0x00][key\0val\0...\0]
    if bytes.len() >= 10 && bytes[4..8] == [0x00, 0x03, 0x00, 0x00] {
        let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if declared >= 8 && declared <= bytes.len() && declared <= 65535 {
            let mut fields = vec![pf_kind("Message", "StartupMessage (v3.0)", "highlight")];
            let mut parts = bytes[8..declared].split(|&b| b == 0);
            let mut user_s = String::new();
            let mut db_s = String::new();
            while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                if k.is_empty() {
                    break;
                }
                let ks = String::from_utf8_lossy(k).to_string();
                let vs = String::from_utf8_lossy(v).to_string();
                if ks == "user" {
                    user_s = vs.clone();
                } else if ks == "database" {
                    db_s = vs.clone();
                }
                fields.push(pf(&ks, vs));
            }
            return Some((
                format!("PostgreSQL Startup user={} db={}", user_s, db_s),
                ProtocolMetaDto {
                    protocol_id: "postgres".to_string(),
                    display_name: "PostgreSQL".to_string(),
                    category: "database".to_string(),
                    signature: "Magic 0x00030000 (PG Startup v3.0)".to_string(),
                    confidence: "high".to_string(),
                    fields,
                },
            ));
        }
    }
    // Typed PG v3 message: [tag:1][len:4 BE][body]
    if bytes.len() >= 5 {
        let tag = bytes[0];
        let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        let exact_or_multi = len >= 4 && 1 + len <= bytes.len() && len <= 16 * 1024 * 1024;
        if exact_or_multi {
            let body = &bytes[5..1 + len];
            // Unambiguous Query ('Q') ending in NUL with printable SQL even without sticky
            if tag == b'Q' && body.last() == Some(&0) && body.len() >= 3 && is_mostly_printable_utf8(&body[..body.len() - 1]) {
                let sql = String::from_utf8_lossy(&body[..body.len() - 1]).trim().to_string();
                return Some((
                    format!("PostgreSQL Query: {}", truncate_chars(&sql, 54)),
                    ProtocolMetaDto {
                        protocol_id: "postgres".to_string(),
                        display_name: "PostgreSQL".to_string(),
                        category: "database".to_string(),
                        signature: "PG Message 'Q' (Simple Query)".to_string(),
                        confidence: "high".to_string(),
                        fields: vec![
                            pf_kind("Message", "Simple Query (Q)", "highlight"),
                            pf_kind("SQL", truncate_chars(&sql, 512), "code"),
                        ],
                    },
                ));
            }
            if sticky {
                let mname = match tag {
                    b'P' => "Parse",
                    b'B' => "Bind",
                    b'E' => "ErrorResponse / Execute",
                    b'R' => "Authentication",
                    b'Z' => "ReadyForQuery",
                    b'T' => "RowDescription",
                    b'D' => "DataRow",
                    b'C' => "CommandComplete",
                    b'S' => "ParameterStatus",
                    b'K' => "BackendKeyData",
                    b'X' => "Terminate",
                    b'p' => "PasswordMessage",
                    _ => return None,
                };
                let mut fields = vec![
                    pf_kind("Message", format!("{} ('{}')", mname, tag as char), "highlight"),
                    pf("Length", format!("{} B", len)),
                ];
                let preview_strs = extract_ascii_strings(body, 3, 6);
                if !preview_strs.is_empty() {
                    fields.push(pf_kind("Detail", preview_strs.join(" · "), "code"));
                }
                return Some((
                    format!("PostgreSQL {} ({} B)", mname, len),
                    ProtocolMetaDto {
                        protocol_id: "postgres".to_string(),
                        display_name: "PostgreSQL".to_string(),
                        category: "database".to_string(),
                        signature: format!("PG Message '{}' (sticky)", tag as char),
                        confidence: "high".to_string(),
                        fields,
                    },
                ));
            }
        }
    }
    None
}

fn detect_mysql(bytes: &[u8], sticky: bool) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 5 {
        return None;
    }
    let pkt_len = (bytes[0] as usize) | ((bytes[1] as usize) << 8) | ((bytes[2] as usize) << 16);
    let seq = bytes[3];
    if pkt_len == 0 || 4 + pkt_len > bytes.len() {
        return None;
    }
    let payload = &bytes[4..4 + pkt_len];
    // Handshake v10: seq == 0, payload[0] == 0x0a, followed by ASCII version string ending in NUL (e.g. "8.0.36")
    if seq == 0 && payload.len() >= 15 && payload[0] == 0x0a {
        if let Some(nul_pos) = payload[1..].iter().position(|&b| b == 0) {
            if (3..=64).contains(&nul_pos) {
                let ver_bytes = &payload[1..1 + nul_pos];
                if ver_bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
                    && ver_bytes.iter().any(|b| b.is_ascii_digit())
                    && ver_bytes.contains(&b'.')
                {
                    let ver = String::from_utf8_lossy(ver_bytes).to_string();
                    let conn_id = if payload.len() >= 1 + nul_pos + 5 {
                        u32::from_le_bytes(
                            payload[1 + nul_pos + 1..1 + nul_pos + 5].try_into().unwrap_or([0; 4]),
                        )
                    } else {
                        0
                    };
                    return Some((
                        format!("MySQL Greeting v{}", ver),
                        ProtocolMetaDto {
                            protocol_id: "mysql".to_string(),
                            display_name: "MySQL".to_string(),
                            category: "database".to_string(),
                            signature: "MySQL Handshake v10 (0x0a + version\\0)".to_string(),
                            confidence: "high".to_string(),
                            fields: vec![
                                pf_kind("Packet", "Initial Handshake v10", "highlight"),
                                pf("Server Version", ver),
                                pf("Connection ID", conn_id.to_string()),
                                pf("Sequence", seq.to_string()),
                            ],
                        },
                    ));
                }
            }
        }
    }
    // COM_QUERY (0x03) with printable SQL (also works cleanly when sticky or exact SQL)
    if payload[0] == 0x03 && payload.len() >= 4 && (sticky || seq == 0) {
        let sql_bytes = &payload[1..];
        if is_mostly_printable_utf8(sql_bytes) {
            let sql = String::from_utf8_lossy(sql_bytes).trim().to_string();
            let upper = sql.to_ascii_uppercase();
            let looks_sql = sticky
                || upper.starts_with("SELECT ")
                || upper.starts_with("INSERT ")
                || upper.starts_with("UPDATE ")
                || upper.starts_with("DELETE ")
                || upper.starts_with("SHOW ")
                || upper.starts_with("SET ")
                || upper.starts_with("USE ")
                || upper.starts_with("CREATE ")
                || upper.starts_with("DROP ");
            if looks_sql {
                return Some((
                    format!("MySQL QUERY: {}", truncate_chars(&sql, 54)),
                    ProtocolMetaDto {
                        protocol_id: "mysql".to_string(),
                        display_name: "MySQL".to_string(),
                        category: "database".to_string(),
                        signature: "MySQL COM_QUERY (0x03)".to_string(),
                        confidence: "high".to_string(),
                        fields: vec![
                            pf_kind("Command", "COM_QUERY (0x03)", "highlight"),
                            pf("Sequence", seq.to_string()),
                            pf_kind("SQL", truncate_chars(&sql, 512), "code"),
                        ],
                    },
                ));
            }
        }
    }
    if sticky {
        let cmd_code = payload[0];
        let (label, detail) = match cmd_code {
            0x00 => ("OK Packet", None),
            0xff => {
                let err_code = if payload.len() >= 3 {
                    u16::from_le_bytes([payload[1], payload[2]])
                } else {
                    0
                };
                let msg = if payload.len() > 3 {
                    String::from_utf8_lossy(&payload[3..]).trim().to_string()
                } else {
                    String::new()
                };
                ("ERR Packet", Some(format!("#{} {}", err_code, msg)))
            }
            0x01 => ("COM_QUIT", None),
            0x02 => ("COM_INIT_DB", Some(String::from_utf8_lossy(&payload[1..]).to_string())),
            0x0e => ("COM_PING", None),
            0x16 => ("COM_STMT_PREPARE", Some(String::from_utf8_lossy(&payload[1..]).to_string())),
            _ => ("MySQL Packet", None),
        };
        let mut fields = vec![
            pf_kind("Packet", format!("{} (0x{:02x})", label, cmd_code), "highlight"),
            pf("Sequence", seq.to_string()),
            pf("Payload Length", format!("{} B", pkt_len)),
        ];
        if let Some(ref d) = detail {
            fields.push(pf_kind("Detail", truncate_chars(d, 256), "code"));
        }
        return Some((
            format!("MySQL {} ({} B)", label, pkt_len),
            ProtocolMetaDto {
                protocol_id: "mysql".to_string(),
                display_name: "MySQL".to_string(),
                category: "database".to_string(),
                signature: format!("MySQL Wire Frame seq={} (sticky)", seq),
                confidence: "high".to_string(),
                fields,
            },
        ));
    }
    None
}

fn detect_mongodb(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 16 {
        return None;
    }
    let msg_len = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    let req_id = i32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let resp_to = i32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let op_code = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
    if msg_len < 16 || msg_len > bytes.len() || msg_len > 48 * 1024 * 1024 {
        return None;
    }
    let op_name = match op_code {
        1 => "OP_REPLY",
        2001 => "OP_UPDATE",
        2002 => "OP_INSERT",
        2004 => "OP_QUERY",
        2005 => "OP_GET_MORE",
        2006 => "OP_DELETE",
        2012 => "OP_COMPRESSED",
        2013 => "OP_MSG",
        _ => return None,
    };
    let mut fields = vec![
        pf_kind("OpCode", format!("{} ({})", op_name, op_code), "highlight"),
        pf("Request ID", req_id.to_string()),
        pf("Response To", resp_to.to_string()),
        pf("Message Length", format!("{} B", msg_len)),
    ];
    let strs = extract_ascii_strings(&bytes[16..msg_len], 3, 8);
    if !strs.is_empty() {
        fields.push(pf_kind("BSON Strings", strs.join(" · "), "code"));
    }
    Some((
        format!("MongoDB {} req={} ({} B)", op_name, req_id, msg_len),
        ProtocolMetaDto {
            protocol_id: "mongodb".to_string(),
            display_name: "MongoDB".to_string(),
            category: "database".to_string(),
            signature: format!("Mongo Wire Header opCode={} ({})", op_code, op_name),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_memcached(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    // Binary protocol: magic 0x80 (req) or 0x81 (res), 24-byte header
    if bytes.len() >= 24 && (bytes[0] == 0x80 || bytes[0] == 0x81) {
        let opcode = bytes[1];
        let key_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let extras_len = bytes[4] as usize;
        let total_body = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if extras_len + key_len <= total_body && 24 + total_body <= bytes.len() {
            let kind = if bytes[0] == 0x80 { "Request" } else { "Response" };
            let op_name = match opcode {
                0x00 => "GET",
                0x01 => "SET",
                0x02 => "ADD",
                0x03 => "REPLACE",
                0x04 => "DELETE",
                0x05 => "INCREMENT",
                0x06 => "DECREMENT",
                0x07 => "QUIT",
                0x0a => "NOOP",
                0x0b => "VERSION",
                0x10 => "STAT",
                _ => "OP",
            };
            let key = if key_len > 0 && 24 + extras_len + key_len <= bytes.len() {
                Some(String::from_utf8_lossy(&bytes[24 + extras_len..24 + extras_len + key_len]).to_string())
            } else {
                None
            };
            let mut fields = vec![
                pf_kind("Command", format!("{} {} (0x{:02x})", op_name, kind, opcode), "highlight"),
                pf("Body Length", format!("{} B", total_body)),
            ];
            if let Some(ref k) = key {
                fields.push(pf_kind("Key", k.clone(), "code"));
            }
            return Some((
                format!(
                    "Memcached {} {}{}",
                    op_name,
                    kind,
                    key.as_deref().map(|k| format!(" key={}", k)).unwrap_or_default()
                ),
                ProtocolMetaDto {
                    protocol_id: "memcached".to_string(),
                    display_name: "Memcached".to_string(),
                    category: "database".to_string(),
                    signature: format!("Memcached Binary Magic 0x{:02x}", bytes[0]),
                    confidence: "high".to_string(),
                    fields,
                },
            ));
        }
    }
    // Text protocol
    if let Ok(text) = std::str::from_utf8(bytes) {
        let first = text.lines().next().unwrap_or("").trim_end_matches('\r');
        if first.starts_with("VALUE ")
            || first == "STORED"
            || first == "NOT_STORED"
            || first == "DELETED"
            || first.starts_with("STAT ")
            || (text.ends_with("\r\n")
                && (first.starts_with("get ")
                    || first.starts_with("gets ")
                    || first.starts_with("set ")
                    || first.starts_with("add ")
                    || first.starts_with("replace ")
                    || first.starts_with("delete ")
                    || first == "stats"
                    || first == "version"))
        {
            return Some((
                format!("Memcached {}", truncate_chars(first, 56)),
                ProtocolMetaDto {
                    protocol_id: "memcached".to_string(),
                    display_name: "Memcached".to_string(),
                    category: "database".to_string(),
                    signature: "Memcached ASCII Command".to_string(),
                    confidence: "medium".to_string(),
                    fields: vec![pf_kind("Command", truncate_chars(first, 128), "highlight")],
                },
            ));
        }
    }
    None
}

fn detect_redis_resp(bytes: &[u8], sticky: Option<&str>) -> Option<(String, ProtocolMetaDto)> {
    if matches!(sticky, Some("pop3" | "imap" | "smtp" | "ftp")) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.contains("\r\n") {
        return None;
    }
    let first_byte = bytes[0];
    match first_byte {
        b'*' => {
            let mut lines = text.split("\r\n");
            let count_line = lines.next()?;
            let count: i64 = count_line.strip_prefix('*')?.parse().ok()?;
            if !(0..=10000).contains(&count) {
                return None;
            }
            let mut args = Vec::new();
            for _ in 0..count.min(32) {
                let len_line = lines.next()?;
                if let Some(bulk_len_s) = len_line.strip_prefix('$') {
                    let blen: i64 = bulk_len_s.parse().ok()?;
                    if blen < 0 {
                        args.push("(nil)".to_string());
                    } else {
                        let val = lines.next().unwrap_or("");
                        args.push(val.to_string());
                    }
                } else {
                    args.push(len_line.to_string());
                }
            }
            if args.is_empty() && count > 0 {
                return None;
            }
            let cmd = args.first().map(|s| s.to_ascii_uppercase()).unwrap_or_else(|| "ARRAY".to_string());
            let rest = if args.len() > 1 { args[1..].join(" ") } else { String::new() };
            let mut fields = vec![
                pf_kind("Command", cmd.clone(), "highlight"),
                pf("Elements", count.to_string()),
            ];
            if !rest.is_empty() {
                let is_secret = cmd == "AUTH";
                fields.push(pf_kind(
                    "Arguments",
                    truncate_chars(&rest, 256),
                    if is_secret { "secret" } else { "code" },
                ));
            }
            Some((
                format!("Redis {} {}", cmd, truncate_chars(&rest, 48)).trim().to_string(),
                ProtocolMetaDto {
                    protocol_id: "redis".to_string(),
                    display_name: "Redis (RESP)".to_string(),
                    category: "database".to_string(),
                    signature: format!("RESP Array ({})", count_line),
                    confidence: "high".to_string(),
                    fields,
                },
            ))
        }
        b'+' | b'-' | b':' | b'$' => {
            if !text.ends_with("\r\n") {
                return None;
            }
            let first_line = text.split("\r\n").next()?;
            let (kind_name, val) = match first_byte {
                b'+' => {
                    let v = first_line.strip_prefix('+')?;
                    // Avoid matching empty '+', POP3 "+OK ..." banners, or multi-line POP3 "+OK\r\n..." responses as Redis
                    if v.is_empty() || v.starts_with("OK ") || (v == "OK" && bytes.len() > 5) {
                        return None;
                    }
                    ("Simple String (+)", v.to_string())
                }
                b'-' => {
                    let v = first_line.strip_prefix('-')?;
                    if v.is_empty() {
                        return None;
                    }
                    ("Error (-)", v.to_string())
                }
                b':' => {
                    let v = first_line.strip_prefix(':')?;
                    let _: i64 = v.parse().ok()?;
                    ("Integer (:)", v.to_string())
                }
                b'$' => {
                    let n: i64 = first_line.strip_prefix('$')?.parse().ok()?;
                    let body = if n < 0 {
                        "(nil)".to_string()
                    } else {
                        text.split("\r\n").nth(1).unwrap_or("").to_string()
                    };
                    ("Bulk String ($)", body)
                }
                _ => return None,
            };
            Some((
                format!("Redis {} {}", first_byte as char, truncate_chars(&val, 54)),
                ProtocolMetaDto {
                    protocol_id: "redis".to_string(),
                    display_name: "Redis (RESP)".to_string(),
                    category: "database".to_string(),
                    signature: format!("RESP {}", kind_name),
                    confidence: "high".to_string(),
                    fields: vec![
                        pf_kind("Type", kind_name, "highlight"),
                        pf_kind("Value", truncate_chars(&val, 256), "code"),
                    ],
                },
            ))
        }
        _ => None,
    }
}

fn detect_stomp(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let first = text.lines().next()?.trim_end_matches('\r');
    if !matches!(
        first,
        "CONNECT" | "STOMP" | "CONNECTED" | "SEND" | "SUBSCRIBE" | "UNSUBSCRIBE" | "ACK" | "NACK" | "MESSAGE" | "RECEIPT" | "ERROR" | "DISCONNECT"
    ) {
        return None;
    }
    if !bytes.contains(&0) && !text.contains(':') {
        return None;
    }
    let mut fields = vec![pf_kind("Command", first, "highlight")];
    for line in text.lines().skip(1) {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            fields.push(pf(k.trim(), truncate_chars(v.trim(), 128)));
        }
    }
    Some((
        format!("STOMP {} ({} B)", first, bytes.len()),
        ProtocolMetaDto {
            protocol_id: "stomp".to_string(),
            display_name: "STOMP".to_string(),
            category: "messaging".to_string(),
            signature: format!("STOMP Frame {}", first),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_dns_tcp(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 14 {
        return None;
    }
    let tcp_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if tcp_len < 12 || 2 + tcp_len != bytes.len() {
        return None;
    }
    let dns = &bytes[2..];
    let txid = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let qd = u16::from_be_bytes([dns[4], dns[5]]);
    let an = u16::from_be_bytes([dns[6], dns[7]]);
    if qd == 0 || qd > 16 || an > 128 {
        return None;
    }
    // Parse first QNAME strictly
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < dns.len() {
        let l = dns[pos] as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if l > 63 || pos + l > dns.len() {
            return None;
        }
        let lbl = &dns[pos..pos + l];
        if !lbl.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return None;
        }
        labels.push(String::from_utf8_lossy(lbl).to_string());
        pos += l;
    }
    if labels.is_empty() || pos + 4 > dns.len() {
        return None;
    }
    let qname = labels.join(".");
    let qtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
    let qclass = u16::from_be_bytes([dns[pos + 2], dns[pos + 3]]);
    if qclass != 1 && qclass != 3 && qclass != 4 && qclass != 255 {
        return None;
    }
    let qr = if (flags & 0x8000) != 0 { "Response" } else { "Query" };
    let qtype_name = match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    };
    let fields = vec![
        pf_kind("Type", format!("DNS {}", qr), "highlight"),
        pf_kind("Domain", qname.clone(), "highlight"),
        pf("QTYPE", format!("{} ({})", qtype_name, qtype)),
        pf("TXID", format!("0x{:04x}", txid)),
        pf("Counts", format!("QD={} AN={}", qd, an)),
    ];
    Some((
        format!("DNS {} {} {}", qr, qtype_name, qname),
        ProtocolMetaDto {
            protocol_id: "dns".to_string(),
            display_name: "DNS (TCP)".to_string(),
            category: "infra".to_string(),
            signature: format!("TCP-DNS len={} QD={} QNAME", tcp_len, qd),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn read_ber_len(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    if (first & 0x80) == 0 {
        return Some(first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || *pos + count > bytes.len() {
        return None;
    }
    let mut val = 0usize;
    for _ in 0..count {
        val = (val << 8) | (bytes[*pos] as usize);
        *pos += 1;
    }
    Some(val)
}

fn detect_ldap(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 7 || bytes[0] != 0x30 {
        return None;
    }
    let mut pos = 1usize;
    let seq_len = read_ber_len(bytes, &mut pos)?;
    if pos + seq_len != bytes.len() {
        return None;
    }
    // MessageID: INTEGER (0x02)
    if bytes.get(pos).copied()? != 0x02 {
        return None;
    }
    pos += 1;
    let id_len = read_ber_len(bytes, &mut pos)?;
    if id_len == 0 || id_len > 4 || pos + id_len >= bytes.len() {
        return None;
    }
    let mut msg_id: u32 = 0;
    for _ in 0..id_len {
        msg_id = (msg_id << 8) | (bytes[pos] as u32);
        pos += 1;
    }
    let op_tag = *bytes.get(pos)?;
    let op_name = match op_tag {
        0x60 => "BindRequest",
        0x61 => "BindResponse",
        0x42 => "UnbindRequest",
        0x63 => "SearchRequest",
        0x64 => "SearchResEntry",
        0x65 => "SearchResDone",
        0x66 => "ModifyRequest",
        0x67 => "ModifyResponse",
        0x68 => "AddRequest",
        0x69 => "AddResponse",
        0x4a => "DelRequest",
        0x77 => "ExtendedRequest",
        0x78 => "ExtendedResponse",
        _ => return None,
    };
    let mut fields = vec![
        pf_kind("Operation", format!("{} (0x{:02x})", op_name, op_tag), "highlight"),
        pf("Message ID", msg_id.to_string()),
    ];
    let strs = extract_ascii_strings(&bytes[pos..], 3, 6);
    if !strs.is_empty() {
        fields.push(pf_kind("DN / Attributes", strs.join(" · "), "code"));
    }
    Some((
        format!("LDAP {} id={} ({} B)", op_name, msg_id, bytes.len()),
        ProtocolMetaDto {
            protocol_id: "ldap".to_string(),
            display_name: "LDAP".to_string(),
            category: "infra".to_string(),
            signature: format!("ASN.1 BER 0x30 → 0x02 → 0x{:02x} ({})", op_tag, op_name),
            confidence: "high".to_string(),
            fields,
        },
    ))
}

fn detect_mail_or_ftp(bytes: &[u8], sticky: Option<&str>) -> Option<(String, ProtocolMetaDto)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let first = text.lines().next()?.trim_end_matches('\r');
    let upper = first.to_ascii_uppercase();
    let first_line_crlf = text.find("\r\n").is_some_and(|idx| idx == first.len());

    let try_smtp = || -> Option<(String, ProtocolMetaDto)> {
        if upper.starts_with("EHLO ")
            || upper.starts_with("HELO ")
            || upper.starts_with("MAIL FROM:")
            || upper.starts_with("RCPT TO:")
            || upper == "STARTTLS"
            || upper == "DATA"
            || (upper.starts_with("220 ") && (upper.contains("SMTP") || upper.contains("ESMTP")))
            || (sticky == Some("smtp")
                && (upper.starts_with("AUTH ")
                    || upper.starts_with("250")
                    || upper.starts_with("354")
                    || upper.starts_with("235")
                    || upper.starts_with("535")
                    || upper == "QUIT"))
        {
            return Some((
                format!("SMTP {}", truncate_chars(first, 60)),
                ProtocolMetaDto {
                    protocol_id: "smtp".to_string(),
                    display_name: "SMTP".to_string(),
                    category: "infra".to_string(),
                    signature: "SMTP Command / Reply".to_string(),
                    confidence: "high".to_string(),
                    fields: vec![pf_kind("Line", truncate_chars(first, 128), "highlight")],
                },
            ));
        }
        None
    };

    let try_ftp = || -> Option<(String, ProtocolMetaDto)> {
        if (upper.starts_with("220 ") && upper.contains("FTP"))
            || upper == "PASV"
            || upper == "EPSV"
            || upper == "SYST"
            || upper == "FEAT"
            || (sticky != Some("pop3") && upper.starts_with("RETR "))
            || upper.starts_with("STOR ")
            || upper.starts_with("CWD ")
            || upper.starts_with("PORT ")
            || (sticky == Some("ftp")
                && (upper.starts_with("USER ")
                    || upper.starts_with("PASS ")
                    || upper.starts_with("230 ")
                    || upper.starts_with("331 ")
                    || upper.starts_with("530 ")
                    || upper.starts_with("227 ")
                    || upper == "LIST"
                    || upper == "PWD"))
        {
            let kind = if upper.starts_with("USER ") || upper.starts_with("PASS ") {
                "secret"
            } else {
                "highlight"
            };
            return Some((
                format!("FTP {}", truncate_chars(first, 60)),
                ProtocolMetaDto {
                    protocol_id: "ftp".to_string(),
                    display_name: "FTP".to_string(),
                    category: "infra".to_string(),
                    signature: "FTP Command / Reply".to_string(),
                    confidence: "high".to_string(),
                    fields: vec![pf_kind("Line", truncate_chars(first, 128), kind)],
                },
            ));
        }
        None
    };

    let try_imap = || -> Option<(String, ProtocolMetaDto)> {
        let mut parts = first.split_whitespace();
        let tag = parts.next();
        let raw_cmd = parts.next();
        let imap_tagged_word = raw_cmd.map(|c| c.to_ascii_uppercase());
        let has_imap_tag = tag
            .map(|t| {
                !t.is_empty()
                    && t.len() <= 12
                    && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
            })
            .unwrap_or(false);
        let has_strict_imap_tag =
            has_imap_tag && tag.is_some_and(|t| t.bytes().any(|b| b.is_ascii_digit()));
        if (upper.starts_with("* OK") && upper.contains("IMAP"))
            || (sticky == Some("imap")
                && (upper.starts_with("* ")
                    || upper.starts_with("+ ")
                    || upper.contains(" LOGIN ")
                    || upper.contains(" SELECT ")
                    || upper.contains(" FETCH ")
                    || upper.contains(" CAPABILITY")
                    || (has_imap_tag
                        && matches!(
                            imap_tagged_word.as_deref(),
                            Some(
                                "OK" | "NO"
                                    | "BAD"
                                    | "BYE"
                                    | "PREAUTH"
                                    | "LOGOUT"
                                    | "NOOP"
                                    | "STATUS"
                                    | "LIST"
                                    | "LSUB"
                                    | "STORE"
                                    | "SEARCH"
                                    | "APPEND"
                                    | "UID"
                                    | "IDLE"
                                    | "AUTHENTICATE"
                            )
                        ))))
            || (first_line_crlf
                && has_strict_imap_tag
                && matches!(
                    raw_cmd,
                    Some("CAPABILITY" | "LOGIN" | "SELECT" | "EXAMINE" | "FETCH" | "LOGOUT")
                ))
        {
            return Some((
                format!("IMAP {}", truncate_chars(first, 60)),
                ProtocolMetaDto {
                    protocol_id: "imap".to_string(),
                    display_name: "IMAP".to_string(),
                    category: "infra".to_string(),
                    signature: "IMAP Tagged / Untagged Line".to_string(),
                    confidence: "high".to_string(),
                    fields: vec![pf_kind("Line", truncate_chars(first, 128), "highlight")],
                },
            ));
        }
        None
    };

    let try_pop3 = || -> Option<(String, ProtocolMetaDto)> {
        if upper.starts_with("+OK ")
            || upper == "+OK"
            || upper.starts_with("APOP ")
            || upper == "UIDL"
            || (sticky == Some("pop3")
                && (upper.starts_with("USER ")
                    || upper.starts_with("PASS ")
                    || upper.starts_with("-ERR")
                    || upper == "STAT"
                    || upper == "LIST"
                    || upper == "QUIT"
                    || upper == "NOOP"
                    || upper.starts_with("RETR ")
                    || upper.starts_with("DELE ")
                    || upper.starts_with("TOP ")))
        {
            return Some((
                format!("POP3 {}", truncate_chars(first, 60)),
                ProtocolMetaDto {
                    protocol_id: "pop3".to_string(),
                    display_name: "POP3".to_string(),
                    category: "infra".to_string(),
                    signature: "POP3 Status / Command".to_string(),
                    confidence: "medium".to_string(),
                    fields: vec![pf_kind("Line", truncate_chars(first, 128), "highlight")],
                },
            ));
        }
        None
    };

    // Dispatch active sticky protocol first so shared commands (e.g. POP3 vs FTP `RETR`)
    // never hijack an established connection.
    match sticky {
        Some("smtp") => {
            if let Some(m) = try_smtp() {
                return Some(m);
            }
        }
        Some("ftp") => {
            if let Some(m) = try_ftp() {
                return Some(m);
            }
        }
        Some("imap") => {
            if let Some(m) = try_imap() {
                return Some(m);
            }
        }
        Some("pop3") => {
            if let Some(m) = try_pop3() {
                return Some(m);
            }
        }
        _ => {}
    }

    None.or_else(try_smtp)
        .or_else(try_ftp)
        .or_else(try_imap)
        .or_else(try_pop3)
}

fn detect_stun(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    // RFC 5389 STUN: top two bits must be 00, magic cookie 0x2112A442 at bytes 4..8,
    // 20-byte header + 4-byte aligned message length matching payload size.
    if bytes.len() < 20 || (bytes[0] & 0xc0) != 0 || &bytes[4..8] != &[0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let msg_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    let msg_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if msg_len % 4 != 0 || 20 + msg_len != bytes.len() {
        return None;
    }
    let type_name = match msg_type {
        0x0001 => "Binding Request",
        0x0101 => "Binding Success Response",
        0x0111 => "Binding Error Response",
        0x0003 => "Allocate Request",
        0x0103 => "Allocate Success Response",
        0x0113 => "Allocate Error Response",
        0x0004 => "Refresh Request",
        0x0008 => "CreatePermission Request",
        _ => "Message",
    };
    let txid = bytes_to_hex(&bytes[8..20], 12);
    Some((
        format!("STUN {} (0x{:04x}, {} B)", type_name, msg_type, bytes.len()),
        ProtocolMetaDto {
            protocol_id: "stun".to_string(),
            display_name: "STUN / TURN".to_string(),
            category: "infra".to_string(),
            signature: format!("RFC5389 Cookie 0x2112a442 type=0x{:04x}", msg_type),
            confidence: "high".to_string(),
            fields: vec![
                pf_kind("Type", format!("{} (0x{:04x})", type_name, msg_type), "highlight"),
                pf("Payload Length", format!("{} B", msg_len)),
                pf_kind("Transaction ID", txid, "code"),
            ],
        },
    ))
}

fn detect_socks(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    // SOCKS5 greeting: [0x05][nmethods][methods...]
    if bytes.len() >= 3 && bytes[0] == 0x05 && bytes[1] >= 1 && (2 + bytes[1] as usize) == bytes.len() && bytes[2..].iter().all(|&m| m <= 0x09 || m == 0xff) {
        return Some((
            format!("SOCKS5 Greeting ({} auth methods)", bytes[1]),
            ProtocolMetaDto {
                protocol_id: "socks".to_string(),
                display_name: "SOCKS4 / 5".to_string(),
                category: "transport".to_string(),
                signature: format!("SOCKS5 Greeting 0x05 0x{:02x}", bytes[1]),
                confidence: "medium".to_string(),
                fields: vec![
                    pf_kind("Version", "SOCKS5", "highlight"),
                    pf("Auth Methods", bytes_to_hex(&bytes[2..], 16)),
                ],
            },
        ));
    }
    // SOCKS5 CONNECT request: [0x05][0x01][0x00][atyp=1|3|4]...
    if bytes.len() >= 10 && bytes[0] == 0x05 && bytes[1] == 0x01 && bytes[2] == 0x00 && matches!(bytes[3], 1 | 3 | 4) {
        let target = match bytes[3] {
            1 if bytes.len() == 10 => Some(format!(
                "{}.{}.{}.{}:{}",
                bytes[4], bytes[5], bytes[6], bytes[7],
                u16::from_be_bytes([bytes[8], bytes[9]])
            )),
            3 => {
                let dlen = bytes[4] as usize;
                if bytes.len() == 7 + dlen {
                    let dom = String::from_utf8_lossy(&bytes[5..5 + dlen]);
                    let p = u16::from_be_bytes([bytes[5 + dlen], bytes[6 + dlen]]);
                    Some(format!("{}:{}", dom, p))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(t) = target {
            return Some((
                format!("SOCKS5 CONNECT {}", t),
                ProtocolMetaDto {
                    protocol_id: "socks".to_string(),
                    display_name: "SOCKS4 / 5".to_string(),
                    category: "transport".to_string(),
                    signature: "SOCKS5 CONNECT 0x05 0x01 0x00".to_string(),
                    confidence: "high".to_string(),
                    fields: vec![
                        pf_kind("Command", "SOCKS5 CONNECT", "highlight"),
                        pf_kind("Target", t, "code"),
                    ],
                },
            ));
        }
    }
    None
}

fn detect_json_or_jsonrpc(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if !(text.starts_with('{') && text.ends_with('}')) && !(text.starts_with('[') && text.ends_with(']')) {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(text).ok()?;
    if let Some(obj) = val.as_object() {
        if obj.contains_key("jsonrpc") || (obj.contains_key("method") && obj.contains_key("id")) {
            let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("response");
            let id = obj.get("id").map(|v| v.to_string()).unwrap_or_else(|| "null".to_string());
            let mut fields = vec![
                pf_kind("Method", method, "highlight"),
                pf("ID", id.clone()),
            ];
            if let Some(err) = obj.get("error") {
                fields.push(pf_kind("Error", truncate_chars(&err.to_string(), 200), "highlight"));
            }
            let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| text.to_string());
            fields.push(pf_kind("JSON", truncate_chars(&pretty, 1024), "code"));
            return Some((
                format!("JSON-RPC {} id={}", method, id),
                ProtocolMetaDto {
                    protocol_id: "jsonrpc".to_string(),
                    display_name: "JSON-RPC".to_string(),
                    category: "web".to_string(),
                    signature: "JSON-RPC 2.0 Object".to_string(),
                    confidence: "high".to_string(),
                    fields,
                },
            ));
        }
        let keys: Vec<&str> = obj.keys().take(8).map(|s| s.as_str()).collect();
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| text.to_string());
        return Some((
            format!("JSON {{{}}} ({} B)", truncate_chars(&keys.join(", "), 44), bytes.len()),
            ProtocolMetaDto {
                protocol_id: "json".to_string(),
                display_name: "JSON".to_string(),
                category: "serialization".to_string(),
                signature: format!("JSON Object ({} keys)", obj.len()),
                confidence: "high".to_string(),
                fields: vec![
                    pf("Keys", keys.join(", ")),
                    pf_kind("Formatted", truncate_chars(&pretty, 1024), "code"),
                ],
            },
        ));
    }
    if let Some(arr) = val.as_array() {
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| text.to_string());
        return Some((
            format!("JSON Array [{} items] ({} B)", arr.len(), bytes.len()),
            ProtocolMetaDto {
                protocol_id: "json".to_string(),
                display_name: "JSON".to_string(),
                category: "serialization".to_string(),
                signature: format!("JSON Array ({} items)", arr.len()),
                confidence: "high".to_string(),
                fields: vec![pf_kind("Formatted", truncate_chars(&pretty, 1024), "code")],
            },
        ));
    }
    None
}

fn decode_msgpack_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Option<serde_json::Value> {
    if depth > 6 || *pos >= bytes.len() {
        return None;
    }
    let b = bytes[*pos];
    *pos += 1;
    match b {
        0x00..=0x7f => Some(serde_json::Value::from(b)),
        0xe0..=0xff => Some(serde_json::Value::from(b as i8)),
        0xc0 => Some(serde_json::Value::Null),
        0xc2 => Some(serde_json::Value::Bool(false)),
        0xc3 => Some(serde_json::Value::Bool(true)),
        0xcc => {
            let v = *bytes.get(*pos)?;
            *pos += 1;
            Some(serde_json::Value::from(v))
        }
        0xcd => {
            if *pos + 2 > bytes.len() { return None; }
            let v = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
            *pos += 2;
            Some(serde_json::Value::from(v))
        }
        0xce => {
            if *pos + 4 > bytes.len() { return None; }
            let v = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().ok()?);
            *pos += 4;
            Some(serde_json::Value::from(v))
        }
        0xa0..=0xbf => {
            let len = (b & 0x1f) as usize;
            if *pos + len > bytes.len() { return None; }
            let s = std::str::from_utf8(&bytes[*pos..*pos + len]).ok()?.to_string();
            *pos += len;
            Some(serde_json::Value::String(s))
        }
        0xd9 => {
            let len = *bytes.get(*pos)? as usize;
            *pos += 1;
            if *pos + len > bytes.len() { return None; }
            let s = std::str::from_utf8(&bytes[*pos..*pos + len]).ok()?.to_string();
            *pos += len;
            Some(serde_json::Value::String(s))
        }
        0x80..=0x8f => {
            let len = (b & 0x0f) as usize;
            let mut map = serde_json::Map::new();
            for _ in 0..len {
                let k = decode_msgpack_value(bytes, pos, depth + 1)?;
                let ks = match k {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                };
                let v = decode_msgpack_value(bytes, pos, depth + 1)?;
                map.insert(ks, v);
            }
            Some(serde_json::Value::Object(map))
        }
        0x90..=0x9f => {
            let len = (b & 0x0f) as usize;
            let mut arr = Vec::with_capacity(len);
            for _ in 0..len {
                arr.push(decode_msgpack_value(bytes, pos, depth + 1)?);
            }
            Some(serde_json::Value::Array(arr))
        }
        _ => None,
    }
}

fn detect_msgpack(bytes: &[u8]) -> Option<(String, ProtocolMetaDto)> {
    if bytes.len() < 4 || is_mostly_printable_utf8(bytes) {
        return None;
    }
    // Require top-level fixmap (0x81..=0x8f) or fixarray (0x91..=0x9f) consuming 100% of bytes
    if !matches!(bytes[0], 0x81..=0x8f | 0x91..=0x9f) {
        return None;
    }
    let mut pos = 0usize;
    let val = decode_msgpack_value(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return None;
    }
    let has_string_key = match &val {
        serde_json::Value::Object(m) => m.keys().any(|k| !k.is_empty() && k.chars().all(|c| !c.is_control())),
        serde_json::Value::Array(a) => a.iter().any(|v| v.as_str().map(|s| !s.is_empty()).unwrap_or(false)),
        _ => false,
    };
    if !has_string_key {
        return None;
    }
    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    Some((
        format!("MessagePack ({} B)", bytes.len()),
        ProtocolMetaDto {
            protocol_id: "msgpack".to_string(),
            display_name: "MessagePack".to_string(),
            category: "serialization".to_string(),
            signature: format!("MsgPack Container 0x{:02x}", bytes[0]),
            confidence: "medium".to_string(),
            fields: vec![pf_kind("Decoded", truncate_chars(&pretty, 1024), "code")],
        },
    ))
}

/// Strict MQTT check used in auto-detection so arbitrary 2-byte binary or LDAP (0x30) is never misclassified.
pub fn parse_mqtt_packet_strict(bytes: &[u8], allow_short_control: bool) -> Option<MqttPacketDto> {
    let m = parse_mqtt_packet(bytes)?;
    if m.total_length != bytes.len() {
        return None;
    }
    match m.packet_type_code {
        1 => Some(m), // CONNECT already verified MQTT/MQIsdp magic
        3 => {
            // PUBLISH: require reasonable topic (no whitespace/control, valid length)
            let topic = m.topic.as_deref()?;
            if topic.is_empty() || topic.len() > 256 || topic.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return None;
            }
            if !allow_short_control && !topic.contains('/') && topic.len() < 3 {
                return None;
            }
            Some(m)
        }
        8 | 10 => Some(m), // SUBSCRIBE / UNSUBSCRIBE require valid topic filters
        _ if allow_short_control => Some(m),
        _ => None,
    }
}

fn is_strong_protobuf_candidate(fields: &[ProtobufFieldDto]) -> bool {
    if fields.is_empty() {
        return false;
    }
    let has_meaningful_ld = fields.iter().any(|f| {
        f.string_value.as_ref().map(|s| s.len() >= 2).unwrap_or(false)
            || f.nested.as_ref().map(|n| !n.is_empty()).unwrap_or(false)
    });
    has_meaningful_ld || (fields.len() >= 2 && fields.iter().all(|f| f.field_number <= 1000))
}

pub fn inspect_payload(bytes: &[u8], protocol_hint: &str) -> ProtocolInspectionDto {
    inspect_payload_with_context(bytes, protocol_hint, None)
}

pub fn inspect_payload_with_context(
    bytes: &[u8],
    protocol_hint: &str,
    conn_protocol: Option<&str>,
) -> ProtocolInspectionDto {
    let hint = protocol_hint.trim().to_ascii_lowercase();
    let hex_preview = bytes_to_hex(bytes, 512);
    let text_utf8 = decode_utf8_preview(bytes);
    let text_euckr = decode_euckr_preview(bytes);
    let sticky = conn_protocol.map(|s| s.trim().to_ascii_lowercase());
    let sticky_ref = sticky.as_deref();

    if bytes.is_empty() {
        return ProtocolInspectionDto {
            detected_protocol: "binary".to_string(),
            summary: "Empty (0 B)".to_string(),
            byte_len: 0,
            hex_preview,
            text_utf8,
            text_euckr,
            mqtt: None,
            grpc: None,
            protobuf: None,
            meta: None,
        };
    }

    // Explicit manual overrides ("mqtt", "grpc", "protobuf")
    if hint == "mqtt" {
        if let Some(m) = parse_mqtt_packet(bytes) {
            let summary = summarize_mqtt(&m);
            let meta = mqtt_meta(&m);
            return ProtocolInspectionDto {
                detected_protocol: "mqtt".to_string(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: Some(m),
                grpc: None,
                protobuf: None,
                meta: Some(meta),
            };
        }
    } else if hint == "grpc" {
        if let Some(g) = parse_grpc_frame(bytes) {
            let summary = format!(
                "gRPC frame ({} fields, {} B{})",
                g.fields.len(),
                g.frame_length,
                if g.compressed { ", compressed" } else { "" }
            );
            let meta = ProtocolMetaDto {
                protocol_id: "grpc".to_string(),
                display_name: "gRPC".to_string(),
                category: "web".to_string(),
                signature: format!("5-Byte gRPC Length-Prefixed Frame ({} B)", g.frame_length),
                confidence: "high".to_string(),
                fields: vec![
                    pf_kind("Compressed", g.compressed.to_string(), "meta"),
                    pf("Fields", g.fields.len().to_string()),
                ],
            };
            return ProtocolInspectionDto {
                detected_protocol: "grpc".to_string(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: None,
                grpc: Some(g),
                protobuf: None,
                meta: Some(meta),
            };
        }
    } else if hint == "protobuf" {
        if let Some(pb) = parse_protobuf_fields(bytes, 0) {
            let summary = format!("Protobuf ({} fields, {} B)", pb.len(), bytes.len());
            let meta = ProtocolMetaDto {
                protocol_id: "protobuf".to_string(),
                display_name: "Protobuf".to_string(),
                category: "serialization".to_string(),
                signature: format!("Protobuf Wire Tags ({} fields)", pb.len()),
                confidence: "high".to_string(),
                fields: vec![pf("Fields", pb.len().to_string())],
            };
            return ProtocolInspectionDto {
                detected_protocol: "protobuf".to_string(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: None,
                grpc: None,
                protobuf: Some(pb),
                meta: Some(meta),
            };
        }
    }

    // Automatic Wire-Signature DPI Pipeline (priority ordered to eliminate false positives)
    if hint != "raw" {
        // 1. Unambiguous magic-byte / wire-header protocols
        let detected_generic: Option<(String, ProtocolMetaDto)> = None
            .or_else(|| detect_http2(bytes, sticky_ref == Some("http2")))
            .or_else(|| detect_tls_record(bytes))
            .or_else(|| detect_smb(bytes))
            .or_else(|| detect_amqp(bytes, sticky_ref == Some("amqp")))
            .or_else(|| detect_ssh(bytes, sticky_ref == Some("ssh")))
            .or_else(|| detect_postgres(bytes, sticky_ref == Some("postgres")))
            .or_else(|| detect_mysql(bytes, sticky_ref == Some("mysql")))
            .or_else(|| detect_mongodb(bytes))
            .or_else(|| detect_memcached(bytes))
            .or_else(|| detect_http1(bytes))
            .or_else(|| {
                if sticky_ref == Some("websocket") {
                    detect_websocket_frame(bytes)
                } else {
                    None
                }
            })
            .or_else(|| detect_stomp(bytes))
            .or_else(|| {
                if matches!(sticky_ref, Some("pop3" | "imap" | "smtp" | "ftp")) {
                    detect_mail_or_ftp(bytes, sticky_ref)
                } else {
                    None
                }
            })
            .or_else(|| detect_redis_resp(bytes, sticky_ref))
            .or_else(|| detect_mail_or_ftp(bytes, sticky_ref))
            .or_else(|| detect_stun(bytes))
            .or_else(|| detect_dns_tcp(bytes))
            .or_else(|| detect_ldap(bytes))
            .or_else(|| detect_socks(bytes))
            .or_else(|| detect_json_or_jsonrpc(bytes));

        if let Some((summary, meta)) = detected_generic {
            return ProtocolInspectionDto {
                detected_protocol: meta.protocol_id.clone(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: None,
                grpc: None,
                protobuf: None,
                meta: Some(meta),
            };
        }

        // 2. Strict MQTT
        if let Some(m) = parse_mqtt_packet_strict(bytes, sticky_ref == Some("mqtt")) {
            let summary = summarize_mqtt(&m);
            let meta = mqtt_meta(&m);
            return ProtocolInspectionDto {
                detected_protocol: "mqtt".to_string(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: Some(m),
                grpc: None,
                protobuf: None,
                meta: Some(meta),
            };
        }

        // 3. Strict gRPC
        if let Some(g) = parse_grpc_frame(bytes) {
            if g.total_length == bytes.len() && (g.compressed || is_strong_protobuf_candidate(&g.fields)) {
                let summary = format!(
                    "gRPC frame ({} fields, {} B{})",
                    g.fields.len(),
                    g.frame_length,
                    if g.compressed { ", compressed" } else { "" }
                );
                let meta = ProtocolMetaDto {
                    protocol_id: "grpc".to_string(),
                    display_name: "gRPC".to_string(),
                    category: "web".to_string(),
                    signature: format!("5-Byte gRPC Length-Prefixed Frame ({} B)", g.frame_length),
                    confidence: "high".to_string(),
                    fields: vec![
                        pf("Compressed", g.compressed.to_string()),
                        pf("Fields", g.fields.len().to_string()),
                    ],
                };
                return ProtocolInspectionDto {
                    detected_protocol: "grpc".to_string(),
                    summary,
                    byte_len: bytes.len(),
                    hex_preview,
                    text_utf8,
                    text_euckr,
                    mqtt: None,
                    grpc: Some(g),
                    protobuf: None,
                    meta: Some(meta),
                };
            }
        }

        // 4. MessagePack
        if let Some((summary, meta)) = detect_msgpack(bytes) {
            return ProtocolInspectionDto {
                detected_protocol: "msgpack".to_string(),
                summary,
                byte_len: bytes.len(),
                hex_preview,
                text_utf8,
                text_euckr,
                mqtt: None,
                grpc: None,
                protobuf: None,
                meta: Some(meta),
            };
        }

        // 5. Strict schema-less Protobuf (never on printable UTF-8 text)
        if !is_mostly_printable_utf8(bytes) {
            if let Some(pb) = parse_protobuf_fields(bytes, 0) {
                if is_strong_protobuf_candidate(&pb) {
                    let summary = format!("Protobuf ({} fields, {} B)", pb.len(), bytes.len());
                    let meta = ProtocolMetaDto {
                        protocol_id: "protobuf".to_string(),
                        display_name: "Protobuf".to_string(),
                        category: "serialization".to_string(),
                        signature: format!("Protobuf Wire Tags ({} fields)", pb.len()),
                        confidence: "medium".to_string(),
                        fields: vec![pf("Fields", pb.len().to_string())],
                    };
                    return ProtocolInspectionDto {
                        detected_protocol: "protobuf".to_string(),
                        summary,
                        byte_len: bytes.len(),
                        hex_preview,
                        text_utf8,
                        text_euckr,
                        mqtt: None,
                        grpc: None,
                        protobuf: Some(pb),
                        meta: Some(meta),
                    };
                }
            }
        }
    }

    // 6. Universal Fallback: UTF-8 Text (char-safe truncation!) or Raw Binary (with magic prefix, entropy & strings)
    if is_mostly_printable_utf8(bytes) {
        let first_line = text_utf8.lines().next().unwrap_or("").trim();
        let clipped = truncate_chars(first_line, 64);
        let line_count = text_utf8.lines().count().max(1);
        let summary = if clipped.is_empty() {
            format!("Text ({} B)", bytes.len())
        } else {
            clipped
        };
        let meta = ProtocolMetaDto {
            protocol_id: "text".to_string(),
            display_name: "Plaintext".to_string(),
            category: "raw".to_string(),
            signature: "Printable UTF-8 Stream".to_string(),
            confidence: "low".to_string(),
            fields: vec![
                pf("Length", format!("{} B ({} lines)", bytes.len(), line_count)),
                pf_kind("Preview", truncate_chars(first_line, 160), "code"),
            ],
        };
        ProtocolInspectionDto {
            detected_protocol: "text".to_string(),
            summary,
            byte_len: bytes.len(),
            hex_preview,
            text_utf8,
            text_euckr,
            mqtt: None,
            grpc: None,
            protobuf: None,
            meta: Some(meta),
        }
    } else {
        let entropy = shannon_entropy(bytes);
        let ent_note = if entropy >= 7.2 {
            "High (encrypted / compressed)"
        } else if entropy >= 5.0 {
            "Medium (structured binary)"
        } else {
            "Low (sparse / repetitive)"
        };
        let magic = bytes_to_hex(bytes, 8);
        let mut fields = vec![
            pf_kind("Magic Prefix (8B)", magic.clone(), "hex"),
            pf("Entropy", format!("{:.2} / 8.00 — {}", entropy, ent_note)),
            pf("Length", format!("{} B", bytes.len())),
        ];
        let strings = extract_ascii_strings(bytes, 4, 6);
        if !strings.is_empty() {
            fields.push(pf_kind("ASCII Strings", strings.join(" · "), "code"));
        }
        let meta = ProtocolMetaDto {
            protocol_id: "binary".to_string(),
            display_name: "Binary".to_string(),
            category: "raw".to_string(),
            signature: format!("Raw Bytes ({})", magic),
            confidence: "low".to_string(),
            fields,
        };
        let head4: String = bytes
            .iter()
            .take(4)
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        ProtocolInspectionDto {
            detected_protocol: "binary".to_string(),
            summary: format!("Binary [{}] ({} B)", head4, bytes.len()),
            byte_len: bytes.len(),
            hex_preview,
            text_utf8,
            text_euckr,
            mqtt: None,
            grpc: None,
            protobuf: None,
            meta: Some(meta),
        }
    }
}

const MAX_FRAME_BUFFER_BYTES: usize = 16 * 1024 * 1024;

enum FrameCheck {
    Complete(usize),
    Incomplete,
    Malformed,
}

fn check_mqtt_frame(bytes: &[u8]) -> FrameCheck {
    if bytes.is_empty() {
        return FrameCheck::Incomplete;
    }
    let first = bytes[0];
    let ptype = first >> 4;
    let flags = first & 0x0f;
    if mqtt_packet_type_name(ptype).is_none() {
        return FrameCheck::Malformed;
    }
    match ptype {
        1 | 2 | 4 | 5 | 7 | 9 | 11 | 12 | 13 | 14 | 15 => {
            if flags != 0 {
                return FrameCheck::Malformed;
            }
        }
        6 | 8 | 10 => {
            if flags != 0x02 {
                return FrameCheck::Malformed;
            }
        }
        3 => {
            let qos = (flags >> 1) & 0x03;
            if qos == 3 {
                return FrameCheck::Malformed;
            }
        }
        _ => return FrameCheck::Malformed,
    }
    if bytes.len() < 2 {
        return FrameCheck::Incomplete;
    }
    let mut multiplier: usize = 1;
    let mut rem_len: usize = 0;
    for i in 0..4 {
        let idx = 1 + i;
        let Some(&b) = bytes.get(idx) else {
            return FrameCheck::Incomplete;
        };
        let Some(part) = ((b & 0x7f) as usize).checked_mul(multiplier) else {
            return FrameCheck::Malformed;
        };
        let Some(next_val) = rem_len.checked_add(part) else {
            return FrameCheck::Malformed;
        };
        rem_len = next_val;
        if (b & 0x80) == 0 {
            let hdr_end = idx + 1;
            let Some(total) = hdr_end.checked_add(rem_len) else {
                return FrameCheck::Malformed;
            };
            if total > MAX_FRAME_BUFFER_BYTES {
                return FrameCheck::Malformed;
            }
            return if bytes.len() >= total {
                FrameCheck::Complete(total)
            } else {
                FrameCheck::Incomplete
            };
        }
        if i == 3 {
            return FrameCheck::Malformed;
        }
        let Some(next_mult) = multiplier.checked_mul(128) else {
            return FrameCheck::Malformed;
        };
        multiplier = next_mult;
    }
    FrameCheck::Malformed
}

fn check_grpc_frame(bytes: &[u8]) -> FrameCheck {
    if bytes.is_empty() {
        return FrameCheck::Incomplete;
    }
    if bytes[0] != 0 && bytes[0] != 1 {
        return FrameCheck::Malformed;
    }
    if bytes.len() < 5 {
        return FrameCheck::Incomplete;
    }
    let msg_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if msg_len == 0 || msg_len > MAX_FRAME_BUFFER_BYTES {
        return FrameCheck::Malformed;
    }
    let Some(total) = 5usize.checked_add(msg_len) else {
        return FrameCheck::Malformed;
    };
    if bytes.len() >= total {
        FrameCheck::Complete(total)
    } else {
        FrameCheck::Incomplete
    }
}

/// Extract one complete framed packet from `buf` according to `framing` mode.
/// Returns `Some(frame_bytes)` and drains those bytes from `buf` if a complete frame is ready.
pub fn pop_next_frame(buf: &mut Vec<u8>, framing: &str, protocol_hint: &str) -> Option<Vec<u8>> {
    if buf.is_empty() {
        return None;
    }
    let effective = if framing == "auto" {
        match protocol_hint {
            "mqtt" => "mqtt",
            "grpc" => "grpc",
            _ => {
                // Only auto-frame as MQTT/gRPC when strict signature validation succeeds
                // (prevents mis-chopping LDAP 0x30 or custom binary frames!)
                if mqtt_frame_length(buf)
                    .and_then(|n| parse_mqtt_packet_strict(&buf[..n], false))
                    .is_some()
                {
                    "mqtt"
                } else if grpc_frame_length(buf)
                    .and_then(|n| parse_grpc_frame(&buf[..n]))
                    .map(|g| g.compressed || is_strong_protobuf_candidate(&g.fields))
                    .unwrap_or(false)
                {
                    "grpc"
                } else {
                    "chunk"
                }
            }
        }
    } else {
        framing
    };

    match effective {
        "mqtt" => match check_mqtt_frame(buf) {
            FrameCheck::Complete(total) => Some(buf.drain(..total).collect()),
            FrameCheck::Malformed => Some(std::mem::take(buf)),
            FrameCheck::Incomplete => {
                if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                }
            }
        },
        "grpc" => match check_grpc_frame(buf) {
            FrameCheck::Complete(total) => Some(buf.drain(..total).collect()),
            FrameCheck::Malformed => Some(std::mem::take(buf)),
            FrameCheck::Incomplete => {
                if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                }
            }
        },
        "line" => {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                Some(buf.drain(..=pos).collect())
            } else if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                Some(std::mem::take(buf))
            } else {
                None
            }
        }
        "len2_be" => {
            if buf.len() < 2 {
                return None;
            }
            let body_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            let total = 2 + body_len;
            if buf.len() < total {
                return if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                };
            }
            Some(buf.drain(..total).collect())
        }
        "len2_le" => {
            if buf.len() < 2 {
                return None;
            }
            let body_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
            let total = 2 + body_len;
            if buf.len() < total {
                return if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                };
            }
            Some(buf.drain(..total).collect())
        }
        "len4_be" => {
            if buf.len() < 4 {
                return None;
            }
            let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if body_len > MAX_FRAME_BUFFER_BYTES {
                return Some(std::mem::take(buf));
            }
            let total = 4 + body_len;
            if buf.len() < total {
                return if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                };
            }
            Some(buf.drain(..total).collect())
        }
        "len4_le" => {
            if buf.len() < 4 {
                return None;
            }
            let body_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if body_len > MAX_FRAME_BUFFER_BYTES {
                return Some(std::mem::take(buf));
            }
            let total = 4 + body_len;
            if buf.len() < total {
                return if buf.len() >= MAX_FRAME_BUFFER_BYTES {
                    Some(std::mem::take(buf))
                } else {
                    None
                };
            }
            Some(buf.drain(..total).collect())
        }
        _ => Some(std::mem::take(buf)),
    }
}

/// Extract SNI hostname from a raw TLS ClientHello record without consuming it.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }
    // TLS record header: 5 bytes -> Handshake header: 4 bytes (type=0x01 ClientHello)
    let mut pos = 5usize;
    if data.get(pos).copied()? != 0x01 {
        return None;
    }
    pos += 4; // handshake type + 3-byte length
    pos += 2 + 32; // client_version + random
    if pos >= data.len() {
        return None;
    }
    let session_len = data[pos] as usize;
    pos += 1 + session_len;
    if pos + 2 > data.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos >= data.len() {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name list: 2-byte list len, 1-byte name type (0=host_name), 2-byte name len
            let name_type = data[pos + 2];
            let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if name_type == 0
                && name_len > 0
                && 5usize.checked_add(name_len).is_some_and(|n| n <= ext_len)
            {
                if let Some(sni_bytes) = data.get(pos + 5..pos + 5 + name_len) {
                    if let Ok(sni) = std::str::from_utf8(sni_bytes) {
                        return Some(sni.to_string());
                    }
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Extract ALPN protocol list from a raw TLS ClientHello record without consuming it.
pub fn extract_tls_alpn(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if data.len() < 43 || data[0] != 0x16 || data.get(5).copied() != Some(0x01) {
        return out;
    }
    let mut pos = 9 + 2 + 32;
    if pos >= data.len() {
        return out;
    }
    pos += 1 + (data[pos] as usize);
    if pos + 2 > data.len() {
        return out;
    }
    let cipher_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos >= data.len() {
        return out;
    }
    pos += 1 + (data[pos] as usize);
    if pos + 2 > data.len() {
        return out;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0010 && ext_len >= 3 {
            let mut ap = pos + 2;
            let aend = pos + ext_len;
            while ap < aend {
                let plen = data[ap] as usize;
                ap += 1;
                if plen == 0 || ap + plen > aend {
                    break;
                }
                if let Ok(p) = std::str::from_utf8(&data[ap..ap + plen]) {
                    out.push(p.to_string());
                }
                ap += plen;
            }
            break;
        }
        pos += ext_len;
    }
    out
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

    #[test]
    fn dpi_detects_real_world_protocols_and_korean_utf8_safely() {
        // 1. Korean UTF-8 > 64 chars (252 bytes) MUST NEVER panic and must truncate cleanly
        let korean = "가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나다라마바사아자차카타파하가나다라마바사아자차카타파하";
        let kr = inspect_payload(korean.as_bytes(), "auto");
        assert_eq!(kr.detected_protocol, "text");
        assert!(kr.summary.ends_with("..."));

        // 2. Redis RESP
        let redis = inspect_payload(b"*3\r\n$3\r\nSET\r\n$7\r\nsession\r\n$5\r\nadmin\r\n", "auto");
        assert_eq!(redis.detected_protocol, "redis");
        assert!(redis.summary.contains("SET"));

        // 3. MySQL Greeting + sticky COM_QUERY
        let mut mysql_greet = Vec::new();
        let body = b"\x0a8.0.36-MySQL\x00\x01\x00\x00\x00abcdefgh\x00\xff\xf7\x21\x02\x00";
        mysql_greet.extend_from_slice(&[body.len() as u8, 0, 0, 0]);
        mysql_greet.extend_from_slice(body);
        let my1 = inspect_payload(&mysql_greet, "auto");
        assert_eq!(my1.detected_protocol, "mysql");
        assert!(my1.summary.contains("8.0.36"));

        let mut mysql_q = Vec::new();
        let qbody = b"\x03SELECT * FROM users";
        mysql_q.extend_from_slice(&[qbody.len() as u8, 0, 0, 0]);
        mysql_q.extend_from_slice(qbody);
        let my2 = inspect_payload_with_context(&mysql_q, "auto", Some("mysql"));
        assert_eq!(my2.detected_protocol, "mysql");
        assert!(my2.summary.contains("SELECT * FROM users"));

        // 4. PostgreSQL SSLRequest + Startup + Query
        let pg_ssl = inspect_payload(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f], "auto");
        assert_eq!(pg_ssl.detected_protocol, "postgres");
        let mut pg_q = vec![b'Q'];
        let sql = b"SELECT version();\0";
        pg_q.extend_from_slice(&((sql.len() + 4) as u32).to_be_bytes());
        pg_q.extend_from_slice(sql);
        let pg_qr = inspect_payload(&pg_q, "auto");
        assert_eq!(pg_qr.detected_protocol, "postgres");
        assert!(pg_qr.summary.contains("SELECT version()"));

        // 5. SSH Banner
        let ssh = inspect_payload(b"SSH-2.0-OpenSSH_9.7\r\n", "auto");
        assert_eq!(ssh.detected_protocol, "ssh");

        // 6. HTTP/1.1 & HTTP/2
        let http1 = inspect_payload(b"GET /api/v1/users HTTP/1.1\r\nHost: example.com\r\n\r\n", "auto");
        assert_eq!(http1.detected_protocol, "http");
        let http2 = inspect_payload(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "auto");
        assert_eq!(http2.detected_protocol, "http2");

        // 7. AMQP & STOMP
        let amqp = inspect_payload(b"AMQP\x00\x00\x09\x01", "auto");
        assert_eq!(amqp.detected_protocol, "amqp");
        let stomp = inspect_payload(b"CONNECT\naccept-version:1.2\nhost:broker\n\n\x00", "auto");
        assert_eq!(stomp.detected_protocol, "stomp");

        // 8. DNS over TCP
        let dns_body: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, b'b', b'o', b'b', b'o', b'n', b'g', 0x04, b'b', b'l', b'o', b'g', 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let mut dns_tcp = (dns_body.len() as u16).to_be_bytes().to_vec();
        dns_tcp.extend_from_slice(dns_body);
        let dns = inspect_payload(&dns_tcp, "auto");
        assert_eq!(dns.detected_protocol, "dns");
        assert!(dns.summary.contains("bobong.blog"));

        // 9. SMB2 & LDAP (must NOT be mis-detected as MQTT!)
        let mut smb = vec![0x00, 0x00, 0x00, 0x40];
        smb.extend_from_slice(b"\xfeSMB");
        smb.resize(68, 0);
        assert_eq!(inspect_payload(&smb, "auto").detected_protocol, "smb");

        let ldap_bind = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00];
        let ldap = inspect_payload(&ldap_bind, "auto");
        assert_eq!(ldap.detected_protocol, "ldap");
        assert!(ldap.summary.contains("BindRequest"));

        // 10. MongoDB OP_MSG
        let mut mongo = Vec::new();
        let payload_part = b"\x00\x00\x00\x00\x00\x10\x00\x00\x00\x02ping\x00\x01\x00\x00\x00\x00";
        let total = (16 + payload_part.len()) as u32;
        mongo.extend_from_slice(&total.to_le_bytes());
        mongo.extend_from_slice(&1i32.to_le_bytes());
        mongo.extend_from_slice(&0i32.to_le_bytes());
        mongo.extend_from_slice(&2013u32.to_le_bytes());
        mongo.extend_from_slice(payload_part);
        assert_eq!(inspect_payload(&mongo, "auto").detected_protocol, "mongodb");

        // 11. Memcached Binary & JSON-RPC & MessagePack & SMTP/FTP/POP3
        let mut mc = vec![0u8; 28];
        mc[0] = 0x80;
        mc[1] = 0x00; // GET
        mc[3] = 4; // key len
        mc[11] = 4; // total body len
        mc[24..28].copy_from_slice(b"test");
        assert_eq!(inspect_payload(&mc, "auto").detected_protocol, "memcached");

        assert_eq!(
            inspect_payload(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "auto").detected_protocol,
            "jsonrpc"
        );
        // MsgPack {"ok": true} -> 0x81 0xa2 "ok" 0xc3
        assert_eq!(
            inspect_payload(&[0x81, 0xa2, b'o', b'k', 0xc3], "auto").detected_protocol,
            "msgpack"
        );
        assert_eq!(
            inspect_payload(b"220 mail.example.com ESMTP Postfix\r\n", "auto").detected_protocol,
            "smtp"
        );
        assert_eq!(
            inspect_payload(b"220 ProFTPD Server ready.\r\n", "auto").detected_protocol,
            "ftp"
        );
        assert_eq!(
            inspect_payload(b"+OK Dovecot ready.\r\n", "auto").detected_protocol,
            "pop3"
        );

        // 12. Unknown custom binary -> binary with magic prefix & entropy (NOT false-positive MQTT/Protobuf!)
        let custom = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0xff, 0xfe, 0x42, 0x99];
        let bin = inspect_payload(&custom, "auto");
        assert_eq!(bin.detected_protocol, "binary");
        assert!(bin.meta.is_some());
    }

    #[test]
    fn mqtt_connect_publish_subscribe_roundtrip() {
        let conn = build_mqtt_connect("sensor-01", Some("admin"), Some("s3cr3t"), 60, true);
        let parsed_conn = inspect_payload(&conn, "auto");
        assert_eq!(parsed_conn.detected_protocol, "mqtt");
        let m = parsed_conn.mqtt.expect("mqtt connect");
        assert_eq!(m.packet_type, "CONNECT");
        assert_eq!(m.client_id.as_deref(), Some("sensor-01"));
        assert_eq!(m.username.as_deref(), Some("admin"));
        assert_eq!(m.password.as_deref(), Some("s3cr3t"));
        assert_eq!(m.keep_alive, Some(60));

        let pub_bytes = build_mqtt_publish(
            "devices/door/cmd",
            br#"{"action":"unlock","pin":1234}"#,
            1,
            true,
            false,
            Some(42),
        );
        let parsed_pub = inspect_payload(&pub_bytes, "auto");
        assert_eq!(parsed_pub.detected_protocol, "mqtt");
        let pm = parsed_pub.mqtt.expect("mqtt publish");
        assert_eq!(pm.packet_type, "PUBLISH");
        assert_eq!(pm.qos, 1);
        assert!(pm.retain);
        assert_eq!(pm.packet_id, Some(42));
        assert_eq!(pm.topic.as_deref(), Some("devices/door/cmd"));
        assert!(pm.payload_is_json);
        assert!(pm.payload_utf8.as_deref().unwrap().contains("unlock"));

        let sub = build_mqtt_subscribe(7, "devices/#", 1);
        let ps = parse_mqtt_packet(&sub).expect("mqtt subscribe");
        assert_eq!(ps.packet_type, "SUBSCRIBE");
        assert_eq!(ps.packet_id, Some(7));
        assert_eq!(ps.topics.len(), 1);
        assert_eq!(ps.topics[0].topic, "devices/#");
        assert_eq!(ps.topics[0].qos, 1);

        // Coalesced stream framing test
        let mut stream = Vec::new();
        stream.extend_from_slice(&conn);
        stream.extend_from_slice(&pub_bytes);
        let f1 = pop_next_frame(&mut stream, "auto", "mqtt").expect("frame 1");
        let f2 = pop_next_frame(&mut stream, "auto", "mqtt").expect("frame 2");
        assert_eq!(f1, conn);
        assert_eq!(f2, pub_bytes);
        assert!(stream.is_empty());
    }

    #[test]
    fn grpc_and_nested_protobuf_decode_and_reencode() {
        let nested_fields = vec![
            ProtobufFieldEditDto {
                field_number: 1,
                wire_type: "length_delimited".to_string(),
                value: "acct_102".to_string(),
                value_encoding: Some("utf8".to_string()),
                nested: None,
            },
            ProtobufFieldEditDto {
                field_number: 2,
                wire_type: "varint".to_string(),
                value: "50000".to_string(),
                value_encoding: None,
                nested: None,
            },
        ];
        let outer = vec![
            ProtobufFieldEditDto {
                field_number: 1,
                wire_type: "length_delimited".to_string(),
                value: "transfer".to_string(),
                value_encoding: Some("utf8".to_string()),
                nested: None,
            },
            ProtobufFieldEditDto {
                field_number: 2,
                wire_type: "length_delimited".to_string(),
                value: String::new(),
                value_encoding: None,
                nested: Some(nested_fields),
            },
            ProtobufFieldEditDto {
                field_number: 3,
                wire_type: "varint".to_string(),
                value: "1".to_string(),
                value_encoding: None,
                nested: None,
            },
        ];

        let grpc_bytes = encode_grpc_frame(false, &outer).expect("encode grpc");
        let inspected = inspect_payload(&grpc_bytes, "auto");
        assert_eq!(inspected.detected_protocol, "grpc");
        let frame = inspected.grpc.expect("grpc frame");
        assert!(!frame.compressed);
        assert_eq!(frame.fields.len(), 3);
        assert_eq!(frame.fields[0].string_value.as_deref(), Some("transfer"));
        let inner = frame.fields[1].nested.as_ref().expect("nested message");
        assert_eq!(inner.len(), 2);
        assert_eq!(inner[0].string_value.as_deref(), Some("acct_102"));
        assert_eq!(inner[1].int_value.as_deref(), Some("50000"));

        // Raw protobuf (without 5-byte gRPC prefix)
        let pb_bytes = &grpc_bytes[5..];
        let pb_inspected = inspect_payload(pb_bytes, "protobuf");
        assert_eq!(pb_inspected.detected_protocol, "protobuf");
        assert_eq!(pb_inspected.protobuf.unwrap().len(), 3);
    }

    #[test]
    fn length_prefix_framing_splits_custom_binary_packets() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(5u16).to_be_bytes());
        buf.extend_from_slice(b"HELLO");
        buf.extend_from_slice(&(3u16).to_be_bytes());
        buf.extend_from_slice(b"BYE");

        let p1 = pop_next_frame(&mut buf, "len2_be", "raw").expect("p1");
        let p2 = pop_next_frame(&mut buf, "len2_be", "raw").expect("p2");
        assert_eq!(&p1[2..], b"HELLO");
        assert_eq!(&p2[2..], b"BYE");
        assert!(buf.is_empty());
    }

    #[test]
    fn dpi_handles_coalesced_http_binary_sticky_mail_and_stun() {
        // 1. Coalesced HTTP 101 + binary WebSocket frame must be detected as websocket, never binary!
        let coalesced = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x82\x04\xff\xfe\xfd\xfc";
        let r1 = inspect_payload(coalesced, "auto");
        assert_eq!(r1.detected_protocol, "websocket");

        // 2. HTTP 200 with gzip binary body must stay http!
        let http_gz = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00\xff\xfe\xab";
        let r2 = inspect_payload(http_gz, "auto");
        assert_eq!(r2.detected_protocol, "http");

        // 3. Sticky POP3 "+OK\r\n" must stay pop3 (not stolen by Redis RESP)
        let r3 = inspect_payload_with_context(b"+OK\r\n", "auto", Some("pop3"));
        assert_eq!(r3.detected_protocol, "pop3");

        // 4. Sticky IMAP tagged response "a001 OK Logged in\r\n" must stay imap
        let r4 = inspect_payload_with_context(b"a001 OK Logged in\r\n", "auto", Some("imap"));
        assert_eq!(r4.detected_protocol, "imap");

        // 5. RFC 5389 STUN Binding Request
        let mut stun = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let r5 = inspect_payload(&stun, "auto");
        assert_eq!(r5.detected_protocol, "stun");
    }

    #[test]
    fn framing_flushes_malformed_mqtt_grpc_and_caps_unterminated_line() {
        // 1. Definitively malformed MQTT fixed header (packet type 0) flushes immediately
        let mut mqtt_bad = vec![0x00, 0x05, 0x01, 0x02];
        let flushed = pop_next_frame(&mut mqtt_bad, "mqtt", "mqtt").expect("malformed mqtt flush");
        assert_eq!(flushed, vec![0x00, 0x05, 0x01, 0x02]);
        assert!(mqtt_bad.is_empty());

        // 2. Definitively malformed MQTT 4th VLQ continuation byte flushes immediately
        let mut mqtt_bad_vlq = vec![0x30, 0x80, 0x80, 0x80, 0x80];
        let flushed_vlq =
            pop_next_frame(&mut mqtt_bad_vlq, "mqtt", "mqtt").expect("malformed mqtt vlq flush");
        assert_eq!(flushed_vlq, vec![0x30, 0x80, 0x80, 0x80, 0x80]);
        assert!(mqtt_bad_vlq.is_empty());

        // 3. Valid incomplete MQTT frame waits for remaining bytes
        let mut mqtt_inc = vec![0x30, 0x05, 0x00, 0x01];
        assert!(pop_next_frame(&mut mqtt_inc, "mqtt", "mqtt").is_none());
        assert_eq!(mqtt_inc.len(), 4);

        // 4. Malformed gRPC compression byte (>1), zero length, and >16 MiB length flush immediately
        let mut grpc_bad_comp = vec![0x02, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4];
        assert_eq!(
            pop_next_frame(&mut grpc_bad_comp, "grpc", "grpc"),
            Some(vec![0x02, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4])
        );
        assert!(grpc_bad_comp.is_empty());

        let mut grpc_zero = vec![0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            pop_next_frame(&mut grpc_zero, "grpc", "grpc"),
            Some(vec![0x00, 0x00, 0x00, 0x00, 0x00])
        );

        let mut grpc_huge = vec![0x00, 0x02, 0x00, 0x00, 0x00]; // 32 MiB > 16 MiB cap
        assert_eq!(
            pop_next_frame(&mut grpc_huge, "grpc", "grpc"),
            Some(vec![0x00, 0x02, 0x00, 0x00, 0x00])
        );

        // 5. Valid incomplete gRPC header waits for payload
        let mut grpc_inc = vec![0x00, 0x00, 0x00, 0x00, 0x0a, 1, 2];
        assert!(pop_next_frame(&mut grpc_inc, "grpc", "grpc").is_none());
        assert_eq!(grpc_inc.len(), 7);

        // 6. Unterminated "line" buffer hitting MAX_FRAME_BUFFER_BYTES flushes instead of leaking
        let mut huge_line = vec![b'A'; MAX_FRAME_BUFFER_BYTES];
        let flushed_line = pop_next_frame(&mut huge_line, "line", "raw").expect("line cap flush");
        assert_eq!(flushed_line.len(), MAX_FRAME_BUFFER_BYTES);
        assert!(huge_line.is_empty());
    }

    #[test]
    fn dpi_pop3_retr_sticky_redis_plus_guard_and_strict_imap() {
        // 1. Sticky POP3 `RETR 1\r\n` must stay pop3 (not hijacked to ftp!)
        let pop3_retr = inspect_payload_with_context(b"RETR 1\r\n", "auto", Some("pop3"));
        assert_eq!(pop3_retr.detected_protocol, "pop3");

        // Non-sticky FTP RETR still matches ftp
        let ftp_retr = inspect_payload_with_context(b"RETR secret.txt\r\n", "auto", None);
        assert_eq!(ftp_retr.detected_protocol, "ftp");

        // 2. Redis '+' guard rejects empty "+\r\n" and multi-line POP3 "+OK\r\n..."
        let empty_plus = inspect_payload_with_context(b"+\r\n", "auto", None);
        assert_ne!(empty_plus.detected_protocol, "redis");

        let multiline_pop3 =
            inspect_payload_with_context(b"+OK\r\n1 120\r\n2 340\r\n.\r\n", "auto", None);
        assert_eq!(multiline_pop3.detected_protocol, "pop3");

        let redis_pong = inspect_payload_with_context(b"+PONG\r\n", "auto", None);
        assert_eq!(redis_pong.detected_protocol, "redis");

        // 3. Non-sticky IMAP must not false-match plain English sentences
        let english1 = inspect_payload_with_context(b"Please login to continue", "auto", None);
        assert_eq!(english1.detected_protocol, "text");
        let english2 = inspect_payload_with_context(b"Please login to continue\r\n", "auto", None);
        assert_eq!(english2.detected_protocol, "text");

        // Valid non-sticky IMAP command with CRLF + digit tag + uppercase command still matches
        let imap_cmd =
            inspect_payload_with_context(b"a001 LOGIN alice s3cr3t\r\n", "auto", None);
        assert_eq!(imap_cmd.detected_protocol, "imap");
    }

    #[test]
    fn extract_tls_sni_respects_ext_len_bounds() {
        fn build_client_hello(extensions: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
            body.extend_from_slice(&[0u8; 32]); // random
            body.push(0x00); // session_id len
            body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
            body.extend_from_slice(&[0x01, 0x00]); // 1 compression method
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(extensions);

            let hs_len = body.len();
            let mut hs = vec![
                0x01,
                ((hs_len >> 16) & 0xff) as u8,
                ((hs_len >> 8) & 0xff) as u8,
                (hs_len & 0xff) as u8,
            ];
            hs.extend_from_slice(&body);

            let mut rec = vec![0x16, 0x03, 0x01];
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        }

        // Malformed SNI ext: ext_len=6, name_len=20, followed by a second 24-byte extension
        let mut bad_exts = Vec::new();
        bad_exts.extend_from_slice(&[0x00, 0x00, 0x00, 0x06]); // SNI ext, len=6
        bad_exts.extend_from_slice(&[0x00, 0x16, 0x00, 0x00, 0x14, b'x']);
        bad_exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x18]); // dummy ext len=24
        bad_exts.extend_from_slice(&[b'b'; 24]);
        let bad_hello = build_client_hello(&bad_exts);
        assert_eq!(extract_tls_sni(&bad_hello), None);

        // Valid SNI ext
        let host = b"api.example.com";
        let mut ok_exts = Vec::new();
        ok_exts.extend_from_slice(&[0x00, 0x00]);
        ok_exts.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
        ok_exts.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        ok_exts.push(0x00);
        ok_exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ok_exts.extend_from_slice(host);
        let ok_hello = build_client_hello(&ok_exts);
        assert_eq!(
            extract_tls_sni(&ok_hello).as_deref(),
            Some("api.example.com")
        );
    }
}
