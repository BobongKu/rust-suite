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
pub struct ProtocolInspectionDto {
    pub detected_protocol: String, // "mqtt" | "grpc" | "protobuf" | "text" | "binary"
    pub summary: String,
    pub byte_len: usize,
    pub hex_preview: String,
    pub text_utf8: String,
    pub text_euckr: String,
    pub mqtt: Option<MqttPacketDto>,
    pub grpc: Option<GrpcFrameDto>,
    pub protobuf: Option<Vec<ProtobufFieldDto>>,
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
// 3. Unified Inspection & Framing Helpers
// =========================================================================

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

pub fn inspect_payload(bytes: &[u8], protocol_hint: &str) -> ProtocolInspectionDto {
    let hint = protocol_hint.trim().to_ascii_lowercase();
    let hex_preview = bytes_to_hex(bytes, 512);
    let text_utf8 = decode_utf8_preview(bytes);
    let text_euckr = decode_euckr_preview(bytes);

    let try_mqtt = hint == "mqtt" || hint == "auto";
    let try_grpc = hint == "grpc" || hint == "auto";
    let try_pb = hint == "protobuf" || hint == "grpc" || hint == "auto";

    let mqtt = if try_mqtt {
        parse_mqtt_packet(bytes)
    } else {
        None
    };

    let grpc = if try_grpc && mqtt.is_none() {
        parse_grpc_frame(bytes)
    } else {
        None
    };

    // In "auto" mode, avoid misclassifying plain ASCII/UTF-8 text (like JSON/HTTP/SMTP) as protobuf
    let protobuf = if try_pb && mqtt.is_none() && grpc.is_none() {
        if hint == "protobuf" || !is_mostly_printable_utf8(bytes) {
            parse_protobuf_fields(bytes, 0)
        } else {
            None
        }
    } else {
        None
    };

    let (detected_protocol, summary) = if let Some(ref m) = mqtt {
        ("mqtt".to_string(), summarize_mqtt(m))
    } else if let Some(ref g) = grpc {
        (
            "grpc".to_string(),
            format!(
                "gRPC frame ({} fields, {} B{})",
                g.fields.len(),
                g.frame_length,
                if g.compressed { ", compressed" } else { "" }
            ),
        )
    } else if let Some(ref pb) = protobuf {
        (
            "protobuf".to_string(),
            format!("Protobuf ({} fields, {} B)", pb.len(), bytes.len()),
        )
    } else if is_mostly_printable_utf8(bytes) {
        let first_line = text_utf8.lines().next().unwrap_or("").trim();
        let clipped = if first_line.len() > 64 {
            format!("{}...", &first_line[..61])
        } else {
            first_line.to_string()
        };
        (
            "text".to_string(),
            if clipped.is_empty() {
                format!("Text ({} B)", bytes.len())
            } else {
                clipped
            },
        )
    } else {
        ("binary".to_string(), format!("Binary ({} B)", bytes.len()))
    };

    ProtocolInspectionDto {
        detected_protocol,
        summary,
        byte_len: bytes.len(),
        hex_preview,
        text_utf8,
        text_euckr,
        mqtt,
        grpc,
        protobuf,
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
                if mqtt_frame_length(buf).is_some() {
                    "mqtt"
                } else if grpc_frame_length(buf).is_some() {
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
        "mqtt" => {
            let total = mqtt_frame_length(buf)?;
            let frame: Vec<u8> = buf.drain(..total).collect();
            Some(frame)
        }
        "grpc" => {
            let total = grpc_frame_length(buf)?;
            let frame: Vec<u8> = buf.drain(..total).collect();
            Some(frame)
        }
        "line" => {
            let pos = buf.iter().position(|&b| b == b'\n')?;
            let frame: Vec<u8> = buf.drain(..=pos).collect();
            Some(frame)
        }
        "len2_be" => {
            if buf.len() < 2 {
                return None;
            }
            let body_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            let total = 2 + body_len;
            if buf.len() < total {
                return None;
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
                return None;
            }
            Some(buf.drain(..total).collect())
        }
        "len4_be" => {
            if buf.len() < 4 {
                return None;
            }
            let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if body_len > 16 * 1024 * 1024 {
                return Some(std::mem::take(buf));
            }
            let total = 4 + body_len;
            if buf.len() < total {
                return None;
            }
            Some(buf.drain(..total).collect())
        }
        "len4_le" => {
            if buf.len() < 4 {
                return None;
            }
            let body_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if body_len > 16 * 1024 * 1024 {
                return Some(std::mem::take(buf));
            }
            let total = 4 + body_len;
            if buf.len() < total {
                return None;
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
            if name_type == 0 && pos + 5 + name_len <= ext_end {
                if let Ok(sni) = std::str::from_utf8(&data[pos + 5..pos + 5 + name_len]) {
                    return Some(sni.to_string());
                }
            }
        }
        pos += ext_len;
    }
    None
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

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
}
