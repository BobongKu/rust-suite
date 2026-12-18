//! In-memory relay diagnostics retain up to 2,000 rows with a remote IP and a 96-byte payload preview.
use rustsuite_core::core::process_lookup::ClientProcess;
use serde::{Deserialize, Serialize};
use base64::Engine as _;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const HISTORY_LIMIT: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Sent,
    Received,
    PolicyDrop,
    Fragment,
    Invalid,
    BindError,
    SendError,
    ReceiveError,
    WriteError,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpEvent {
    pub id: u64,
    pub time_ms: u64,
    pub inbound: bool,
    pub local_port: Option<u16>,
    pub remote_port: Option<u16>,
    pub bytes: Option<usize>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ClientProcess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_base64: Option<String>,
}

#[derive(Default)]
pub struct UdpLog {
    latest: u64,
    pub rows: VecDeque<UdpEvent>,
}

impl UdpLog {
    /// Newest first, including the UI's last row so it can detect a replaced snapshot.
    pub fn history_from(&self, cursor: Option<(u64, u64)>) -> Vec<UdpEvent> {
        let first = cursor.and_then(|key| self.rows.iter().rposition(|r| (r.id, r.time_ms) == key))
            .unwrap_or(0);
        self.rows.range(first..).rev().cloned().collect()
    }

    pub fn record(
        &mut self,
        inbound: bool,
        local_port: Option<u16>,
        remote_port: Option<u16>,
        bytes: Option<usize>,
        outcome: Outcome,
    ) {
        self.push(UdpEvent {
            id: self.latest + 1,
            time_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            inbound,
            local_port,
            remote_port,
            bytes,
            outcome,
            remote_ip: None,
            process: None,
            payload_base64: None,
        });
    }

    pub fn record_datagram(
        &mut self, inbound: bool, local_port: u16, remote_port: u16,
        remote_ip: std::net::Ipv4Addr, payload: &[u8], outcome: Outcome, process: Option<ClientProcess>,
    ) {
        self.record(inbound, Some(local_port), Some(remote_port), Some(payload.len()), outcome);
        if let Some(row) = self.rows.back_mut() {
            row.process = process;
            row.remote_ip = Some(remote_ip.to_string());
            row.payload_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&payload[..payload.len().min(96)]));
        }
    }

    pub fn push(&mut self, mut event: UdpEvent) {
        event.id = event.id.max(self.latest.saturating_add(1));
        self.latest = event.id;
        if self.rows.len() == HISTORY_LIMIT {
            self.rows.pop_front();
        }
        self.rows.push_back(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_bound_both_queues_and_keep_sequence_across_heartbeats() {
        let mut source = UdpLog::default();
        let mut history = UdpLog::default();
        for _ in 0..2 {
            for _ in 0..HISTORY_LIMIT + 1 {
                source.record(false, Some(5000), Some(53), Some(0), Outcome::Sent);
            }
            assert_eq!(source.rows.len(), HISTORY_LIMIT);
            let json = serde_json::to_string(&source.rows).unwrap();
            source.rows.clear();
            for row in serde_json::from_str::<Vec<UdpEvent>>(&json).unwrap() {
                history.push(row);
            }
        }
        assert_eq!(history.rows.len(), HISTORY_LIMIT);
        assert_eq!(history.rows.front().unwrap().id, HISTORY_LIMIT as u64 + 3);
        let cursor = &history.rows[HISTORY_LIMIT - 2];
        assert_eq!(history.history_from(Some((cursor.id, cursor.time_ms))).len(), 2);
        assert_eq!(history.history_from(Some((cursor.id, cursor.time_ms + 1))).len(), HISTORY_LIMIT);
        assert_eq!(
            history.rows.back().unwrap().id,
            2 * (HISTORY_LIMIT as u64 + 1)
        );
    }
}
