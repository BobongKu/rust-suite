//! macOS IPv4 UDP attribution from the same kernel table used by netstat.
//! One lazy snapshot covers one batch of packets. Ports are never cached across batches.

use super::{macos::process_display_name, ClientProcess};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Default)]
pub struct UdpOwners {
    loaded: bool,
    buffer: Vec<u8>,
    sockets: Vec<Endpoint>,
    names: HashMap<i32, String>,
}

struct Endpoint {
    local: SocketAddrV4,
    remote: SocketAddrV4,
    pid: i32,
}

impl UdpOwners {
    pub fn begin_batch(&mut self) {
        self.loaded = false;
    }

    pub fn lookup(&mut self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<ClientProcess> {
        if !self.loaded {
            self.sockets.clear();
            self.names.clear();
            self.loaded = true;
            let table = read_table(&mut self.buffer)?;
            if parse_table(table, &mut self.sockets).is_none() {
                self.sockets.clear();
                return None;
            }
        }
        let pid = unique_owner(&self.sockets, local, remote)?;
        let name = self
            .names
            .entry(pid)
            .or_insert_with(|| process_display_name(pid));
        Some(ClientProcess {
            pid: pid as u32,
            name: name.clone(),
        })
    }
}

fn unique_owner(sockets: &[Endpoint], local: SocketAddrV4, remote: SocketAddrV4) -> Option<i32> {
    let mut owner = None;
    for s in sockets {
        if s.local.port() != local.port()
            || !(s.local.ip().is_unspecified() || s.local.ip() == local.ip())
            || !(s.remote == remote || (s.remote.port() == 0 && s.remote.ip().is_unspecified()))
        {
            continue;
        }
        if s.pid <= 0 || owner.is_some_and(|pid| pid != s.pid) {
            return None;
        }
        owner = Some(s.pid);
    }
    owner
}

fn read_table(buffer: &mut Vec<u8>) -> Option<&[u8]> {
    let key = c"net.inet.udp.pcblist_n".as_ptr();
    // The size query includes headroom for new sockets. A growing table or
    // allocation failure just leaves the current batch unattributed.
    let mut len = 0;
    if unsafe { libc::sysctlbyname(key, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) }
        != 0
        || len == 0
        || len > 16 * 1024 * 1024
    {
        return None;
    }
    if len > buffer.len() {
        buffer.try_reserve(len - buffer.len()).ok()?;
        buffer.resize(len, 0);
    }
    let rc = unsafe {
        libc::sysctlbyname(
            key,
            buffer.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buffer.get(..len)
}

fn word(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

// Darwin's length-tagged xinpcb_n / xsocket_n records (bsd/netinet/in_pcb.h
// and bsd/sys/socketvar.h) use 4-byte field packing and 8-byte record alignment.
// Match their opaque PCB handles before using so_last_pid, as reported by netstat.
fn parse_table(mut data: &[u8], sockets: &mut Vec<Endpoint>) -> Option<()> {
    const XINPGEN_LEN: usize = 24;
    const XSO_INPCB: u32 = 0x10;
    const XSO_SOCKET: u32 = 0x01;
    if word(data, 0)? as usize != XINPGEN_LEN {
        return None;
    }
    data = data.get(XINPGEN_LEN..)?;
    let mut pending = None;
    while !data.is_empty() {
        let len = word(data, 0)? as usize;
        if len == XINPGEN_LEN && data.len() == len {
            return Some(());
        }
        if len < 8 {
            return None;
        }
        let record = data.get(..len)?;
        data = data.get(len.next_multiple_of(8)..)?;
        match word(record, 4)? {
            XSO_INPCB => {
                pending = None;
                if *record.get(44)? & 1 == 0 {
                    continue;
                } // INP_IPV4
                let port = |offset| -> Option<u16> {
                    Some(u16::from_be_bytes(
                        record.get(offset..offset + 2)?.try_into().ok()?,
                    ))
                };
                let addr = |offset| -> Option<Ipv4Addr> {
                    Some(Ipv4Addr::from(
                        <[u8; 4]>::try_from(record.get(offset..offset + 4)?).ok()?,
                    ))
                };
                let local = SocketAddrV4::new(addr(76)?, port(18)?);
                let remote = SocketAddrV4::new(addr(60)?, port(16)?);
                pending = Some((record.get(8..16)?, local, remote));
            }
            XSO_SOCKET => {
                if let Some((handle, local, remote)) = pending.take() {
                    if record.get(28..36)? != handle
                        || word(record, 36)? != libc::IPPROTO_UDP as u32
                    {
                        return None;
                    }
                    sockets.push(Endpoint {
                        local,
                        remote,
                        pid: word(record, 68)? as i32,
                    });
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn current_process_owns_connected_and_wildcard_udp_sockets() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver.local_addr().unwrap().port());
        for connected in [false, true] {
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            if connected {
                sock.connect(remote).unwrap();
                sock.send(b"owner").unwrap();
            } else {
                sock.send_to(b"owner", remote).unwrap();
            }
            let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, sock.local_addr().unwrap().port());
            let mut owners = UdpOwners::default();
            let found = owners.lookup(local, remote).expect("live IPv4 UDP socket");
            assert_eq!(found.pid, std::process::id());
            assert!(!found.name.is_empty());
            if connected {
                let other = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), remote.port());
                assert!(owners.lookup(local, other).is_none());
            }
            drop(sock);
            owners.begin_batch();
            assert!(owners.lookup(local, remote).is_none());
        }
    }

    #[test]
    fn shared_ports_with_different_possible_senders_are_unknown() {
        let local = "10.198.0.1:49152".parse().unwrap();
        let remote = "192.0.2.1:443".parse().unwrap();
        let mut sockets = vec![Endpoint {
            local,
            remote,
            pid: 100,
        }];
        sockets.push(Endpoint {
            local: "0.0.0.0:49152".parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            pid: 101,
        });
        assert_eq!(unique_owner(&sockets, local, remote), None);
        sockets[1].pid = 100;
        assert_eq!(unique_owner(&sockets, local, remote), Some(100));
    }
}
