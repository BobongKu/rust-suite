//! Local IPv4 UDP owners, sampled lazily once per batch of TUN packets.
use super::ClientProcess;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

#[cfg(target_os = "linux")]
#[path = "udp/linux.rs"]
mod native;
#[cfg(windows)]
#[path = "udp/windows.rs"]
mod native;

struct Socket {
    local: Ipv4Addr,
    peer: Option<SocketAddrV4>,
    // PID on Windows, socket inode on Linux.
    owner: u64,
    // An IPv6 wildcard alone does not prove that this socket accepts IPv4.
    confirmed_v4: bool,
}

type Ports = HashMap<u16, Vec<Socket>>;

fn ipv4_candidate(address: Ipv6Addr) -> Option<(Ipv4Addr, bool)> {
    if address.is_unspecified() {
        Some((Ipv4Addr::UNSPECIFIED, false))
    } else {
        address.to_ipv4_mapped().map(|v4| (v4, true))
    }
}

fn unique_socket(sockets: &[Socket], local: SocketAddrV4, peer: SocketAddrV4) -> Option<u64> {
    let mut owner = None;
    let mut confirmed = false;
    for socket in sockets {
        if !(socket.local.is_unspecified() || socket.local == *local.ip())
            || socket.peer.is_some_and(|other| other != peer)
        {
            continue;
        }
        if socket.owner == 0 || owner.is_some_and(|id| id != socket.owner) {
            return None;
        }
        owner = Some(socket.owner);
        confirmed |= socket.confirmed_v4;
    }
    owner.filter(|_| confirmed)
}

#[derive(Default)]
pub struct UdpOwners {
    loaded: bool,
    ports: Ports,
    names: native::Owners,
}

impl UdpOwners {
    pub fn begin_batch(&mut self) {
        self.loaded = false;
    }

    pub fn lookup(&mut self, local: SocketAddrV4, peer: SocketAddrV4) -> Option<ClientProcess> {
        if !self.loaded {
            self.loaded = true;
            self.ports.clear();
            self.names = native::Owners::default();
            if native::snapshot(&mut self.ports).is_none() {
                self.ports.clear();
            }
        }
        let id = unique_socket(self.ports.get(&local.port())?, local, peer)?;
        self.names.resolve(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn live_udp_owner_is_refreshed_after_close() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, server.local_addr().unwrap().port());
        for connected in [false, true] {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            if connected {
                socket.connect(remote).unwrap();
                socket.send(b"owner").unwrap();
            } else {
                socket.send_to(b"owner", remote).unwrap();
            }
            let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port());
            let mut owners = UdpOwners::default();
            let process = owners.lookup(local, remote).expect("live UDP owner");
            assert_eq!(process.pid, std::process::id());
            assert!(!process.name.is_empty());
            drop(socket);
            owners.begin_batch();
            assert!(owners.lookup(local, remote).is_none());
        }
    }

    #[test]
    fn shared_ports_and_unconfirmed_ipv6_wildcards_remain_unknown() {
        let local = "10.198.0.1:50000".parse().unwrap();
        let peer = "192.0.2.1:53".parse().unwrap();
        let mut sockets = vec![Socket {
            local: Ipv4Addr::UNSPECIFIED,
            peer: None,
            owner: 3,
            confirmed_v4: false,
        }];
        assert_eq!(unique_socket(&sockets, local, peer), None);
        sockets.push(Socket {
            local: *local.ip(),
            peer: Some(peer),
            owner: 4,
            confirmed_v4: true,
        });
        assert_eq!(unique_socket(&sockets, local, peer), None);
        sockets[0].owner = 4;
        assert_eq!(unique_socket(&sockets, local, peer), Some(4));
    }
}
