use super::{ipv4_candidate, ClientProcess, Ports, Socket};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

fn endpoint(raw: &str) -> Option<(SocketAddrV4, bool)> {
    let (address, port) = raw.split_once(':')?;
    // procfs prints network addresses as native-endian 32-bit words.
    let word = |s| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let (ip, confirmed) = match address.len() {
        8 => (Ipv4Addr::from(word(address)?), true),
        32 => {
            let mut bytes = [0; 16];
            for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&word(address.get(i * 8..i * 8 + 8)?)?);
            }
            ipv4_candidate(Ipv6Addr::from(bytes))?
        }
        _ => return None,
    };
    Some((
        SocketAddrV4::new(ip, u16::from_str_radix(port, 16).ok()?),
        confirmed,
    ))
}

pub(super) fn snapshot(ports: &mut Ports) -> Option<()> {
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        let table = match fs::read_to_string(path) {
            Ok(table) => table,
            Err(e) if path.ends_with('6') && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for line in table.lines().skip(1) {
            let mut fields = line.split_whitespace().skip(1);
            let (local, v4_local) = match endpoint(fields.next()?) {
                Some(address) => address,
                None => continue,
            };
            let (remote, v4_remote) = match endpoint(fields.next()?) {
                Some(address) => address,
                None => continue,
            };
            let inode = fields.nth(6)?.parse().ok()?;
            ports.entry(local.port()).or_default().push(Socket {
                local: *local.ip(),
                peer: (remote.port() != 0 || !remote.ip().is_unspecified()).then_some(remote),
                owner: inode,
                confirmed_v4: v4_local || v4_remote,
            });
        }
    }
    Some(())
}

#[derive(Default)]
pub(super) struct Owners {
    holders: Option<HashMap<u64, Option<u32>>>,
    names: HashMap<u32, String>,
}

impl Owners {
    pub(super) fn resolve(&mut self, inode: u64) -> Option<ClientProcess> {
        let holders = self.holders.get_or_insert_with(socket_holders);
        let pid = (*holders.get(&inode)?)?;
        let name = self.names.entry(pid).or_insert_with(|| {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim()
                .to_owned()
        });
        Some(ClientProcess {
            pid,
            name: name.clone(),
        })
    }
}

// Multiple descriptors in one process have one owner. Forked/inherited
// sockets shared across processes have no unique sender.
fn socket_holders() -> HashMap<u64, Option<u32>> {
    let mut holders = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return holders;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            let owner = holders.entry(inode).or_insert(Some(pid));
            if *owner != Some(pid) {
                *owner = None;
            }
        }
    }
    holders
}
