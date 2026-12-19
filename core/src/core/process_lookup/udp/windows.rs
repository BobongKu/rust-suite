use super::{ipv4_candidate, ClientProcess, Ports, Socket};
use crate::core::process_lookup::windows::process_name;
use std::collections::HashMap;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_SUPPORTED, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
    MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Default)]
pub(super) struct Owners(HashMap<u32, String>);

impl Owners {
    pub(super) fn resolve(&mut self, owner: u64) -> Option<ClientProcess> {
        let pid = u32::try_from(owner).ok()?;
        Some(ClientProcess {
            pid,
            name: self
                .0
                .entry(pid)
                .or_insert_with(|| process_name(pid))
                .clone(),
        })
    }
}

fn rows<T: Copy>(family: u16, offset: usize, mut visit: impl FnMut(T)) -> Option<()> {
    let mut bytes = 0;
    let mut buffer = Vec::<u32>::new();
    for _ in 0..4 {
        let ptr = if buffer.is_empty() {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr().cast()
        };
        let rc = unsafe {
            GetExtendedUdpTable(ptr, &mut bytes, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
        };
        match rc {
            ERROR_NOT_SUPPORTED if family == AF_INET6 => return Some(()),
            ERROR_INSUFFICIENT_BUFFER if bytes > 0 && bytes <= 16 * 1024 * 1024 => {
                buffer.resize((bytes as usize).div_ceil(4), 0);
            }
            NO_ERROR => {
                let count = *buffer.first()? as usize;
                if offset.checked_add(count.checked_mul(size_of::<T>())?)? > buffer.len() * 4 {
                    return None;
                }
                // The two callers use the SDK row type and field offset for the requested family.
                let first = unsafe { buffer.as_ptr().cast::<u8>().add(offset).cast::<T>() };
                for i in 0..count {
                    visit(unsafe { first.add(i).read_unaligned() });
                }
                return Some(());
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn snapshot(ports: &mut Ports) -> Option<()> {
    let mut add = |port: u32, local, pid: u32, confirmed_v4| {
        ports
            .entry(u16::from_be(port as u16))
            .or_default()
            .push(Socket {
                local,
                peer: None,
                owner: u64::from(pid),
                confirmed_v4,
            });
    };
    rows(
        AF_INET,
        offset_of!(MIB_UDPTABLE_OWNER_PID, table),
        |r: MIB_UDPROW_OWNER_PID| {
            add(
                r.dwLocalPort,
                Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()),
                r.dwOwningPid,
                true,
            );
        },
    )?;
    rows(
        AF_INET6,
        offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        |r: MIB_UDP6ROW_OWNER_PID| {
            if let Some((local, confirmed)) = ipv4_candidate(Ipv6Addr::from(r.ucLocalAddr)) {
                add(r.dwLocalPort, local, r.dwOwningPid, confirmed);
            }
        },
    )
}
