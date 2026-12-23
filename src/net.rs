use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::app::{identify_process, AppIdentity};

const TCP_ESTABLISHED: u8 = 0x01;
const NET_FILES: [(&str, Protocol); 4] = [
    ("net/tcp", Protocol::Tcp4),
    ("net/tcp6", Protocol::Tcp6),
    ("net/udp", Protocol::Udp4),
    ("net/udp6", Protocol::Udp6),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrScope {
    Ignored,
    Local,
    Public,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub protocol: Protocol,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub inode: u64,
    pub local: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub socket: SocketEntry,
    pub pid: u32,
    pub app: AppIdentity,
}

pub fn parse_proc_ipv4(hex: &str) -> Option<IpAddr> {
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(word.to_le_bytes())))
}

pub fn parse_proc_ipv6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    let v6 = Ipv6Addr::from(bytes);
    // Unwrap IPv4-mapped addresses so classification and display match IPv4 rules.
    Some(match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    })
}

pub fn classify_ip(ip: IpAddr) -> AddrScope {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_loopback() || v4.is_link_local() {
                AddrScope::Ignored
            } else if v4.is_private() {
                AddrScope::Local
            } else {
                AddrScope::Public
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            if v6.is_unspecified() || v6.is_loopback() || (first & 0xffc0) == 0xfe80 {
                AddrScope::Ignored
            } else if (first & 0xfe00) == 0xfc00 {
                AddrScope::Local
            } else {
                AddrScope::Public
            }
        }
    }
}

fn parse_endpoint(field: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let ip = if is_v6 {
        parse_proc_ipv6(addr_hex)?
    } else {
        parse_proc_ipv4(addr_hex)?
    };
    if port_hex.is_empty() || !port_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((ip, port))
}

pub fn parse_proc_net_table(content: &str, protocol: Protocol) -> Vec<SocketEntry> {
    let is_v6 = matches!(protocol, Protocol::Tcp6 | Protocol::Udp6);
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        // Both established TCP and connected UDP sockets use state 0x01 in /proc/net/*.
        if state != TCP_ESTABLISHED {
            continue;
        }
        let Some((remote_ip, remote_port)) = parse_endpoint(fields[2], is_v6) else {
            continue;
        };
        let scope = classify_ip(remote_ip);
        if scope == AddrScope::Ignored {
            continue;
        }
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        entries.push(SocketEntry {
            protocol,
            remote_ip,
            remote_port,
            inode,
            local: scope == AddrScope::Local,
        });
    }
    entries
}

pub fn read_sockets(proc_root: &Path) -> Vec<SocketEntry> {
    let mut seen = HashSet::new();
    let mut sockets = Vec::new();
    for (rel_path, protocol) in NET_FILES {
        let Ok(content) = fs::read_to_string(proc_root.join(rel_path)) else {
            continue;
        };
        for entry in parse_proc_net_table(&content, protocol) {
            if seen.insert(entry.inode) {
                sockets.push(entry);
            }
        }
    }
    sockets
}

fn parse_socket_inode(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

pub fn map_inodes_to_pids(proc_root: &Path, wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut mapping: HashMap<u64, u32> = HashMap::new();
    if wanted.is_empty() {
        return mapping;
    }
    let Ok(proc_entries) = fs::read_dir(proc_root) else {
        return mapping;
    };
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let Ok(fd_entries) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd_entry in fd_entries.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(target_str) = target.to_str() else {
                continue;
            };
            let Some(inode) = parse_socket_inode(target_str) else {
                continue;
            };
            if wanted.contains(&inode) {
                // Keep the lowest PID so shared descriptors stay deterministic across scans.
                mapping
                    .entry(inode)
                    .and_modify(|existing| {
                        if pid < *existing {
                            *existing = pid;
                        }
                    })
                    .or_insert(pid);
            }
        }
    }
    mapping
}

pub fn read_connections(proc_root: &Path) -> Vec<Connection> {
    let sockets = read_sockets(proc_root);
    let wanted: HashSet<u64> = sockets.iter().map(|s| s.inode).collect();
    let inode_pids = map_inodes_to_pids(proc_root, &wanted);
    let mut app_cache: HashMap<u32, AppIdentity> = HashMap::new();
    let mut connections = Vec::new();

    for socket in sockets {
        let Some(&pid) = inode_pids.get(&socket.inode) else {
            continue;
        };
        let app = app_cache
            .entry(pid)
            .or_insert_with(|| identify_process(proc_root, pid))
            .clone();
        connections.push(Connection { socket, pid, app });
    }
    connections
}
