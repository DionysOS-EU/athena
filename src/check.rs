//! The state of the PC, as the "Security" window shows it. Nothing here needs a privilege.

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use crate::net::{parse_proc_ipv4, parse_proc_ipv6};

const TCP_LISTEN: &str = "0A";
const SECURE_BOOT: &str = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Good,
    Bad,
    Unknown,
}

impl State {
    fn from(good: bool) -> Self {
        if good {
            State::Good
        } else {
            State::Bad
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            State::Good => "good",
            State::Bad => "bad",
            State::Unknown => "unknown",
        }
    }
}

struct Mount<'a> {
    point: &'a str,
    read_only: bool,
    source: &'a str,
}

/// The mount that holds `path`: the last one, among the deepest.
fn mount_of<'a>(mountinfo: &'a str, path: &str) -> Option<Mount<'a>> {
    let mut found: Option<Mount<'a>> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left: Vec<&str> = left.split(' ').collect();
        let (Some(point), Some(options), Some(source)) =
            (left.get(4), left.get(5), right.split(' ').nth(1))
        else {
            continue;
        };
        if !Path::new(path).starts_with(point) {
            continue;
        }
        if found.as_ref().is_none_or(|best| point.len() >= best.point.len()) {
            found = Some(Mount {
                point,
                read_only: options.split(',').any(|option| option == "ro"),
                source,
            });
        }
    }
    found
}

fn system_locked(mountinfo: &str) -> State {
    mount_of(mountinfo, "/usr").map_or(State::Unknown, |mount| State::from(mount.read_only))
}

/// Encrypted when the files of the person lie on a device that cryptsetup opened, even through LVM.
fn disk_encrypted(root: &Path, mountinfo: &str) -> State {
    let Some(mount) = mount_of(mountinfo, "/home") else {
        return State::Unknown;
    };
    let Some(name) = mount.source.strip_prefix("/dev/") else {
        return State::Unknown;
    };
    let device = fs::canonicalize(root.join("dev").join(name))
        .ok()
        .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()))
        .unwrap_or_else(|| name.to_string());
    let mut waiting = vec![device];
    let blocks = root.join("sys/class/block");
    while let Some(device) = waiting.pop() {
        let folder = blocks.join(&device);
        if !folder.exists() {
            return State::Unknown;
        }
        if fs::read_to_string(folder.join("dm/uuid")).is_ok_and(|uuid| uuid.starts_with("CRYPT-")) {
            return State::Good;
        }
        if let Ok(below) = fs::read_dir(folder.join("slaves")) {
            waiting.extend(below.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()));
        }
    }
    State::Bad
}

/// Four bytes of attributes, then the value.
fn secure_boot(root: &Path) -> State {
    fs::read(root.join(SECURE_BOOT))
        .ok()
        .and_then(|bytes| bytes.get(4).copied())
        .map_or(State::Unknown, |value| State::from(value == 1))
}

/// Ports where a program of this PC waits for connections from other machines.
pub fn open_ports(tcp: &str, tcp6: &str) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for (table, parse) in [
        (tcp, parse_proc_ipv4 as fn(&str) -> Option<IpAddr>),
        (tcp6, parse_proc_ipv6),
    ] {
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            if fields.get(3) != Some(&TCP_LISTEN) {
                continue;
            }
            let Some((address, port)) = fields[1].split_once(':') else {
                continue;
            };
            if let (Some(address), Ok(port)) = (parse(address), u16::from_str_radix(port, 16)) {
                if !address.is_loopback() {
                    ports.insert(port);
                }
            }
        }
    }
    ports
}

/// One line per check: name, state, detail.
pub fn report(root: &Path) -> String {
    let read = |path: &str| fs::read_to_string(root.join(path));
    let mounts = read("proc/self/mountinfo").unwrap_or_default();
    let (doors, detail) = match read("proc/net/tcp") {
        Ok(tcp) => {
            let ports = open_ports(&tcp, &read("proc/net/tcp6").unwrap_or_default());
            let list: Vec<String> = ports.iter().map(u16::to_string).collect();
            (State::from(ports.is_empty()), list.join(","))
        }
        Err(_) => (State::Unknown, String::new()),
    };
    [
        ("system", system_locked(&mounts), String::new()),
        ("doors", doors, detail),
        ("disk", disk_encrypted(root, &mounts), String::new()),
        ("boot", secure_boot(root), String::new()),
    ]
    .iter()
    .map(|(name, state, detail)| format!("{name}\t{}\t{detail}\n", state.as_str()))
    .collect()
}
