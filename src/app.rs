use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process;

use crate::net::Connection;

const MAX_DISPLAY_ADDRS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppKind {
    Flatpak,
    System,
}

impl AppKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AppKind::Flatpak => "flatpak",
            AppKind::System => "system",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppIdentity {
    pub id: String,
    pub kind: AppKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DesktopInfo {
    pub name: Option<String>,
    pub icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub connections: usize,
    pub remote_addrs: Vec<IpAddr>,
    pub kind: AppKind,
    pub cut: bool,
}

pub fn unescape_systemd(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                out.push((hi << 4) | lo);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_cgroup_segment(segment: &str) -> Option<AppIdentity> {
    if let Some(rest) = segment
        .strip_prefix("app-flatpak-")
        .and_then(|s| s.strip_suffix(".scope"))
    {
        if let Some((raw_id, suffix)) = rest.rsplit_once('-') {
            if !raw_id.is_empty() && is_digits(suffix) {
                return Some(AppIdentity {
                    id: unescape_systemd(raw_id),
                    kind: AppKind::Flatpak,
                });
            }
        }
    }

    if let Some(rest) = segment
        .strip_prefix("app-")
        .and_then(|s| s.strip_suffix(".service"))
    {
        if let Some((raw_name, _instance)) = rest.split_once('@') {
            if !raw_name.is_empty() {
                return Some(AppIdentity {
                    id: unescape_systemd(raw_name),
                    kind: AppKind::System,
                });
            }
        }
    }

    if let Some(rest) = segment
        .strip_prefix("app-")
        .and_then(|s| s.strip_suffix(".scope"))
    {
        if let Some((raw_name, suffix)) = rest.rsplit_once('-') {
            if !raw_name.is_empty() && is_digits(suffix) {
                return Some(AppIdentity {
                    id: unescape_systemd(raw_name),
                    kind: AppKind::System,
                });
            }
        }
    }

    None
}

pub fn parse_cgroup(content: &str) -> Option<AppIdentity> {
    for line in content.lines() {
        let Some(path) = line.splitn(3, ':').nth(2) else {
            continue;
        };
        for segment in path.rsplit('/') {
            if segment.is_empty() {
                continue;
            }
            if let Some(identity) = parse_cgroup_segment(segment) {
                return Some(identity);
            }
        }
    }
    None
}

fn read_comm_fallback(proc_dir: &Path, pid: u32) -> String {
    if let Ok(comm) = fs::read_to_string(proc_dir.join("comm")) {
        let trimmed = comm.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(cmdline) = fs::read(proc_dir.join("cmdline")) {
        if let Some(first) = cmdline.split(|&b| b == 0).next() {
            if !first.is_empty() {
                let text = String::from_utf8_lossy(first);
                let base = text.rsplit('/').next().unwrap_or(&text).trim();
                if !base.is_empty() {
                    return base.to_string();
                }
            }
        }
    }
    format!("pid-{pid}")
}

pub fn identify_process(proc_root: &Path, pid: u32) -> AppIdentity {
    let proc_dir = proc_root.join(pid.to_string());
    if let Ok(cgroup) = fs::read_to_string(proc_dir.join("cgroup")) {
        if let Some(identity) = parse_cgroup(&cgroup) {
            return identity;
        }
    }
    AppIdentity {
        id: read_comm_fallback(&proc_dir, pid),
        kind: AppKind::System,
    }
}

pub fn prefer_french_locale() -> bool {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_ascii_lowercase().starts_with("fr");
            }
        }
    }
    false
}

pub fn desktop_share_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(home).join(".local/share/flatpak/exports/share"));
    }
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share"));
    let xdg = env::var("XDG_DATA_DIRS").unwrap_or_default();
    let source = if xdg.trim().is_empty() {
        "/usr/local/share:/usr/share"
    } else {
        xdg.as_str()
    };
    for part in source.split(':') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if !dirs.contains(&path) {
                dirs.push(path);
            }
        }
    }
    dirs
}

pub fn flatpak_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(home).join(".local/share/flatpak/app"));
    }
    dirs.push(PathBuf::from("/var/lib/flatpak/app"));
    dirs
}

pub fn flatpak_overrides_dir() -> io::Result<PathBuf> {
    let home = env::var_os("HOME").filter(|s| !s.is_empty()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "HOME environment variable is not set")
    })?;
    Ok(PathBuf::from(home).join(".local/share/flatpak/overrides"))
}

pub fn parse_desktop_file(content: &str, prefer_french: bool) -> DesktopInfo {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut name_fr: Option<String> = None;
    let mut icon: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "Name" => name = Some(value.to_string()),
            "Name[fr]" => name_fr = Some(value.to_string()),
            "Icon" => icon = Some(value.to_string()),
            _ => {}
        }
    }

    let chosen_name = if prefer_french {
        name_fr.or(name)
    } else {
        name
    };
    DesktopInfo {
        name: chosen_name,
        icon,
    }
}

pub fn lookup_desktop_info(
    id: &str,
    share_dirs: &[PathBuf],
    prefer_french: bool,
) -> DesktopInfo {
    let direct_name = format!("{id}.desktop");
    for share_dir in share_dirs {
        let path = share_dir.join("applications").join(&direct_name);
        if let Ok(content) = fs::read_to_string(&path) {
            return parse_desktop_file(&content, prefer_french);
        }
    }

    let target_lower = id.to_ascii_lowercase();
    for share_dir in share_dirs {
        let Ok(entries) = fs::read_dir(share_dir.join("applications")) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.to_ascii_lowercase() == target_lower {
                if let Ok(content) = fs::read_to_string(&path) {
                    return parse_desktop_file(&content, prefer_french);
                }
            }
        }
    }

    DesktopInfo::default()
}

pub fn is_valid_app_id(id: &str) -> bool {
    if id.is_empty() || id == "." || id == ".." || id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn is_flatpak_installed(app_dirs: &[PathBuf], id: &str) -> bool {
    if !is_valid_app_id(id) {
        return false;
    }
    app_dirs.iter().any(|dir| dir.join(id).is_dir())
}

pub fn list_installed_flatpaks(app_dirs: &[PathBuf]) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for dir in app_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if let Some(id) = name.to_str() {
                if is_valid_app_id(id) {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    ids.into_iter().collect()
}

fn split_eol(line: &str) -> (&str, &str) {
    if let Some(stripped) = line.strip_suffix("\r\n") {
        (stripped, "\r\n")
    } else if let Some(stripped) = line.strip_suffix('\n') {
        (stripped, "\n")
    } else {
        (line, "")
    }
}

pub fn parse_override_network_cut(content: &str) -> bool {
    let mut in_context = false;
    let mut cut = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_context = trimmed == "[Context]";
            continue;
        }
        if !in_context {
            continue;
        }
        let Some((key, value)) = raw_line.split_once('=') else {
            continue;
        };
        if key.trim() != "shared" {
            continue;
        }
        for token in value.split(';') {
            match token.trim() {
                "!network" => cut = true,
                "network" => cut = false,
                _ => {}
            }
        }
    }

    cut
}

pub fn is_network_cut(overrides_dir: &Path, id: &str) -> bool {
    if !is_valid_app_id(id) {
        return false;
    }
    match fs::read_to_string(overrides_dir.join(id)) {
        Ok(content) => parse_override_network_cut(&content),
        Err(_) => false,
    }
}

pub fn update_override_content(existing: &str, cut: bool) -> String {
    let mut lines: Vec<String> = existing.split_inclusive('\n').map(String::from).collect();
    let mut in_context = false;
    let mut context_header_idx: Option<usize> = None;
    let mut shared_line_idx: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let (body, _) = split_eol(line);
        let trimmed = body.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_context = trimmed == "[Context]";
            if in_context {
                context_header_idx = Some(idx);
            }
            continue;
        }
        if !in_context || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = body.split_once('=') {
            if key.trim() == "shared" {
                shared_line_idx = Some(idx);
            }
        }
    }

    if let Some(idx) = shared_line_idx {
        let (body, eol) = split_eol(&lines[idx]);
        let (key_part, val_part) = body.split_once('=').expect("shared line contains '='");
        let mut tokens: Vec<&str> = val_part
            .split(';')
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "!network" && (!cut || *t != "network"))
            .collect();
        if cut {
            tokens.push("!network");
        }
        if tokens.is_empty() {
            lines.remove(idx);
        } else {
            let eol_owned = eol.to_string();
            let key_owned = key_part.to_string();
            lines[idx] = format!("{key_owned}={};{eol_owned}", tokens.join(";"));
        }
    } else if cut {
        if let Some(hdr_idx) = context_header_idx {
            if split_eol(&lines[hdr_idx]).1.is_empty() {
                lines[hdr_idx].push('\n');
            }
            lines.insert(hdr_idx + 1, "shared=!network;\n".to_string());
        } else {
            if let Some(last) = lines.last_mut() {
                let (last_body, last_eol) = split_eol(last);
                let needs_blank = !last_body.trim().is_empty();
                if last_eol.is_empty() {
                    last.push('\n');
                }
                if needs_blank {
                    lines.push("\n".to_string());
                }
            }
            lines.push("[Context]\n".to_string());
            lines.push("shared=!network;\n".to_string());
        }
    }

    lines.concat()
}

pub fn set_network_cut(overrides_dir: &Path, id: &str, cut: bool) -> io::Result<()> {
    if !is_valid_app_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid app id: {id}"),
        ));
    }
    let path = overrides_dir.join(id);
    let existing = match fs::read_to_string(&path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };

    if existing.is_none() && !cut {
        return Ok(());
    }

    let existing_str = existing.as_deref().unwrap_or("");
    let updated = update_override_content(existing_str, cut);
    if existing.as_deref() == Some(updated.as_str()) {
        return Ok(());
    }

    fs::create_dir_all(overrides_dir)?;
    let tmp_path = overrides_dir.join(format!(".athena-tmp-{id}-{}", process::id()));
    if let Err(err) = fs::write(&tmp_path, updated.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn build_app_entries(
    connections: &[Connection],
    flatpak_dirs: &[PathBuf],
    overrides_dir: Option<&Path>,
    share_dirs: &[PathBuf],
    prefer_french: bool,
) -> Vec<AppEntry> {
    let mut grouped: BTreeMap<AppIdentity, (usize, BTreeSet<IpAddr>)> = BTreeMap::new();
    for conn in connections {
        if conn.socket.local {
            continue;
        }
        let entry = grouped
            .entry(conn.app.clone())
            .or_insert_with(|| (0, BTreeSet::new()));
        entry.0 += 1;
        entry.1.insert(conn.socket.remote_ip);
    }

    if let Some(dir) = overrides_dir {
        for id in list_installed_flatpaks(flatpak_dirs) {
            if is_network_cut(dir, &id) {
                grouped
                    .entry(AppIdentity {
                        id,
                        kind: AppKind::Flatpak,
                    })
                    .or_insert_with(|| (0, BTreeSet::new()));
            }
        }
    }

    let mut entries: Vec<AppEntry> = grouped
        .into_iter()
        .map(|(identity, (count, addrs))| {
            let desktop = lookup_desktop_info(&identity.id, share_dirs, prefer_french);
            let cut = match (identity.kind, overrides_dir) {
                (AppKind::Flatpak, Some(dir)) => is_network_cut(dir, &identity.id),
                _ => false,
            };
            AppEntry {
                name: desktop.name.unwrap_or_else(|| identity.id.clone()),
                icon: desktop.icon.unwrap_or_default(),
                connections: count,
                remote_addrs: addrs.into_iter().take(MAX_DISPLAY_ADDRS).collect(),
                id: identity.id,
                kind: identity.kind,
                cut,
            }
        })
        .collect();

    entries.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    entries
}

fn sanitize_field(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

pub fn format_entries(entries: &[AppEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        let addrs: Vec<String> = entry.remote_addrs.iter().map(|ip| ip.to_string()).collect();
        let state = if entry.cut { "cut" } else { "open" };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize_field(&entry.id),
            sanitize_field(&entry.name),
            sanitize_field(&entry.icon),
            entry.connections,
            addrs.join(","),
            entry.kind.as_str(),
            state
        ));
    }
    out
}
