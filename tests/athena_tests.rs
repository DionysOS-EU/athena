use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use athena::app::{
    build_app_entries, format_entries, identify_process, is_flatpak_installed, is_network_cut,
    is_valid_app_id, parse_cgroup, parse_desktop_file, set_network_cut, unescape_systemd,
    update_override_content, AppIdentity, AppKind,
};
use athena::net::{classify_ip, parse_proc_ipv4, parse_proc_ipv6, read_connections, AddrScope};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("athena-test-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, content).expect("write file");
}

#[test]
fn parses_ipv4_and_ipv6_little_endian_words() {
    assert_eq!(parse_proc_ipv4("0100007F"), Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert_eq!(parse_proc_ipv4("04030201"), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    assert_eq!(parse_proc_ipv4("0100A8C0"), Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
    assert_eq!(parse_proc_ipv4("22D8B85D"), Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert_eq!(parse_proc_ipv4("+100007F"), None);
    assert_eq!(parse_proc_ipv4("0100"), None);
    assert_eq!(parse_proc_ipv4("ZZZZZZZZ"), None);

    assert_eq!(
        parse_proc_ipv6("00000000000000000000000001000000"),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
    assert_eq!(
        parse_proc_ipv6("000080FE000000000000000001000000"),
        Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
    );
    assert_eq!(
        parse_proc_ipv6("B80D0120000000000000000001000000"),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
    );
    // IPv4-mapped IPv6 ::ffff:93.184.216.34 unwraps to IPv4.
    assert_eq!(
        parse_proc_ipv6("0000000000000000FFFF000022D8B85D"),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert_eq!(
        parse_proc_ipv6("010000FD000000000000000005000000"),
        Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 5)))
    );
    assert_eq!(parse_proc_ipv6("00000000"), None);
}

#[test]
fn classifies_private_loopback_link_local_and_public_addresses() {
    assert_eq!(classify_ip("0.0.0.0".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("169.254.12.34".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("::".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("::1".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("fe80::1".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("::ffff:127.0.0.1".parse().unwrap()), AddrScope::Ignored);
    assert_eq!(classify_ip("::ffff:169.254.1.2".parse().unwrap()), AddrScope::Ignored);

    assert_eq!(classify_ip("10.0.0.8".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("172.16.0.1".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("172.31.255.254".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("192.168.1.42".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("fc00::1".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("fd12:3456::1".parse().unwrap()), AddrScope::Local);
    assert_eq!(classify_ip("::ffff:192.168.1.1".parse().unwrap()), AddrScope::Local);

    assert_eq!(classify_ip("1.1.1.1".parse().unwrap()), AddrScope::Public);
    assert_eq!(classify_ip("172.32.0.1".parse().unwrap()), AddrScope::Public);
    assert_eq!(classify_ip("93.184.216.34".parse().unwrap()), AddrScope::Public);
    assert_eq!(classify_ip("2001:db8::1".parse().unwrap()), AddrScope::Public);
    assert_eq!(classify_ip("::ffff:8.8.8.8".parse().unwrap()), AddrScope::Public);
}

#[test]
fn parses_cgroups_and_systemd_escapes() {
    assert_eq!(unescape_systemd(r"firefox\x2desr"), "firefox-esr");
    assert_eq!(unescape_systemd(r"my\x20app\x2f1"), "my app/1");
    assert_eq!(unescape_systemd(r"caf\xc3\xa9"), "café");
    assert_eq!(unescape_systemd(r"bad\xZZescape"), r"bad\xZZescape");

    assert_eq!(
        parse_cgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-12345.scope"),
        Some(AppIdentity {
            id: "org.mozilla.firefox".to_string(),
            kind: AppKind::Flatpak,
        })
    );
    assert_eq!(
        parse_cgroup(r"0::/user.slice/app.slice/app-flatpak-io.github.my\x2dapp-42.scope"),
        Some(AppIdentity {
            id: "io.github.my-app".to_string(),
            kind: AppKind::Flatpak,
        })
    );
    assert_eq!(
        parse_cgroup(r"0::/user.slice/app.slice/app-firefox\x2desr@9876.service"),
        Some(AppIdentity {
            id: "firefox-esr".to_string(),
            kind: AppKind::System,
        })
    );
    assert_eq!(
        parse_cgroup("0::/user.slice/app.slice/app-org.kde.konsole-777.scope"),
        Some(AppIdentity {
            id: "org.kde.konsole".to_string(),
            kind: AppKind::System,
        })
    );
    assert_eq!(
        parse_cgroup("12:pids:/user.slice/app-flatpak-com.example.Chat-9.scope\n0::/user.slice"),
        Some(AppIdentity {
            id: "com.example.Chat".to_string(),
            kind: AppKind::Flatpak,
        })
    );
    assert_eq!(
        parse_cgroup("0::/user.slice/user-1000.slice/session.slice/dbus.service"),
        None
    );

    let tmp = TempDir::new("comm");
    write_file(&tmp.path().join("42/cgroup"), "0::/system.slice/some.service\n");
    write_file(&tmp.path().join("42/comm"), "curl\n");
    assert_eq!(
        identify_process(tmp.path(), 42),
        AppIdentity {
            id: "curl".to_string(),
            kind: AppKind::System,
        }
    );
}

#[test]
fn parses_desktop_file_and_ignores_action_sections() {
    let desktop = "\
[Desktop Entry]
Name=Web Browser
Name[fr]=Navigateur web
Icon=org.mozilla.firefox

[Desktop Action new-window]
Name=New Window
Name[fr]=Nouvelle fenêtre
Icon=other-icon
";
    let fr = parse_desktop_file(desktop, true);
    assert_eq!(fr.name.as_deref(), Some("Navigateur web"));
    assert_eq!(fr.icon.as_deref(), Some("org.mozilla.firefox"));

    let en = parse_desktop_file(desktop, false);
    assert_eq!(en.name.as_deref(), Some("Web Browser"));
    assert_eq!(en.icon.as_deref(), Some("org.mozilla.firefox"));
}

#[test]
fn updates_override_files_keeping_all_other_lines() {
    assert!(is_valid_app_id("org.mozilla.firefox"));
    assert!(is_valid_app_id("io.github.app_1-beta"));
    assert!(!is_valid_app_id(""));
    assert!(!is_valid_app_id("."));
    assert!(!is_valid_app_id(".."));
    assert!(!is_valid_app_id("org..bad"));
    assert!(!is_valid_app_id("org/bad"));
    assert!(!is_valid_app_id("org;bad"));

    let with_other_keys = "\
# keep this comment
[Context]
sockets=wayland;
shared=ipc;network;
filesystems=home;

[Environment]
FOO=bar
";
    let cut = update_override_content(with_other_keys, true);
    assert_eq!(
        cut,
        "\
# keep this comment
[Context]
sockets=wayland;
shared=ipc;!network;
filesystems=home;

[Environment]
FOO=bar
"
    );

    let opened = update_override_content(&cut, false);
    assert_eq!(
        opened,
        "\
# keep this comment
[Context]
sockets=wayland;
shared=ipc;
filesystems=home;

[Environment]
FOO=bar
"
    );

    let no_shared = "[Context]\ndevices=dri;\n\n[Session Bus Policy]\norg.example=talk\n";
    assert_eq!(
        update_override_content(no_shared, true),
        "[Context]\nshared=!network;\ndevices=dri;\n\n[Session Bus Policy]\norg.example=talk\n"
    );

    let no_context = "[Environment]\nLANG=fr_FR.UTF-8\n";
    assert_eq!(
        update_override_content(no_context, true),
        "[Environment]\nLANG=fr_FR.UTF-8\n\n[Context]\nshared=!network;\n"
    );

    let explicit_network = "[Context]\nshared=network;ipc;\n";
    assert_eq!(
        update_override_content(explicit_network, false),
        "[Context]\nshared=network;ipc;\n"
    );

    let tmp = TempDir::new("overrides");
    let overrides = tmp.path().join("overrides");
    let apps = tmp.path().join("app");
    fs::create_dir_all(apps.join("org.example.One")).unwrap();
    fs::create_dir_all(apps.join("org.example.Two")).unwrap();
    assert!(is_flatpak_installed(&[apps.clone()], "org.example.One"));
    assert!(!is_flatpak_installed(&[apps.clone()], "org.example.Missing"));

    set_network_cut(&overrides, "org.example.One", true).unwrap();
    assert!(is_network_cut(&overrides, "org.example.One"));
    assert!(!is_network_cut(&overrides, "org.example.Two"));
    assert_eq!(
        fs::read_to_string(overrides.join("org.example.One")).unwrap(),
        "[Context]\nshared=!network;\n"
    );
    assert!(!overrides.join("org.example.Two").exists());

    set_network_cut(&overrides, "org.example.One", false).unwrap();
    assert!(!is_network_cut(&overrides, "org.example.One"));
    assert!(set_network_cut(&overrides, "org.example.Two", false).is_ok());
    assert!(!overrides.join("org.example.Two").exists());
}

#[test]
fn reads_invented_proc_and_builds_tsv_list() {
    let tmp = TempDir::new("proc");
    let proc_root = tmp.path().join("proc");
    let share_dir = tmp.path().join("share");
    let flatpak_apps = tmp.path().join("flatpak-app");
    let overrides = tmp.path().join("overrides");

    // 1001: Flatpak Firefox, 2 public IPv4/IPv6 + 1 private (local=true) + 1 loopback (ignored) + 1 listening (ignored)
    write_file(
        &proc_root.join("net/tcp"),
        "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100A8C0:C000 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1001 1
   1: 0100A8C0:C001 0A01A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1002 1
   2: 0100007F:C002 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 1003 1
   3: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004 1
   4: 0100A8C0:C003 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 0 1
   5: 0100A8C0:C004 04030201:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1005 1
   6: 0100A8C0:C005 09090909:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1006 1
   7: 0100A8C0:C006 05050505:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1007 1
   8: 0100A8C0:C007 06060606:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1008 1
",
    );
    write_file(
        &proc_root.join("net/tcp6"),
        "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:C008 0000000000000000FFFF000022D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1009 1
   1: 00000000000000000000000000000000:C009 000080FE000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1010 1
",
    );
    write_file(
        &proc_root.join("net/udp"),
        "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100A8C0:C010 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 2001 1
   1: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 2002 1
",
    );
    write_file(
        &proc_root.join("net/udp6"),
        "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:C011 010000FD000000000000000005000000:0035 01 00000000:00000000 00:00000000 00000000  1000        0 2003 1
",
    );

    // PID 1001: Flatpak app with 6 public connections (tests 5-address cap) + 1 private connection
    write_file(
        &proc_root.join("1001/cgroup"),
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-5555.scope\n",
    );
    fs::create_dir_all(proc_root.join("1001/fd")).unwrap();
    for (fd, inode) in [
        (3, 1001),
        (4, 1002),
        (5, 1005),
        (6, 1006),
        (7, 1007),
        (8, 1008),
        (9, 1009),
    ] {
        symlink(
            format!("socket:[{inode}]"),
            proc_root.join(format!("1001/fd/{fd}")),
        )
        .unwrap();
    }

    // PID 1002: System app identified via comm fallback with connected UDP4 + private UDP6
    write_file(
        &proc_root.join("1002/cgroup"),
        "0::/user.slice/user-1000.slice/session.slice/dbus.service\n",
    );
    write_file(&proc_root.join("1002/comm"), "curl\n");
    fs::create_dir_all(proc_root.join("1002/fd")).unwrap();
    symlink("socket:[2001]", proc_root.join("1002/fd/3")).unwrap();
    symlink("socket:[2003]", proc_root.join("1002/fd/4")).unwrap();

    // Desktop file and installed cut Flatpak app with 0 connections
    write_file(
        &share_dir.join("applications/org.mozilla.firefox.desktop"),
        "[Desktop Entry]\nName=Firefox\nName[fr]=Firefox FR\nIcon=org.mozilla.firefox\n",
    );
    write_file(
        &share_dir.join("applications/org.example.Muted.desktop"),
        "[Desktop Entry]\nName=Muted App\nName[fr]=Application muette\nIcon=org.example.Muted\n",
    );
    fs::create_dir_all(flatpak_apps.join("org.mozilla.firefox")).unwrap();
    fs::create_dir_all(flatpak_apps.join("org.example.Muted")).unwrap();
    set_network_cut(&overrides, "org.example.Muted", true).unwrap();

    let conns = read_connections(&proc_root);
    assert_eq!(conns.len(), 9);
    assert_eq!(conns.iter().filter(|c| c.socket.local).count(), 2);
    assert_eq!(conns.iter().filter(|c| !c.socket.local).count(), 7);

    let entries = build_app_entries(
        &conns,
        &[flatpak_apps],
        Some(&overrides),
        &[share_dir],
        true,
    );
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].id, "org.mozilla.firefox");
    assert_eq!(entries[0].name, "Firefox FR");
    assert_eq!(entries[0].icon, "org.mozilla.firefox");
    assert_eq!(entries[0].connections, 6);
    assert_eq!(entries[0].remote_addrs.len(), 5);
    assert_eq!(entries[0].kind, AppKind::Flatpak);
    assert!(!entries[0].cut);

    assert_eq!(entries[1].id, "curl");
    assert_eq!(entries[1].connections, 1);
    assert_eq!(entries[1].remote_addrs, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    assert_eq!(entries[1].kind, AppKind::System);
    assert!(!entries[1].cut);

    assert_eq!(entries[2].id, "org.example.Muted");
    assert_eq!(entries[2].name, "Application muette");
    assert_eq!(entries[2].connections, 0);
    assert!(entries[2].remote_addrs.is_empty());
    assert_eq!(entries[2].kind, AppKind::Flatpak);
    assert!(entries[2].cut);

    let tsv = format_entries(&entries);
    let lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].split('\t').count(), 7);
    assert_eq!(
        lines[1],
        "curl\tcurl\t\t1\t8.8.8.8\tsystem\topen"
    );
    assert_eq!(
        lines[2],
        "org.example.Muted\tApplication muette\torg.example.Muted\t0\t\tflatpak\tcut"
    );
}
