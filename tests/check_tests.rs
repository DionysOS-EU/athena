use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use athena::check::{open_ports, report};

/// A machine made of files: a locked system, and /home on an LVM volume above an encrypted partition.
fn machine(name: &str, crypt: bool, secure_boot: u8) -> PathBuf {
    let root = std::env::temp_dir().join(format!("athena-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let write = |path: &str, content: &[u8]| {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    };
    write(
        "proc/self/mountinfo",
        b"20 1 0:30 / / rw,relatime shared:1 - btrfs /dev/mapper/home rw\n\
          21 20 254:0 / /usr ro,relatime shared:2 - erofs /dev/mapper/usr ro\n",
    );
    write("proc/net/tcp", b"  sl  local_address rem_address   st\n   0: 0100007F:0277 00000000:0000 0A 0 0 0 0 0 1\n");
    write("dev/dm-1", b"");
    fs::create_dir_all(root.join("dev/mapper")).unwrap();
    symlink("../dm-1", root.join("dev/mapper/home")).unwrap();
    write("sys/class/block/dm-1/dm/uuid", b"LVM-abc\n");
    fs::create_dir_all(root.join("sys/class/block/dm-1/slaves/dm-0")).unwrap();
    write("sys/class/block/dm-0/dm/uuid", if crypt { b"CRYPT-LUKS2-abc\n" } else { b"LVM-def\n" });
    write(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        &[6, 0, 0, 0, secure_boot],
    );
    root
}

fn states(root: &Path) -> Vec<String> {
    let states = report(root).lines().map(|line| line.split('\t').nth(1).unwrap().to_string()).collect();
    fs::remove_dir_all(root).unwrap();
    states
}

#[test]
fn a_protected_pc_passes_every_check() {
    assert_eq!(states(&machine("good", true, 1)), ["good", "good", "good", "good"]);
}

#[test]
fn a_clear_disk_and_a_free_boot_are_reported() {
    assert_eq!(states(&machine("bad", false, 0)), ["good", "good", "bad", "bad"]);
}

#[test]
fn what_cannot_be_read_is_never_called_good() {
    let root = std::env::temp_dir().join(format!("athena-empty-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    assert_eq!(states(&root), ["unknown"; 4]);
}

#[test]
fn only_ports_reachable_from_other_machines_are_open() {
    let head = "  sl  local_address\n";
    let tcp = format!("{head} 0: 0100007F:0277 00000000:0000 0A\n 1: 00000000:0016 00000000:0000 0A\n 2: 00000000:1F90 0100A8C0:0050 01\n");
    let tcp6 = format!(
        "{head} 0: 00000000000000000000000001000000:0277 0:0 0A\n 1: 00000000000000000000000000000000:14EB 0:0 0A\n"
    );
    assert_eq!(open_ports(&tcp, &tcp6).into_iter().collect::<Vec<_>>(), [22, 5355]);
}
