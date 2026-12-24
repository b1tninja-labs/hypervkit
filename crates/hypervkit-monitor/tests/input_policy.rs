//! F14, F15 and F16 of `docs/security-review-2-2026-12-20.md`: the path policy of the disks also holds for the kernel,
//! initrd and Multiboot files (`read_file_capped`, `read_files_within`, `check_input_path`), the opened handle's final
//! path is what is judged, and the module total is checked before any module is read. Temporary files only, under a
//! per-test directory that is removed; no network or device is touched (the refusals are by the text of the path).

use hypervkit_monitor::assemble::multiboot_boot::{
    ReadCapError, check_input_path, read_file_capped, read_files_within,
};
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hvw-inpol-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const NETWORK: [&str; 4] = [
    r"\\nonexistent-host.invalid\share\kernel",
    r"\\localhost\C$\Windows\notepad.exe",
    "//nonexistent-host.invalid/share/kernel",
    r"\\?\UNC\nonexistent-host.invalid\share\kernel",
];
const DEVICE: [&str; 4] = [r"\\.\PhysicalDrive0", r"\??\C:\x", "NUL", "kernel:stream"];

#[test]
fn a_network_path_is_refused_by_category_before_the_file_system_is_touched() {
    for path in NETWORK {
        // `NetworkPath`, not `Io(NotFound)`: nothing was probed (a probe of the first would contact the server).
        assert_eq!(
            read_file_capped(Path::new(path), u64::MAX),
            Err(ReadCapError::NetworkPath),
            "{path}"
        );
        assert_eq!(
            check_input_path(Path::new(path)),
            Err(ReadCapError::NetworkPath)
        );
        let e = read_file_capped(Path::new(path), 1).unwrap_err();
        assert!(!e.to_string().contains("nonexistent"), "{e}");
        assert!(!e.to_string().contains("localhost"), "{e}");
    }
}

#[test]
fn a_device_or_stream_path_is_refused_by_category() {
    for path in DEVICE {
        assert_eq!(
            read_file_capped(Path::new(path), u64::MAX),
            Err(ReadCapError::DevicePath),
            "{path}"
        );
    }
}

#[test]
fn the_refusal_text_says_what_it_is() {
    assert_eq!(
        ReadCapError::NetworkPath.to_string(),
        "is on a network path, which is refused"
    );
    assert_eq!(
        ReadCapError::DevicePath.to_string(),
        "names a device or a stream, which is refused"
    );
}

#[test]
fn a_regular_local_file_and_the_old_categories_still_work() {
    let dir = Scratch::new("ok");
    let path = dir.file("k", b"kernel bytes");
    assert_eq!(read_file_capped(&path, 100).unwrap(), b"kernel bytes");
    assert_eq!(read_file_capped(&path, 3), Err(ReadCapError::TooLarge));
    let canonical = std::fs::canonicalize(&path).unwrap();
    assert!(
        read_file_capped(&canonical, 100).is_ok(),
        "the extended drive form is accepted"
    );
    assert_eq!(
        read_file_capped(&dir.0.join("missing"), 10),
        Err(ReadCapError::Io(std::io::ErrorKind::NotFound))
    );
    assert_eq!(
        read_file_capped(&dir.0, 10),
        Err(ReadCapError::Io(std::io::ErrorKind::InvalidInput))
    );
}

#[cfg(windows)]
#[test]
fn a_kernel_file_is_opened_so_that_no_writer_can_change_it_while_it_is_read() {
    let dir = Scratch::new("share");
    let path = dir.file("k", b"abc");
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    // A file already open for writing cannot be opened with the read-only share mode: the sharing violation is an error,
    // not a torn read.
    assert!(matches!(
        read_file_capped(&path, 10),
        Err(ReadCapError::Io(_))
    ));
    drop(writer);
    assert!(read_file_capped(&path, 10).is_ok());
}

fn symlink(target: &Path, link: &Path) -> Option<()> {
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(target, link);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, link);
    #[cfg(not(any(windows, unix)))]
    let made: std::io::Result<()> = Err(std::io::ErrorKind::Unsupported.into());
    match made {
        Ok(()) => Some(()),
        Err(e) => {
            eprintln!("symlink test skipped: cannot create a symlink here ({e})");
            None
        }
    }
}

#[test]
fn a_link_to_a_local_file_is_read_and_a_link_to_a_share_is_judged_by_the_handle() {
    let dir = Scratch::new("links");
    let real = dir.file("k", b"real kernel");
    let link = dir.0.join("link");
    if symlink(&real, &link).is_none() {
        return;
    }
    assert_eq!(read_file_capped(&link, 100).unwrap(), b"real kernel");
    // A link whose target is a network path: the text of the link is local, so only the handle's final path can refuse
    // it. (The open itself may fail first if the share is not reachable here; then it is an I/O error, never data.)
    let to_share = dir.0.join("share-link");
    if symlink(Path::new(r"\\localhost\C$\Windows\notepad.exe"), &to_share).is_some() {
        match read_file_capped(&to_share, u64::MAX) {
            Err(ReadCapError::NetworkPath | ReadCapError::Io(_)) => {}
            other => panic!("a link to a share must not be read: {other:?}"),
        }
    }
}

#[test]
fn a_set_of_modules_over_the_total_is_refused_before_any_is_read() {
    let dir = Scratch::new("total");
    let a = dir.file("a", &[1u8; 600]);
    let b = dir.file("b", &[2u8; 600]);
    let c = dir.file("c", &[3u8; 10]);
    // 600 + 600 > 1000: the second file takes the total over; the third is never opened (it does not exist).
    let missing = dir.0.join("never-opened");
    let e = read_files_within(&[&a, &b, &missing], 1000, 1000).unwrap_err();
    assert_eq!(e, (1, ReadCapError::TooLarge));
    // The same files within the total are read in order, byte for byte.
    let got = read_files_within(&[&a, &b, &c], 1000, 1210).unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!(&*got[0], &[1u8; 600][..]);
    assert_eq!(&*got[1], &[2u8; 600][..]);
    assert_eq!(&*got[2], &[3u8; 10][..]);
    // Exactly at the total is accepted, one byte under is not.
    assert!(read_files_within(&[&a, &b], 1000, 1200).is_ok());
    assert_eq!(
        read_files_within(&[&a, &b], 1000, 1199).unwrap_err(),
        (1, ReadCapError::TooLarge)
    );
    // The single-file cap still holds.
    assert_eq!(
        read_files_within(&[&a], 599, u64::MAX).unwrap_err(),
        (0, ReadCapError::TooLarge)
    );
}

#[test]
fn the_module_reader_applies_the_path_policy_and_names_the_index() {
    let dir = Scratch::new("modpol");
    let ok = dir.file("m", b"m");
    let unc = Path::new(NETWORK[0]);
    assert_eq!(
        read_files_within(&[&ok, unc], 10, 10).unwrap_err(),
        (1, ReadCapError::NetworkPath)
    );
    assert_eq!(
        read_files_within(&[Path::new(DEVICE[2])], 10, 10).unwrap_err(),
        (0, ReadCapError::DevicePath)
    );
    assert_eq!(read_files_within(&[], 10, 10).unwrap().len(), 0);
}

#[test]
fn an_empty_module_file_reads_as_empty_for_the_caller_to_refuse() {
    let dir = Scratch::new("empty");
    let e = dir.file("e", b"");
    let got = read_files_within(&[&e], 10, 10).unwrap();
    assert!(got[0].is_empty());
}
