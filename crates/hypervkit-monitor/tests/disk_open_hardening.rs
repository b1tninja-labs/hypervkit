//! How `--windows-disk` and `--ide-disk` open their image (`docs/security-review-2026-12-20.md` F4 and F5): network and
//! device paths are refused by category before any file system access, the image is opened with a share mode that refuses
//! writers, a link is judged by what it resolves to, and the reads are positional so backends sharing one handle cannot
//! interleave. Every file is a temporary one under a per-test directory; the refusal tests never touch the network or a
//! device (the refusal is by the text of the path).

use hypervkit_monitor::assemble::multiboot_boot::ide_factory_from_file;
use hypervkit_monitor::assemble::{WindowsDisk, WindowsDiskError};
use hypervkit_virtio::blk::{BlockBackend, SECTOR};
use std::path::{Path, PathBuf};

/// A scratch directory for one test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hvw-diskopen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self, name: &str, sectors: usize) -> PathBuf {
        let path = self.0.join(name);
        let mut bytes = Vec::with_capacity(sectors * SECTOR);
        for s in 0..sectors {
            bytes.extend(std::iter::repeat_n(pattern(s as u64), SECTOR));
        }
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The byte every position of sector `s` holds.
fn pattern(s: u64) -> u8 {
    (s.wrapping_mul(37).wrapping_add(11) & 0xff) as u8
}

fn refused(path: &str) -> WindowsDiskError {
    WindowsDisk::from_file(Path::new(path)).unwrap_err()
}

#[test]
fn a_network_path_is_refused_by_category_without_touching_the_network() {
    for path in [
        r"\\nonexistent-host.invalid\share\disk.img",
        r"\\localhost\C$\disk.img",
        "//nonexistent-host.invalid/share/disk.img",
        r"\\?\UNC\nonexistent-host.invalid\share\disk.img",
        r"\\?\unc\nonexistent-host.invalid\share\disk.img",
        r"\\?\UNC",
    ] {
        let e = refused(path);
        assert_eq!(e, WindowsDiskError::NetworkPath, "{path}");
        assert!(!e.to_string().contains("nonexistent"), "{e}");
        assert!(!e.to_string().contains("localhost"), "{e}");
    }
}

#[test]
fn a_device_namespace_path_is_refused_by_category_and_not_as_a_raw_io_error() {
    for path in [
        r"\\.\PhysicalDrive0",
        r"\\.\C:",
        r"\\.\NUL",
        r"\\.",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\x",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\x",
        r"\\?\PhysicalDrive0",
        r"\??\C:\x",
        "NUL",
        "nul.txt",
        "CON",
        "COM1",
        "lpt9",
        r"C:\dir\AUX",
        r"C:\dir\file.img:stream",
        "file.img:stream",
    ] {
        let e = refused(path);
        assert_eq!(e, WindowsDiskError::DevicePath, "{path}");
        assert!(!matches!(e, WindowsDiskError::Io(_)), "{path}");
        assert!(!e.to_string().contains("Physical"), "{e}");
    }
}

#[test]
fn the_ide_disk_applies_the_same_policy() {
    for (path, want) in [
        (
            r"\\nonexistent-host.invalid\share\d",
            WindowsDiskError::NetworkPath,
        ),
        (r"\\.\PhysicalDrive0", WindowsDiskError::DevicePath),
    ] {
        let e = ide_factory_from_file(Path::new(path)).expect_err(path);
        assert_eq!(e, want, "{path}");
    }
}

#[test]
fn a_regular_local_file_and_its_extended_form_are_accepted() {
    let dir = Scratch::new("ok");
    let path = dir.file("disk.img", 4);
    assert!(WindowsDisk::from_file(&path).is_ok());
    // The canonical form of a drive-letter path is `\\?\C:\...`: the one verbatim form that is allowed.
    let canonical = std::fs::canonicalize(&path).unwrap();
    assert!(WindowsDisk::from_file(&canonical).is_ok());
    assert!(ide_factory_from_file(&path).is_ok());
}

#[test]
fn a_directory_and_a_missing_file_keep_their_categories() {
    let dir = Scratch::new("kinds");
    assert_eq!(
        WindowsDisk::from_file(&dir.0).unwrap_err(),
        WindowsDiskError::NotAFile
    );
    let e = WindowsDisk::from_file(&dir.0.join("secret-missing")).unwrap_err();
    assert_eq!(e, WindowsDiskError::Io(std::io::ErrorKind::NotFound));
    assert!(!e.to_string().contains("secret"), "{e}");
}

#[cfg(windows)]
#[test]
fn while_the_disk_lives_no_one_can_open_the_image_for_writing() {
    use std::fs::OpenOptions;
    let dir = Scratch::new("share");
    let path = dir.file("disk.img", 2);
    let disk = WindowsDisk::from_file(&path).unwrap();
    assert!(
        OpenOptions::new().write(true).open(&path).is_err(),
        "a writer must get a sharing violation"
    );
    assert!(
        OpenOptions::new().append(true).open(&path).is_err(),
        "an appender must get a sharing violation"
    );
    assert!(
        std::fs::remove_file(&path).is_err(),
        "the image cannot be deleted under the guest"
    );
    // Readers are fine.
    assert!(OpenOptions::new().read(true).open(&path).is_ok());
    drop(disk);
    assert!(OpenOptions::new().write(true).open(&path).is_ok());
}

#[cfg(windows)]
#[test]
fn an_image_already_open_for_writing_is_refused_with_an_io_error() {
    let dir = Scratch::new("writer");
    let path = dir.file("disk.img", 2);
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let e = WindowsDisk::from_file(&path).unwrap_err();
    assert!(matches!(e, WindowsDiskError::Io(_)), "{e}");
    drop(writer);
    assert!(WindowsDisk::from_file(&path).is_ok());
}

/// Makes a symlink, or `None` when the account may not (Windows needs a privilege or developer mode).
fn symlink(target: &Path, link: &Path) -> Option<()> {
    // Windows will not open a file link that points at a directory, so the link's type has to match its target.
    #[cfg(windows)]
    let made = if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    };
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
fn a_link_is_judged_by_what_it_resolves_to() {
    let dir = Scratch::new("links");
    let real = dir.file("disk.img", 3);
    let link = dir.0.join("link.img");
    if symlink(&real, &link).is_none() {
        return;
    }
    // A link to a regular local file is the file.
    assert!(WindowsDisk::from_file(&link).is_ok());
    // A link whose target is a directory is not a regular file.
    let to_dir = dir.0.join("dirlink.img");
    if symlink(&dir.0, &to_dir).is_some() {
        assert_eq!(
            WindowsDisk::from_file(&to_dir).unwrap_err(),
            WindowsDiskError::NotAFile
        );
    }
    // A link whose target is gone is an I/O error of the missing kind, not a read of anything.
    let dangling = dir.0.join("dangling.img");
    if symlink(&dir.0.join("gone.img"), &dangling).is_some() {
        assert_eq!(
            WindowsDisk::from_file(&dangling).unwrap_err(),
            WindowsDiskError::Io(std::io::ErrorKind::NotFound)
        );
    }
}

#[test]
fn concurrent_backends_over_one_handle_never_see_each_others_sectors() {
    const SECTORS: usize = 64;
    const THREADS: usize = 8;
    const ROUNDS: usize = 4_000;
    let dir = Scratch::new("threads");
    let path = dir.file("disk.img", SECTORS);
    let factory = ide_factory_from_file(&path).unwrap();
    std::thread::scope(|scope| {
        for t in 0..THREADS {
            let mut backend = factory.make();
            scope.spawn(move || {
                let mut x = 0x9e37_79b9_7f4a_7c15_u64 ^ (t as u64 + 1);
                let mut buf = vec![0u8; 4 * SECTOR];
                for _ in 0..ROUNDS {
                    // xorshift: a different sector in each round and in each thread.
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let sector = x % (SECTORS as u64 - 3);
                    backend.read(sector, &mut buf).unwrap();
                    for (i, chunk) in buf.chunks(SECTOR).enumerate() {
                        let want = pattern(sector + i as u64);
                        assert!(
                            chunk.iter().all(|&b| b == want),
                            "thread {t}: sector {} held another sector's bytes",
                            sector + i as u64
                        );
                    }
                }
            });
        }
    });
}

#[test]
fn a_read_past_the_end_is_out_of_range_and_the_last_sector_reads() {
    let dir = Scratch::new("range");
    let path = dir.file("disk.img", 5);
    let mut backend = ide_factory_from_file(&path).unwrap().make();
    assert_eq!(backend.len_sectors(), 5);
    let mut buf = vec![0u8; SECTOR];
    backend.read(4, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == pattern(4)));
    assert!(backend.read(5, &mut buf).is_err());
}
