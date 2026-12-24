//! The final path of an open file: what a handle really names after every link, junction and mapped drive has been
//! followed (`GetFinalPathNameByHandleW`, `FILE_NAME_NORMALIZED`, `VOLUME_NAME_DOS`).
//!
//! This is the one place the file-opening code of the other crates needs `unsafe`. Judging the path of an **open handle**
//! closes the window between resolving a name and opening it: the handle is the object that is read.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// The final path of `file`, as the system reports it: `\\?\C:\dir\file` for a local file and `\\?\UNC\server\share\file`
/// for a network one.
///
/// # Errors
///
/// The I/O error of the call. On a system that is not Windows: [`io::ErrorKind::Unsupported`].
pub fn final_path_of_file(file: &File) -> io::Result<PathBuf> {
    imp::final_path_of_file(file)
}

/// Whether `path`'s last component is a symbolic link or junction that **names a network path** (`\\server\share`,
/// `\??\UNC\...`), judged from the link itself: the path is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and attribute
/// access only, so the link is read and **not followed**, and no server is contacted. A path that is not a link is `false`.
///
/// Not covered: a link into a mapped drive letter (the letter is local text; what it maps to is not known without
/// following it), and a link in a directory component before the last (the open of the last component follows those).
///
/// # Errors
///
/// The I/O error of the open or of the read of the link. On a system that is not Windows:
/// [`io::ErrorKind::Unsupported`].
pub fn link_points_to_network(path: &Path) -> io::Result<bool> {
    imp::link_points_to_network(path)
}

/// Whether the reparse data `buf` (`REPARSE_DATA_BUFFER`, as `FSCTL_GET_REPARSE_POINT` returns it) is a symbolic link or
/// a mount point whose target is a network path. A relative link, another tag, or data that does not parse is `false`.
#[must_use]
pub fn reparse_data_names_network_path(buf: &[u8]) -> bool {
    const TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const TAG_SYMLINK: u32 = 0xA000_000C;
    const SYMLINK_FLAG_RELATIVE: u32 = 1;
    let u16_at = |at: usize| -> Option<usize> {
        let b = buf.get(at..at.checked_add(2)?)?;
        Some(usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let Some(tag) = buf
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    else {
        return false;
    };
    let (path_buffer, relative) = match tag {
        TAG_SYMLINK => {
            let Some(f) = buf.get(16..20) else {
                return false;
            };
            let flags = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
            (20usize, flags & SYMLINK_FLAG_RELATIVE != 0)
        }
        TAG_MOUNT_POINT => (16usize, false),
        _ => return false,
    };
    if relative {
        return false;
    }
    // Both names are judged: the substitute name is what the system follows, the print name is what a tool shows.
    [(8usize, 10usize), (12, 14)]
        .iter()
        .any(|&(off_at, len_at)| {
            let (Some(off), Some(len)) = (u16_at(off_at), u16_at(len_at)) else {
                return false;
            };
            let Some(start) = path_buffer.checked_add(off) else {
                return false;
            };
            let Some(bytes) = start.checked_add(len).and_then(|end| buf.get(start..end)) else {
                return false;
            };
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            names_network_path(&String::from_utf16_lossy(&units))
        })
}

fn names_network_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\??\\") {
        return rest.starts_with("unc\\") || rest == "unc";
    }
    if let Some(rest) = lower.strip_prefix("\\\\") {
        // `\\?\UNC\...` is a network path; `\\?\C:\` and `\\.\` are not.
        return if let Some(verbatim) = rest.strip_prefix("?\\") {
            verbatim.starts_with("unc\\") || verbatim == "unc"
        } else {
            !rest.starts_with(".\\") && rest != "."
        };
    }
    false
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// `DWORD GetFinalPathNameByHandleW(HANDLE, LPWSTR, DWORD cchFilePath, DWORD dwFlags)`.
        fn GetFinalPathNameByHandleW(
            handle: *mut core::ffi::c_void,
            buffer: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
        /// `BOOL DeviceIoControl(HANDLE, DWORD code, LPVOID in, DWORD in_len, LPVOID out, DWORD out_len, LPDWORD returned,
        /// LPOVERLAPPED)`.
        fn DeviceIoControl(
            handle: *mut core::ffi::c_void,
            code: u32,
            input: *const core::ffi::c_void,
            input_len: u32,
            output: *mut core::ffi::c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    /// `FILE_READ_ATTRIBUTES`: the only access the link's own open asks for.
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
    const SHARE_ALL: u32 = 7;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`: open the link, do not follow it.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    /// `FILE_FLAG_BACKUP_SEMANTICS`: lets a link to a directory (a junction) be opened at all.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    /// `FSCTL_GET_REPARSE_POINT`.
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    /// `MAXIMUM_REPARSE_DATA_BUFFER_SIZE`.
    const REPARSE_BUFFER_BYTES: usize = 16 * 1024;

    pub(super) fn link_points_to_network(path: &Path) -> io::Result<bool> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            return Ok(false);
        }
        let mut buf = vec![0u8; REPARSE_BUFFER_BYTES];
        let mut returned = 0u32;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `file` owns a live handle for the whole call; `buf` is valid for `len` writes and `returned` for one;
        // the input pointers are null with a zero length and there is no overlapped structure (synchronous handle).
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle().cast(),
                FSCTL_GET_REPARSE_POINT,
                core::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                len,
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate((returned as usize).min(REPARSE_BUFFER_BYTES));
        Ok(super::reparse_data_names_network_path(&buf))
    }

    /// The longest path asked for (in UTF-16 units): the extended-length limit.
    const MAX_UNITS: u32 = 32_768;

    pub(super) fn final_path_of_file(file: &File) -> io::Result<PathBuf> {
        let handle = file.as_raw_handle();
        let mut buf = vec![0u16; 512];
        loop {
            let cap = u32::try_from(buf.len()).unwrap_or(MAX_UNITS);
            // SAFETY: `handle` is a live handle owned by `file` for the whole call; `buf` is valid for `cap` writes.
            let n = unsafe { GetFinalPathNameByHandleW(handle.cast(), buf.as_mut_ptr(), cap, 0) };
            if n == 0 {
                return Err(io::Error::last_os_error());
            }
            if n < cap {
                buf.truncate(n as usize);
                return Ok(PathBuf::from(OsString::from_wide(&buf)));
            }
            // `n` is the size needed, including the terminator.
            if n > MAX_UNITS {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            buf = vec![0u16; n as usize];
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::PathBuf;

    pub(super) fn final_path_of_file(_: &File) -> io::Result<PathBuf> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn link_points_to_network(_: &std::path::Path) -> io::Result<bool> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(test)]
mod parser_tests {
    use super::reparse_data_names_network_path as names_network;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A `REPARSE_DATA_BUFFER` for a symbolic link (`tag` `0xA000000C`, with flags) or a mount point (`0xA0000003`).
    fn reparse(tag: u32, flags: u32, substitute: &str, print: &str) -> Vec<u8> {
        let (sub, prn) = (utf16(substitute), utf16(print));
        let mut path_buffer = sub.clone();
        path_buffer.extend_from_slice(&prn);
        let mut data = Vec::new();
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&u16::try_from(sub.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&u16::try_from(sub.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&u16::try_from(prn.len()).unwrap().to_le_bytes());
        if tag == 0xA000_000C {
            data.extend_from_slice(&flags.to_le_bytes());
        }
        data.extend_from_slice(&path_buffer);
        let mut out = tag.to_le_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn a_symlink_to_a_unc_target_is_a_network_link_in_each_spelling() {
        for (sub, print) in [
            (r"\??\UNC\srv\share\f", r"\\srv\share\f"),
            (r"\??\unc\srv\share\f", r"x"),
            (r"\\srv\share\f", r"x"),
            (r"\\?\UNC\srv\share", r"x"),
            (r"\??\C:\local", r"\\srv\share\f"),
        ] {
            assert!(
                names_network(&reparse(0xA000_000C, 0, sub, print)),
                "{sub} / {print}"
            );
        }
    }

    #[test]
    fn a_local_a_relative_a_device_or_a_foreign_link_is_not_a_network_link() {
        for (sub, print) in [
            (r"\??\C:\dir\f", r"C:\dir\f"),
            (r"\\?\C:\dir\f", r"C:\dir\f"),
            (r"\\.\PhysicalDrive0", r"x"),
            (r"\??\UNCLE\x", r"x"),
        ] {
            assert!(
                !names_network(&reparse(0xA000_000C, 0, sub, print)),
                "{sub}"
            );
        }
        // A relative link is resolved against its own directory and cannot name a share, whatever it spells.
        assert!(!names_network(&reparse(
            0xA000_000C,
            1,
            r"\\srv\share",
            r"\\srv\share"
        )));
        // Another tag (a cloud placeholder) is not judged here.
        assert!(!names_network(&reparse(
            0x9000_001A,
            0,
            r"\??\UNC\s\x",
            "x"
        )));
    }

    #[test]
    fn a_mount_point_to_a_unc_target_is_a_network_link() {
        assert!(names_network(&reparse(
            0xA000_0003,
            0,
            r"\??\UNC\srv\share",
            "x"
        )));
        assert!(!names_network(&reparse(0xA000_0003, 0, r"\??\C:\dir", "x")));
    }

    #[test]
    fn truncated_or_lying_reparse_data_is_not_a_network_link_and_never_panics() {
        let good = reparse(0xA000_000C, 0, r"\??\UNC\srv\share", "x");
        for cut in 0..good.len() {
            let _ = names_network(&good[..cut]);
        }
        assert!(!names_network(&[]));
        // A length that runs past the buffer and an offset that overflows.
        let mut lying = good.clone();
        lying[10] = 0xff;
        lying[11] = 0xff;
        lying[8] = 0xff;
        lying[9] = 0xff;
        assert!(!names_network(&lying[..20]));
        let mut huge = good;
        huge[8] = 0xff;
        huge[9] = 0xff;
        let _ = names_network(&huge);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{final_path_of_file, link_points_to_network};

    #[test]
    fn an_ordinary_file_is_not_a_link_and_a_missing_one_is_an_error() {
        let path = std::env::temp_dir().join(format!("hvw-link-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let plain = link_points_to_network(&path);
        let _ = std::fs::remove_file(&path);
        assert!(!plain.unwrap());
        assert!(link_points_to_network(&path).is_err());
    }

    /// A junction needs no privilege, so this runs the real `FSCTL_GET_REPARSE_POINT` read on real reparse data.
    #[test]
    fn a_junction_to_a_local_directory_is_read_and_is_not_a_network_link() {
        let dir = std::env::temp_dir().join(format!("hvw-junc-{}", std::process::id()));
        let target = dir.join("target");
        let junction = dir.join("junction");
        std::fs::create_dir_all(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .is_ok_and(|o| o.status.success());
        let got = made.then(|| link_points_to_network(&junction));
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(made, "mklink /J failed");
        assert!(!got.unwrap().unwrap());
    }

    /// Needs the right to create a symbolic link; without it the test says so and returns.
    #[test]
    fn a_symlink_is_read_and_not_followed() {
        let dir = std::env::temp_dir().join(format!("hvw-linkdir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, b"x").unwrap();
        let local = dir.join("local");
        // A target that does not exist: a link to a share is judged without any server being asked for it.
        let share = dir.join("share");
        let made_local = std::os::windows::fs::symlink_file(&target, &local);
        let made_share =
            std::os::windows::fs::symlink_file(r"\\hypervkit-no-such-host.invalid\s\f", &share);
        let (to_local, to_share) = (
            made_local.is_ok().then(|| link_points_to_network(&local)),
            made_share.is_ok().then(|| link_points_to_network(&share)),
        );
        let _ = std::fs::remove_dir_all(&dir);
        if made_local.is_err() || made_share.is_err() {
            eprintln!("skipped: no right to create a symbolic link");
            return;
        }
        assert!(!to_local.unwrap().unwrap());
        assert!(to_share.unwrap().unwrap());
    }

    #[test]
    fn the_final_path_of_a_temp_file_is_the_extended_drive_form() {
        let path = std::env::temp_dir().join(format!("hvw-final-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let got = final_path_of_file(&file).unwrap();
        drop(file);
        let _ = std::fs::remove_file(&path);
        let text = got.to_string_lossy().into_owned();
        assert!(text.starts_with(r"\\?\"), "{text}");
        assert!(
            text.ends_with(&format!("hvw-final-{}", std::process::id())),
            "{text}"
        );
    }
}
