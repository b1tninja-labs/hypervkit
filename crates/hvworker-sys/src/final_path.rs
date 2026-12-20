//! The final path of an open file: what a handle really names after every link, junction and mapped drive has been
//! followed (`GetFinalPathNameByHandleW`, `FILE_NAME_NORMALIZED`, `VOLUME_NAME_DOS`).
//!
//! This is the one place the file-opening code of the other crates needs `unsafe`. Judging the path of an **open handle**
//! closes the window between resolving a name and opening it: the handle is the object that is read.

use std::fs::File;
use std::io;
use std::path::PathBuf;

/// The final path of `file`, as the system reports it: `\\?\C:\dir\file` for a local file and `\\?\UNC\server\share\file`
/// for a network one.
///
/// # Errors
///
/// The I/O error of the call. On a system that is not Windows: [`io::ErrorKind::Unsupported`].
pub fn final_path_of_file(file: &File) -> io::Result<PathBuf> {
    imp::final_path_of_file(file)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// `DWORD GetFinalPathNameByHandleW(HANDLE, LPWSTR, DWORD cchFilePath, DWORD dwFlags)`.
        fn GetFinalPathNameByHandleW(
            handle: *mut core::ffi::c_void,
            buffer: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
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
}

#[cfg(all(test, windows))]
mod tests {
    use super::final_path_of_file;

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
