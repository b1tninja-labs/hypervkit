//! Disk images and other input files on the host: the path policy, the judged open, a read-only and a writable file
//! backend and reads under a cap. No error names a path.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use crate::{BlkError, BlockBackend, SECTOR};

/// Why a disk image could not be used. The messages name no host path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskImageError {
    /// No bytes: READ CAPACITY cannot express an empty disk.
    Empty,
    /// The size is not a whole number of 512-byte sectors.
    NotWholeSectors(u64),
    /// The path is not a regular file (a directory, or a link whose target is not one).
    NotAFile,
    /// The path names a network share (`\\server\share`, `\\?\UNC\...`), or resolves to one through a link, a junction
    /// or a mapped drive. Refused so that opening the disk never makes Windows authenticate to another machine.
    NetworkPath,
    /// The path names a device or a stream rather than a file (`\\.\`, `\\?\GLOBALROOT`, `NUL`, `CON`, `name:stream`).
    DevicePath,
    /// The file could not be opened or measured; the kind of the I/O error.
    Io(std::io::ErrorKind),
}

impl fmt::Display for DiskImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the disk image is empty"),
            Self::NotWholeSectors(n) => write!(
                f,
                "the disk image is {n} bytes, not a whole number of {SECTOR}-byte sectors"
            ),
            Self::NotAFile => f.write_str("the disk image is not a regular file"),
            Self::NetworkPath => {
                f.write_str("the disk image is on a network path, which is refused")
            }
            Self::DevicePath => {
                f.write_str("the disk image names a device or a stream, which is refused")
            }
            Self::Io(kind) => write!(f, "the disk image cannot be read: {kind}"),
        }
    }
}

impl std::error::Error for DiskImageError {}

/// Refuses a length that is not a disk image: empty, or not a whole number of 512-byte sectors.
///
/// # Errors
///
/// [`DiskImageError::Empty`] or [`DiskImageError::NotWholeSectors`].
pub fn check_image_len(len: u64) -> Result<(), DiskImageError> {
    if len == 0 {
        Err(DiskImageError::Empty)
    } else if len % SECTOR as u64 != 0 {
        Err(DiskImageError::NotWholeSectors(len))
    } else {
        Ok(())
    }
}

/// The share mode of the disk image: other processes may read it, none may write it (`FILE_SHARE_READ`).
#[cfg(windows)]
const SHARE_READ_ONLY: u32 = 1;

fn open_shared_read(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(SHARE_READ_ONLY);
    }
    options.open(path)
}

/// The disk image opened for reading and writing; never created or truncated. Others may read it, none may write it.
fn open_shared_read_write(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(SHARE_READ_ONLY);
    }
    options.open(path)
}

/// The names Windows resolves to a device in every directory.
const RESERVED_DEVICE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_reserved_device_name(component: &str) -> bool {
    // `NUL.txt` is the device too: the name is what comes before the first dot.
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if RESERVED_DEVICE_NAMES.contains(&upper.as_str()) {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
}

/// The syntactic policy of a disk path, judged on the text alone (no file system access, no network access): a network
/// path is [`DiskImageError::NetworkPath`]; a device namespace path, a reserved device name or a stream name is
/// [`DiskImageError::DevicePath`]. Forward slashes count as backslashes. The only `\\?\` form accepted is the extended
/// form of a drive letter path (`\\?\C:\...`).
///
/// # Errors
///
/// As above.
fn path_policy(path: &Path) -> Result<(), DiskImageError> {
    let text = path.to_string_lossy().replace('/', "\\");
    let rest = if let Some(after) = text.strip_prefix("\\\\") {
        let lower = after.to_ascii_lowercase();
        if let Some(verbatim) = lower.strip_prefix("?\\") {
            if verbatim.starts_with("unc\\") || verbatim == "unc" {
                return Err(DiskImageError::NetworkPath);
            }
            let bytes = verbatim.as_bytes();
            let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            if !drive || bytes.get(2).is_some_and(|&b| b != b'\\') {
                return Err(DiskImageError::DevicePath);
            }
            &after[2..]
        } else if lower.starts_with(".\\") || lower == "." || lower.starts_with('?') {
            return Err(DiskImageError::DevicePath);
        } else {
            return Err(DiskImageError::NetworkPath);
        }
    } else if text.starts_with("\\??\\") {
        return Err(DiskImageError::DevicePath);
    } else {
        text.as_str()
    };
    // A drive prefix is the one colon a path may have.
    let bytes = rest.as_bytes();
    let tail = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &rest[2..]
    } else {
        rest
    };
    if tail.contains(':') {
        return Err(DiskImageError::DevicePath);
    }
    if tail.split('\\').any(is_reserved_device_name) {
        return Err(DiskImageError::DevicePath);
    }
    Ok(())
}

/// Opens the regular file at `path` for reading and judges what was opened: the text of `path` against [`path_policy`]
/// first (no file system access when it fails), then the file opened with the share mode, then the **final path of the open
/// handle** against the same policy (links, junctions and mapped drives followed by the system, once, by the open itself),
/// then that the handle is a regular file. Used by every input file of the program.
///
/// # Errors
///
/// [`DiskImageError`]: a network or device path, not a regular file, or the kind of the I/O error.
fn open_judged(path: &Path) -> Result<std::fs::File, DiskImageError> {
    open_judged_with(path, open_shared_read)
}

/// [`open_judged`] with the given way of opening the file, which must neither create nor truncate.
fn open_judged_with(
    path: &Path,
    open: fn(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File, DiskImageError> {
    path_policy(path)?;
    let file = match open(path) {
        Ok(file) => file,
        Err(e) => {
            // A directory cannot be opened as a file on Windows; say what it is.
            return Err(if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                DiskImageError::NotAFile
            } else {
                DiskImageError::Io(e.kind())
            });
        }
    };
    match hypervkit_winsys::final_path_of_file(&file) {
        Ok(resolved) => path_policy(&resolved)?,
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        Err(e) => return Err(DiskImageError::Io(e.kind())),
    }
    let meta = file.metadata().map_err(|e| DiskImageError::Io(e.kind()))?;
    if !meta.is_file() {
        return Err(DiskImageError::NotAFile);
    }
    Ok(file)
}

/// Reads exactly `buf.len()` bytes at `offset` without touching a cursor that anyone else could share.
#[cfg(any(windows, unix))]
fn read_exact_at(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, buf, offset);
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(file, buf, offset);
        match n {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn read_exact_at(_file: &std::fs::File, _buf: &mut [u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// A file read on demand. Each read is positional (`seek_read`), so backends that share one handle share no cursor and
/// concurrent reads cannot interleave.
#[derive(Clone, Debug)]
pub struct ReadOnlyFile {
    file: Arc<std::fs::File>,
    sectors: u64,
}

impl ReadOnlyFile {
    /// The disk image at `path`, opened read-only (never created, truncated or written) and read on demand. Clones share
    /// the one open handle. The path is not kept and not in any error.
    ///
    /// The path is refused, before the file system is touched, when it names a network share or a device (by the text
    /// of the path alone). The file is then opened (links and junctions followed) and the **final path of the open
    /// handle** is held to the same rule. The file is opened with the share mode `FILE_SHARE_READ` on Windows, so no
    /// other process can write it while the backend lives.
    ///
    /// # Errors
    ///
    /// [`DiskImageError`]: a network or device path, not a regular file, empty, not a whole number of sectors, or an
    /// I/O error opening it.
    pub fn open(path: &Path) -> Result<Self, DiskImageError> {
        let file = open_judged(path)?;
        let meta = file.metadata().map_err(|e| DiskImageError::Io(e.kind()))?;
        let len = meta.len();
        check_image_len(len)?;
        Ok(Self {
            file: Arc::new(file),
            sectors: len / SECTOR as u64,
        })
    }
}

impl BlockBackend for ReadOnlyFile {
    fn len_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        let sectors = (buf.len() / SECTOR) as u64;
        if sector
            .checked_add(sectors)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(BlkError::OutOfRange);
        }
        read_exact_at(&self.file, buf, sector * SECTOR as u64).map_err(|_| BlkError::Io)
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        Err(BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
    fn read_only(&self) -> bool {
        true
    }
}

/// Writes all of `data` at `offset`, positionally.
#[cfg(any(windows, unix))]
fn write_all_at(file: &std::fs::File, mut data: &[u8], mut offset: u64) -> std::io::Result<()> {
    while !data.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(file, data, offset);
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::write_at(file, data, offset);
        match n {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn write_all_at(_file: &std::fs::File, _data: &[u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// A disk image the guest writes to: **writes change the host file.** The capacity is the file's length when it was
/// opened and never changes, so the file is never grown or shrunk by this backend. Clones share the one open handle.
///
/// A write reaches the operating system's cache at once and the disk when [`BlockBackend::flush`] succeeds; nothing is
/// flushed on drop.
#[derive(Clone, Debug)]
pub struct ReadWriteFile {
    file: Arc<std::fs::File>,
    sectors: u64,
}

impl ReadWriteFile {
    /// The existing disk image at `path`, opened for reading and writing and never created or truncated. The path is held
    /// to the policy of [`ReadOnlyFile::open`], and the share mode on Windows is `FILE_SHARE_READ`: the open fails while
    /// anyone else has the file open for writing, and while a [`ReadOnlyFile`] holds it. The path is not kept and not in
    /// any error.
    ///
    /// # Errors
    ///
    /// [`DiskImageError`]: a network or device path, not a regular file, empty, not a whole number of sectors, or an
    /// I/O error opening it (a missing file is `Io(NotFound)`, a read-only one `Io(PermissionDenied)`).
    pub fn open(path: &Path) -> Result<Self, DiskImageError> {
        let file = open_judged_with(path, open_shared_read_write)?;
        let meta = file.metadata().map_err(|e| DiskImageError::Io(e.kind()))?;
        let len = meta.len();
        check_image_len(len)?;
        Ok(Self {
            file: Arc::new(file),
            sectors: len / SECTOR as u64,
        })
    }

    /// The byte offset of an access of `len` bytes at `sector`: whole sectors, all of them inside the disk.
    fn offset(&self, sector: u64, len: usize) -> Result<u64, BlkError> {
        if len % SECTOR != 0 {
            return Err(BlkError::Io);
        }
        if sector
            .checked_add((len / SECTOR) as u64)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(BlkError::OutOfRange);
        }
        Ok(sector * SECTOR as u64)
    }
}

impl BlockBackend for ReadWriteFile {
    fn len_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        let at = self.offset(sector, buf.len())?;
        read_exact_at(&self.file, buf, at).map_err(|_| BlkError::Io)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
        let at = self.offset(sector, data.len())?;
        write_all_at(&self.file, data, at).map_err(|_| BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.file.sync_data().map_err(|_| BlkError::Io)
    }
}

/// Why a file could not be read under a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadCapError {
    /// More than `cap` bytes.
    TooLarge,
    /// The reader failed; the kind, never a path.
    Io(std::io::ErrorKind),
    /// The path names a network share (or resolves to one): refused so that opening a file never makes Windows
    /// authenticate to another machine.
    NetworkPath,
    /// The path names a device or a stream rather than a file.
    DevicePath,
}

impl From<DiskImageError> for ReadCapError {
    fn from(e: DiskImageError) -> Self {
        use DiskImageError as W;
        match e {
            W::NetworkPath => Self::NetworkPath,
            W::DevicePath => Self::DevicePath,
            W::NotAFile => Self::Io(std::io::ErrorKind::InvalidInput),
            W::Io(kind) => Self::Io(kind),
            W::Empty | W::NotWholeSectors(_) => Self::Io(std::io::ErrorKind::InvalidData),
        }
    }
}

impl fmt::Display for ReadCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("larger than the cap"),
            Self::Io(kind) => write!(f, "cannot be read: {kind}"),
            Self::NetworkPath => f.write_str("is on a network path, which is refused"),
            Self::DevicePath => f.write_str("names a device or a stream, which is refused"),
        }
    }
}

/// Reads `reader` to its end, refusing more than `cap` bytes (it reads at most `cap + 1`, so a huge or endless input is
/// never held).
///
/// # Errors
///
/// [`ReadCapError`].
pub fn read_capped(reader: impl Read, cap: u64) -> Result<Vec<u8>, ReadCapError> {
    let mut out = Vec::new();
    reader
        .take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| ReadCapError::Io(e.kind()))?;
    if out.len() as u64 > cap {
        return Err(ReadCapError::TooLarge);
    }
    Ok(out)
}

/// Opens `path` read-only (never created, truncated or written; only ever read) and reads it under `cap`. The path is
/// not kept and not in the error.
///
/// The path is held to the policy of [`ReadOnlyFile::open`]: a network or device path is refused by its text
/// before the file system is touched, the file is opened with the share mode `FILE_SHARE_READ` (no writer can change it
/// while it is read), and the final path of the open handle is judged too, so a link to a share or a device is refused.
///
/// # Errors
///
/// [`ReadCapError`]; a directory is [`ReadCapError::Io`] and an empty file is the caller's to refuse.
pub fn read_file_capped(path: &Path, cap: u64) -> Result<Vec<u8>, ReadCapError> {
    let mut file = open_input(path)?;
    let len = file
        .metadata()
        .map_err(|e| ReadCapError::Io(e.kind()))?
        .len();
    if len > cap {
        return Err(ReadCapError::TooLarge);
    }
    // One allocation of the measured length (as `read_files_within`), read exactly; a file that grew while it was read is
    // refused by the one-byte probe, one that shrank fails `read_exact`.
    let len = usize::try_from(len).map_err(|_| ReadCapError::TooLarge)?;
    let mut data = vec![0u8; len];
    file.read_exact(&mut data)
        .map_err(|e| ReadCapError::Io(e.kind()))?;
    let mut extra = [0u8; 1];
    match file.read(&mut extra) {
        Ok(0) => Ok(data),
        Ok(_) => Err(ReadCapError::TooLarge),
        Err(e) => Err(ReadCapError::Io(e.kind())),
    }
}

/// The syntactic policy of an input file path alone (no file system access): a network path is
/// [`ReadCapError::NetworkPath`], a device or stream path [`ReadCapError::DevicePath`]. [`read_file_capped`] and
/// [`read_files_within`] apply it themselves; a caller that probes a path first (for existence) calls this before the probe.
///
/// # Errors
///
/// As above.
pub fn check_input_path(path: &Path) -> Result<(), ReadCapError> {
    path_policy(path).map_err(ReadCapError::from)
}

/// Opens the input file `path` under the policy of [`read_file_capped`].
///
/// A link whose own data names a network path is refused **before** the open that would follow it, so that Windows never
/// contacts that server ([`hypervkit_winsys::link_points_to_network`]: the link is read, not followed). Anything that check
/// cannot answer (a missing file, no right to read the link) is left to the open, which reports it as before.
fn open_input(path: &Path) -> Result<std::fs::File, ReadCapError> {
    path_policy(path).map_err(ReadCapError::from)?;
    if hypervkit_winsys::link_points_to_network(path).unwrap_or(false) {
        return Err(ReadCapError::NetworkPath);
    }
    open_judged(path).map_err(ReadCapError::from)
}

/// Reads the files at `paths` (the Multiboot modules) whose lengths together may not pass `total_cap`, each also within
/// `per_file_cap`. Every file is opened and measured **before any is read**, so a set that is too large is refused having
/// read nothing; each is then read with exactly its measured length (one allocation, no growth by doubling and no second
/// copy into the shared slice). The error carries the index of the file that went over the cap or failed.
///
/// # Errors
///
/// `(index, ReadCapError)`: [`ReadCapError::TooLarge`] for the file that takes the total or its own size over a cap.
pub fn read_files_within(
    paths: &[&Path],
    per_file_cap: u64,
    total_cap: u64,
) -> Result<Vec<Arc<[u8]>>, (usize, ReadCapError)> {
    let mut open = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for (i, path) in paths.iter().enumerate() {
        let file = open_input(path).map_err(|e| (i, e))?;
        let len = file
            .metadata()
            .map_err(|e| (i, ReadCapError::Io(e.kind())))?
            .len();
        total = total.saturating_add(len);
        if len > per_file_cap || total > total_cap {
            return Err((i, ReadCapError::TooLarge));
        }
        open.push((file, len));
    }
    let mut out = Vec::with_capacity(open.len());
    for (i, (mut file, len)) in open.into_iter().enumerate() {
        let len = usize::try_from(len).map_err(|_| (i, ReadCapError::TooLarge))?;
        let mut data: Arc<[u8]> = std::iter::repeat_n(0u8, len).collect();
        let buf =
            Arc::get_mut(&mut data).ok_or((i, ReadCapError::Io(std::io::ErrorKind::Other)))?;
        file.read_exact(buf)
            .map_err(|e| (i, ReadCapError::Io(e.kind())))?;
        // The share mode keeps writers out; a file that grew anyway is not the file that was measured.
        let mut extra = [0u8; 1];
        match file.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => return Err((i, ReadCapError::TooLarge)),
            Err(e) => return Err((i, ReadCapError::Io(e.kind()))),
        }
        out.push(data);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file of the test's own in the temporary directory, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(name: &str, len: usize) -> Self {
            let path = std::env::temp_dir().join(format!("hvk-rw-{}-{name}", std::process::id()));
            std::fs::write(&path, vec![0x11u8; len]).unwrap();
            Self(path)
        }
        fn bytes(&self) -> Vec<u8> {
            std::fs::read(&self.0).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Ok(meta) = std::fs::metadata(&self.0) {
                let mut p = meta.permissions();
                if p.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    p.set_readonly(false);
                    let _ = std::fs::set_permissions(&self.0, p);
                }
            }
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn writes_persist_and_only_where_they_were_aimed() {
        let s = Scratch::new("persist", 4 * SECTOR);
        {
            let mut disk = ReadWriteFile::open(&s.0).unwrap();
            assert_eq!(disk.len_sectors(), 4);
            assert!(!disk.read_only());
            disk.write(1, &[0x22; 2 * SECTOR]).unwrap();
            disk.clone().write(3, &[0x33; SECTOR]).unwrap();
            disk.flush().unwrap();
            let mut back = [0; SECTOR];
            disk.read(2, &mut back).unwrap();
            assert_eq!(back, [0x22; SECTOR]);
        }
        let mut want = vec![0x11; SECTOR];
        want.extend([0x22; 2 * SECTOR]);
        want.extend([0x33; SECTOR]);
        assert_eq!(s.bytes(), want);
        let mut disk = ReadOnlyFile::open(&s.0).unwrap();
        let mut back = [0; SECTOR];
        disk.read(3, &mut back).unwrap();
        assert_eq!(back, [0x33; SECTOR]);
    }

    #[test]
    fn nothing_out_of_range_grows_or_changes_the_file() {
        let s = Scratch::new("range", 2 * SECTOR);
        let mut disk = ReadWriteFile::open(&s.0).unwrap();
        let one = [0xEE; SECTOR];
        for sector in [2, 3, 1 << 40, u64::MAX / 512, u64::MAX] {
            assert_eq!(disk.write(sector, &one), Err(BlkError::OutOfRange));
            let mut b = [0; SECTOR];
            assert_eq!(disk.read(sector, &mut b), Err(BlkError::OutOfRange));
        }
        // starts inside, ends outside: refused whole
        assert_eq!(
            disk.write(1, &[0xEE; 2 * SECTOR]),
            Err(BlkError::OutOfRange)
        );
        // a part of a sector would grow the file at the end
        for len in [1, SECTOR - 1, SECTOR + 1] {
            assert_eq!(disk.write(1, &vec![0xEE; len]), Err(BlkError::Io));
        }
        assert_eq!(disk.write(2, &[]), Ok(()));
        drop(disk);
        assert_eq!(s.bytes(), vec![0x11; 2 * SECTOR]);
    }

    #[test]
    fn open_never_creates_and_refuses_what_the_read_only_disk_refuses() {
        let missing = std::env::temp_dir().join(format!("hvk-rw-{}-missing", std::process::id()));
        assert_eq!(
            ReadWriteFile::open(&missing).unwrap_err(),
            DiskImageError::Io(std::io::ErrorKind::NotFound)
        );
        assert!(!missing.exists());
        let empty = Scratch::new("empty", 0);
        assert_eq!(
            ReadWriteFile::open(&empty.0).unwrap_err(),
            DiskImageError::Empty
        );
        let odd = Scratch::new("odd", 513);
        assert_eq!(
            ReadWriteFile::open(&odd.0).unwrap_err(),
            DiskImageError::NotWholeSectors(513)
        );
        assert_eq!(odd.bytes().len(), 513);
        assert_eq!(
            ReadWriteFile::open(&std::env::temp_dir()).unwrap_err(),
            DiskImageError::NotAFile
        );
        for (path, error) in [
            (r"\\server\share\disk.img", DiskImageError::NetworkPath),
            (
                r"\\?\UNC\server\share\disk.img",
                DiskImageError::NetworkPath,
            ),
            (r"\\.\PhysicalDrive0", DiskImageError::DevicePath),
            ("NUL", DiskImageError::DevicePath),
            ("disk.img:stream", DiskImageError::DevicePath),
        ] {
            assert_eq!(ReadWriteFile::open(Path::new(path)).unwrap_err(), error);
        }
    }

    #[test]
    fn a_read_only_file_is_not_opened_for_writing() {
        let s = Scratch::new("attr", SECTOR);
        let mut p = std::fs::metadata(&s.0).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&s.0, p).unwrap();
        assert_eq!(
            ReadWriteFile::open(&s.0).unwrap_err(),
            DiskImageError::Io(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_writable_disk_has_one_writer() {
        let s = Scratch::new("share", SECTOR);
        let first = ReadWriteFile::open(&s.0).unwrap();
        assert!(ReadWriteFile::open(&s.0).is_err());
        assert!(ReadOnlyFile::open(&s.0).is_err());
        assert!(std::fs::OpenOptions::new().write(true).open(&s.0).is_err());
        drop(first);
        let reader = ReadOnlyFile::open(&s.0).unwrap();
        assert!(ReadWriteFile::open(&s.0).is_err());
        drop(reader);
        ReadWriteFile::open(&s.0).unwrap();
    }

    #[test]
    fn the_error_texts_are_the_ones_the_program_prints() {
        let kind = std::io::ErrorKind::NotFound;
        let disk = [
            (DiskImageError::Empty, "the disk image is empty".to_string()),
            (
                DiskImageError::NotWholeSectors(513),
                "the disk image is 513 bytes, not a whole number of 512-byte sectors".into(),
            ),
            (
                DiskImageError::NotAFile,
                "the disk image is not a regular file".into(),
            ),
            (
                DiskImageError::NetworkPath,
                "the disk image is on a network path, which is refused".into(),
            ),
            (
                DiskImageError::DevicePath,
                "the disk image names a device or a stream, which is refused".into(),
            ),
            (
                DiskImageError::Io(kind),
                format!("the disk image cannot be read: {kind}"),
            ),
        ];
        for (error, text) in disk {
            assert_eq!(error.to_string(), text);
        }
        let read = [
            (ReadCapError::TooLarge, "larger than the cap".to_string()),
            (ReadCapError::Io(kind), format!("cannot be read: {kind}")),
            (
                ReadCapError::NetworkPath,
                "is on a network path, which is refused".into(),
            ),
            (
                ReadCapError::DevicePath,
                "names a device or a stream, which is refused".into(),
            ),
        ];
        for (error, text) in read {
            assert_eq!(error.to_string(), text);
        }
    }
}
