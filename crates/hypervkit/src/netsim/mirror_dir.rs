//! The directory behind `--net-mirror`: a read-only [`ContentSource`] that serves the regular files under one root.
//!
//! The names it is asked for are [`CheckedPath`]s, so they cannot say `..`. What a symbolic link or junction under the
//! root points at is checked here: the path is resolved and, again, the final path of the opened file must be inside the
//! resolved root. A link that names a network share is refused before it is followed; a link in the middle of another
//! link's target is followed by the system before the result is refused.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use hypervkit_monitor::assemble::multiboot_boot::check_input_path;
use hypervkit_netpeer::{CheckedPath, ContentSource};

/// The most links followed from one path segment.
const MAX_LINK_HOPS: usize = 8;

/// The files under one directory.
#[derive(Debug)]
pub struct DirectorySource {
    /// The resolved root.
    root: PathBuf,
    /// The last file opened, so that a response sent in pieces does not resolve it for every piece.
    last: Option<(CheckedPath, File, u64)>,
}

impl DirectorySource {
    /// The directory at `dir`, held to the path policy of the program's input files: no network or device path, neither as
    /// written (judged before the file system is touched) nor as it resolves.
    ///
    /// # Errors
    ///
    /// Why it was refused; no message carries the path.
    pub fn new(dir: &Path) -> Result<Self, String> {
        check_input_path(dir).map_err(|e| format!("the directory {e}"))?;
        let root = std::fs::canonicalize(dir)
            .map_err(|e| format!("the directory cannot be read: {}", e.kind()))?;
        check_input_path(&root).map_err(|e| format!("the directory {e}"))?;
        if !root.is_dir() {
            return Err("the path is not a directory".to_owned());
        }
        Ok(Self { root, last: None })
    }

    /// The regular file at `path` and its length, if it is inside the root.
    fn open(&self, path: &CheckedPath) -> Option<(File, u64)> {
        let mut at = self.root.clone();
        for segment in path.segments() {
            at.push(segment);
            if !link_stays_local(&at) {
                return None;
            }
        }
        let resolved = std::fs::canonicalize(&at).ok()?;
        // Before the open: a device or pipe outside the root is not opened.
        if !resolved.starts_with(&self.root) || !std::fs::metadata(&resolved).ok()?.is_file() {
            return None;
        }
        let file = File::open(&resolved).ok()?;
        // After the open: what is held is what is served, whatever was swapped in between.
        match hypervkit_winsys::final_path_of_file(&file) {
            Ok(held) if held.starts_with(&self.root) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
            _ => return None,
        }
        let meta = file.metadata().ok()?;
        meta.is_file().then_some((file, meta.len()))
    }
}

/// Whether following `path`, if it is a link, leads to no network share; each hop is judged from the link itself.
fn link_stays_local(path: &Path) -> bool {
    let mut at = path.to_path_buf();
    for _ in 0..MAX_LINK_HOPS {
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.file_type().is_symlink() => {}
            // Not a link, or nothing there: the resolution that follows decides.
            _ => return true,
        }
        match hypervkit_winsys::link_points_to_network(&at) {
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
            _ => return false,
        }
        let (Ok(target), Some(parent)) = (std::fs::read_link(&at), at.parent()) else {
            return false;
        };
        at = parent.join(target);
    }
    false
}

impl ContentSource for DirectorySource {
    fn size(&mut self, path: &CheckedPath) -> Option<u64> {
        let (file, len) = self.open(path)?;
        self.last = Some((path.clone(), file, len));
        Some(len)
    }

    fn read(&mut self, path: &CheckedPath, offset: u64, buf: &mut [u8]) -> usize {
        if self.last.as_ref().is_none_or(|(held, ..)| held != path) && self.size(path).is_none() {
            return 0;
        }
        let Some((_, file, _)) = &mut self.last else {
            return 0;
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return 0;
        }
        file.read(buf).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `<temp>/hvk-mirror-<tag>-<pid>` with a `root` to serve and an `outside` beside it; removed on drop.
    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("hvk-mirror-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("root/pool")).unwrap();
            std::fs::create_dir_all(dir.join("outside")).unwrap();
            std::fs::write(dir.join("root/pool/a.deb"), b"0123456789").unwrap();
            std::fs::write(dir.join("outside/secret"), b"secret").unwrap();
            Self(dir)
        }

        fn source(&self) -> DirectorySource {
            DirectorySource::new(&self.0.join("root")).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            // The junctions go first, as links, so that nothing is removed through one.
            for link in ["root/out", "root/in"] {
                let _ = std::fs::remove_dir(self.0.join(link));
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn path(target: &str) -> CheckedPath {
        CheckedPath::from_target(target).unwrap()
    }

    #[test]
    fn a_file_is_sized_and_read_at_an_offset_and_a_directory_or_missing_name_is_not_a_file() {
        let tree = Tree::new("read");
        let mut source = tree.source();
        let file = path("/pool/a.deb");
        assert_eq!(source.size(&file), Some(10));
        let mut buf = [0; 4];
        assert_eq!(source.read(&file, 8, &mut buf), 2);
        assert_eq!(&buf[..2], b"89");
        assert_eq!(source.read(&file, 2, &mut buf), 4);
        assert_eq!(&buf, b"2345");
        assert_eq!(source.size(&path("/pool")), None);
        assert_eq!(source.size(&path("/")), None);
        assert_eq!(source.size(&path("/pool/missing")), None);
        assert_eq!(source.read(&path("/pool/missing"), 0, &mut buf), 0);
        // A read without a size call first.
        assert_eq!(tree.source().read(&file, 0, &mut buf), 4);
    }

    #[test]
    fn a_path_cannot_name_its_way_out_of_the_root() {
        for target in [
            "/../outside/secret",
            "/pool/%2e%2e/%2e%2e/outside/secret",
            "/..%5coutside%5csecret",
            "/pool/..%2f..%2foutside/secret",
            "/C:/Windows/win.ini",
        ] {
            assert_eq!(CheckedPath::from_target(target), None, "{target}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_junction_is_followed_inside_the_root_and_refused_when_it_leaves_it() {
        let tree = Tree::new("junction");
        let junction = |link: &str, target: &str| {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(tree.0.join(link))
                .arg(tree.0.join(target))
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        };
        junction(r"root\out", "outside");
        junction(r"root\in", r"root\pool");
        assert!(
            tree.0.join(r"root\out\secret").is_file(),
            "the junction works"
        );
        let mut source = tree.source();
        assert_eq!(source.size(&path("/out/secret")), None);
        assert_eq!(source.read(&path("/out/secret"), 0, &mut [0; 8]), 0);
        assert_eq!(source.size(&path("/in/a.deb")), Some(10));
    }

    #[test]
    fn a_network_or_missing_or_file_root_is_refused_without_the_path() {
        let tree = Tree::new("root");
        for root in [
            PathBuf::from(r"\\no-such-secret-host\share"),
            PathBuf::from(r"\\.\secret"),
            tree.0.join("secret-missing"),
            tree.0.join("root/pool/a.deb"),
        ] {
            let e = DirectorySource::new(&root).expect_err("refused");
            assert!(!e.contains("secret") && !e.contains("a.deb"), "{e}");
        }
    }
}
