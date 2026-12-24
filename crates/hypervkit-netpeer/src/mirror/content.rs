//! What the HTTP server serves: the caller's [`ContentSource`], which is only ever handed a [`CheckedPath`].

/// Longest request path, decoded, in bytes. **Chosen.**
pub const MAX_PATH: usize = 1024;
/// Most path segments. **Chosen.**
pub const MAX_SEGMENTS: usize = 32;
/// Longest path segment in bytes. **Chosen** (the usual file name limit).
pub const MAX_SEGMENT: usize = 255;

/// Where the files come from. The peer does no file or socket work: the caller implements this, and the peer calls it
/// from [`Peer::poll`](crate::Peer::poll) and [`Peer::transmit`](crate::Peer::transmit), so a call should not block
/// for long. A directory implementation joins [`CheckedPath::segments`] to its root. The check is lexical: what a
/// symbolic link or junction under the root points at is the implementation's business.
pub trait ContentSource: Send {
    /// The length of the file at `path`, or `None` when there is no such file (a directory included).
    fn size(&mut self, path: &CheckedPath) -> Option<u64>;

    /// Read up to `buf.len()` bytes of the file at `path` starting at `offset` and return how many were read. A short
    /// read is fine; 0 before the length [`ContentSource::size`] gave means the file cannot be served any more, and
    /// the connection is reset.
    fn read(&mut self, path: &CheckedPath, offset: u64, buf: &mut [u8]) -> usize;
}

/// A relative path that cannot leave the directory it is joined to. It is made of zero or more segments separated by
/// `/`, with no leading or trailing `/`. Every segment is printable ASCII, is not `.` or `..`, holds none of
/// `\ : < > " | ? *`, does not end in a dot or a space and is not a Windows device name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedPath(String);

impl CheckedPath {
    /// Check an HTTP request-target (RFC 9112 section 3.2): origin-form, or absolute-form with the `http` scheme
    /// (section 3.2.2). The query is dropped, percent-encoding is decoded once, an encoded `/` is refused, and empty
    /// segments are removed.
    #[must_use]
    pub fn from_target(target: &str) -> Option<Self> {
        let path = if target.starts_with('/') {
            target
        } else {
            let (scheme, rest) = target.split_at_checked(7)?;
            if !scheme.eq_ignore_ascii_case("http://") {
                return None;
            }
            rest.find('/').map_or("/", |i| &rest[i..])
        };
        let path = path.split('?').next().unwrap_or_default();
        if path.len() > MAX_PATH * 3 || path.contains('#') {
            return None;
        }
        let mut decoded = Vec::with_capacity(path.len());
        let mut bytes = path.bytes();
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let hi = char::from(bytes.next()?).to_digit(16)?;
                let lo = char::from(bytes.next()?).to_digit(16)?;
                let v = u8::try_from(hi * 16 + lo).ok()?;
                if v == b'/' {
                    return None;
                }
                decoded.push(v);
            } else {
                decoded.push(b);
            }
        }
        if decoded.len() > MAX_PATH || !decoded.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return None;
        }
        let decoded = String::from_utf8(decoded).ok()?;
        let mut out = String::new();
        let mut count = 0;
        for s in decoded.split('/').filter(|s| !s.is_empty()) {
            count += 1;
            if count > MAX_SEGMENTS || !segment_ok(s) {
                return None;
            }
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(s);
        }
        Some(Self(out))
    }

    /// The segments joined by `/`; empty for the root.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The segments, in order.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }
}

fn segment_ok(s: &str) -> bool {
    // A trailing dot also covers `.` and `..`.
    if s.len() > MAX_SEGMENT || s.ends_with('.') || s.ends_with(' ') {
        return false;
    }
    if s.bytes().any(|b| b"\\:<>\"|?*".contains(&b)) {
        return false;
    }
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    let numbered = upper.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.as_bytes()[3].is_ascii_digit();
    !(numbered || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&upper.as_str()))
}

#[cfg(test)]
mod tests {
    use super::CheckedPath;

    #[test]
    fn what_a_mirror_client_sends_is_kept() {
        for (target, want) in [
            ("/", ""),
            ("http://deb.debian.org", ""),
            ("HTTP://h:80/a/b?x=/..", "a/b"),
            (
                "//debian///pool/g/g%2b%2b_1%7erc1.deb/",
                "debian/pool/g/g++_1~rc1.deb",
            ),
            ("/a%20b/console-setup/.hidden", "a b/console-setup/.hidden"),
        ] {
            let p = CheckedPath::from_target(target).unwrap();
            assert_eq!(p.as_str(), want, "{target}");
            assert_eq!(p.segments().collect::<Vec<_>>().join("/"), want);
        }
    }

    #[test]
    fn the_limits_hold() {
        let ok = |t: &str| CheckedPath::from_target(t).is_some();
        assert!(ok(&"/a".repeat(32)));
        assert!(!ok(&"/a".repeat(33)));
        assert!(ok(&format!("/{}", "a".repeat(255))));
        assert!(!ok(&format!("/{}", "a".repeat(256))));
        assert!(!ok(&format!("/{}", "aaaaaaa/".repeat(129))));
        assert!(!ok("/com1.x"));
        assert!(ok("/com10/console"));
    }
}
