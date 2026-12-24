//! HTTP/1.1 request heads and responses: GET and HEAD, persistence and single ranges (RFC 9110, RFC 9112).

use std::fmt::Write as _;

use super::content::CheckedPath;

/// Longest request head (request line, fields and the empty line); also the receive buffer of a connection.
/// **Chosen.**
pub const MAX_REQUEST: usize = 8192;
/// Most field lines in one request. **Chosen.**
pub const MAX_HEADERS: usize = 64;

/// One parsed request.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub head_only: bool,
    pub path: CheckedPath,
    pub close: bool,
    /// The `Range` value, when it is to be looked at.
    pub range: Option<String>,
}

/// The next thing in the receive buffer.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Parsed {
    /// No complete head yet.
    Incomplete,
    /// A request, and the bytes it used.
    Request(Request, usize),
    /// A head that gets this status and then a close.
    Reject(u16),
}

/// Parse one request head from the front of `buf`.
pub(super) fn parse(buf: &[u8]) -> Parsed {
    // Empty lines before a request line are ignored (RFC 9112 section 2.2).
    let mut start = 0;
    while buf[start..].starts_with(b"\r\n") {
        start += 2;
    }
    let Some(len) = buf[start..].windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() >= MAX_REQUEST {
            Parsed::Reject(431)
        } else {
            Parsed::Incomplete
        };
    };
    let used = start + len + 4;
    let Ok(head) = std::str::from_utf8(&buf[start..start + len]) else {
        return Parsed::Reject(400);
    };
    match request(head) {
        Ok(r) => Parsed::Request(r, used),
        Err(status) => Parsed::Reject(status),
    }
}

fn request(head: &str) -> Result<Request, u16> {
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or_default();
    if line.contains(['\r', '\n', '\0', '\t']) {
        return Err(400);
    }
    let parts: Vec<&str> = line.splitn(4, ' ').collect();
    let [method, target, version] = parts[..] else {
        return Err(400);
    };
    let http10 = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ if version.starts_with("HTTP/") => return Err(505),
        _ => return Err(400),
    };
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        "" => return Err(400),
        _ => return Err(501),
    };
    let (mut hosts, mut close, mut keep, mut count) = (0, false, false, 0);
    let mut range = None;
    let mut if_range = false;
    for l in lines {
        count += 1;
        // A leading space or tab is obsolete line folding; a bare CR or LF is never allowed.
        if count > MAX_HEADERS {
            return Err(431);
        }
        if l.starts_with([' ', '\t']) || l.contains(['\r', '\n', '\0']) {
            return Err(400);
        }
        let (name, value) = l.split_once(':').ok_or(400u16)?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(400);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "host" => hosts += 1,
            "connection" => {
                for t in value.split(',').map(str::trim) {
                    close |= t.eq_ignore_ascii_case("close");
                    keep |= t.eq_ignore_ascii_case("keep-alive");
                }
            }
            // A body is never read: a request that declares one ends the connection.
            "content-length" if value != "0" => return Err(400),
            "transfer-encoding" => return Err(400),
            "range" => range = Some(value.to_owned()),
            "if-range" => if_range = true,
            _ => {}
        }
    }
    if hosts > 1 || (hosts == 0 && !http10) {
        return Err(400);
    }
    let path = CheckedPath::from_target(target).ok_or(400u16)?;
    Ok(Request {
        head_only,
        path,
        close: close || (http10 && !keep),
        // No validator is ever sent, so an If-Range cannot match and the Range is ignored (RFC 9110 section
        // 13.1.5). A Range on a method other than GET is ignored (section 14.2).
        range: range.filter(|_| !if_range && !head_only),
    })
}

/// What a `Range` value asks of a file of `len` bytes (RFC 9110 section 14.1.2).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ranged {
    /// Not one `bytes` range that parses: the whole file is sent.
    Whole,
    /// First and last byte, inclusive.
    Part(u64, u64),
    /// 416.
    Unsatisfiable,
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // More digits than u64 holds is past any file.
    Some(s.parse().unwrap_or(u64::MAX))
}

pub(super) fn ranged(value: &str, len: u64) -> Ranged {
    let Some((unit, set)) = value.split_once('=') else {
        return Ranged::Whole;
    };
    let Some((first, last)) = set.split_once('-') else {
        return Ranged::Whole;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return Ranged::Whole;
    }
    if first.is_empty() {
        return match number(last) {
            None => Ranged::Whole,
            Some(0) => Ranged::Unsatisfiable,
            Some(_) if len == 0 => Ranged::Unsatisfiable,
            Some(n) => Ranged::Part(len - n.min(len), len - 1),
        };
    }
    let Some(first) = number(first) else {
        return Ranged::Whole;
    };
    let last = if last.is_empty() {
        u64::MAX
    } else {
        match number(last) {
            Some(l) if l >= first => l,
            _ => return Ranged::Whole,
        }
    };
    if first >= len {
        Ranged::Unsatisfiable
    } else {
        Ranged::Part(first, last.min(len - 1))
    }
}

/// A response head. No `Date` is sent: the peer has no clock (RFC 9110 section 6.6.1).
pub(super) fn response(
    status: u16,
    content_length: u64,
    content_range: Option<&str>,
    close: bool,
) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        206 => "Partial Content",
        404 => "Not Found",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        505 => "HTTP Version Not Supported",
        _ => "Bad Request",
    };
    let mut r = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {content_length}\r\n");
    if status == 200 || status == 206 {
        r.push_str("Content-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n");
    }
    if let Some(range) = content_range {
        let _ = write!(r, "Content-Range: bytes {range}\r\n");
    }
    r.push_str(if close {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });
    r.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::{Parsed, Ranged, parse, ranged};

    #[test]
    fn ranges() {
        let part = Ranged::Part;
        for (value, len, want) in [
            ("bytes=0-0", 10, part(0, 0)),
            ("bytes=3-", 10, part(3, 9)),
            ("bytes=3-99999999999999999999999", 10, part(3, 9)),
            ("bytes=-99", 10, part(0, 9)),
            ("bytes=-0", 10, Ranged::Unsatisfiable),
            ("bytes=-1", 0, Ranged::Unsatisfiable),
            ("bytes=10-", 10, Ranged::Unsatisfiable),
            ("bytes=5-4", 10, Ranged::Whole),
            ("bytes=1-2,4-5", 10, Ranged::Whole),
            ("bytes=+1-2", 10, Ranged::Whole),
            ("items=1-2", 10, Ranged::Whole),
            ("bytes", 10, Ranged::Whole),
        ] {
            assert_eq!(ranged(value, len), want, "{value} {len}");
        }
    }

    #[test]
    fn a_partial_head_waits_and_empty_lines_are_skipped() {
        let text = b"\r\n\r\nGET /a HTTP/1.1\r\nHost: h\r\n\r\nrest";
        for n in 0..text.len() - 4 {
            assert_eq!(parse(&text[..n]), Parsed::Incomplete, "{n}");
        }
        assert!(matches!(parse(text), Parsed::Request(_, used) if used == text.len() - 4));
    }
}
