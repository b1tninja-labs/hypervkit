//! The PPM reader: parse a binary `P6` file into a BGRA buffer, and decide whether a file changed. No `unsafe`, no I/O
//! beyond [`read_file`].
//!
//! The input is the guest's output and untrusted. Policy, all enforced before any pixel buffer is allocated:
//!
//! * the file is at most [`MAX_FILE_BYTES`] (16 MiB) and the picture at most [`MAX_WIDTH`] x [`MAX_HEIGHT`];
//! * the header (magic, whitespace, `#` comments, three decimal numbers) is at most [`MAX_HEADER_BYTES`] bytes, and a
//!   number has at most 7 digits;
//! * `maxval` 1 to 255 is accepted and every sample is scaled to 0..=255 (`v * 255 / maxval`, rounded; a sample above
//!   `maxval` is clamped); `maxval` 0 or above 255 (the 16-bit form) is refused;
//! * the payload must be exactly `width * height * 3` bytes: fewer is a truncated file, more is refused.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

/// Widest picture accepted.
pub const MAX_WIDTH: u32 = 1920;
/// Tallest picture accepted.
pub const MAX_HEIGHT: u32 = 1200;
/// Largest file read.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Longest header (including comments) before the pixels.
pub const MAX_HEADER_BYTES: usize = 256;

/// Why a file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PpmError {
    /// The magic is not `P6`.
    NotP6,
    /// The header is malformed or longer than [`MAX_HEADER_BYTES`]; the text says where.
    Header(&'static str),
    /// The size is zero or over the cap.
    Dimensions(u32, u32),
    /// `maxval` is 0 or above 255.
    Maxval(u32),
    /// The payload is shorter than the header says.
    Truncated {
        /// Bytes present after the header.
        have: usize,
        /// Bytes the header promised.
        want: usize,
    },
    /// The payload is longer than the header says.
    Trailing(usize),
    /// The file is over [`MAX_FILE_BYTES`].
    TooLarge(u64),
    /// The path could not be read; the text is the operating system's.
    Io(String),
}

impl fmt::Display for PpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotP6 => write!(f, "not a binary PPM (the magic is not P6)"),
            Self::Header(why) => write!(f, "malformed header: {why}"),
            Self::Dimensions(w, h) => write!(
                f,
                "dimensions {w}x{h} outside 1..={MAX_WIDTH} x 1..={MAX_HEIGHT}"
            ),
            Self::Maxval(m) => write!(f, "maxval {m} is not supported (1 to 255 only)"),
            Self::Truncated { have, want } => {
                write!(f, "truncated: {have} payload bytes, expected {want}")
            }
            Self::Trailing(n) => write!(f, "{n} bytes of trailing data after the pixels"),
            Self::TooLarge(n) => write!(f, "file is {n} bytes, over the {MAX_FILE_BYTES} limit"),
            Self::Io(e) => write!(f, "cannot read file: {e}"),
        }
    }
}

impl std::error::Error for PpmError {}

/// A decoded picture: `bgra` is `width * height * 4` bytes, top row first, alpha 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Pixels per row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// Blue, green, red, zero per pixel.
    pub bgra: Vec<u8>,
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C)
}

/// Skip whitespace and `#` comments (to end of line) from `pos`.
fn skip_blank(head: &[u8], mut pos: usize) -> usize {
    loop {
        while pos < head.len() && is_ws(head[pos]) {
            pos += 1;
        }
        if pos < head.len() && head[pos] == b'#' {
            while pos < head.len() && head[pos] != b'\n' {
                pos += 1;
            }
        } else {
            return pos;
        }
    }
}

/// Read one decimal number of 1 to 7 digits after blanks.
fn number(head: &[u8], pos: usize) -> Result<(u32, usize), PpmError> {
    let start = skip_blank(head, pos);
    let mut end = start;
    let mut value: u32 = 0;
    while end < head.len() && head[end].is_ascii_digit() {
        if end - start >= 7 {
            return Err(PpmError::Header("a number has more than 7 digits"));
        }
        value = value * 10 + u32::from(head[end] - b'0');
        end += 1;
    }
    if end == start {
        return Err(PpmError::Header("expected a decimal number"));
    }
    if end == head.len() {
        return Err(PpmError::Header("header ends inside a number"));
    }
    Ok((value, end))
}

/// Parse a `P6` file. Never panics, whatever the bytes.
///
/// # Errors
/// [`PpmError`] for anything outside the policy in the module documentation.
pub fn parse(data: &[u8]) -> Result<Image, PpmError> {
    if data.len() < 2 || &data[..2] != b"P6" {
        return Err(PpmError::NotP6);
    }
    let head = &data[..data.len().min(MAX_HEADER_BYTES)];
    let (w, pos) = number(head, 2)?;
    let (h, pos) = number(head, pos)?;
    let (maxval, pos) = number(head, pos)?;
    if w == 0 || h == 0 || w > MAX_WIDTH || h > MAX_HEIGHT {
        return Err(PpmError::Dimensions(w, h));
    }
    if maxval == 0 || maxval > 255 {
        return Err(PpmError::Maxval(maxval));
    }
    // `number` guarantees `pos < head.len()`; exactly one whitespace byte separates the header from the pixels.
    if !is_ws(head[pos]) {
        return Err(PpmError::Header("no whitespace after maxval"));
    }
    let start = pos + 1;
    let want = w as usize * h as usize * 3;
    let have = data.len() - start;
    if have < want {
        return Err(PpmError::Truncated { have, want });
    }
    if have > want {
        return Err(PpmError::Trailing(have - want));
    }
    let rgb = &data[start..];
    let mut bgra = Vec::with_capacity(w as usize * h as usize * 4);
    let scale = |v: u8| -> u8 {
        if maxval == 255 {
            v
        } else {
            let v = u32::from(v).min(maxval);
            u8::try_from((v * 255 + maxval / 2) / maxval).unwrap_or(255)
        }
    };
    for px in rgb.chunks_exact(3) {
        bgra.extend_from_slice(&[scale(px[2]), scale(px[1]), scale(px[0]), 0]);
    }
    Ok(Image {
        width: w,
        height: h,
        bgra,
    })
}

/// What `--watch` compares between polls: length and modification time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// File length in bytes.
    pub len: u64,
    /// Modification time, `None` where the platform gives none.
    pub mtime: Option<SystemTime>,
}

impl Stamp {
    /// The stamp of `path`.
    ///
    /// # Errors
    /// [`PpmError::Io`] when the file cannot be examined or is not a regular file.
    pub fn of(path: &Path) -> Result<Self, PpmError> {
        let md = std::fs::metadata(path).map_err(|e| PpmError::Io(e.to_string()))?;
        if !md.is_file() {
            return Err(PpmError::Io("not a regular file".into()));
        }
        Ok(Self {
            len: md.len(),
            mtime: md.modified().ok(),
        })
    }
}

/// True when the file must be read again: nothing was read yet, or its length or modification time differs.
#[must_use]
pub fn changed(previous: Option<&Stamp>, now: &Stamp) -> bool {
    previous != Some(now)
}

/// Read a regular file of at most [`MAX_FILE_BYTES`], returning its bytes and the stamp taken before the read.
///
/// # Errors
/// [`PpmError::TooLarge`] or [`PpmError::Io`].
pub fn read_file(path: &Path) -> Result<(Vec<u8>, Stamp), PpmError> {
    let stamp = Stamp::of(path)?;
    if stamp.len > MAX_FILE_BYTES {
        return Err(PpmError::TooLarge(stamp.len));
    }
    let file = std::fs::File::open(path).map_err(|e| PpmError::Io(e.to_string()))?;
    let mut data = Vec::new();
    // One byte over the cap, so a file that grew after the stat is still refused.
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| PpmError::Io(e.to_string()))?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(PpmError::TooLarge(data.len() as u64));
    }
    Ok((data, stamp))
}

/// A horizontal red/green and vertical blue gradient, for `--self-test`.
#[must_use]
pub fn gradient(width: u32, height: u32) -> Image {
    let mut bgra = Vec::with_capacity(width as usize * height as usize * 4);
    for y in 0..height {
        for x in 0..width {
            let r = u8::try_from(x * 255 / width.max(1)).unwrap_or(255);
            let g = u8::try_from(y * 255 / height.max(1)).unwrap_or(255);
            let b = u8::try_from((x + y) * 255 / (width + height).max(1)).unwrap_or(255);
            bgra.extend_from_slice(&[b, g, r, 0]);
        }
    }
    Image {
        width,
        height,
        bgra,
    }
}

#[cfg(test)]
mod tests;
