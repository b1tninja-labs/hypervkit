//! The host side of the boot-time linear framebuffer (`docs/graphics-plan.md`, milestone 1): a copy of what the guest has
//! drawn, and a PPM (P6) file made from it.
//!
//! The guest cannot change the mode, so every size here is the host's own ([`FbConfig`]): a frame is copied out of guest
//! memory with the host's width, height and stride and never with anything the guest wrote. The guest runs while the copy is
//! made, so a frame can be torn (half old, half new); its length cannot be wrong. The pixels are guest output: untrusted
//! data that can show anything, including text made to look like a host message.
//!
//! The pixel format is the one [`FbConfig::screen_info`] declares: 32 bits per pixel, blue in the low byte, then green, then
//! red, then an unused byte.

use std::fmt;
use std::path::{Path, PathBuf};

pub use hypervkit_boot::boot::{
    FB_MAX_BYTES, FB_MAX_HEIGHT, FB_MAX_WIDTH, FB_MIN_DIMENSION, FbConfig, FbError,
};

/// Most snapshot files one run writes: the final one and up to seven periodic ones.
pub const MAX_SNAPSHOT_FILES: u32 = 8;

/// Bytes per pixel of every frame.
const BPP: u64 = 4;

/// Why a frame could not be made or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// A dimension is zero or over the caps.
    Dimensions {
        /// The width given.
        width: u32,
        /// The height given.
        height: u32,
    },
    /// The stride is smaller than a row of pixels, or the frame would be over [`FB_MAX_BYTES`].
    Stride {
        /// The stride given.
        stride: u32,
    },
    /// The buffer holds fewer bytes than the frame needs.
    Short {
        /// Bytes the frame needs.
        needed: u64,
        /// Bytes given.
        have: u64,
    },
    /// The path cannot be written to: the text says why.
    Path(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dimensions { width, height } => {
                write!(f, "frame {width}x{height} is not allowed")
            }
            Self::Stride { stride } => write!(f, "stride {stride} does not fit the frame"),
            Self::Short { needed, have } => write!(f, "frame needs {needed} bytes, got {have}"),
            Self::Path(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for FrameError {}

/// A copy of the framebuffer: the host's own width, height and stride, and `stride * height` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FbFrame {
    width: u32,
    height: u32,
    stride: u32,
    bytes: Vec<u8>,
}

impl FbFrame {
    /// A frame of `width` x `height` pixels whose rows are `stride` bytes apart, over `bytes`.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when a dimension is zero or over the caps, the stride is under a row of pixels or the frame over
    /// [`FB_MAX_BYTES`], or `bytes` is shorter than the last row's pixels need (the final row's padding may be missing).
    pub fn new(width: u32, height: u32, stride: u32, bytes: Vec<u8>) -> Result<Self, FrameError> {
        if width == 0 || height == 0 || width > FB_MAX_WIDTH || height > FB_MAX_HEIGHT {
            return Err(FrameError::Dimensions { width, height });
        }
        let row = u64::from(width) * BPP;
        if u64::from(stride) < row || u64::from(stride) * u64::from(height) > FB_MAX_BYTES {
            return Err(FrameError::Stride { stride });
        }
        let needed = u64::from(stride) * u64::from(height - 1) + row;
        let have = bytes.len() as u64;
        if have < needed {
            return Err(FrameError::Short { needed, have });
        }
        Ok(Self {
            width,
            height,
            stride,
            bytes,
        })
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Bytes between the starts of two rows.
    #[must_use]
    pub const fn stride(&self) -> u32 {
        self.stride
    }

    /// The pixel at (`x`, `y`) as `[red, green, blue]`; `None` outside the frame.
    #[must_use]
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at =
            usize::try_from(u64::from(y) * u64::from(self.stride) + u64::from(x) * BPP).ok()?;
        let p = self.bytes.get(at..at + 4)?;
        Some([p[2], p[1], p[0]])
    }

    /// How many pixels are not black (red, green and blue all zero; the unused byte is ignored).
    #[must_use]
    pub fn non_black_pixels(&self) -> u64 {
        let mut count = 0;
        for y in 0..self.height {
            let start = y as usize * self.stride as usize;
            let row = &self.bytes[start..start + self.width as usize * 4];
            count += row
                .chunks_exact(4)
                .filter(|p| p[..3].iter().any(|&b| b != 0))
                .count() as u64;
        }
        count
    }

    /// The frame as a binary PPM (`P6`, maxval 255), cropped to `width` pixels per row: the stride's padding is not written.
    #[must_use]
    pub fn to_ppm(&self) -> Vec<u8> {
        let header = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out =
            Vec::with_capacity(header.len() + self.width as usize * self.height as usize * 3);
        out.extend_from_slice(header.as_bytes());
        for y in 0..self.height as usize {
            let start = y * self.stride as usize;
            for p in self.bytes[start..start + self.width as usize * 4].chunks_exact(4) {
                out.extend_from_slice(&[p[2], p[1], p[0]]);
            }
        }
        out
    }

    /// An ASCII-art picture of at most `cols` x `rows` characters: each cell is the mean brightness of the pixels it covers,
    /// drawn with ` .:-=+*#%@` from dark to light. For a report where no image viewer is at hand.
    #[must_use]
    pub fn ascii_art(&self, cols: u32, rows: u32) -> String {
        const RAMP: &[u8] = b" .:-=+*#%@";
        let cols = cols.clamp(1, self.width);
        let rows = rows.clamp(1, self.height);
        let mut out = String::new();
        for r in 0..rows {
            let (y0, y1) = (
                r * self.height / rows,
                ((r + 1) * self.height / rows).max(r * self.height / rows + 1),
            );
            for c in 0..cols {
                let (x0, x1) = (
                    c * self.width / cols,
                    ((c + 1) * self.width / cols).max(c * self.width / cols + 1),
                );
                let (mut sum, mut n) = (0u64, 0u64);
                for y in y0..y1.min(self.height) {
                    for x in x0..x1.min(self.width) {
                        if let Some([r, g, b]) = self.pixel(x, y) {
                            sum += (u64::from(r) + u64::from(g) + u64::from(b)) / 3;
                            n += 1;
                        }
                    }
                }
                let level = usize::try_from(sum.checked_div(n).unwrap_or(0)).unwrap_or(255);
                out.push(RAMP[(level * (RAMP.len() - 1)).div_ceil(255)] as char);
            }
            out.push('\n');
        }
        out
    }
}

/// The extension a snapshot path must have.
pub const SNAPSHOT_EXTENSION: &str = "ppm";

/// Checks a `--fb-snapshot` path before anything is written: it must name a file with the [`SNAPSHOT_EXTENSION`] extension,
/// must not exist as a directory, and its directory must exist. `is_dir` answers whether a path is an existing directory.
///
/// # Errors
///
/// [`FrameError::Path`] saying which rule it broke.
pub fn check_snapshot_path(path: &Path, is_dir: impl Fn(&Path) -> bool) -> Result<(), FrameError> {
    let bad = |why: &str| Err(FrameError::Path(format!("{}: {why}", path.display())));
    if path.file_name().is_none() {
        return bad("names no file");
    }
    if is_dir(path) {
        return bad("is a directory");
    }
    if path.extension().and_then(|e| e.to_str()) != Some(SNAPSHOT_EXTENSION) {
        return bad("must end in .ppm");
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !is_dir(dir) {
        return bad("its directory does not exist");
    }
    Ok(())
}

/// The file the `index`th periodic snapshot goes to: `base` with `-<index>` before the extension, in the same directory
/// (`boot.ppm` gives `boot-1.ppm`). `index` 0 is `base` itself, the final snapshot. `None` when `index` is
/// [`MAX_SNAPSHOT_FILES`] or more: a run writes at most that many files.
#[must_use]
pub fn snapshot_path(base: &Path, index: u32) -> Option<PathBuf> {
    if index >= MAX_SNAPSHOT_FILES {
        return None;
    }
    if index == 0 {
        return Some(base.to_path_buf());
    }
    let stem = base.file_stem()?.to_str()?;
    let name = format!("{stem}-{index}.{SNAPSHOT_EXTENSION}");
    Some(base.with_file_name(name))
}

/// Writes `frame` to `path` as a PPM, replacing a file of that name. Refuses a path that is a directory.
///
/// # Errors
///
/// [`FrameError::Path`] for a directory or a failed write.
pub fn write_ppm(path: &Path, frame: &FbFrame) -> Result<(), FrameError> {
    if path.is_dir() {
        return Err(FrameError::Path(format!(
            "{}: is a directory",
            path.display()
        )));
    }
    std::fs::write(path, frame.to_ppm())
        .map_err(|e| FrameError::Path(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests;
