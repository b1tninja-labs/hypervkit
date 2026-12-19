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

pub use hvworker_boot::boot::{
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
mod tests {
    use super::*;

    /// A 2x2 frame with a 12-byte stride: two pixels then 4 bytes of padding per row, `[b, g, r, x]` each.
    fn small() -> FbFrame {
        let bytes = vec![
            1, 2, 3, 0xEE, 4, 5, 6, 0xEE, 0xAA, 0xAA, 0xAA, 0xAA, //
            7, 8, 9, 0xEE, 10, 11, 12, 0xEE, 0xBB, 0xBB, 0xBB, 0xBB,
        ];
        FbFrame::new(2, 2, 12, bytes).unwrap()
    }

    #[test]
    fn a_ppm_has_the_p6_header_and_rgb_triples_in_row_order() {
        let ppm = small().to_ppm();
        assert_eq!(&ppm[..11], b"P6\n2 2\n255\n");
        assert_eq!(
            &ppm[11..],
            &[3, 2, 1, 6, 5, 4, 9, 8, 7, 12, 11, 10],
            "red, green, blue; the unused byte is dropped"
        );
    }

    #[test]
    fn cropping_drops_the_stride_padding() {
        let ppm = small().to_ppm();
        assert_eq!(ppm.len(), 11 + 2 * 2 * 3);
        assert!(!ppm.contains(&0xAA) && !ppm.contains(&0xBB) && !ppm.contains(&0xEE));
    }

    #[test]
    fn the_last_rows_padding_may_be_missing_but_a_missing_pixel_is_refused() {
        // 2 pixels per row, stride 12: needs 12 + 8 = 20 bytes.
        assert!(FbFrame::new(2, 2, 12, vec![0; 20]).is_ok());
        assert_eq!(
            FbFrame::new(2, 2, 12, vec![0; 19]),
            Err(FrameError::Short {
                needed: 20,
                have: 19
            })
        );
        assert_eq!(
            FbFrame::new(2, 2, 12, Vec::new()),
            Err(FrameError::Short {
                needed: 20,
                have: 0
            })
        );
    }

    #[test]
    fn dimensions_and_strides_are_bounded_before_anything_is_allocated() {
        for (w, h) in [
            (0, 1),
            (1, 0),
            (FB_MAX_WIDTH + 1, 1),
            (1, FB_MAX_HEIGHT + 1),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(
                FbFrame::new(w, h, 4, Vec::new()),
                Err(FrameError::Dimensions {
                    width: w,
                    height: h
                })
            );
        }
        // A stride under one row of pixels, and a stride whose frame is over the byte cap (a u32 stride times a height
        // overflows 32 bits and is compared in 64).
        assert_eq!(
            FbFrame::new(2, 2, 7, vec![0; 100]),
            Err(FrameError::Stride { stride: 7 })
        );
        assert_eq!(
            FbFrame::new(2, 1200, u32::MAX, Vec::new()),
            Err(FrameError::Stride { stride: u32::MAX })
        );
        assert!(FbFrame::new(1, 1, 4, vec![0; 4]).is_ok());
    }

    #[test]
    fn an_all_zero_buffer_is_a_black_frame_with_no_lit_pixels() {
        let frame = FbFrame::new(64, 64, 256, vec![0; 256 * 64]).unwrap();
        assert_eq!(frame.non_black_pixels(), 0);
        assert!(
            frame.to_ppm()[b"P6\n64 64\n255\n".len()..]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(frame.ascii_art(8, 4), "        \n".repeat(4));
    }

    #[test]
    fn non_black_ignores_the_unused_byte_and_the_padding() {
        let mut bytes = vec![0u8; 12 * 2];
        bytes[3] = 0xFF; // the unused byte of pixel (0,0)
        bytes[10] = 0xFF; // padding of row 0
        assert_eq!(
            FbFrame::new(2, 2, 12, bytes.clone())
                .unwrap()
                .non_black_pixels(),
            0
        );
        bytes[16] = 1; // blue of pixel (1,1)
        let frame = FbFrame::new(2, 2, 12, bytes).unwrap();
        assert_eq!(frame.non_black_pixels(), 1);
        assert_eq!(frame.pixel(1, 1), Some([0, 0, 1]));
        assert_eq!(frame.pixel(2, 0), None);
        assert_eq!(frame.pixel(0, 2), None);
    }

    #[test]
    fn ascii_art_is_light_where_the_pixels_are() {
        let mut bytes = vec![0u8; 4 * 4 * 4];
        bytes[..8].copy_from_slice(&[255; 8]); // the top row's first two pixels
        let art = FbFrame::new(4, 4, 16, bytes).unwrap().ascii_art(4, 4);
        assert_eq!(art, "@@  \n    \n    \n    \n");
    }

    #[test]
    fn snapshot_paths_stay_in_the_directory_and_stop_at_eight() {
        let base = Path::new("out").join("boot.ppm");
        assert_eq!(snapshot_path(&base, 0), Some(base.clone()));
        assert_eq!(
            snapshot_path(&base, 1),
            Some(Path::new("out").join("boot-1.ppm"))
        );
        assert_eq!(
            snapshot_path(&base, 7),
            Some(Path::new("out").join("boot-7.ppm"))
        );
        assert_eq!(snapshot_path(&base, MAX_SNAPSHOT_FILES), None);
        assert_eq!(snapshot_path(&base, u32::MAX), None);
        // A stem with path-like characters cannot climb out: only the file name is replaced.
        assert_eq!(
            snapshot_path(Path::new("a/b.c.ppm"), 2),
            Some(Path::new("a").join("b.c-2.ppm"))
        );
    }

    #[test]
    fn a_snapshot_path_must_be_a_new_or_existing_ppm_file_in_an_existing_directory() {
        let dirs =
            |p: &Path| p == Path::new("out") || p == Path::new("out/sub") || p == Path::new(".");
        assert!(check_snapshot_path(Path::new("out/boot.ppm"), dirs).is_ok());
        assert!(check_snapshot_path(Path::new("boot.ppm"), dirs).is_ok());
        for (path, why) in [
            ("out/sub", "directory"),
            ("out/boot.png", ".ppm"),
            ("out/boot", ".ppm"),
            ("nowhere/boot.ppm", "does not exist"),
            ("", "no file"),
        ] {
            let error = check_snapshot_path(Path::new(path), dirs)
                .unwrap_err()
                .to_string();
            assert!(error.contains(why), "{path}: {error}");
        }
    }

    #[test]
    fn write_ppm_refuses_a_directory_and_writes_a_file() {
        let dir = std::env::temp_dir().join(format!("hvworker-fb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let frame = small();
        assert!(
            write_ppm(&dir, &frame)
                .unwrap_err()
                .to_string()
                .contains("directory")
        );
        let file = dir.join("f.ppm");
        write_ppm(&file, &frame).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), frame.to_ppm());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
