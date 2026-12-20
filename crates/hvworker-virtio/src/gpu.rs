//! The GPU device in 2D mode (`virtio:virtio-1.4§5.7`): device ID 16, `controlq` (queue 0) and `cursorq`
//! (queue 1) (`virtio:virtio-1.4§5.7.1`, `§5.7.2`). A host-side device model only: nothing here is wired to a
//! partition, a PCI slot table or a command line, and there is no guest driver in the installed kernel
//! (`CONFIG_DRM_VIRTIO_GPU` is not set, `docs/graphics-plan.md` section 5), so it has been driven by a test
//! "driver" (`tests/gpu_driver.rs`) only.
//!
//! # What is offered
//!
//! No device-specific feature bit: not VIRGL (0), EDID (1), RESOURCE_UUID (2), RESOURCE_BLOB (3), CONTEXT_INIT (4)
//! or BLOB_ALIGNMENT (5) (`virtio:virtio-1.4§5.7.3`); the transport adds VERSION_1 and this device adds INDIRECT_DESC
//! and EVENT_IDX as the network device does. Without VIRGL, EDID and BLOB the commands `GET_EDID`,
//! `GET_CAPSET_INFO`, `GET_CAPSET`, `RESOURCE_ASSIGN_UUID`, `RESOURCE_CREATE_BLOB`, `SET_SCANOUT_BLOB` and the whole
//! 3D range are answered `ERR_UNSPEC` and counted ([`GpuStats::unsupported`]). The configuration space is
//! `events_read`, `events_clear`, `num_scanouts` (1) and `num_capsets` (0): 16 bytes; `blob_alignment` is only valid
//! with BLOB_ALIGNMENT, which is not offered, so it is not in the space (`virtio:virtio-1.4§5.7.4`).
//!
//! # Memory model
//!
//! `RESOURCE_CREATE_2D` makes a host-side pixel buffer (zeroed, in the resource's own format, validated against
//! the caps below before anything is allocated). `RESOURCE_ATTACH_BACKING` records a list of guest-physical
//! `(addr, length)` entries and copies nothing. `TRANSFER_TO_HOST_2D` copies a validated rectangle of those
//! guest bytes into the host buffer. `RESOURCE_FLUSH` converts the part of the flushed rectangle that the scanout
//! shows into the host's scanout frame (always BGRA byte order) and records a damage rectangle. The viewer reads
//! [`GpuDevice::scanout_frame`], a copy; nothing the host holds points back into guest memory, and every dimension
//! of that copy comes from the host-validated resource and scanout rectangle, never from a later guest value.
//!
//! # Caps (the host's choice, not observed)
//!
//! See the `MAX_*` constants. Worst-case host memory is [`MAX_TOTAL_BYTES`] of resources plus one scanout frame of
//! at most [`MAX_RESOURCE_BYTES`] (the frame is a sub-rectangle of one resource): 32 MiB.
//!
//! # Unconfirmed
//!
//! The specification text read (`virtio:virtio-1.4§5.7.6.8`) does not say (a) which byte order the format names
//! mean, (b) what `offset` of `TRANSFER_TO_HOST_2D` is relative to, (c) what error a malformed request gets, (d)
//! what unref of a displayed resource does, or (e) the numeric PCI class. This model takes: (a) component order in
//! memory, (b) the byte offset in the backing of the rectangle's first pixel, rows `width * 4` apart, (c) the codes
//! chosen in each handler below, (d) the scanout is disabled, (e) base class 0x03, sub class 0x80 (display
//! controller, other); none was checked against a driver or the PCI specification.

use crate::device::{Served, VirtioDevice};
use crate::memory::{GuestMemory, read_checked};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::{Chain, Queue};

/// GPU device ID (`virtio:virtio-1.4§5.7.1`).
pub const DEVICE_ID: u32 = 16;
/// `controlq` (`virtio:virtio-1.4§5.7.2`).
pub const CONTROLQ: u16 = 0;
/// `cursorq` (`virtio:virtio-1.4§5.7.2`).
pub const CURSORQ: u16 = 1;
/// Length of the configuration space: `events_read`, `events_clear`, `num_scanouts`, `num_capsets`
/// (`virtio:virtio-1.4§5.7.4`).
pub const CONFIG_LEN: usize = 16;
/// `VIRTIO_GPU_EVENT_DISPLAY` (`virtio:virtio-1.4§5.7.4`).
pub const EVENT_DISPLAY: u32 = 1;
/// Scanouts the device reports in `num_scanouts` (the specification allows 1 to 16, `§5.7.4.1`).
pub const NUM_SCANOUTS: u32 = 1;
/// Size of `struct virtio_gpu_ctrl_hdr` (`virtio:virtio-1.4§5.7.6.7`).
pub const HDR_LEN: usize = 24;
/// `VIRTIO_GPU_FLAG_FENCE` (`virtio:virtio-1.4§5.7.6.7`).
pub const FLAG_FENCE: u32 = 1;
/// Number of `pmodes` entries in `struct virtio_gpu_resp_display_info` (`virtio:virtio-1.4§5.7.6.8`).
pub const MAX_SCANOUTS_WIRE: usize = 16;

/// `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` (`virtio:virtio-1.4§5.7.6.7`).
pub const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
/// `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`.
pub const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
/// `VIRTIO_GPU_CMD_RESOURCE_UNREF`.
pub const CMD_RESOURCE_UNREF: u32 = 0x0102;
/// `VIRTIO_GPU_CMD_SET_SCANOUT`.
pub const CMD_SET_SCANOUT: u32 = 0x0103;
/// `VIRTIO_GPU_CMD_RESOURCE_FLUSH`.
pub const CMD_RESOURCE_FLUSH: u32 = 0x0104;
/// `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`.
pub const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
/// `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING`.
pub const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
/// `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING`.
pub const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
/// `VIRTIO_GPU_CMD_UPDATE_CURSOR`.
pub const CMD_UPDATE_CURSOR: u32 = 0x0300;
/// `VIRTIO_GPU_CMD_MOVE_CURSOR`.
pub const CMD_MOVE_CURSOR: u32 = 0x0301;

/// `VIRTIO_GPU_RESP_OK_NODATA`.
pub const RESP_OK_NODATA: u32 = 0x1100;
/// `VIRTIO_GPU_RESP_OK_DISPLAY_INFO`.
pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
/// `VIRTIO_GPU_RESP_ERR_UNSPEC`.
pub const RESP_ERR_UNSPEC: u32 = 0x1200;
/// `VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY`.
pub const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
/// `VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID`.
pub const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
/// `VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID`.
pub const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
/// `VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER`.
pub const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

/// `VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM` (`virtio:virtio-1.4§5.7.6.8`).
pub const FORMAT_B8G8R8A8: u32 = 1;
/// `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM`.
pub const FORMAT_B8G8R8X8: u32 = 2;
/// `VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM`.
pub const FORMAT_A8R8G8B8: u32 = 3;
/// `VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM`.
pub const FORMAT_X8R8G8B8: u32 = 4;
/// `VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM`.
pub const FORMAT_R8G8B8A8: u32 = 67;
/// `VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM`.
pub const FORMAT_X8B8G8R8: u32 = 68;
/// `VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM`.
pub const FORMAT_A8B8G8R8: u32 = 121;
/// `VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM`.
pub const FORMAT_R8G8B8X8: u32 = 134;

/// Bytes per pixel of every listed format (all eight are four 8-bit components).
pub const BYTES_PER_PIXEL: u64 = 4;
/// Largest resource width (chosen, not observed; `docs/graphics-plan.md` section 6).
pub const MAX_WIDTH: u32 = 1920;
/// Largest resource height (chosen, not observed).
pub const MAX_HEIGHT: u32 = 1200;
/// Smallest width and height of the host's display mode in [`GpuDevice::new`] (matches `FB_MIN_DIMENSION`).
pub const MIN_DISPLAY_DIMENSION: u32 = 64;
/// Bytes of one resource: 16 MiB (chosen, not observed).
pub const MAX_RESOURCE_BYTES: u64 = 16 << 20;
/// Bytes of all live resources together: 16 MiB (chosen, not observed).
pub const MAX_TOTAL_BYTES: u64 = 16 << 20;
/// Live resources (chosen, not observed).
pub const MAX_RESOURCES: usize = 8;
/// Backing entries in one `RESOURCE_ATTACH_BACKING` (chosen, not observed).
pub const MAX_BACKING_ENTRIES: u32 = 4096;
/// Commands taken from a queue in one `service` call (chosen, not observed).
pub const MAX_COMMANDS_PER_CALL: usize = 64;
/// Bytes of host work in one `service` call before it stops and asks to be served again (chosen, not observed):
/// one resource's worth. Counted: the request copied out of guest memory, transfer rows read from guest memory (a
/// row that faults included, at least [`MIN_PIECE_CHARGE`] per backing piece), attached entries (at least
/// [`MIN_PIECE_CHARGE`] each), flush rows converted, and the zero-fill of a created resource and of a scanout
/// frame. Not counted: the descriptor-chain walk of `Queue::pop`, the response encoding and the bookkeeping of a
/// command (all bounded per command by [`MAX_CHAIN_BUFFERS`], a 408-byte response and constant work). The command
/// that crosses the line is finished, so a call does at most this plus one command (at most 1920 x 1200 x 4
/// bytes of pixels, or an attach's 4096 entries).
pub const MAX_COPY_BYTES_PER_CALL: u64 = 16 << 20;
/// Least bytes one backing piece costs in the call budget (chosen, not observed): a transfer row is charged
/// `max(row bytes, MIN_PIECE_CHARGE x pieces read)`, so a one-pixel-wide transfer or a backing cut into one-byte
/// entries cannot make many guest-memory reads look free; an attached entry (two guest reads to validate it) is
/// charged the same.
pub const MIN_PIECE_CHARGE: u64 = 256;
/// Damage rectangles held for the viewer; more merge into the last one (chosen, not observed).
pub const MAX_DAMAGE_RECTS: usize = 64;
/// Buffers in one command chain; more is refused (chosen, not observed). A driver needs 2 or 3.
pub const MAX_CHAIN_BUFFERS: usize = 64;
/// Size of `struct virtio_gpu_resource_attach_backing` (`virtio:virtio-1.4§5.7.6.8`).
const ATTACH_FIXED: usize = HDR_LEN + 8;
/// Size of `struct virtio_gpu_mem_entry`.
const ENTRY_LEN: usize = 16;
/// Largest request the device reads: an attach with the most entries.
pub const MAX_REQUEST_BYTES: usize = ATTACH_FIXED + ENTRY_LEN * MAX_BACKING_ENTRIES as usize;

const LEN_CREATE: usize = HDR_LEN + 16;
const LEN_UNREF: usize = HDR_LEN + 8;
const LEN_SET_SCANOUT: usize = HDR_LEN + 16 + 8;
const LEN_FLUSH: usize = HDR_LEN + 16 + 8;
const LEN_TRANSFER: usize = HDR_LEN + 16 + 8 + 8;
const LEN_CURSOR: usize = HDR_LEN + 16 + 16;
/// Bytes of the display-info response: header plus 16 `pmodes` of 24 bytes.
pub const DISPLAY_INFO_LEN: usize = HDR_LEN + MAX_SCANOUTS_WIRE * 24;

/// Why [`GpuDevice::new`] or [`GpuDevice::set_display_size`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuError {
    /// A display dimension is below [`MIN_DISPLAY_DIMENSION`] or above the cap.
    BadDisplaySize {
        /// Requested width.
        width: u32,
        /// Requested height.
        height: u32,
    },
    /// The queue size is zero, not a power of two or above 32768.
    BadQueueSize(u16),
}

impl std::fmt::Display for GpuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadDisplaySize { width, height } => write!(
                f,
                "display size {width}x{height} outside {MIN_DISPLAY_DIMENSION}..={MAX_WIDTH} x {MIN_DISPLAY_DIMENSION}..={MAX_HEIGHT}"
            ),
            Self::BadQueueSize(s) => write!(f, "bad queue size {s}"),
        }
    }
}

impl std::error::Error for GpuError {}

/// A rectangle in pixels, `struct virtio_gpu_rect` (`virtio:virtio-1.4§5.7.6.8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

impl Rect {
    fn parse(b: &[u8], at: usize) -> Self {
        Self {
            x: le32(b, at),
            y: le32(b, at + 4),
            width: le32(b, at + 8),
            height: le32(b, at + 12),
        }
    }

    /// True when the rectangle lies wholly inside a `w` x `h` area. The sums are done in 64 bits, where two
    /// 32-bit values cannot wrap.
    pub fn inside(&self, w: u32, h: u32) -> bool {
        u64::from(self.x) + u64::from(self.width) <= u64::from(w)
            && u64::from(self.y) + u64::from(self.height) <= u64::from(h)
    }

    /// True when the rectangle covers no pixel.
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    fn intersect(&self, o: &Self) -> Option<Self> {
        let x0 = self.x.max(o.x);
        let y0 = self.y.max(o.y);
        let x1 =
            (u64::from(self.x) + u64::from(self.width)).min(u64::from(o.x) + u64::from(o.width));
        let y1 =
            (u64::from(self.y) + u64::from(self.height)).min(u64::from(o.y) + u64::from(o.height));
        let w = u32::try_from(x1.checked_sub(u64::from(x0))?).ok()?;
        let h = u32::try_from(y1.checked_sub(u64::from(y0))?).ok()?;
        (w > 0 && h > 0).then_some(Self {
            x: x0,
            y: y0,
            width: w,
            height: h,
        })
    }

    fn union(&self, o: &Self) -> Self {
        let x0 = self.x.min(o.x);
        let y0 = self.y.min(o.y);
        let x1 =
            (u64::from(self.x) + u64::from(self.width)).max(u64::from(o.x) + u64::from(o.width));
        let y1 =
            (u64::from(self.y) + u64::from(self.height)).max(u64::from(o.y) + u64::from(o.height));
        Self {
            x: x0,
            y: y0,
            width: u32::try_from(x1 - u64::from(x0)).unwrap_or(u32::MAX),
            height: u32::try_from(y1 - u64::from(y0)).unwrap_or(u32::MAX),
        }
    }
}

/// Counters for everything the device refused, deferred or ignored. None of them is reset by a device reset: they
/// are the record of the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GpuStats {
    /// Commands taken from a queue and answered (including refused ones).
    pub commands: u64,
    /// Responses that carried an error code.
    pub errors: u64,
    /// Fenced commands whose fence was echoed.
    pub fences_echoed: u64,
    /// `UPDATE_CURSOR` accepted and ignored.
    pub cursor_updates: u64,
    /// `MOVE_CURSOR` accepted and ignored.
    pub cursor_moves: u64,
    /// `TRANSFER_TO_HOST_2D` that copied (or had nothing to copy).
    pub transfers: u64,
    /// `RESOURCE_FLUSH` accepted.
    pub flushes: u64,
    /// Flushes of a resource no scanout shows, or with no scanout: nothing to update.
    pub flushes_not_displayed: u64,
    /// Zero-area rectangles accepted as no-ops (transfer, flush).
    pub empty_rects: u64,
    /// Detach of a resource with no backing (answered OK).
    pub detach_without_backing: u64,
    /// A displayed resource was unreferenced and its scanout disabled.
    pub scanout_cleared_by_unref: u64,
    /// Damage rectangles merged into the last one because the list was full.
    pub damage_merged: u64,
    /// Device resets by the driver.
    pub resets: u64,
    /// Calls that stopped at [`MAX_COMMANDS_PER_CALL`] with work waiting.
    pub calls_command_limited: u64,
    /// Calls that stopped at [`MAX_COPY_BYTES_PER_CALL`] with work waiting.
    pub calls_byte_limited: u64,
    /// Command type not implemented (3D, blob, EDID, capset, UUID, unknown), or one on the wrong queue.
    pub unsupported: u64,
    /// A request shorter than its structure (or than the header).
    pub short_requests: u64,
    /// A request longer than [`MAX_REQUEST_BYTES`].
    pub oversize_requests: u64,
    /// A chain with more than [`MAX_CHAIN_BUFFERS`] buffers.
    pub chain_too_long: u64,
    /// A chain with no device-writable buffer: no response possible (needs reset).
    pub no_response_buffer: u64,
    /// A response larger than the writable buffers; an error header (or nothing) was sent instead.
    pub response_too_small: u64,
    /// The writable buffer could not be written (needs reset).
    pub response_write_failed: u64,
    /// The request buffer could not be read (needs reset).
    pub request_unreadable: u64,
    /// The queue itself was malformed (needs reset).
    pub queue_errors: u64,
    /// `resource_id` 0, or one that names no resource.
    pub bad_resource_id: u64,
    /// `RESOURCE_CREATE_2D` for an id already in use.
    pub resource_exists: u64,
    /// A format not in the list of eight.
    pub bad_format: u64,
    /// A width or height that is zero or above the cap, or a byte size over [`MAX_RESOURCE_BYTES`].
    pub bad_size: u64,
    /// A ninth resource.
    pub too_many_resources: u64,
    /// A resource that would take the total past [`MAX_TOTAL_BYTES`], or an allocation that failed.
    pub over_memory_cap: u64,
    /// `nr_entries` of zero or above [`MAX_BACKING_ENTRIES`].
    pub bad_entry_count: u64,
    /// A backing entry of length zero, that wraps, or whose ends are not in guest memory.
    pub bad_backing_entry: u64,
    /// Attach to a resource that already has backing.
    pub already_attached: u64,
    /// Transfer to a resource without backing.
    pub no_backing: u64,
    /// A scanout id other than 0.
    pub bad_scanout_id: u64,
    /// A rectangle (scanout, transfer, flush) not inside its resource, or a zero-area scanout rectangle.
    pub bad_rect: u64,
    /// A transfer whose `offset` and rectangle reach past the backing.
    pub transfer_out_of_backing: u64,
    /// A transfer that could not read guest memory (a hole between the entries' ends).
    pub backing_fault: u64,
    /// A write to the configuration space that changed nothing.
    pub config_writes_ignored: u64,
    /// An impossible internal index (should stay zero).
    pub internal_errors: u64,
}

#[derive(Debug)]
struct Entry {
    addr: u64,
    len: u32,
    /// Offset of the entry's first byte in the backing as a whole.
    start: u64,
}

#[derive(Debug)]
struct Backing {
    entries: Vec<Entry>,
    total: u64,
}

#[derive(Debug)]
struct Resource {
    format: u32,
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    backing: Option<Backing>,
}

impl Resource {
    fn bytes(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height) * BYTES_PER_PIXEL
    }
}

#[derive(Debug)]
struct Scanout {
    resource_id: u32,
    rect: Rect,
    /// BGRA, `rect.width * rect.height * 4` bytes.
    frame: Vec<u8>,
}

/// What a command decided; [`encode`] turns it into bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    Ok,
    DisplayInfo,
    Err(u32),
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn idx(v: u64) -> Option<usize> {
    usize::try_from(v).ok()
}

/// Byte positions of blue, green, red and (when the format has one) alpha in a pixel of `format`, taking the
/// format names as component order in memory (unconfirmed, see the module text). `None` for an unlisted format.
fn swizzle(format: u32) -> Option<([usize; 3], Option<usize>)> {
    Some(match format {
        FORMAT_B8G8R8A8 => ([0, 1, 2], Some(3)),
        FORMAT_B8G8R8X8 => ([0, 1, 2], None),
        FORMAT_A8R8G8B8 => ([3, 2, 1], Some(0)),
        FORMAT_X8R8G8B8 => ([3, 2, 1], None),
        FORMAT_R8G8B8A8 => ([2, 1, 0], Some(3)),
        FORMAT_X8B8G8R8 => ([1, 2, 3], None),
        FORMAT_A8B8G8R8 => ([1, 2, 3], Some(0)),
        FORMAT_R8G8B8X8 => ([2, 1, 0], None),
        _ => return None,
    })
}

/// Convert one row of `format` pixels into BGRA. The frame is always opaque: alpha is 0xff for every format, an A
/// format's guest-supplied alpha included (review fix: a viewer that composites the frame would otherwise let the
/// guest make its own display, or the window behind it, transparent). The alpha byte is not carried to the viewer.
fn convert_row(format: u32, src: &[u8], dst: &mut [u8]) {
    let Some(([b, g, r], _alpha)) = swizzle(format) else {
        return;
    };
    for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
        d[0] = s[b];
        d[1] = s[g];
        d[2] = s[r];
        d[3] = 0xff;
    }
}

/// Copy `buf.len()` bytes starting `pos` bytes into the backing out of guest memory. False when `pos` and the
/// length reach past the backing or any piece is not backed by guest memory.
#[cfg(test)]
fn read_backing(mem: &dyn GuestMemory, backing: &Backing, pos: u64, buf: &mut [u8]) -> bool {
    read_backing_counted(mem, backing, pos, buf, &mut 0)
}

/// [`read_backing`] that also adds the number of backing pieces it visited (a refused one included) to `pieces`.
fn read_backing_counted(
    mem: &dyn GuestMemory,
    backing: &Backing,
    pos: u64,
    buf: &mut [u8],
    pieces: &mut u64,
) -> bool {
    let Some(end) = pos.checked_add(buf.len() as u64) else {
        return false;
    };
    if end > backing.total {
        return false;
    }
    let mut at = pos;
    let mut done = 0usize;
    // The entry holding `at`: the last one that starts at or before it.
    let mut i = backing
        .entries
        .partition_point(|e| e.start <= at)
        .saturating_sub(1);
    while done < buf.len() {
        let Some(e) = backing.entries.get(i) else {
            return false;
        };
        *pieces += 1;
        let Some(within) = at.checked_sub(e.start) else {
            return false;
        };
        let avail = u64::from(e.len).saturating_sub(within);
        let want = (buf.len() - done) as u64;
        let n = avail.min(want);
        let (Some(n), Some(gpa)) = (idx(n), e.addr.checked_add(within)) else {
            return false;
        };
        if n == 0 || !read_checked(mem, gpa, &mut buf[done..done + n]) {
            return false;
        }
        done += n;
        at += n as u64;
        i += 1;
    }
    true
}

fn encode(reply: Reply, fence: Option<u64>, display: (u32, u32)) -> Vec<u8> {
    let (ty, len) = match reply {
        Reply::Ok => (RESP_OK_NODATA, HDR_LEN),
        Reply::DisplayInfo => (RESP_OK_DISPLAY_INFO, DISPLAY_INFO_LEN),
        Reply::Err(code) => (code, HDR_LEN),
    };
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&ty.to_le_bytes());
    if let Some(id) = fence {
        r[4..8].copy_from_slice(&FLAG_FENCE.to_le_bytes());
        r[8..16].copy_from_slice(&id.to_le_bytes());
    }
    if reply == Reply::DisplayInfo {
        // pmodes[0]: rect (x, y, width, height), enabled, flags; the other fifteen stay zero.
        let p = HDR_LEN;
        r[p + 8..p + 12].copy_from_slice(&display.0.to_le_bytes());
        r[p + 12..p + 16].copy_from_slice(&display.1.to_le_bytes());
        r[p + 16..p + 20].copy_from_slice(&1u32.to_le_bytes());
    }
    r
}

/// A virtio-gpu 2D device model.
#[derive(Debug)]
pub struct GpuDevice {
    queue_size_max: u16,
    display: (u32, u32),
    events_read: u32,
    resources: Vec<(u32, Resource)>,
    total_bytes: u64,
    scanout: Option<Scanout>,
    damage: Vec<Rect>,
    frame_serial: u64,
    call_copied: u64,
    stats: GpuStats,
}

impl GpuDevice {
    /// A device whose two queues hold at most `queue_size_max` entries (a power of two, at most 32768) and whose
    /// `GET_DISPLAY_INFO` reports one enabled scanout of `width` x `height` at (0, 0). The size is the host's
    /// preferred mode; each dimension must be in `MIN_DISPLAY_DIMENSION..=MAX_WIDTH` (or `..=MAX_HEIGHT`).
    ///
    /// The caller passes the device to `VirtioPciDevice::new` (device ID 16 gives PCI device ID 0x1050, class
    /// display controller) and keeps nothing else: the viewer reads through `VirtioPciDevice::device`.
    pub fn new(queue_size_max: u16, width: u32, height: u32) -> Result<Self, GpuError> {
        if queue_size_max == 0 || !queue_size_max.is_power_of_two() || queue_size_max > 32768 {
            return Err(GpuError::BadQueueSize(queue_size_max));
        }
        check_display(width, height)?;
        Ok(Self {
            queue_size_max,
            display: (width, height),
            events_read: 0,
            resources: Vec::new(),
            total_bytes: 0,
            scanout: None,
            damage: Vec::new(),
            frame_serial: 0,
            call_copied: 0,
            stats: GpuStats::default(),
        })
    }

    /// The host asks for a new preferred size: `GET_DISPLAY_INFO` reports it from now on and `events_read`
    /// gets `VIRTIO_GPU_EVENT_DISPLAY` (`virtio:virtio-1.4§5.7.4.2`). The caller then tells the transport
    /// (`VirtioPciDevice::config_changed`). Nothing the guest already created changes.
    pub fn set_display_size(&mut self, width: u32, height: u32) -> Result<(), GpuError> {
        check_display(width, height)?;
        self.display = (width, height);
        self.events_read |= EVENT_DISPLAY;
        Ok(())
    }

    /// The counters.
    pub fn stats(&self) -> &GpuStats {
        &self.stats
    }

    /// Pending configuration events (`events_read`).
    pub fn events_read(&self) -> u32 {
        self.events_read
    }

    /// Live resources.
    pub fn resource_count(&self) -> usize {
        self.resources.len()
    }

    /// Bytes of the live resources' host buffers.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Whether `id` names a live resource.
    pub fn has_resource(&self, id: u32) -> bool {
        self.find(id).is_some()
    }

    /// The scanout's resource id and rectangle, when one is set.
    pub fn scanout_info(&self) -> Option<(u32, Rect)> {
        self.scanout.as_ref().map(|s| (s.resource_id, s.rect))
    }

    /// A copy of the scanout frame: width, height and `width * height * 4` BGRA bytes, as of the last
    /// `RESOURCE_FLUSH` (black before the first). `None` when no scanout is set. The size is the host-validated
    /// scanout rectangle; the pixels are guest output and untrusted.
    pub fn scanout_frame(&self) -> Option<(u32, u32, Vec<u8>)> {
        let s = self.scanout.as_ref()?;
        Some((s.rect.width, s.rect.height, s.frame.clone()))
    }

    /// Flushes that changed the frame, since the device was made (not reset by a device reset).
    pub fn frame_serial(&self) -> u64 {
        self.frame_serial
    }

    /// Take the damage rectangles (in scanout coordinates) accumulated since the last call: at most
    /// [`MAX_DAMAGE_RECTS`], the overflow merged into the last one.
    pub fn take_damage(&mut self) -> Vec<Rect> {
        std::mem::take(&mut self.damage)
    }

    /// Count `bytes` of host work (pixels copied, converted or zero-filled) against this call's budget.
    fn charge(&mut self, bytes: u64) {
        self.call_copied = self.call_copied.saturating_add(bytes);
    }

    fn find(&self, id: u32) -> Option<usize> {
        if id == 0 {
            return None;
        }
        self.resources.iter().position(|(i, _)| *i == id)
    }

    fn push_damage(&mut self, r: Rect) {
        if self.damage.len() >= MAX_DAMAGE_RECTS {
            self.stats.damage_merged += 1;
            if let Some(last) = self.damage.last_mut() {
                *last = last.union(&r);
            }
        } else {
            self.damage.push(r);
        }
    }

    // ---- one chain ---------------------------------------------------------------------------------------------

    /// Read the request of `chain`: its device-readable buffers in order. Err carries the answer to give without
    /// running a command.
    fn read_request(
        &mut self,
        chain: &Chain,
        mem: &dyn GuestMemory,
    ) -> Result<Vec<u8>, (Reply, Option<u64>)> {
        if chain.buffers.len() > MAX_CHAIN_BUFFERS {
            self.stats.chain_too_long += 1;
            return Err((Reply::Err(RESP_ERR_INVALID_PARAMETER), None));
        }
        let readable = chain.readable_len();
        if readable < HDR_LEN as u64 {
            self.stats.short_requests += 1;
            return Err((Reply::Err(RESP_ERR_INVALID_PARAMETER), None));
        }
        if readable > MAX_REQUEST_BYTES as u64 {
            // Too long to read whole. Only the fixed part is looked at, to give an attach with a silly entry
            // count the same answer as a short one that names it.
            let prefix = read_prefix(chain, mem, ATTACH_FIXED);
            let fence = prefix.as_deref().and_then(fence_of);
            let attach = prefix
                .as_deref()
                .is_some_and(|p| le32(p, 0) == CMD_RESOURCE_ATTACH_BACKING);
            if attach
                && prefix
                    .as_deref()
                    .is_some_and(|p| le32(p, HDR_LEN + 4) > MAX_BACKING_ENTRIES)
            {
                self.stats.bad_entry_count += 1;
                return Err((Reply::Err(RESP_ERR_OUT_OF_MEMORY), fence));
            }
            self.stats.oversize_requests += 1;
            return Err((Reply::Err(RESP_ERR_INVALID_PARAMETER), fence));
        }
        let req = chain
            .read_limited(mem, MAX_REQUEST_BYTES as u64)
            .map_err(|_| {
                self.stats.request_unreadable += 1;
                (Reply::Err(RESP_ERR_UNSPEC), None)
            })?;
        // The copy out of guest memory is host work too.
        self.charge(req.len() as u64);
        Ok(req)
    }

    /// Serve one chain: read, run, answer, return it to the driver.
    fn complete(
        &mut self,
        queue: u16,
        chain: &Chain,
        q: &mut Queue,
        mem: &mut dyn GuestMemory,
        out: &mut Served,
    ) {
        let writable = chain.writable_len();
        let used = if writable == 0 {
            // A command always has a response, and the driver must supply the buffer for it.
            self.stats.no_response_buffer += 1;
            out.needs_reset = true;
            0
        } else {
            self.stats.commands += 1;
            let (reply, fence) = match self.read_request(chain, &*mem) {
                Ok(req) => {
                    let fence = fence_of(&req);
                    (self.execute(queue, &req, mem), fence)
                }
                Err(refused) => {
                    if matches!(refused.0, Reply::Err(RESP_ERR_UNSPEC)) {
                        out.needs_reset = true;
                    }
                    refused
                }
            };
            if matches!(reply, Reply::Err(_)) {
                self.stats.errors += 1;
            }
            if fence.is_some() {
                self.stats.fences_echoed += 1;
            }
            let mut resp = encode(reply, fence, self.display);
            if (resp.len() as u64) > writable {
                self.stats.response_too_small += 1;
                resp = encode(Reply::Err(RESP_ERR_UNSPEC), fence, self.display);
                if (resp.len() as u64) > writable {
                    resp.clear();
                }
            }
            chain.write_all(mem, &resp).unwrap_or_else(|_| {
                self.stats.response_write_failed += 1;
                out.needs_reset = true;
                0
            })
        };
        match q.push_used(mem, chain.head, used) {
            Ok(n) => out.notify |= n,
            Err(_) => out.needs_reset = true,
        }
    }

    /// Run the command in `req` (at least [`HDR_LEN`] bytes) arriving on `queue`.
    fn execute(&mut self, queue: u16, req: &[u8], mem: &mut dyn GuestMemory) -> Reply {
        let ty = le32(req, 0);
        if queue == CURSORQ {
            return match ty {
                CMD_UPDATE_CURSOR | CMD_MOVE_CURSOR => {
                    if req.len() < LEN_CURSOR {
                        return self.short();
                    }
                    // Accepted and ignored: no cursor state is kept and nothing the guest names is used.
                    if ty == CMD_UPDATE_CURSOR {
                        self.stats.cursor_updates += 1;
                    } else {
                        self.stats.cursor_moves += 1;
                    }
                    Reply::Ok
                }
                _ => self.unsupported(),
            };
        }
        match ty {
            CMD_GET_DISPLAY_INFO => Reply::DisplayInfo,
            CMD_RESOURCE_CREATE_2D if req.len() >= LEN_CREATE => self.create(req),
            CMD_RESOURCE_UNREF if req.len() >= LEN_UNREF => self.unref(req),
            CMD_SET_SCANOUT if req.len() >= LEN_SET_SCANOUT => self.set_scanout(req),
            CMD_RESOURCE_FLUSH if req.len() >= LEN_FLUSH => self.flush(req),
            CMD_TRANSFER_TO_HOST_2D if req.len() >= LEN_TRANSFER => self.transfer(req, &*mem),
            CMD_RESOURCE_ATTACH_BACKING if req.len() >= ATTACH_FIXED => self.attach(req, &*mem),
            CMD_RESOURCE_DETACH_BACKING if req.len() >= LEN_UNREF => self.detach(req),
            CMD_RESOURCE_CREATE_2D
            | CMD_RESOURCE_UNREF
            | CMD_SET_SCANOUT
            | CMD_RESOURCE_FLUSH
            | CMD_TRANSFER_TO_HOST_2D
            | CMD_RESOURCE_ATTACH_BACKING
            | CMD_RESOURCE_DETACH_BACKING => self.short(),
            _ => self.unsupported(),
        }
    }

    fn short(&mut self) -> Reply {
        self.stats.short_requests += 1;
        Reply::Err(RESP_ERR_INVALID_PARAMETER)
    }

    fn unsupported(&mut self) -> Reply {
        self.stats.unsupported += 1;
        Reply::Err(RESP_ERR_UNSPEC)
    }

    fn bad_id(&mut self) -> Reply {
        self.stats.bad_resource_id += 1;
        Reply::Err(RESP_ERR_INVALID_RESOURCE_ID)
    }

    fn bad_rect(&mut self) -> Reply {
        self.stats.bad_rect += 1;
        Reply::Err(RESP_ERR_INVALID_PARAMETER)
    }

    // ---- commands ----------------------------------------------------------------------------------------------

    /// `RESOURCE_CREATE_2D`: id 0 or in use is `INVALID_RESOURCE_ID`; an unlisted format, a zero or too large
    /// dimension is `INVALID_PARAMETER`; a ninth resource, the total over the cap or a failed allocation is
    /// `OUT_OF_MEMORY`. Nothing is allocated before every check has passed.
    fn create(&mut self, req: &[u8]) -> Reply {
        let id = le32(req, HDR_LEN);
        let format = le32(req, HDR_LEN + 4);
        let width = le32(req, HDR_LEN + 8);
        let height = le32(req, HDR_LEN + 12);
        if id == 0 {
            return self.bad_id();
        }
        if self.find(id).is_some() {
            self.stats.resource_exists += 1;
            return Reply::Err(RESP_ERR_INVALID_RESOURCE_ID);
        }
        if swizzle(format).is_none() {
            self.stats.bad_format += 1;
            return Reply::Err(RESP_ERR_INVALID_PARAMETER);
        }
        let bytes = u64::from(width)
            .checked_mul(u64::from(height))
            .and_then(|p| p.checked_mul(BYTES_PER_PIXEL));
        let ok = width != 0
            && height != 0
            && width <= MAX_WIDTH
            && height <= MAX_HEIGHT
            && bytes.is_some_and(|b| b <= MAX_RESOURCE_BYTES);
        let (true, Some(bytes)) = (ok, bytes) else {
            self.stats.bad_size += 1;
            return Reply::Err(RESP_ERR_INVALID_PARAMETER);
        };
        if self.resources.len() >= MAX_RESOURCES {
            self.stats.too_many_resources += 1;
            return Reply::Err(RESP_ERR_OUT_OF_MEMORY);
        }
        if self.total_bytes + bytes > MAX_TOTAL_BYTES {
            self.stats.over_memory_cap += 1;
            return Reply::Err(RESP_ERR_OUT_OF_MEMORY);
        }
        let Some(pixels) = zeroed(bytes) else {
            self.stats.over_memory_cap += 1;
            return Reply::Err(RESP_ERR_OUT_OF_MEMORY);
        };
        self.charge(bytes);
        self.total_bytes += bytes;
        self.resources.push((
            id,
            Resource {
                format,
                width,
                height,
                pixels,
                backing: None,
            },
        ));
        Reply::Ok
    }

    /// `RESOURCE_UNREF`. A displayed resource's scanout is disabled (the frame and pending damage are dropped).
    fn unref(&mut self, req: &[u8]) -> Reply {
        let id = le32(req, HDR_LEN);
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        let (_, res) = self.resources.remove(i);
        self.total_bytes -= res.bytes();
        if self.scanout.as_ref().is_some_and(|s| s.resource_id == id) {
            self.scanout = None;
            self.damage.clear();
            self.stats.scanout_cleared_by_unref += 1;
        }
        Reply::Ok
    }

    /// `SET_SCANOUT`: scanout id other than 0 is `INVALID_SCANOUT_ID`; resource 0 disables; a rectangle that is
    /// empty or not wholly inside the resource is `INVALID_PARAMETER`. The frame is allocated (black) here, from
    /// the validated rectangle.
    fn set_scanout(&mut self, req: &[u8]) -> Reply {
        let rect = Rect::parse(req, HDR_LEN);
        let scanout_id = le32(req, HDR_LEN + 16);
        let id = le32(req, HDR_LEN + 20);
        if scanout_id >= NUM_SCANOUTS {
            self.stats.bad_scanout_id += 1;
            return Reply::Err(RESP_ERR_INVALID_SCANOUT_ID);
        }
        if id == 0 {
            self.scanout = None;
            self.damage.clear();
            return Reply::Ok;
        }
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        let (w, h) = (self.resources[i].1.width, self.resources[i].1.height);
        if rect.is_empty() || !rect.inside(w, h) {
            return self.bad_rect();
        }
        let bytes = u64::from(rect.width) * u64::from(rect.height) * BYTES_PER_PIXEL;
        let Some(frame) = zeroed(bytes) else {
            self.stats.over_memory_cap += 1;
            return Reply::Err(RESP_ERR_OUT_OF_MEMORY);
        };
        self.charge(bytes);
        self.scanout = Some(Scanout {
            resource_id: id,
            rect,
            frame,
        });
        self.damage.clear();
        Reply::Ok
    }

    /// `RESOURCE_ATTACH_BACKING`. Every entry is checked before anything is kept: not empty, `addr + length` does
    /// not wrap, and the first and last byte are guest memory (a range with a hole in the middle passes here and
    /// fails when a transfer reads it, `backing_fault`). The entry vector is allocated only after the count is
    /// within [`MAX_BACKING_ENTRIES`] and the request really holds that many entries.
    fn attach(&mut self, req: &[u8], mem: &dyn GuestMemory) -> Reply {
        let id = le32(req, HDR_LEN);
        let n = le32(req, HDR_LEN + 4);
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        if n > MAX_BACKING_ENTRIES {
            self.stats.bad_entry_count += 1;
            return Reply::Err(RESP_ERR_OUT_OF_MEMORY);
        }
        if n == 0 {
            self.stats.bad_entry_count += 1;
            return Reply::Err(RESP_ERR_INVALID_PARAMETER);
        }
        let n = n as usize;
        if req.len() < ATTACH_FIXED + ENTRY_LEN * n {
            return self.short();
        }
        if self.resources[i].1.backing.is_some() {
            self.stats.already_attached += 1;
            return Reply::Err(RESP_ERR_UNSPEC);
        }
        let mut entries = Vec::with_capacity(n);
        let mut total = 0u64;
        for k in 0..n {
            let at = ATTACH_FIXED + ENTRY_LEN * k;
            self.call_copied = self.call_copied.saturating_add(MIN_PIECE_CHARGE);
            let addr = le64(req, at);
            let len = le32(req, at + 8);
            let ok = len != 0
                && addr.checked_add(u64::from(len)).is_some_and(|end| {
                    let mut b = [0u8; 1];
                    read_checked(mem, addr, &mut b) && read_checked(mem, end - 1, &mut b)
                });
            if !ok {
                self.stats.bad_backing_entry += 1;
                return Reply::Err(RESP_ERR_INVALID_PARAMETER);
            }
            entries.push(Entry {
                addr,
                len,
                start: total,
            });
            // At most 4096 entries of at most 2^32 - 1: far below 2^64.
            total += u64::from(len);
        }
        self.resources[i].1.backing = Some(Backing { entries, total });
        Reply::Ok
    }

    /// `RESOURCE_DETACH_BACKING`: a resource with no backing answers OK (counted).
    fn detach(&mut self, req: &[u8]) -> Reply {
        let id = le32(req, HDR_LEN);
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        if self.resources[i].1.backing.take().is_none() {
            self.stats.detach_without_backing += 1;
        }
        Reply::Ok
    }

    /// `TRANSFER_TO_HOST_2D`: copy the rectangle's rows from the backing into the host buffer. `offset` is the
    /// backing offset of the rectangle's first pixel; row `r` starts `r * width * 4` bytes later (unconfirmed
    /// convention, see the module text). Rectangle inside the resource, and `offset` plus the rows inside the
    /// backing, are checked in 64-bit arithmetic before the first byte is read.
    fn transfer(&mut self, req: &[u8], mem: &dyn GuestMemory) -> Reply {
        let rect = Rect::parse(req, HDR_LEN);
        let offset = le64(req, HDR_LEN + 16);
        let id = le32(req, HDR_LEN + 24);
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        let res = &mut self.resources[i].1;
        if !rect.inside(res.width, res.height) {
            self.stats.bad_rect += 1;
            return Reply::Err(RESP_ERR_INVALID_PARAMETER);
        }
        let Some(backing) = res.backing.as_ref() else {
            self.stats.no_backing += 1;
            return Reply::Err(RESP_ERR_UNSPEC);
        };
        if rect.is_empty() {
            self.stats.empty_rects += 1;
            self.stats.transfers += 1;
            return Reply::Ok;
        }
        let stride = u64::from(res.width) * BYTES_PER_PIXEL;
        let row_bytes = u64::from(rect.width) * BYTES_PER_PIXEL;
        let reach = (u64::from(rect.height) - 1)
            .checked_mul(stride)
            .and_then(|r| r.checked_add(row_bytes))
            .and_then(|r| r.checked_add(offset));
        if reach.is_none_or(|end| end > backing.total) {
            self.stats.transfer_out_of_backing += 1;
            return Reply::Err(RESP_ERR_INVALID_PARAMETER);
        }
        let Some(rb) = idx(row_bytes) else {
            self.stats.internal_errors += 1;
            return Reply::Err(RESP_ERR_UNSPEC);
        };
        for row in 0..u64::from(rect.height) {
            let dst = (u64::from(rect.y) + row) * stride + u64::from(rect.x) * BYTES_PER_PIXEL;
            let Some(slot) = idx(dst).and_then(|d| res.pixels.get_mut(d..d + rb)) else {
                self.call_copied = self
                    .call_copied
                    .saturating_add(row_bytes.max(MIN_PIECE_CHARGE));
                self.stats.internal_errors += 1;
                return Reply::Err(RESP_ERR_UNSPEC);
            };
            let mut pieces = 0u64;
            let ok = read_backing_counted(mem, backing, offset + row * stride, slot, &mut pieces);
            // Charged whether or not the read succeeded, so a row that faults still counts: a hole at the end of a
            // big backing must not make every transfer free. A one-pixel-wide row, or a row cut into many small
            // entries, costs at least `MIN_PIECE_CHARGE` per piece read.
            self.call_copied = self
                .call_copied
                .saturating_add(row_bytes.max(MIN_PIECE_CHARGE.saturating_mul(pieces.max(1))));
            if !ok {
                self.stats.backing_fault += 1;
                return Reply::Err(RESP_ERR_INVALID_PARAMETER);
            }
        }
        self.stats.transfers += 1;
        Reply::Ok
    }

    /// `RESOURCE_FLUSH`: rectangle inside the resource or `INVALID_PARAMETER`. When the scanout shows the
    /// resource, the part of the rectangle inside the scanout rectangle is converted into the frame and recorded
    /// as damage; otherwise nothing happens.
    fn flush(&mut self, req: &[u8]) -> Reply {
        let rect = Rect::parse(req, HDR_LEN);
        let id = le32(req, HDR_LEN + 16);
        let Some(i) = self.find(id) else {
            return self.bad_id();
        };
        let res = &self.resources[i].1;
        if !rect.inside(res.width, res.height) {
            return self.bad_rect();
        }
        self.stats.flushes += 1;
        if rect.is_empty() {
            self.stats.empty_rects += 1;
        }
        let Some(sc) = self.scanout.as_mut().filter(|s| s.resource_id == id) else {
            self.stats.flushes_not_displayed += 1;
            return Reply::Ok;
        };
        let Some(inter) = rect.intersect(&sc.rect) else {
            return Reply::Ok;
        };
        let src_stride = u64::from(res.width) * BYTES_PER_PIXEL;
        let dst_stride = u64::from(sc.rect.width) * BYTES_PER_PIXEL;
        let Some(rb) = idx(u64::from(inter.width) * BYTES_PER_PIXEL) else {
            self.stats.internal_errors += 1;
            return Reply::Err(RESP_ERR_UNSPEC);
        };
        for row in 0..u64::from(inter.height) {
            let sy = u64::from(inter.y) + row;
            let dy = sy - u64::from(sc.rect.y);
            let s = sy * src_stride + u64::from(inter.x) * BYTES_PER_PIXEL;
            let d = dy * dst_stride + u64::from(inter.x - sc.rect.x) * BYTES_PER_PIXEL;
            let (Some(src), Some(dst)) = (
                idx(s).and_then(|s| res.pixels.get(s..s + rb)),
                idx(d).and_then(|d| sc.frame.get_mut(d..d + rb)),
            ) else {
                self.stats.internal_errors += 1;
                return Reply::Err(RESP_ERR_UNSPEC);
            };
            convert_row(res.format, src, dst);
            self.call_copied = self.call_copied.saturating_add(rb as u64);
        }
        let damage = Rect {
            x: inter.x - sc.rect.x,
            y: inter.y - sc.rect.y,
            ..inter
        };
        self.frame_serial += 1;
        self.push_damage(damage);
        Reply::Ok
    }
}

fn check_display(width: u32, height: u32) -> Result<(), GpuError> {
    if (MIN_DISPLAY_DIMENSION..=MAX_WIDTH).contains(&width)
        && (MIN_DISPLAY_DIMENSION..=MAX_HEIGHT).contains(&height)
    {
        Ok(())
    } else {
        Err(GpuError::BadDisplaySize { width, height })
    }
}

/// `bytes` zero bytes, or `None` when the allocation fails (no abort). The caller has already capped `bytes`.
fn zeroed(bytes: u64) -> Option<Vec<u8>> {
    let n = idx(bytes)?;
    let mut v = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, 0);
    Some(v)
}

/// The fence id of a request header, when the request sets the fence flag.
fn fence_of(req: &[u8]) -> Option<u64> {
    (req.len() >= HDR_LEN && le32(req, 4) & FLAG_FENCE != 0).then(|| le64(req, 8))
}

/// The first `n` device-readable bytes of `chain` (fewer when it has fewer), `None` on a memory fault.
fn read_prefix(chain: &Chain, mem: &dyn GuestMemory, n: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; n];
    let mut at = 0usize;
    for b in chain.buffers.iter().filter(|b| !b.write) {
        if at == n {
            break;
        }
        let take = (n - at).min(b.len as usize);
        if !read_checked(mem, b.addr, &mut out[at..at + take]) {
            return None;
        }
        at += take;
    }
    out.truncate(at);
    Some(out)
}

impl VirtioDevice for GpuDevice {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    /// No device-specific bit: see the module text.
    fn device_features(&self) -> u64 {
        F_INDIRECT_DESC | F_EVENT_IDX
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max; 2]
    }

    /// Base class 0x03 (display controller), sub class 0x80 (other: no VGA compatibility, `§5.7.7`); unconfirmed,
    /// the PCI class code tables were not read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0x03, 0x80, 0x00)
    }

    fn config(&self, _negotiated: u64) -> Vec<u8> {
        let mut c = vec![0u8; CONFIG_LEN];
        c[0..4].copy_from_slice(&self.events_read.to_le_bytes());
        // events_clear reads zero (write-to-clear).
        c[8..12].copy_from_slice(&NUM_SCANOUTS.to_le_bytes());
        // num_capsets: zero.
        c
    }

    /// A write of ones to `events_clear` clears the same bits of `events_read` (`virtio:virtio-1.4§5.7.4.1`).
    /// A write to any other byte of the space changes nothing and is counted.
    fn config_write(&mut self, offset: usize, data: &[u8]) {
        let mut changed = false;
        for (k, byte) in data.iter().enumerate() {
            let pos = offset + k;
            if (4..8).contains(&pos) {
                self.events_read &= !(u32::from(*byte) << (8 * (pos - 4)));
                changed = true;
            }
        }
        if !changed {
            self.stats.config_writes_ignored += 1;
        }
    }

    /// Free every resource, the scanout, the frame and the damage list, and clear the events. The counters stay.
    fn reset(&mut self) {
        self.resources.clear();
        self.total_bytes = 0;
        self.scanout = None;
        self.damage.clear();
        self.events_read = 0;
        self.stats.resets += 1;
    }

    /// Serve one queue: at most [`MAX_COMMANDS_PER_CALL`] commands and about [`MAX_COPY_BYTES_PER_CALL`] bytes of
    /// pixel copying per call; the rest is left with `more_work` set.
    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        if queue > CURSORQ {
            return out;
        }
        self.call_copied = 0;
        let mut taken = 0usize;
        loop {
            let by_commands = taken >= MAX_COMMANDS_PER_CALL;
            let by_bytes = self.call_copied >= MAX_COPY_BYTES_PER_CALL;
            if by_commands || by_bytes {
                if q.has_avail(&*mem) {
                    out.more_work = true;
                    if by_commands {
                        self.stats.calls_command_limited += 1;
                    } else {
                        self.stats.calls_byte_limited += 1;
                    }
                }
                break;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    self.stats.queue_errors += 1;
                    out.needs_reset = true;
                    break;
                }
            };
            taken += 1;
            self.complete(queue, &chain, q, mem, &mut out);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::VecMemory;
    use crate::{Buffer, QueueLayout};

    fn hdr(ty: u32) -> Vec<u8> {
        let mut v = vec![0u8; HDR_LEN];
        v[0..4].copy_from_slice(&ty.to_le_bytes());
        v
    }

    fn cmd(ty: u32, words: &[u32]) -> Vec<u8> {
        let mut v = hdr(ty);
        for w in words {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v
    }

    fn dev() -> GpuDevice {
        GpuDevice::new(8, 1024, 768).unwrap()
    }

    fn code(r: Reply) -> u32 {
        match r {
            Reply::Ok => RESP_OK_NODATA,
            Reply::DisplayInfo => RESP_OK_DISPLAY_INFO,
            Reply::Err(c) => c,
        }
    }

    #[test]
    fn rect_arithmetic_cannot_wrap() {
        let r = Rect {
            x: u32::MAX,
            y: u32::MAX,
            width: u32::MAX,
            height: u32::MAX,
        };
        assert!(!r.inside(u32::MAX, u32::MAX));
        assert!(!r.inside(10, 10));
        let ok = Rect {
            x: 0,
            y: 0,
            width: 10,
            height: 10,
        };
        assert!(ok.inside(10, 10));
        assert!(!ok.inside(9, 10));
        assert_eq!(r.intersect(&ok), None);
        let u = r.union(&ok);
        assert_eq!((u.x, u.y), (0, 0));
        assert_eq!(u.width, u32::MAX, "clamped, not wrapped");
    }

    #[test]
    fn the_caps_are_what_the_plan_says() {
        assert_eq!((MAX_WIDTH, MAX_HEIGHT), (1920, 1200));
        assert_eq!(MAX_RESOURCE_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_TOTAL_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_RESOURCES, 8);
        assert_eq!(MAX_BACKING_ENTRIES, 4096);
        assert_eq!(MAX_COMMANDS_PER_CALL, 64);
        assert_eq!(MAX_DAMAGE_RECTS, 64);
        assert_eq!(MAX_REQUEST_BYTES, 32 + 16 * 4096);
        assert_eq!(DISPLAY_INFO_LEN, 24 + 16 * 24);
        assert!(
            u64::from(MAX_WIDTH) * u64::from(MAX_HEIGHT) * BYTES_PER_PIXEL <= MAX_RESOURCE_BYTES
        );
    }

    #[test]
    fn every_format_swizzles_to_bgra() {
        // One pixel whose bytes are 10, 20, 30, 40 in memory order. The converted frame is opaque for every format
        // (review fix): the 40 of an A format is not carried.
        let px = [10u8, 20, 30, 40];
        let expect = [
            (FORMAT_B8G8R8A8, [10, 20, 30, 0xff]),
            (FORMAT_B8G8R8X8, [10, 20, 30, 0xff]),
            (FORMAT_A8R8G8B8, [40, 30, 20, 0xff]),
            (FORMAT_X8R8G8B8, [40, 30, 20, 0xff]),
            (FORMAT_R8G8B8A8, [30, 20, 10, 0xff]),
            (FORMAT_X8B8G8R8, [20, 30, 40, 0xff]),
            (FORMAT_A8B8G8R8, [20, 30, 40, 0xff]),
            (FORMAT_R8G8B8X8, [30, 20, 10, 0xff]),
        ];
        for (f, want) in expect {
            let mut d = [0u8; 4];
            convert_row(f, &px, &mut d);
            assert_eq!(d, want, "format {f}");
        }
        assert!(swizzle(0).is_none());
        assert!(swizzle(5).is_none());
        assert!(swizzle(u32::MAX).is_none());
    }

    #[test]
    fn display_mode_and_queue_size_are_validated_by_the_constructor() {
        assert!(GpuDevice::new(8, 1920, 1200).is_ok());
        assert!(GpuDevice::new(8, 64, 64).is_ok());
        assert_eq!(
            GpuDevice::new(8, 1921, 1200).unwrap_err(),
            GpuError::BadDisplaySize {
                width: 1921,
                height: 1200
            }
        );
        assert!(GpuDevice::new(8, 1920, 1201).is_err());
        assert!(GpuDevice::new(8, 63, 768).is_err());
        assert!(GpuDevice::new(8, 0, 0).is_err());
        assert_eq!(
            GpuDevice::new(0, 64, 64).unwrap_err(),
            GpuError::BadQueueSize(0)
        );
        assert!(GpuDevice::new(6, 64, 64).is_err());
        let mut d = dev();
        assert!(d.set_display_size(u32::MAX, 64).is_err());
        assert_eq!(d.events_read(), 0, "a refused size raises no event");
        d.set_display_size(800, 600).unwrap();
        assert_eq!(d.events_read(), EVENT_DISPLAY);
    }

    #[test]
    fn events_clear_clears_only_the_bits_written_and_other_writes_do_nothing() {
        let mut d = dev();
        d.set_display_size(800, 600).unwrap();
        d.config_write(4, &[0]);
        assert_eq!(d.events_read(), 1);
        d.config_write(4, &[1]);
        assert_eq!(d.events_read(), 0);
        d.set_display_size(800, 600).unwrap();
        d.config_write(0, &[0xff; 4]); // events_read is not writable
        d.config_write(8, &[9, 0, 0, 0]); // num_scanouts neither
        assert_eq!(d.events_read(), 1);
        assert_eq!(d.stats().config_writes_ignored, 2);
        let c = d.config(0);
        assert_eq!(c.len(), CONFIG_LEN);
        assert_eq!(le32(&c, 8), 1);
        assert_eq!(le32(&c, 12), 0);
    }

    /// Guest memory with a hole: 0..0x1000 and 0x3000..0x4000 are backed, 0x1000..0x3000 is not.
    struct Holey(VecMemory);

    impl GuestMemory for Holey {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            let end = gpa + buf.len() as u64;
            !(gpa < 0x3000 && end > 0x1000) && self.0.read(gpa, buf)
        }
        fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
            self.0.write(gpa, buf)
        }
    }

    fn create(d: &mut GpuDevice, id: u32, fmt: u32, w: u32, h: u32) -> u32 {
        code(d.execute(
            CONTROLQ,
            &cmd(CMD_RESOURCE_CREATE_2D, &[id, fmt, w, h]),
            &mut VecMemory::new(0),
        ))
    }

    fn attach(
        d: &mut GpuDevice,
        mem: &mut dyn GuestMemory,
        id: u32,
        entries: &[(u64, u32)],
    ) -> u32 {
        let mut r = cmd(
            CMD_RESOURCE_ATTACH_BACKING,
            &[id, u32::try_from(entries.len()).unwrap()],
        );
        for (a, l) in entries {
            r.extend_from_slice(&a.to_le_bytes());
            r.extend_from_slice(&l.to_le_bytes());
            r.extend_from_slice(&0u32.to_le_bytes());
        }
        code(d.execute(CONTROLQ, &r, mem))
    }

    #[test]
    fn a_hole_between_the_ends_of_an_entry_is_a_counted_fault_at_transfer_time_not_a_panic() {
        let mut d = dev();
        let mut mem = Holey(VecMemory::new(0x4000));
        assert_eq!(create(&mut d, 1, FORMAT_B8G8R8X8, 32, 32), RESP_OK_NODATA);
        // 0x0000 .. 0x4000 starts and ends in guest memory: the attach cannot see the hole.
        assert_eq!(attach(&mut d, &mut mem, 1, &[(0, 0x4000)]), RESP_OK_NODATA);
        // Row 0 (offset 0, 128 bytes) is backed.
        let t = |d: &mut GpuDevice, mem: &mut Holey, y: u32, h: u32, off: u64| {
            let mut r = cmd(CMD_TRANSFER_TO_HOST_2D, &[0, y, 32, h]);
            r.extend_from_slice(&off.to_le_bytes());
            r.extend_from_slice(&1u32.to_le_bytes());
            r.extend_from_slice(&0u32.to_le_bytes());
            code(d.execute(CONTROLQ, &r, mem))
        };
        assert_eq!(t(&mut d, &mut mem, 0, 1, 0), RESP_OK_NODATA);
        // Rows from offset 0x800 on reach into the hole at 0x1000 and fault.
        assert_eq!(
            t(&mut d, &mut mem, 0, 32, 0x800),
            RESP_ERR_INVALID_PARAMETER
        );
        assert_eq!(d.stats().backing_fault, 1);
        assert_eq!(d.stats().internal_errors, 0);
    }

    /// Guest memory with a hole `1.0..1.1` (from, to) in the middle.
    struct LateHole(VecMemory, u64, u64);

    impl GuestMemory for LateHole {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            !(gpa < self.2 && gpa + buf.len() as u64 > self.1) && self.0.read(gpa, buf)
        }
        fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
            self.0.write(gpa, buf)
        }
    }

    #[test]
    fn a_transfer_that_faults_late_still_counts_the_rows_it_read_against_the_call_budget() {
        let mut d = dev();
        let total = 1920u64 * 1200 * 4;
        // Rows are 7680 bytes; row 1171 starts at 8,993,280 and crosses the hole at 9,000,000, so rows 0..1171 are
        // read and then the transfer faults: about 9 MB of work per command, none of it answered with success.
        let mut mem = LateHole(
            VecMemory::new(usize::try_from(total).unwrap()),
            9_000_000,
            9_100_000,
        );
        assert_eq!(
            create(&mut d, 1, FORMAT_B8G8R8X8, 1920, 1200),
            RESP_OK_NODATA
        );
        assert_eq!(
            attach(&mut d, &mut mem, 1, &[(0, u32::try_from(total).unwrap())]),
            RESP_OK_NODATA
        );
        let mut r = cmd(CMD_TRANSFER_TO_HOST_2D, &[0, 0, 1920, 1200]);
        r.extend_from_slice(&0u64.to_le_bytes());
        r.extend_from_slice(&1u32.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        d.call_copied = 0;
        let mut run = 0;
        while d.call_copied < MAX_COPY_BYTES_PER_CALL && run < MAX_COMMANDS_PER_CALL {
            assert_eq!(
                d.execute(CONTROLQ, &r, &mut mem),
                Reply::Err(RESP_ERR_INVALID_PARAMETER)
            );
            run += 1;
        }
        assert_eq!(d.stats().backing_fault, run as u64);
        assert_eq!(
            run, 2,
            "two faulting transfers spend the 16 MiB budget; 64 of them must not run in one call"
        );
        assert_eq!(
            d.call_copied,
            2 * 1172 * 7680,
            "the faulting row counts too"
        );
    }

    fn transfer_cmd(rect: [u32; 4], id: u32) -> Vec<u8> {
        let mut r = cmd(CMD_TRANSFER_TO_HOST_2D, &rect);
        r.extend_from_slice(&0u64.to_le_bytes());
        r.extend_from_slice(&id.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r
    }

    /// Transfers of `r` until the call budget is spent or 64 commands ran, as `service` would; returns how many ran.
    fn transfers_in_one_call(d: &mut GpuDevice, mem: &mut dyn GuestMemory, r: &[u8]) -> usize {
        d.call_copied = 0;
        let mut run = 0;
        while d.call_copied < MAX_COPY_BYTES_PER_CALL && run < MAX_COMMANDS_PER_CALL {
            assert_eq!(d.execute(CONTROLQ, r, mem), Reply::Ok);
            run += 1;
        }
        run
    }

    #[test]
    fn one_pixel_wide_transfers_cost_a_minimum_per_row_and_the_budget_stops_them() {
        let mut d = dev();
        let mut mem = VecMemory::new(0x2000);
        assert_eq!(create(&mut d, 1, FORMAT_B8G8R8X8, 1, 1200), RESP_OK_NODATA);
        assert_eq!(attach(&mut d, &mut mem, 1, &[(0, 4800)]), RESP_OK_NODATA);
        // 1 x 1200: 1200 rows of 4 bytes. At 4 bytes a row 64 chained transfers cost 300 KB and all run; at
        // MIN_PIECE_CHARGE a row each costs 307,200 and the 16 MiB budget stops them at the 55th.
        let run = transfers_in_one_call(&mut d, &mut mem, &transfer_cmd([0, 0, 1, 1200], 1));
        assert_eq!(
            run, 55,
            "stopped by the byte budget, not by the command limit"
        );
        assert_eq!(d.call_copied, 55 * 1200 * MIN_PIECE_CHARGE);
    }

    #[test]
    fn a_backing_cut_into_one_byte_entries_costs_per_entry_walked() {
        let mut d = dev();
        let mut mem = VecMemory::new(0x2000);
        assert_eq!(create(&mut d, 1, FORMAT_B8G8R8X8, 1, 1024), RESP_OK_NODATA);
        let entries: Vec<(u64, u32)> = (0..4096u64).map(|k| (k, 1)).collect();
        assert_eq!(attach(&mut d, &mut mem, 1, &entries), RESP_OK_NODATA);
        // 1 x 1024 over 4096 one-byte entries: every 4-byte row walks 4 pieces, so a transfer is 1024 x 4 x 256 =
        // 1 MiB and the 16 MiB budget stops 64 chained transfers at the 16th (4 KiB a transfer by row bytes alone).
        let run = transfers_in_one_call(&mut d, &mut mem, &transfer_cmd([0, 0, 1, 1024], 1));
        assert_eq!(run, 16);
        assert_eq!(d.call_copied, MAX_COPY_BYTES_PER_CALL);
    }

    /// Run `req` through `complete` on a real queue and return what the call budget was charged.
    fn charged_by(d: &mut GpuDevice, mem: &mut VecMemory, req: &[u8]) -> u64 {
        const REQ: u64 = 0x1_0000;
        const RESP: u64 = 0x3_0000;
        let mut q = Queue::new(
            QueueLayout {
                size: 8,
                desc: 0x1000,
                driver: 0x2000,
                device: 0x3000,
            },
            false,
            false,
        )
        .unwrap();
        assert!(mem.write(REQ, req));
        let chain = Chain {
            head: 0,
            buffers: vec![
                Buffer {
                    addr: REQ,
                    len: u32::try_from(req.len()).unwrap(),
                    write: false,
                },
                Buffer {
                    addr: RESP,
                    len: 512,
                    write: true,
                },
            ],
        };
        d.call_copied = 0;
        let mut out = Served::default();
        d.complete(CONTROLQ, &chain, &mut q, mem, &mut out);
        assert_eq!(d.stats().already_attached, 0, "every attach really ran");
        assert!(!out.needs_reset);
        d.call_copied
    }

    #[test]
    fn the_copy_of_the_request_and_the_attached_entries_are_charged() {
        let mut d = dev();
        let mut mem = VecMemory::new(0x4_0000);
        // A header-only command costs its own length.
        assert_eq!(
            charged_by(&mut d, &mut mem, &hdr(CMD_GET_DISPLAY_INFO)),
            HDR_LEN as u64
        );
        // An attach of 4096 one-byte entries: the 65,568-byte request, and MIN_PIECE_CHARGE for each entry.
        assert_eq!(create(&mut d, 1, FORMAT_B8G8R8X8, 1, 1024), RESP_OK_NODATA);
        let mut req = cmd(CMD_RESOURCE_ATTACH_BACKING, &[1, 4096]);
        for k in 0..4096u64 {
            req.extend_from_slice(&k.to_le_bytes());
            req.extend_from_slice(&1u32.to_le_bytes());
            req.extend_from_slice(&0u32.to_le_bytes());
        }
        assert_eq!(req.len(), MAX_REQUEST_BYTES);
        assert_eq!(
            charged_by(&mut d, &mut mem, &req),
            MAX_REQUEST_BYTES as u64 + 4096 * MIN_PIECE_CHARGE
        );
        assert_eq!(d.stats().bad_backing_entry, 0);
        // Sixteen of them spend the budget; 64 chained in one call (detach in between) must not run.
        let mut spent = 0u64;
        let mut runs = 0;
        while spent < MAX_COPY_BYTES_PER_CALL && runs < MAX_COMMANDS_PER_CALL {
            let _ = charged_by(&mut d, &mut mem, &cmd(CMD_RESOURCE_DETACH_BACKING, &[1, 0]));
            spent += charged_by(&mut d, &mut mem, &req);
            runs += 2;
        }
        assert!(
            runs < MAX_COMMANDS_PER_CALL,
            "stopped by the byte budget after {runs}"
        );
    }

    #[test]
    fn read_backing_walks_entries_in_order_and_refuses_past_the_end() {
        let mut mem = VecMemory::new(0x100);
        assert!(mem.write(0x10, &[1, 2, 3, 4]));
        assert!(mem.write(0x80, &[5, 6, 7, 8]));
        let b = Backing {
            entries: vec![
                Entry {
                    addr: 0x10,
                    len: 4,
                    start: 0,
                },
                Entry {
                    addr: 0x80,
                    len: 4,
                    start: 4,
                },
            ],
            total: 8,
        };
        let mut buf = [0u8; 8];
        assert!(read_backing(&mem, &b, 0, &mut buf));
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8]);
        let mut buf = [0u8; 4];
        assert!(read_backing(&mem, &b, 2, &mut buf));
        assert_eq!(buf, [3, 4, 5, 6]);
        assert!(!read_backing(&mem, &b, 5, &mut buf));
        assert!(!read_backing(&mem, &b, u64::MAX, &mut buf));
        assert!(read_backing(&mem, &b, 8, &mut []));
    }

    #[test]
    fn execute_is_total_over_arbitrary_short_and_long_requests() {
        let mut d = dev();
        let mut mem = VecMemory::new(0x1000);
        for ty in [
            0u32,
            CMD_GET_DISPLAY_INFO,
            CMD_RESOURCE_CREATE_2D,
            CMD_RESOURCE_UNREF,
            CMD_SET_SCANOUT,
            CMD_RESOURCE_FLUSH,
            CMD_TRANSFER_TO_HOST_2D,
            CMD_RESOURCE_ATTACH_BACKING,
            CMD_RESOURCE_DETACH_BACKING,
            CMD_UPDATE_CURSOR,
            u32::MAX,
        ] {
            for len in 0..80 {
                let mut r = hdr(ty);
                r.resize(HDR_LEN.max(len), 0xff);
                for q in [CONTROLQ, CURSORQ] {
                    let _ = d.execute(q, &r, &mut mem);
                }
            }
        }
        assert!(d.resource_count() <= MAX_RESOURCES);
    }
}
