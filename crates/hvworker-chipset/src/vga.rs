//! Register stubs for a VGA's I/O ports, enough that a kernel's text-console probe and cursor programming neither hang nor read
//! garbage. The text buffer at 0xB8000 is not here: it is ordinary guest RAM (the partition maps RAM from address 0), so a
//! write there is kept and read back, and nothing is drawn.
//!
//! **Every register fact is unconfirmed (from memory)**; no VGA register reference is in the `primarysource` catalogue.
//!
//! - Miscellaneous output: written at 0x3C2, read at 0x3CC, starts as 0x67. Bit 0 selects the colour block: the CRTC index and
//!   data ports and the input status port are at 0x3D4, 0x3D5 and 0x3DA when it is set and at 0x3B4, 0x3B5 and 0x3BA when it is
//!   clear; the block that is not selected reads all ones and drops writes.
//! - CRTC (32 registers), sequencer (8), graphics controller (16) and attribute controller (32): an index port and a data port
//!   (the attribute controller shares port 0x3C0 and alternates index and data through a flip-flop that a read of the input
//!   status port resets; its data is read at 0x3C1). The registers only remember what was written (an index is masked to the
//!   register count).
//! - DAC: mask at 0x3C6 (starts 0xFF), read index at 0x3C7 (a write sets it, a read answers 0 for "write mode"), write index at
//!   0x3C8, data at 0x3C9 in three 6-bit components per entry with an index that advances after the third; 256 entries kept.
//! - Input status 1: every read **alternates** between 0x09 and 0x00 (display-enable and vertical-retrace bits both set, then
//!   both clear), so a loop that waits for the retrace to begin or to end terminates. Input status 0 (0x3C2 read) answers 0,
//!   the feature control (0x3CA) 0, the VGA enable (0x3C3) is a plain stored byte starting at 1.
//! - Nothing here ever raises an interrupt, and no timing is modelled.

/// First port of the monochrome CRTC block.
pub const MONO_INDEX: u16 = 0x3B4;
/// The colour CRTC index port.
pub const COLOR_INDEX: u16 = 0x3D4;

#[derive(Debug)]
struct Palette {
    entries: [[u8; 3]; 256],
    write_index: u8,
    read_index: u8,
    sub: u8,
}

/// The register file.
#[derive(Debug)]
pub struct Vga {
    misc: u8,
    enable: u8,
    crtc_index: u8,
    crtc: [u8; 32],
    seq_index: u8,
    seq: [u8; 8],
    gc_index: u8,
    gc: [u8; 16],
    attr_index: u8,
    attr_data_next: bool,
    attr: [u8; 32],
    dac_mask: u8,
    dac: Palette,
    status_toggle: bool,
}

impl Default for Vga {
    fn default() -> Self {
        Self::new()
    }
}

impl Vga {
    /// Colour mode (miscellaneous output 0x67), all registers zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            misc: 0x67,
            enable: 1,
            crtc_index: 0,
            crtc: [0; 32],
            seq_index: 0,
            seq: [0; 8],
            gc_index: 0,
            gc: [0; 16],
            attr_index: 0,
            attr_data_next: false,
            attr: [0; 32],
            dac_mask: 0xFF,
            dac: Palette {
                entries: [[0; 3]; 256],
                write_index: 0,
                read_index: 0,
                sub: 0,
            },
            status_toggle: false,
        }
    }

    /// Whether `port` is one this device answers.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(
            port,
            0x3B4 | 0x3B5 | 0x3BA | 0x3C0..=0x3CF | 0x3D4 | 0x3D5 | 0x3DA
        )
    }

    fn color(&self) -> bool {
        self.misc & 1 != 0
    }

    /// The CRTC cursor location (registers 0x0E and 0x0F), for tests and reports.
    #[must_use]
    pub fn cursor(&self) -> u16 {
        u16::from(self.crtc[0x0E]) << 8 | u16::from(self.crtc[0x0F])
    }

    /// An `IN`: `None` when the port is not claimed (the inactive CRTC block answers `Some(0xFF)`).
    pub fn read(&mut self, port: u16) -> Option<u8> {
        Some(match port {
            0x3B4 | 0x3B5 | 0x3BA if self.color() => 0xFF,
            0x3D4 | 0x3D5 | 0x3DA if !self.color() => 0xFF,
            0x3B4 | 0x3D4 => self.crtc_index,
            0x3B5 | 0x3D5 => self.crtc[usize::from(self.crtc_index & 0x1F)],
            0x3BA | 0x3DA => {
                self.attr_data_next = false;
                self.status_toggle = !self.status_toggle;
                if self.status_toggle { 0x09 } else { 0x00 }
            }
            0x3C0 => self.attr_index,
            0x3C1 => self.attr[usize::from(self.attr_index & 0x1F)],
            0x3C2 | 0x3CA => 0,
            0x3C3 => self.enable,
            0x3C4 => self.seq_index,
            0x3C5 => self.seq[usize::from(self.seq_index & 7)],
            0x3C6 => self.dac_mask,
            0x3C7 => 0,
            0x3C8 => self.dac.write_index,
            0x3C9 => {
                let p = &mut self.dac;
                let v = p.entries[usize::from(p.read_index)][usize::from(p.sub)];
                p.sub += 1;
                if p.sub == 3 {
                    p.sub = 0;
                    p.read_index = p.read_index.wrapping_add(1);
                }
                v
            }
            0x3CC => self.misc,
            0x3CE => self.gc_index,
            0x3CF => self.gc[usize::from(self.gc_index & 0xF)],
            0x3CB | 0x3CD => 0xFF,
            _ => return None,
        })
    }

    /// An `OUT`; false when the port is not claimed.
    pub fn write(&mut self, port: u16, v: u8) -> bool {
        match port {
            0x3B4 | 0x3B5 | 0x3BA if self.color() => {}
            0x3D4 | 0x3D5 | 0x3DA if !self.color() => {}
            0x3B4 | 0x3D4 => self.crtc_index = v & 0x1F,
            0x3B5 | 0x3D5 => self.crtc[usize::from(self.crtc_index)] = v,
            0x3BA | 0x3DA | 0x3CA | 0x3CB | 0x3CD => {}
            0x3C0 => {
                if self.attr_data_next {
                    self.attr[usize::from(self.attr_index)] = v;
                } else {
                    self.attr_index = v & 0x1F;
                }
                self.attr_data_next = !self.attr_data_next;
            }
            0x3C1 => {}
            0x3C2 => self.misc = v,
            0x3C3 => self.enable = v,
            0x3C4 => self.seq_index = v & 7,
            0x3C5 => self.seq[usize::from(self.seq_index)] = v,
            0x3C6 => self.dac_mask = v,
            0x3C7 => {
                self.dac.read_index = v;
                self.dac.sub = 0;
            }
            0x3C8 => {
                self.dac.write_index = v;
                self.dac.sub = 0;
            }
            0x3C9 => {
                let p = &mut self.dac;
                p.entries[usize::from(p.write_index)][usize::from(p.sub)] = v & 0x3F;
                p.sub += 1;
                if p.sub == 3 {
                    p.sub = 0;
                    p.write_index = p.write_index.wrapping_add(1);
                }
            }
            0x3CC => {}
            0x3CE => self.gc_index = v & 0xF,
            0x3CF => self.gc[usize::from(self.gc_index)] = v,
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests;
