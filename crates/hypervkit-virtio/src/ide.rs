//! One IDE channel: an ATA disk as device 0 and an ATAPI CD-ROM as device 1, chosen by bit 4 of the drive/head register.
//! It takes the primary channel's port numbers ([`ata`](crate::ata)); a caller that puts a channel elsewhere translates
//! them. **The channel behaviour here is unconfirmed (from memory):**
//!
//! * the drive/head and device control registers reach both devices; `SRST` resets both and selects device 0;
//! * every other write and every read reaches the selected device only, the data port included;
//! * only the selected device drives the interrupt line;
//! * with no disk and device 0 selected every register and the data port read zero and commands are dropped;
//! * `EXECUTE DEVICE DIAGNOSTIC` reaches the selected device only (a real channel runs it on both).
//!
//! With no CD-ROM every access goes to the disk unchanged, so such a channel is an [`AtaDisk`] exactly.

use crate::ata::{AtaDisk, CTL_SRST, REG_ALT_STATUS, REG_DATA, REG_DRIVE, REG_STATUS};
use crate::atapi::AtapiCdrom;
use crate::blk::BlockBackend;

/// An IDE channel over a disk backend `D` and a CD-ROM backend `C`.
#[derive(Debug)]
pub struct IdeChannel<D, C> {
    disk: Option<AtaDisk<D>>,
    cdrom: Option<AtapiCdrom<C>>,
    drive: u8,
    srst: bool,
}

impl<D: BlockBackend, C: BlockBackend> IdeChannel<D, C> {
    /// A channel with the given devices; either may be absent.
    pub fn new(disk: Option<AtaDisk<D>>, cdrom: Option<AtapiCdrom<C>>) -> Self {
        Self {
            disk,
            cdrom,
            drive: 0xA0,
            srst: false,
        }
    }

    /// Device 0.
    pub fn disk(&self) -> Option<&AtaDisk<D>> {
        self.disk.as_ref()
    }

    /// Device 0, mutably.
    pub fn disk_mut(&mut self) -> Option<&mut AtaDisk<D>> {
        self.disk.as_mut()
    }

    /// Device 1.
    pub fn cdrom(&self) -> Option<&AtapiCdrom<C>> {
        self.cdrom.as_ref()
    }

    /// Whether the CD-ROM answers: it exists and device 1 is selected.
    fn cd_selected(&self) -> bool {
        self.cdrom.is_some() && self.drive & 0x10 != 0
    }

    /// Whether the interrupt line (IRQ 14 on the primary channel) is asserted.
    pub fn irq_pending(&self) -> bool {
        if self.cd_selected() {
            self.cdrom.as_ref().is_some_and(AtapiCdrom::irq_pending)
        } else {
            self.disk.as_ref().is_some_and(AtaDisk::irq_pending)
        }
    }

    /// Read `size` bytes (1, 2 or 4) from `port`; see [`AtaDisk::port_read`].
    pub fn port_read(&mut self, port: u16, size: u8) -> u32 {
        if self.cd_selected() {
            if let Some(cd) = self.cdrom.as_mut() {
                return cd.port_read(port, size);
            }
        }
        match self.disk.as_mut() {
            Some(disk) => disk.port_read(port, size),
            None if matches!(port, REG_DATA..=REG_STATUS | REG_ALT_STATUS) => 0,
            None => 0xFF,
        }
    }

    /// Write the low `size` bytes of `value` to `port`; see [`AtaDisk::port_write`].
    pub fn port_write(&mut self, port: u16, size: u8, value: u32) {
        let both = port == REG_DRIVE || port == REG_ALT_STATUS;
        if port == REG_DRIVE {
            self.drive = (value & 0xFF) as u8;
        }
        if port == REG_ALT_STATUS {
            let now = value & u32::from(CTL_SRST) != 0;
            if self.srst && !now {
                self.drive = 0xA0;
            }
            self.srst = now;
        }
        let cd = self.cd_selected();
        if both || cd {
            if let Some(d) = self.cdrom.as_mut() {
                d.port_write(port, size, value);
            }
        }
        if both || !cd {
            if let Some(d) = self.disk.as_mut() {
                d.port_write(port, size, value);
            }
        }
    }
}
