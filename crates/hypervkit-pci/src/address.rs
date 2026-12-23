//! Decoding of the two configuration addressing schemes.

/// I/O port of the CONFIG_ADDRESS register of mechanism #1 (unconfirmed; the prototype in
/// `hypervkit-whv/tests/linux.rs` observes the Linux kernel using it).
pub const CONFIG_ADDRESS_PORT: u16 = 0xCF8;
/// First I/O port of the four-byte CONFIG_DATA window of mechanism #1 (unconfirmed).
pub const CONFIG_DATA_PORT: u16 = 0xCFC;
/// Size of the ECAM window of one bus: `bus` is address bits 27:20 (unconfirmed).
pub const ECAM_BYTES_PER_BUS: u64 = 1 << 20;

/// The dword written to port `0xCF8` (unconfirmed layout): bit 31 enable, bits 30:24 reserved, 23:16 bus,
/// 15:11 device, 10:8 function, 7:2 register (dword index), 1:0 zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigAddress(u32);

impl ConfigAddress {
    /// Wrap a raw dword as the guest wrote it.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Build an enabled address. `device` is truncated to 5 bits, `function` to 3 and `register` to a dword offset.
    pub const fn new(bus: u8, device: u8, function: u8, register: u8) -> Self {
        Self(
            1 << 31
                | (bus as u32) << 16
                | ((device & 0x1f) as u32) << 11
                | ((function & 7) as u32) << 8
                | (register & 0xfc) as u32,
        )
    }

    /// The raw dword.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Bit 31: configuration cycles are generated only while it is set.
    pub const fn enabled(self) -> bool {
        self.0 >> 31 != 0
    }

    /// Bits 23:16.
    pub const fn bus(self) -> u8 {
        (self.0 >> 16) as u8
    }

    /// Bits 15:11.
    pub const fn device(self) -> u8 {
        ((self.0 >> 11) & 0x1f) as u8
    }

    /// Bits 10:8.
    pub const fn function(self) -> u8 {
        ((self.0 >> 8) & 7) as u8
    }

    /// Bits 7:2 as a byte offset (a multiple of 4); bits 1:0 are ignored.
    pub const fn register(self) -> u8 {
        (self.0 & 0xfc) as u8
    }
}

/// An ECAM offset decoded (unconfirmed layout): bits 27:20 bus, 19:15 device, 14:12 function, 11:0 register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamAddress {
    /// Bus number.
    pub bus: u8,
    /// Device number, 0..=31.
    pub device: u8,
    /// Function number, 0..=7.
    pub function: u8,
    /// Byte offset into the 4096-byte configuration space.
    pub offset: u16,
}

impl EcamAddress {
    /// Decode an offset from the start of the ECAM window. Bits above 27 are ignored.
    pub const fn decode(offset: u64) -> Self {
        Self {
            bus: ((offset >> 20) & 0xff) as u8,
            device: ((offset >> 15) & 0x1f) as u8,
            function: ((offset >> 12) & 7) as u8,
            offset: (offset & 0xfff) as u16,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_each_field_of_the_cf8_dword() {
        // enable, bus 0x12, device 0x1f, function 5, register 0x3c.
        let a = ConfigAddress::from_raw(0x8012_FD3C);
        assert!(a.enabled());
        assert_eq!(a.bus(), 0x12);
        assert_eq!(a.device(), 0x1f);
        assert_eq!(a.function(), 5);
        assert_eq!(a.register(), 0x3c);
    }

    #[test]
    fn disabled_and_low_bits() {
        let a = ConfigAddress::from_raw(0x0000_0807);
        assert!(!a.enabled());
        assert_eq!(a.device(), 1);
        assert_eq!(a.register(), 0x04, "bits 1:0 are dropped");
    }

    #[test]
    fn new_round_trips() {
        let a = ConfigAddress::new(3, 7, 2, 0x34);
        assert_eq!(a.raw(), 0x8003_3A34);
        assert_eq!(
            (a.bus(), a.device(), a.function(), a.register()),
            (3, 7, 2, 0x34)
        );
    }

    #[test]
    fn ecam_decode() {
        let e = EcamAddress::decode((2 << 20) | (9 << 15) | (3 << 12) | 0x104);
        assert_eq!((e.bus, e.device, e.function, e.offset), (2, 9, 3, 0x104));
    }
}
