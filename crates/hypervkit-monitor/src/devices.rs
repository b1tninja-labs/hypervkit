//! Models of the port-I/O devices the prototype's Linux guest probes. Each is a plain struct: no partition, no threads.

use crate::clock::Clock;
use std::sync::Arc;
use std::time::Duration;

/// A 16550 UART on the legacy COM1 window. Transmitted bytes are collected; nothing is ever received, no interrupt is
/// ever raised, and the status registers say the transmitter is always empty.
#[derive(Clone, Debug, Default)]
pub struct Uart16550 {
    regs: [u8; 8],
    output: Vec<u8>,
    /// Bytes transmitted after `output` reached [`Uart16550::MAX_OUTPUT`].
    dropped: u64,
    /// Every byte ever transmitted, kept or not.
    total: u64,
    /// The most recent transmitted bytes, kept or not: at least the last [`Uart16550::RECENT`] of them.
    recent: Vec<u8>,
}

impl Uart16550 {
    /// First port of the window.
    pub const BASE: u16 = 0x3f8;
    /// Number of ports in the window.
    pub const PORTS: u16 = 8;
    /// Most bytes of transmitted output kept (the first ones); later bytes are counted in [`Uart16550::dropped`]. The
    /// guest chooses how much it prints. The host's choice, not an observed value.
    pub const MAX_OUTPUT: usize = 4 << 20;
    /// How many of the most recent bytes [`Uart16550::recent`] holds at least, whether or not the output cap was reached.
    pub const RECENT: usize = 256;

    /// A UART with all registers zero and no output.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `port` is inside the window.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        (Self::BASE..Self::BASE + Self::PORTS).contains(&port)
    }

    /// Writes register `offset` (port minus [`Uart16550::BASE`]). With the divisor-latch bit (bit 7 of the line control
    /// register, offset 3) clear, a write to offset 0 transmits the byte; otherwise the value is stored in the register.
    pub fn write(&mut self, offset: u16, value: u8) {
        let offset = usize::from(offset & 7);
        if offset == 0 && self.regs[3] & 0x80 == 0 {
            self.total = self.total.saturating_add(1);
            if self.output.len() < Self::MAX_OUTPUT {
                self.output.push(value);
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
            self.recent.push(value);
            if self.recent.len() >= 2 * Self::RECENT {
                self.recent.drain(..Self::RECENT);
            }
        } else {
            self.regs[offset] = value;
        }
    }

    /// Reads register `offset`. The interrupt identification register (2) reads 0x01, no interrupt pending; the line
    /// status register (5) reads 0x60, transmitter holding register and shift register empty; the others read back what
    /// was stored.
    #[must_use]
    pub fn read(&self, offset: u16) -> u8 {
        match offset & 7 {
            2 => 0x01,
            5 => 0x60,
            other => self.regs[usize::from(other)],
        }
    }

    /// The first [`Uart16550::MAX_OUTPUT`] bytes the guest transmitted.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// Bytes transmitted past [`Uart16550::MAX_OUTPUT`] that `output` does not hold.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// How many bytes the guest has transmitted in all, kept or not.
    #[must_use]
    pub fn total_written(&self) -> u64 {
        self.total
    }

    /// The most recent transmitted bytes, oldest first: the last [`Uart16550::RECENT`] and possibly some before them
    /// (all of them while fewer have been written), whether or not `output` is full. For a caller that scans the stream
    /// as it grows without rescanning what it has seen.
    #[must_use]
    pub fn recent(&self) -> &[u8] {
        &self.recent
    }
}

/// An 8254-style timer for channel 2 (the only one the kernel's TSC calibration uses), counting down at 1.193182 MHz of
/// host time from the moment the count is loaded, and port 0x61 with its gate, speaker and OUT2 bits.
pub struct Pit {
    clock: Arc<dyn Clock>,
    reload: u16,
    loaded: Option<Duration>,
    write_high: bool,
    read_high: bool,
    latched: Option<u16>,
    port61: u8,
    toggle: bool,
}

impl Pit {
    /// Input clock of the 8254, in hertz.
    pub const HZ: u64 = 1_193_182;

    /// A timer that reads host time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            reload: 0,
            loaded: None,
            write_high: false,
            read_high: false,
            latched: None,
            port61: 0,
            toggle: false,
        }
    }

    /// Whether `port` belongs to the timer: channel 2 data (0x42), the command register (0x43) and port 0x61.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, 0x42 | 0x43 | 0x61)
    }

    /// Input-clock ticks since the count was loaded; zero before the first load.
    fn ticks(&self) -> u64 {
        self.loaded.map_or(0, |at| {
            let nanos = self.clock.now().saturating_sub(at).as_nanos();
            u64::try_from(nanos * u128::from(Self::HZ) / 1_000_000_000).unwrap_or(u64::MAX)
        })
    }

    /// The current 16-bit count: the reload value minus the ticks since the load, modulo 65536.
    fn count(&self) -> u16 {
        let ticks = self.ticks();
        u16::try_from(u64::from(self.reload).wrapping_sub(ticks) & 0xffff).unwrap_or(0)
    }

    /// Writes `value` to `port`. Only commands for channel 2 are acted on (a command byte selects the channel in bits 7-6
    /// and the access mode in bits 5-4; mode 0 latches the count); the count is loaded low byte then high byte and
    /// starts counting when the high byte arrives. Port 0x61 keeps its low four bits.
    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            0x43 => {
                if value >> 6 == 2 {
                    self.write_high = false;
                    self.read_high = false;
                    if value & 0x30 == 0 {
                        self.latched = Some(self.count());
                    }
                }
            }
            0x42 => {
                if self.write_high {
                    self.reload = (self.reload & 0xff) | (u16::from(value) << 8);
                    self.loaded = Some(self.clock.now());
                } else {
                    self.reload = (self.reload & 0xff00) | u16::from(value);
                }
                self.write_high = !self.write_high;
            }
            0x61 => self.port61 = value & 0x0f,
            _ => {}
        }
    }

    /// Reads `port`. Port 0x42 gives the latched or current count, low byte then high byte; port 0x61 gives the stored
    /// bits, bit 4 (refresh toggle) flipped on every read and bit 5 (OUT2) set once the loaded count has run out; other
    /// ports read as 0xff.
    pub fn read(&mut self, port: u16) -> u8 {
        let [low, high] = match port {
            0x42 => self.latched.unwrap_or_else(|| self.count()).to_le_bytes(),
            0x61 => {
                self.toggle = !self.toggle;
                let expired = self.loaded.is_some() && self.ticks() >= u64::from(self.reload);
                return self.port61 | (u8::from(self.toggle) << 4) | (u8::from(expired) << 5);
            }
            _ => return 0xff,
        };
        let byte = if self.read_high { high } else { low };
        if self.read_high {
            self.latched = None;
        }
        self.read_high = !self.read_high;
        byte
    }
}

/// The CMOS/RTC index and data ports, stubbed: writes are dropped and a read of the data port gives zero, so the
/// update-in-progress bit never sticks. A read of the index port is not answered (the bus gives all ones).
#[derive(Clone, Copy, Debug, Default)]
pub struct CmosStub;

impl CmosStub {
    /// Whether `port` belongs to the stub (0x70 and 0x71).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, 0x70 | 0x71)
    }

    /// Drops the write.
    pub fn write(&mut self, _port: u16, _value: u8) {}

    /// The data port reads zero; the index port is unanswered (`None`).
    #[must_use]
    pub fn read(&self, port: u16) -> Option<u8> {
        (port == 0x71).then_some(0)
    }
}

/// The ACPI fixed-hardware PM1a registers the guest's FADT describes: a 4-byte event block (2-byte status register, write 1
/// to clear; 2-byte enable register) and a 2-byte control block, in I/O space. Layouts: ACPI 6.6 §4.8.3.1.1 (status), §4.8.3.2.1
/// Table 4.13 (control: `SCI_EN` bit 0, `SLP_TYPx` bits 12:10, `SLP_EN` bit 13, write-only), read through `primarysource`
/// `uefi_read` on 2026-12-19. No event ever sets a status bit and no interrupt is raised; `SCI_EN` always reads 1 (the platform
/// is "ACPI only", §4.8.3.1.1). A write of `SLP_EN` together with the `SLP_TYP` of `\_S5_` records a power-off request,
/// which [`Pm1a::powered_off`] reports; any other sleep type is ignored (the guest is told no other state exists).
#[derive(Clone, Debug)]
pub struct Pm1a {
    evt: u16,
    cnt: u16,
    slp_typ_s5: u8,
    status: u16,
    enable: u16,
    control: u16,
    off: bool,
}

impl Pm1a {
    /// The control register's `SCI_EN` bit.
    const SCI_EN: u16 = 1;
    /// The control register's `SLP_EN` bit.
    const SLP_EN: u16 = 1 << 13;

    /// Registers at `evt` (status at `evt`, enable at `evt + 2`) and `cnt`, powering off on `SLP_TYP == slp_typ_s5`.
    #[must_use]
    pub fn new(evt: u16, cnt: u16, slp_typ_s5: u8) -> Self {
        Self {
            evt,
            cnt,
            slp_typ_s5: slp_typ_s5 & 7,
            status: 0,
            enable: 0,
            control: Self::SCI_EN,
            off: false,
        }
    }

    /// Whether `port` is in either block.
    #[must_use]
    pub fn claims(&self, port: u16) -> bool {
        (self.evt..self.evt + 4).contains(&port) || (self.cnt..self.cnt + 2).contains(&port)
    }

    /// Whether the guest has asked to power off: `SLP_EN` was written with the S5 sleep type.
    #[must_use]
    pub fn powered_off(&self) -> bool {
        self.off
    }

    /// The register byte at `port`, for an `in` of any width (a wide access reads consecutive bytes).
    fn byte(&self, port: u16) -> u8 {
        let (word, shift) = if port >= self.evt && port < self.evt + 2 {
            (self.status, port - self.evt)
        } else if port >= self.evt + 2 && port < self.evt + 4 {
            (self.enable, port - self.evt - 2)
        } else {
            // SLP_EN reads as zero.
            (self.control & !Self::SLP_EN, port - self.cnt)
        };
        word.to_le_bytes()[usize::from(shift & 1)]
    }

    /// An `in` of `size` bytes (1, 2 or 4) at `port`. Bytes past the end of the block read as zero.
    #[must_use]
    pub fn read(&self, port: u16, size: u8) -> u32 {
        (0..u16::from(size))
            .map(|i| {
                let at = port + i;
                if self.claims(at) { self.byte(at) } else { 0 }
            })
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(b) << (8 * i)))
    }

    /// An `out` of `size` bytes at `port`. Status bits clear when written as 1, enable and control bits are stored (`SCI_EN`
    /// stays set), and `SLP_EN` is never stored.
    pub fn write(&mut self, port: u16, size: u8, value: u32) {
        let mut slp_en = false;
        for i in 0..u16::from(size) {
            let at = port + i;
            let byte = value.to_le_bytes()[usize::from(i)];
            let shift = |word: u16, offset: u16| {
                let lane = 8 * (offset & 1);
                (word & !(0xff << lane), u16::from(byte) << lane)
            };
            if at >= self.evt && at < self.evt + 2 {
                let (_, bits) = shift(self.status, at - self.evt);
                self.status &= !bits;
            } else if at >= self.evt + 2 && at < self.evt + 4 {
                let (keep, bits) = shift(self.enable, at - self.evt - 2);
                self.enable = keep | bits;
            } else if self.claims(at) {
                let (keep, bits) = shift(self.control, at - self.cnt);
                self.control = (keep | bits) & !Self::SLP_EN | Self::SCI_EN;
                if bits & Self::SLP_EN != 0 {
                    slp_en = true;
                }
            }
        }
        if slp_en && (self.control >> 10) & 7 == u16::from(self.slp_typ_s5) {
            self.off = true;
        }
    }
}

/// The hardware-reduced ACPI sleep registers (ACPI 6.6 §4.8.3.7 Tables 4.19 and 4.20): an 8-bit control register (`SLP_TYP`
/// bits 4:2, `SLP_EN` bit 5, write-only) and an 8-bit status register (`WAK_STS` bit 7, never set). A write of `SLP_EN` with the
/// `\_S5_` sleep type records a power-off request ([`SleepRegs::powered_off`]); any other sleep type is ignored.
#[derive(Clone, Debug)]
pub struct SleepRegs {
    control_port: u16,
    status_port: u16,
    slp_typ_s5: u8,
    control: u8,
    off: bool,
}

impl SleepRegs {
    const SLP_EN: u8 = 1 << 5;

    /// Registers at the two ports, powering off on `SLP_TYP == slp_typ_s5`.
    #[must_use]
    pub fn new(control_port: u16, status_port: u16, slp_typ_s5: u8) -> Self {
        Self {
            control_port,
            status_port,
            slp_typ_s5: slp_typ_s5 & 7,
            control: 0,
            off: false,
        }
    }

    /// Whether `port` is one of the two registers.
    #[must_use]
    pub fn claims(&self, port: u16) -> bool {
        port == self.control_port || port == self.status_port
    }

    /// Whether `SLP_EN` was written with the S5 sleep type.
    #[must_use]
    pub fn powered_off(&self) -> bool {
        self.off
    }

    /// An `in`: the control register reads back its `SLP_TYP` (not `SLP_EN`), the status register reads zero.
    #[must_use]
    pub fn read(&self, port: u16) -> u8 {
        if port == self.control_port {
            self.control
        } else {
            0
        }
    }

    /// An `out` of the low byte.
    pub fn write(&mut self, port: u16, value: u8) {
        if port != self.control_port {
            return;
        }
        self.control = value & !Self::SLP_EN & 0x1c;
        if value & Self::SLP_EN != 0 && (value >> 2) & 7 == self.slp_typ_s5 {
            self.off = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn pit() -> (Pit, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        (Pit::new(clock.clone()), clock)
    }

    /// Loads channel 2 the way the kernel does: command 0xb0 (channel 2, low then high byte), then the two bytes.
    fn load(pit: &mut Pit, count: u16) {
        pit.write(0x43, 0xb0);
        let [low, high] = count.to_le_bytes();
        pit.write(0x42, low);
        pit.write(0x42, high);
    }

    fn read_count(pit: &mut Pit) -> u16 {
        let low = pit.read(0x42);
        let high = pit.read(0x42);
        u16::from_le_bytes([low, high])
    }

    #[test]
    fn the_uart_collects_transmitted_bytes_and_reports_an_idle_transmitter() {
        let mut uart = Uart16550::new();
        for byte in b"hi\n" {
            uart.write(0, *byte);
        }
        assert_eq!(uart.output(), b"hi\n");
        assert_eq!(uart.read(5), 0x60);
        assert_eq!(uart.read(2), 0x01);
        // The prototype never received anything: offset 0 reads back the stored register, zero.
        assert_eq!(uart.read(0), 0);
    }

    #[test]
    fn the_com1_byte_counters_saturate_instead_of_wrapping_or_panicking() {
        // F8: the counters are u64 and a guest drives them with one write per byte; at the top they stay put.
        let mut uart = Uart16550::new();
        uart.total = u64::MAX - 1;
        uart.dropped = u64::MAX - 1;
        uart.output = vec![0; Uart16550::MAX_OUTPUT];
        for _ in 0..4 {
            uart.write(0, b'x');
        }
        assert_eq!(uart.total_written(), u64::MAX);
        assert_eq!(uart.dropped(), u64::MAX);
        assert_eq!(uart.output().len(), Uart16550::MAX_OUTPUT);
    }

    #[test]
    fn the_uart_keeps_the_first_max_output_bytes_counts_the_rest_and_keeps_a_recent_window() {
        let mut uart = Uart16550::new();
        for i in 0..Uart16550::MAX_OUTPUT + 1000 {
            uart.write(0, u8::try_from(i % 251).unwrap());
        }
        assert_eq!(uart.output().len(), Uart16550::MAX_OUTPUT);
        assert_eq!(uart.dropped(), 1000);
        assert_eq!(uart.total_written(), (Uart16550::MAX_OUTPUT + 1000) as u64);
        assert!(uart.recent().len() >= Uart16550::RECENT);
        assert!(uart.recent().len() < 2 * Uart16550::RECENT);
        let last = Uart16550::MAX_OUTPUT + 999;
        assert_eq!(
            *uart.recent().last().unwrap(),
            u8::try_from(last % 251).unwrap()
        );
        // The first bytes are the ones kept.
        assert_eq!(uart.output()[250], 250);
        assert_eq!(uart.output()[251], 0);
    }

    #[test]
    fn the_uart_stores_the_divisor_when_the_latch_bit_is_set() {
        let mut uart = Uart16550::new();
        uart.write(3, 0x83); // 8N1 with the divisor latch
        uart.write(0, 0x01); // divisor low
        uart.write(1, 0x00); // divisor high
        assert!(uart.output().is_empty());
        assert_eq!(uart.read(0), 0x01);
        assert_eq!(uart.read(3), 0x83);
        uart.write(3, 0x03);
        uart.write(0, b'x');
        assert_eq!(uart.output(), b"x");
    }

    #[test]
    fn the_uart_status_registers_ignore_writes_and_the_scratch_register_works() {
        let mut uart = Uart16550::new();
        uart.write(5, 0x00);
        uart.write(2, 0xc7);
        uart.write(7, 0x5a);
        assert_eq!(uart.read(5), 0x60);
        assert_eq!(uart.read(2), 0x01);
        assert_eq!(uart.read(7), 0x5a);
        assert!(uart.output().is_empty());
        assert!(Uart16550::claims(0x3f8) && Uart16550::claims(0x3ff));
        assert!(!Uart16550::claims(0x3f7) && !Uart16550::claims(0x400));
    }

    #[test]
    fn the_pit_counts_down_from_the_moment_the_high_byte_is_written() {
        let (mut pit, clock) = pit();
        clock.advance(Duration::from_secs(10)); // time before the load does not count
        load(&mut pit, 0x1234);
        assert_eq!(read_count(&mut pit), 0x1234);
        clock.advance(Duration::from_millis(1)); // 1193 ticks at 1.193182 MHz
        assert_eq!(read_count(&mut pit), 0x1234 - 1193);
    }

    #[test]
    fn the_pit_count_wraps_modulo_65536_after_it_runs_out() {
        let (mut pit, clock) = pit();
        load(&mut pit, 100);
        clock.advance(Duration::from_millis(1));
        assert_eq!(
            read_count(&mut pit),
            u16::try_from(100u32 + 65536 - 1193).unwrap()
        );
    }

    #[test]
    fn the_latch_command_freezes_the_count_for_one_read_pair() {
        let (mut pit, clock) = pit();
        load(&mut pit, 0x8000);
        pit.write(0x43, 0x80); // latch channel 2
        let frozen = 0x8000;
        clock.advance(Duration::from_millis(5));
        assert_eq!(read_count(&mut pit), frozen);
        // After the high byte the latch is released and the live count shows.
        assert!(read_count(&mut pit) < frozen);
    }

    #[test]
    fn commands_for_other_channels_are_ignored() {
        let (mut pit, clock) = pit();
        load(&mut pit, 0x4000);
        pit.write(0x43, 0x00); // channel 0 latch
        pit.write(0x43, 0x40); // channel 1
        clock.advance(Duration::from_millis(1));
        assert_eq!(pit.latched, None);
        assert_eq!(read_count(&mut pit), 0x4000 - 1193);
    }

    #[test]
    fn port_61_toggles_bit_4_and_sets_out2_when_the_count_has_run_out() {
        let (mut pit, clock) = pit();
        pit.write(0x61, 0xff);
        let first = pit.read(0x61);
        let second = pit.read(0x61);
        assert_eq!(first & 0x0f, 0x0f); // only the low four bits are kept
        assert_eq!(first & 0x10, 0x10);
        assert_eq!(second & 0x10, 0);
        assert_eq!(first & 0x20, 0, "no count loaded yet, so OUT2 is low");
        load(&mut pit, 0x1234); // 4660 ticks, about 3.9 ms
        clock.advance(Duration::from_millis(3));
        assert_eq!(pit.read(0x61) & 0x20, 0);
        clock.advance(Duration::from_millis(2));
        assert_eq!(pit.read(0x61) & 0x20, 0x20);
    }

    #[test]
    fn other_pit_ports_read_all_ones() {
        let (mut pit, _) = pit();
        assert_eq!(pit.read(0x43), 0xff);
        assert!(Pit::claims(0x42) && Pit::claims(0x43) && Pit::claims(0x61));
        assert!(!Pit::claims(0x40) && !Pit::claims(0x41));
    }

    #[test]
    fn cmos_reads_zero_at_the_data_port_and_drops_writes() {
        let mut cmos = CmosStub;
        cmos.write(0x70, 0x0a);
        cmos.write(0x71, 0x80);
        assert_eq!(cmos.read(0x71), Some(0));
        assert_eq!(cmos.read(0x70), None);
        assert!(CmosStub::claims(0x70) && CmosStub::claims(0x71) && !CmosStub::claims(0x72));
    }

    #[test]
    fn pm1a_control_reads_sci_en_and_never_slp_en() {
        let mut pm = Pm1a::new(0x600, 0x604, 5);
        assert_eq!(pm.read(0x604, 2), 1, "SCI_EN is always set");
        // SLP_EN with a sleep type that is not S5 is ignored and not stored.
        pm.write(0x604, 2, (1 << 13) | (3 << 10));
        assert!(!pm.powered_off());
        assert_eq!(pm.read(0x604, 2), (3 << 10) | 1);
        // Writing SCI_EN clear does not clear it.
        pm.write(0x604, 2, 0);
        assert_eq!(pm.read(0x604, 2), 1);
    }

    #[test]
    fn pm1a_s5_with_slp_en_powers_off_by_word_dword_or_byte_write() {
        for (size, port, value) in [
            (2u8, 0x604u16, (1u32 << 13) | (5 << 10) | 1),
            (4, 0x604, (1 << 13) | (5 << 10)),
            (1, 0x605, (1 << 5) | (5 << 2)),
        ] {
            let mut pm = Pm1a::new(0x600, 0x604, 5);
            // The sleep type alone, without SLP_EN, is only stored.
            pm.write(0x604, 2, 5 << 10);
            assert!(!pm.powered_off());
            pm.write(port, size, value);
            assert!(pm.powered_off(), "size {size} at {port:#x}");
        }
    }

    #[test]
    fn pm1a_status_clears_on_one_and_enable_stores() {
        let mut pm = Pm1a::new(0x600, 0x604, 5);
        pm.write(0x602, 2, 0x0501);
        assert_eq!(pm.read(0x602, 2), 0x0501);
        assert_eq!(pm.read(0x600, 2), 0, "no status bit is ever set");
        assert!(pm.claims(0x603) && pm.claims(0x605) && !pm.claims(0x606) && !pm.claims(0x3f8));
    }

    #[test]
    fn sleep_regs_power_off_only_for_s5_with_slp_en() {
        let mut regs = SleepRegs::new(0x608, 0x609, 5);
        regs.write(0x608, 5 << 2);
        regs.write(0x608, (1 << 5) | (3 << 2));
        assert!(!regs.powered_off());
        assert_eq!(regs.read(0x608), 3 << 2);
        regs.write(0x609, 0xff);
        assert!(!regs.powered_off());
        regs.write(0x608, (1 << 5) | (5 << 2));
        assert!(regs.powered_off());
        assert!(regs.claims(0x609) && !regs.claims(0x60a));
    }
}
