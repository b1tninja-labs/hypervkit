#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
//! First boot attempt of the host's WSL2 kernel in a partition: one processor, 256 MiB, a 16550 on port 0x3F8.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. The owner approved running it
//! in chat on 2026-12-17. Run on purpose: `cargo test -p hvworker-sys --test linux -- --ignored --nocapture`.
//!
//! The kernel and initramfs are read from `C:\Program Files\WSL\tools` and never copied anywhere. No disk, no network.
//! Every exit is counted; the serial output is printed at the end. Unknown exits end the run and are printed.

use hvworker_boot::boot::{self, BOOT_CS, BOOT_DS};
use hvworker_sys::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run,
    hypervisor_present, reg,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
const EXITS: u64 = (1 << 5) | (1 << 10);
const RAM: u64 = 256 << 20;

fn features_buffer(bits: u64) -> [u8; 16] {
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&bits.to_le_bytes());
    buffer
}

#[derive(Default)]
struct Uart {
    regs: [u8; 8],
    output: Vec<u8>,
}

impl Uart {
    fn write(&mut self, offset: u16, value: u8) {
        if offset == 0 && self.regs[3] & 0x80 == 0 {
            self.output.push(value);
        } else {
            self.regs[usize::from(offset)] = value;
        }
    }

    fn read(&self, offset: u16) -> u8 {
        match offset {
            2 => 0x01, // IIR: no interrupt pending
            5 => 0x60, // LSR: transmitter holding register and shift register empty
            _ => self.regs[usize::from(offset)],
        }
    }
}

/// A 8254-style timer for channel 2 (the only one the kernel's TSC calibration uses), counting down at 1.193182 MHz of
/// host time from the moment the count is loaded, and port 0x61 with its gate, speaker and OUT2 bits.
#[derive(Default)]
struct Pit {
    reload: u16,
    loaded: Option<Instant>,
    write_high: bool,
    read_high: bool,
    latched: Option<u16>,
    port61: u8,
    toggle: bool,
}

impl Pit {
    const HZ: f64 = 1_193_182.0;

    fn ticks(&self) -> u64 {
        self.loaded
            .map_or(0, |at| (at.elapsed().as_secs_f64() * Self::HZ) as u64)
    }

    fn count(&self) -> u16 {
        let ticks = self.ticks();
        (u64::from(self.reload).wrapping_sub(ticks) & 0xffff) as u16
    }

    fn write(&mut self, port: u16, value: u8) {
        match port {
            0x43 => {
                // Channel select in bits 7-6, access mode in bits 5-4 (0 means latch).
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
                    self.loaded = Some(Instant::now());
                } else {
                    self.reload = (self.reload & 0xff00) | u16::from(value);
                }
                self.write_high = !self.write_high;
            }
            0x61 => self.port61 = value & 0x0f,
            _ => {}
        }
    }

    fn read(&mut self, port: u16) -> u8 {
        match port {
            0x42 => {
                let value = self.latched.unwrap_or_else(|| self.count());
                let byte = if self.read_high {
                    (value >> 8) as u8
                } else {
                    value as u8
                };
                if self.read_high {
                    self.latched = None;
                }
                self.read_high = !self.read_high;
                byte
            }
            0x61 => {
                self.toggle = !self.toggle;
                let expired = self.loaded.is_some() && self.ticks() >= u64::from(self.reload);
                self.port61 | (u8::from(self.toggle) << 4) | (u8::from(expired) << 5)
            }
            _ => 0xff,
        }
    }
}

#[test]
#[ignore = "boots the host's WSL2 kernel in a hypervisor partition for up to a minute; run on purpose"]
fn the_host_kernel_boots_far_enough_to_print() {
    assert_eq!(hypervisor_present(), Ok(true));
    let kernel = std::fs::read(r"C:\Program Files\WSL\tools\kernel").expect("kernel");
    let initrd = std::fs::read(r"C:\Program Files\WSL\tools\initrd.img").expect("initrd");
    let command_line = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
    let plan = boot::plan(&kernel, &initrd, command_line, RAM, 1).expect("plan");
    let mut memory =
        GuestMemory::new(usize::try_from(RAM).unwrap()).expect("256 MiB of host memory");
    for segment in &plan.segments {
        assert!(
            memory.write(usize::try_from(segment.gpa).unwrap(), &segment.bytes),
            "segment at {:#x}",
            segment.gpa
        );
    }
    drop(kernel);
    drop(initrd);

    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("apic mode");
    // The widest mask first; keep the first that setup accepts is not possible on one partition, so the mask is fixed here
    // from the earlier mask tests: present, Hv1, run time, reference counter, SynIC, timers, interrupt control, hypercall
    // MSRs, VP index.
    let mask: u64 = 0x0040_05ff;
    partition
        .set_property_raw(SYNTHETIC_FEATURES_BANKS, &features_buffer(mask))
        .expect("features");
    partition
        .set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes())
        .expect("exits");
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    let e = plan.entry;
    partition
        .set_registers(
            0,
            &[
                (reg::CR0, RegisterValue::from_u64(e.cr0)),
                (reg::CR3, RegisterValue::from_u64(e.cr3)),
                (reg::CR4, RegisterValue::from_u64(e.cr4)),
                (reg::EFER, RegisterValue::from_u64(e.efer)),
                (reg::GDTR, RegisterValue::table(e.gdt_base, e.gdt_limit)),
                (
                    reg::CS,
                    RegisterValue::segment(0, 0xffff_ffff, BOOT_CS, 0xA09B),
                ),
                (
                    reg::DS,
                    RegisterValue::segment(0, 0xffff_ffff, BOOT_DS, 0xC093),
                ),
                (
                    reg::ES,
                    RegisterValue::segment(0, 0xffff_ffff, BOOT_DS, 0xC093),
                ),
                (
                    reg::SS,
                    RegisterValue::segment(0, 0xffff_ffff, BOOT_DS, 0xC093),
                ),
                (reg::RSI, RegisterValue::from_u64(e.rsi)),
                (reg::RFLAGS, RegisterValue::from_u64(2)),
                (reg::RIP, RegisterValue::from_u64(e.rip)),
            ],
        )
        .expect("registers");

    let started = Instant::now();
    let deadline = Duration::from_secs(60);
    let mut uart = Uart::default();
    let mut pit = Pit::default();
    let mut ports: BTreeMap<u16, u32> = BTreeMap::new();
    let mut hypercalls: BTreeMap<u64, u32> = BTreeMap::new();
    let mut exits = 0u32;
    let mut hypercall_log: Vec<String> = Vec::new();
    let mut ending = String::from("deadline");
    let canceller = partition.canceller();
    let finished = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while started.elapsed() < deadline
                && !finished.load(std::sync::atomic::Ordering::Acquire)
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            canceller.cancel(0);
        });
        loop {
            let run = partition.run_once(0);
            let exit = match run {
                Ok(Run::Exited(exit)) => exit,
                Ok(Run::TimedOut(_)) => break,
                Err(error) => {
                    ending = format!("run failed: {error:?}");
                    break;
                }
            };
            exits += 1;
            let w = exit.union_words;
            if exit.reason == EXIT_IO_PORT {
                let info = (w[2] >> 32) as u32;
                let write = info & 1 == 1;
                let size = (info >> 1) & 7;
                let port = exit.port;
                *ports.entry(port).or_default() += 1;
                let mut rax = w[4];
                if (0x3f8..0x400).contains(&port) {
                    if write {
                        uart.write(port - 0x3f8, rax as u8);
                    } else {
                        rax = (rax & !0xff) | u64::from(uart.read(port - 0x3f8));
                    }
                } else if matches!(port, 0x42 | 0x43 | 0x61) {
                    if write {
                        pit.write(port, rax as u8);
                    } else {
                        rax = (rax & !0xff) | u64::from(pit.read(port));
                    }
                } else if port == 0x71 && !write {
                    rax &= !0xff; // CMOS reads as zero, so the update-in-progress bit never sticks
                } else if !write {
                    let mask = match size {
                        1 => 0xff,
                        2 => 0xffff,
                        _ => 0xffff_ffff,
                    };
                    rax |= mask; // a port nobody answers reads as all ones
                }
                partition
                    .set_registers(
                        0,
                        &[
                            (reg::RAX, RegisterValue::from_u64(rax)),
                            (
                                reg::RIP,
                                RegisterValue::from_u64(
                                    exit.rip + u64::from(exit.instruction_length),
                                ),
                            ),
                        ],
                    )
                    .expect("answer port");
            } else if exit.reason == EXIT_HYPERCALL {
                // The 64-bit hypercall ABI: control in RCX (code in the low 16 bits, fast bit 16), input GPA in RDX.
                let control = w[2];
                *hypercalls.entry(control & 0xffff).or_default() += 1;
                if hypercall_log.len() < 16 {
                    let input = if control & (1 << 16) == 0 {
                        memory
                            .read(usize::try_from(w[3]).unwrap_or(0), 48)
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    hypercall_log.push(format!(
                        "control {control:#x} rdx {:#x} input {input:02x?}",
                        w[3]
                    ));
                }
                partition
                    .set_registers(
                        0,
                        &[
                            (reg::RAX, RegisterValue::from_u64(0)),
                            (
                                reg::RIP,
                                RegisterValue::from_u64(
                                    exit.rip + u64::from(exit.instruction_length),
                                ),
                            ),
                        ],
                    )
                    .expect("answer hypercall");
            } else if exit.reason == EXIT_HALT {
                ending = format!("halt at rip {:#x}", exit.rip);
                break;
            } else {
                ending = format!("unhandled exit {exit:x?}");
                break;
            }
        }
        finished.store(true, std::sync::atomic::Ordering::Release);
    });
    drop(partition);
    drop(memory);
    eprintln!(
        "ended: {ending} after {exits} exits, {:?}",
        started.elapsed()
    );
    eprintln!("io ports (port: count): {ports:x?}");
    eprintln!("hypercall codes (code: count): {hypercalls:x?}");
    for line in &hypercall_log {
        eprintln!("hypercall: {line}");
    }
    eprintln!("----- serial output ({} bytes) -----", uart.output.len());
    eprintln!("{}", String::from_utf8_lossy(&uart.output));
    eprintln!("----- end -----");
}
