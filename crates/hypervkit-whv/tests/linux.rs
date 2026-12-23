#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
//! First boot attempt of the host's WSL2 kernel in a partition: one processor, 256 MiB, a 16550 on port 0x3F8.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. The owner approved running it
//! in chat on 2026-12-17. Run on purpose: `cargo test -p hypervkit-whv --test linux -- --ignored --nocapture`.
//!
//! The kernel and initramfs are read from `C:\Program Files\WSL\tools` and never copied anywhere. No disk, no network.
//! Every exit is counted; the serial output is printed at the end. Unknown exits end the run and are printed.

use hypervkit_boot::boot::{self, BOOT_CS, BOOT_DS};
use hypervkit_ic::proto::{self as ic, IcHeader, IcVersion};
use hypervkit_mem::GuestMemory as ByteAccess;
use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::Ring;
use hypervkit_vmbus_protocol::message::{Offer, message_kind};
use hypervkit_whv::{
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
    let initrd = tiny_initrd();
    let command_line = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
    let cpus: u8 = std::env::var("HVMKIT_CPUS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let plan = boot::plan(&kernel, &initrd, command_line, RAM, cpus).expect("plan");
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
    partition
        .set_processor_count(u32::from(cpus))
        .expect("processor count");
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
    for vp in 0..u32::from(cpus) {
        partition.create_vp(vp).expect("create vp");
    }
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
    let devs = std::sync::Mutex::new(Devs::default());
    let ap_log = std::sync::Mutex::new(Vec::<String>::new());
    let mut hypercalls: BTreeMap<u64, u32> = BTreeMap::new();
    let mut exits = 0u32;
    let mut ticks = 0u32;
    let mut hypercall_log: Vec<String> = Vec::new();
    let mut channel_log: Vec<String> = Vec::new();
    let mut channels: Vec<Channel> = Vec::new();
    let mut host = Host::new(vec![
        Offer::new(HEARTBEAT_CLASS, [0x11; 16], 1),
        Offer::new(TIMESYNC_CLASS, [0x22; 16], 2),
    ]);
    let mut heartbeat_reply: Option<u64> = None;
    let mut timesync_replied = false;
    let mut outbox: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut ending = String::from("deadline");
    let canceller = partition.canceller();
    let finished = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while started.elapsed() < deadline
                && !finished.load(std::sync::atomic::Ordering::Acquire)
            {
                std::thread::sleep(Duration::from_millis(50));
                for vp in 0..u32::from(cpus) {
                    canceller.cancel(vp);
                }
            }
            for vp in 0..u32::from(cpus) {
                canceller.cancel(vp);
            }
        });
        for vp in 1..u32::from(cpus) {
            let (partition, devs, ap_log, finished) = (&partition, &devs, &ap_log, &finished);
            scope.spawn(move || {
                let mut seen = 0u32;
                let mut count = 0u64;
                loop {
                    if finished.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let exit = match partition.run_once(vp) {
                        Ok(Run::Exited(exit)) => exit,
                        Ok(Run::TimedOut(_)) => continue,
                        Err(error) => {
                            ap_log
                                .lock()
                                .expect("log")
                                .push(format!("vp {vp} run failed: {error:?}"));
                            break;
                        }
                    };
                    count += 1;
                    if seen < 12 {
                        seen += 1;
                        ap_log.lock().expect("log").push(format!(
                            "vp {vp} exit {} rip {:#x} len {} words {:x?}",
                            exit.reason, exit.rip, exit.instruction_length, exit.union_words
                        ));
                    }
                    let advance = exit.rip + u64::from(exit.instruction_length);
                    if exit.reason == EXIT_IO_PORT {
                        let rax = io_answer(
                            &mut devs.lock().expect("devs"),
                            exit.port,
                            &exit.union_words,
                        );
                        let _ = partition.set_registers(
                            vp,
                            &[
                                (reg::RAX, RegisterValue::from_u64(rax)),
                                (reg::RIP, RegisterValue::from_u64(advance)),
                            ],
                        );
                    } else if exit.reason == EXIT_HYPERCALL {
                        let _ = partition.set_registers(
                            vp,
                            &[
                                (reg::RAX, RegisterValue::from_u64(0)),
                                (reg::RIP, RegisterValue::from_u64(advance)),
                            ],
                        );
                    } else {
                        ap_log.lock().expect("log").push(format!(
                            "vp {vp} stops at exit {} after {count} exits",
                            exit.reason
                        ));
                        break;
                    }
                }
                ap_log
                    .lock()
                    .expect("log")
                    .push(format!("vp {vp} done after {count} exits"));
            });
        }
        loop {
            for ch in &mut channels {
                service(
                    &partition,
                    &mut memory,
                    ch,
                    &mut channel_log,
                    &mut heartbeat_reply,
                    &mut timesync_replied,
                );
            }
            if !channels.is_empty() {
                if let Some(message) = outbox.front() {
                    if partition.post_synic_message(0, 2, message).is_ok() {
                        channel_log.push(format!(
                            "host channel message {} (tick)",
                            u32::from_le_bytes([
                                message[16],
                                message[17],
                                message[18],
                                message[19]
                            ])
                        ));
                        outbox.pop_front();
                    }
                }
            }
            let run = partition.run_once(0);
            let exit = match run {
                Ok(Run::Exited(exit)) => exit,
                Ok(Run::TimedOut(_)) => {
                    if started.elapsed() >= deadline {
                        break;
                    }
                    ticks += 1;
                    continue;
                }
                Err(error) => {
                    ending = format!("run failed: {error:?}");
                    break;
                }
            };
            exits += 1;
            if let Some(message) = outbox.front() {
                match partition.post_synic_message(0, 2, message) {
                    Ok(()) => {
                        channel_log.push(format!(
                            "host channel message {}",
                            u32::from_le_bytes([
                                message[16],
                                message[17],
                                message[18],
                                message[19]
                            ])
                        ));
                        outbox.pop_front();
                    }
                    Err(error) => {
                        if channel_log.len() < 60 {
                            channel_log.push(format!("post failed: {error:?}"));
                        }
                    }
                }
            }
            let w = exit.union_words;
            if exit.reason == EXIT_IO_PORT {
                let rax = io_answer(&mut devs.lock().expect("devs"), exit.port, &w);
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
                if control & 0xffff == 0x5c && control & (1 << 16) == 0 {
                    // HvPostMessage: connection id u32 @0, message type u32 @8, payload size u32 @12, payload @16.
                    let input = memory
                        .read(usize::try_from(w[3]).unwrap_or(0), 16 + 240)
                        .unwrap_or_default();
                    if input.len() >= 20 {
                        let size = u32::from_le_bytes([input[12], input[13], input[14], input[15]])
                            as usize;
                        let payload = &input[16..(16 + size.min(240)).min(input.len())];
                        channel_log.push(format!(
                            "guest channel message {:?} ({size} bytes)",
                            message_kind(payload)
                        ));
                        for message in host.handle(payload) {
                            outbox.push_back(message.to_bytes().to_vec());
                        }
                        for open in host.channels() {
                            let relid = open.open.relid;
                            if channels.iter().all(|c| c.relid != relid) {
                                if let Some((send, recv)) = host.rings(relid) {
                                    channels.push(Channel {
                                        relid,
                                        send,
                                        recv,
                                        opened: Instant::now(),
                                        stage: 0,
                                    });
                                }
                            }
                        }
                    }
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
                while let Some(message) = outbox.front() {
                    match partition.post_synic_message(0, 2, message) {
                        Ok(()) => {
                            channel_log.push(format!(
                                "host channel message {}",
                                u32::from_le_bytes([
                                    message[16],
                                    message[17],
                                    message[18],
                                    message[19]
                                ])
                            ));
                            outbox.pop_front();
                        }
                        Err(error) => {
                            channel_log.push(format!("post failed: {error:?}"));
                            break;
                        }
                    }
                }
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
    eprintln!(
        "channels: {:?} ticks {ticks}",
        channels
            .iter()
            .map(|c| (c.relid, c.stage, c.opened.elapsed()))
            .collect::<Vec<_>>()
    );
    let devs = devs.into_inner().expect("devs");
    let (uart, ports) = (&devs.uart, &devs.ports);
    eprintln!("io ports (port: count): {ports:x?}");
    for line in ap_log.lock().expect("log").iter() {
        eprintln!("ap: {line}");
    }
    eprintln!("hypercall codes (code: count): {hypercalls:x?}");
    for line in &channel_log {
        eprintln!("vmbus: {line}");
    }
    for line in &hypercall_log {
        eprintln!("hypercall: {line}");
    }
    eprintln!("----- serial output ({} bytes) -----", uart.output.len());
    eprintln!("{}", String::from_utf8_lossy(&uart.output));
    eprintln!("----- end -----");
    assert_eq!(
        hypercalls.get(&0x5d).copied().unwrap_or(0),
        4,
        "the guest should signal the host once per reply with HvSignalEvent"
    );
    assert!(
        timesync_replied,
        "the guest never answered the time-sync message with status 0"
    );
    assert_eq!(
        heartbeat_reply,
        Some(2),
        "the guest should answer the heartbeat with the sequence number plus one (see the vmbus lines above)"
    );
}

/// The heartbeat device class, as the mixed-endian bytes of 57164f39-9115-4e78-ab55-382f3bd5422d.
const HEARTBEAT_CLASS: [u8; 16] = [
    0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42, 0x2d,
];

/// IC message type of time synchronisation (0 negotiate, 1 heartbeat, 2 KVP, 3 shutdown, 4 time sync, 5 VSS, 7 guest service).
const TIMESYNC_TYPE: u16 = 4;

/// The time-sync device class, as the mixed-endian bytes of 9527e630-d0ae-497b-adce-e80ab0175caf.
const TIMESYNC_CLASS: [u8; 16] = [
    0x30, 0xe6, 0x27, 0x95, 0xae, 0xd0, 0x7b, 0x49, 0xad, 0xce, 0xe8, 0x0a, 0xb0, 0x17, 0x5c, 0xaf,
];

/// One opened VMBus channel, from the host's side: the guest's send ring is read, its receive ring is written.
struct Channel {
    relid: u32,
    send: Ring,
    recv: Ring,
    opened: Instant,
    stage: u8,
}

/// Guest memory as the ring code sees it.
struct Mem<'a>(&'a mut GuestMemory);

impl ByteAccess for Mem<'_> {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(bytes) = ByteAccess::read_vec(self, gpa, buf.len()) else {
            return false;
        };
        buf.copy_from_slice(&bytes);
        true
    }

    fn read_vec(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        self.0.read(usize::try_from(gpa).ok()?, len)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        match usize::try_from(gpa) {
            Ok(at) => self.0.write(at, bytes),
            Err(_) => false,
        }
    }
}

/// Raises the channel's event flag in SINT 2 (the hypervisor owns the SIEFP page) and logs the result.
fn signal(partition: &Partition, relid: u32, log: &mut Vec<String>) {
    let result = partition.signal_synic_event(0, 2, u16::try_from(relid).expect("relid"));
    log.push(format!("signal event flag {relid}: {result:?}"));
}

/// Linux hv_utils reads the IC header after an 8-byte pipe header: flags (1) and the message size.
fn pipe(message: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8 + message.len());
    packet.extend_from_slice(&1u32.to_le_bytes());
    packet.extend_from_slice(&u32::try_from(message.len()).expect("size").to_le_bytes());
    packet.extend_from_slice(message);
    packet
}

fn request(kind: u16, frame: (u16, u16), message: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut header = IcHeader::request(kind, u16::try_from(payload.len()).expect("size"), 1);
    header.frame = IcVersion::new(frame.0, frame.1);
    header.message = IcVersion::new(message.0, message.1);
    pipe(&ic::write_packet(&header, payload).expect("ic packet"))
}

fn service(
    partition: &Partition,
    memory: &mut GuestMemory,
    ch: &mut Channel,
    log: &mut Vec<String>,
    heartbeat_reply: &mut Option<u64>,
    timesync_replied: &mut bool,
) {
    if ch.stage == 0 && ch.opened.elapsed() > Duration::from_millis(300) {
        // The Linux-observed negotiation request: frame 1.0 / message 0.0 header, offers 1.0, 3.0 and 3.0, 4.0.
        let message = ic::negotiate::request_packet(
            ic::IcProfile::LinuxObserved,
            &[IcVersion::new(1, 0), IcVersion::new(3, 0)],
            &[IcVersion::new(3, 0), IcVersion::new(4, 0)],
            1,
        )
        .expect("negotiate packet");
        let packet = pipe(&message);
        let wrote = ch.recv.write(&mut Mem(memory), &packet);
        log.push(format!("ic negotiate written: {wrote}"));
        signal(partition, ch.relid, log);
        ch.stage = 1;
    }
    if ch.stage >= 1 {
        for packet in ch.send.read(&mut Mem(memory)) {
            log.push(format!(
                "guest ring packet {:02x?}",
                &packet[..packet.len().min(64)]
            ));
            let Ok(header) = IcHeader::parse_prefix(&packet[16 + 8..]) else {
                continue;
            };
            log.push(format!("ic reply header {header:?}"));
            if ch.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE && ch.relid == 2 {
                // ictimesync_ref_data: the 22 bytes of the Linux-observed sample (flags 1 = sync).
                let payload = ic::timesync::TimeSample::LEGACY.to_payload();
                let packet = request(TIMESYNC_TYPE, (3, 0), (4, 0), &payload);
                let wrote = ch.recv.write(&mut Mem(memory), &packet);
                log.push(format!("ic timesync written: {wrote}"));
                signal(partition, ch.relid, log);
                ch.stage = 2;
            } else if ch.stage == 2 && ch.relid == 2 && header.msg_type == TIMESYNC_TYPE {
                *timesync_replied = header.status == 0;
                log.push(format!("timesync reply flags {}", header.flags));
                ch.stage = 3;
            } else if ch.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE {
                let payload = ic::heartbeat::build_request(1);
                let packet = request(ic::heartbeat::MESSAGE_TYPE, (3, 0), (3, 0), &payload);
                let wrote = ch.recv.write(&mut Mem(memory), &packet);
                log.push(format!("ic heartbeat written: {wrote}"));
                signal(partition, ch.relid, log);
                ch.stage = 2;
            } else if ch.stage == 2 && header.msg_type == ic::heartbeat::MESSAGE_TYPE {
                *heartbeat_reply = ic::heartbeat::seq(
                    &packet[16 + 8 + ic::HEADER_SIZE
                        ..16 + 8 + ic::HEADER_SIZE + ic::heartbeat::PAYLOAD_SIZE],
                )
                .ok();
                log.push(format!("heartbeat reply seq {heartbeat_reply:?}"));
                ch.stage = 3;
            }
        }
    }
}

/// An initramfs of one file, `/init`: a static ELF that sleeps forever, so the kernel stays up.
fn tiny_initrd() -> Vec<u8> {
    let code: [u8; 9] = [0xb8, 0x22, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf5]; // mov eax,34 (pause); syscall; jmp
    let mut elf = Vec::new();
    elf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf.extend_from_slice(&2u16.to_le_bytes()); // executable
    elf.extend_from_slice(&0x3eu16.to_le_bytes()); // x86-64
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&(0x40_0000u64 + 0x78).to_le_bytes()); // entry
    elf.extend_from_slice(&64u64.to_le_bytes()); // program headers
    elf.extend_from_slice(&0u64.to_le_bytes()); // no sections
    elf.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 56, 1, 0, 0, 0] {
        elf.extend_from_slice(&v.to_le_bytes());
    }
    elf.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf.extend_from_slice(&5u32.to_le_bytes()); // R+X
    elf.extend_from_slice(&0u64.to_le_bytes());
    elf.extend_from_slice(&0x40_0000u64.to_le_bytes());
    elf.extend_from_slice(&0x40_0000u64.to_le_bytes());
    let size = 0x78u64 + code.len() as u64;
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&0x1000u64.to_le_bytes());
    elf.extend_from_slice(&code);
    let mut cpio = Vec::new();
    for (name, mode, data) in [
        ("init", 0o100_755u32, elf.as_slice()),
        ("TRAILER!!!", 0, &[][..]),
    ] {
        let name_bytes = [name.as_bytes(), &[0]].concat();
        let fields = [
            1,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name_bytes.len() as u32,
            0,
        ];
        cpio.extend_from_slice(b"070701");
        for f in fields {
            cpio.extend_from_slice(format!("{f:08X}").as_bytes());
        }
        cpio.extend_from_slice(&name_bytes);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
        cpio.extend_from_slice(data);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
    }
    cpio
}

/// The port devices, shared by every processor's thread.
#[derive(Default)]
struct Devs {
    uart: Uart,
    pit: Pit,
    ports: BTreeMap<u16, u32>,
}

/// Answers one I/O port exit and returns the new RAX.
fn io_answer(devs: &mut Devs, port: u16, w: &[u64; 8]) -> u64 {
    let info = (w[2] >> 32) as u32;
    let write = info & 1 == 1;
    let size = (info >> 1) & 7;
    *devs.ports.entry(port).or_default() += 1;
    let mut rax = w[4];
    if (0x3f8..0x400).contains(&port) {
        if write {
            devs.uart.write(port - 0x3f8, rax as u8);
        } else {
            rax = (rax & !0xff) | u64::from(devs.uart.read(port - 0x3f8));
        }
    } else if matches!(port, 0x42 | 0x43 | 0x61) {
        if write {
            devs.pit.write(port, rax as u8);
        } else {
            rax = (rax & !0xff) | u64::from(devs.pit.read(port));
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
    rax
}
