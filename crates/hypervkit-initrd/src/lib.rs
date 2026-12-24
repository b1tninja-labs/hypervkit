//! Small initramfs archives (newc cpio), built in memory, whose `/init` is a hand-assembled static program: a sleeper,
//! writers and probes for the console, the network and KVP. This module holds the sleeper, the console writer, the raw
//! frame sender, the shutdown helpers and the KVP daemon; [`net`] the network probe, [`tty`] the serial echo, [`replay`] the early-log copy, and
//! [`catalog`] names them all for the `hypervkit-initrd` tool.

#![allow(clippy::doc_markdown)] // port numbers and register names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod catalog;
pub mod net;
pub mod replay;
pub mod tty;

/// The code at the entry point: `mov eax, 34` (`pause`), `syscall`, `jmp` back.
const CODE: [u8; 9] = [0xb8, 0x22, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf5];

/// Size of the ELF header and the one program header.
const HEADERS: u64 = 0x78;

/// Load address of the program.
const LOAD_ADDRESS: u64 = 0x40_0000;

fn sleeper_elf() -> Vec<u8> {
    elf(&CODE)
}

/// A static x86-64 ELF whose only segment holds `code`, entered at its first byte.
pub(crate) fn elf(code: &[u8]) -> Vec<u8> {
    elf_with_flags(code, 5)
}

/// As [`elf`], with the segment's `p_flags` (4 read, 2 write, 1 execute).
pub(crate) fn elf_with_flags(code: &[u8], flags: u32) -> Vec<u8> {
    let mut elf = Vec::new();
    elf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf.extend_from_slice(&2u16.to_le_bytes()); // executable
    elf.extend_from_slice(&0x3eu16.to_le_bytes()); // x86-64
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&(LOAD_ADDRESS + HEADERS).to_le_bytes()); // entry
    elf.extend_from_slice(&64u64.to_le_bytes()); // program headers
    elf.extend_from_slice(&0u64.to_le_bytes()); // no sections
    elf.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 56, 1, 0, 0, 0] {
        elf.extend_from_slice(&v.to_le_bytes());
    }
    elf.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf.extend_from_slice(&flags.to_le_bytes());
    elf.extend_from_slice(&0u64.to_le_bytes());
    elf.extend_from_slice(&LOAD_ADDRESS.to_le_bytes());
    elf.extend_from_slice(&LOAD_ADDRESS.to_le_bytes());
    let size = HEADERS + u64::try_from(code.len()).unwrap_or(0);
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&0x1000u64.to_le_bytes());
    elf.extend_from_slice(code);
    elf
}

fn pad4(cpio: &mut Vec<u8>) {
    while cpio.len() % 4 != 0 {
        cpio.push(0);
    }
}

/// One archive member: name, mode, device number (major, minor) for a device node, contents.
type Member<'a> = (&'a str, u32, (u32, u32), &'a [u8]);

/// A newc cpio archive of `members`, ended by the trailer.
pub(crate) fn cpio(members: &[Member<'_>]) -> Vec<u8> {
    let mut cpio = Vec::new();
    let trailer: Member<'_> = ("TRAILER!!!", 0, (0, 0), &[]);
    for (index, (name, mode, rdev, data)) in members.iter().chain([&trailer]).enumerate() {
        let name_bytes = [name.as_bytes(), &[0]].concat();
        let field = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let fields = [
            field(index + 1),
            *mode,
            0,
            0,
            1,
            0,
            field(data.len()),
            0,
            0,
            rdev.0,
            rdev.1,
            field(name_bytes.len()),
            0,
        ];
        cpio.extend_from_slice(b"070701");
        for f in fields {
            cpio.extend_from_slice(format!("{f:08X}").as_bytes());
        }
        cpio.extend_from_slice(&name_bytes);
        pad4(&mut cpio);
        cpio.extend_from_slice(data);
        pad4(&mut cpio);
    }
    cpio
}

/// An initramfs (newc cpio) of one file, `/init`: a static x86-64 ELF that sleeps forever, so the kernel stays up
/// instead of panicking when its init exits.
#[must_use]
pub fn sleeper_initrd() -> Vec<u8> {
    cpio(&[("init", 0o100_755, (0, 0), &sleeper_elf())])
}

/// The path `/init` opens: the first `hvc` console, which is what the `virtio_console` driver registers without the
/// multiport feature (character device 229:0).
const HVC_PATH: &[u8] = b"/dev/hvc0\0";

/// The code of the console writer: `open("/dev/hvc0", O_WRONLY)`, then `write(fd, message, len)`, then sleep forever.
/// Position independent (`lea` against `rip`); the path and the message follow the code.
fn hvc_writer_code(message: &[u8]) -> Vec<u8> {
    const OPEN: [u8; 5] = [0xb8, 2, 0, 0, 0]; // mov eax, 2 (open)
    const LEA_RDI: [u8; 3] = [0x48, 0x8d, 0x3d]; // lea rdi, [rip + rel32]
    let mut code = Vec::new();
    code.extend_from_slice(&OPEN);
    code.extend_from_slice(&LEA_RDI);
    let path_field = code.len();
    code.extend_from_slice(&[0; 4]);
    code.extend_from_slice(&[0xbe, 1, 0, 0, 0]); // mov esi, O_WRONLY
    code.extend_from_slice(&[0x31, 0xd2]); // xor edx, edx
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&[0x48, 0x89, 0xc7]); // mov rdi, rax
    code.extend_from_slice(&[0xb8, 1, 0, 0, 0]); // mov eax, 1 (write)
    code.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + rel32]
    let message_field = code.len();
    code.extend_from_slice(&[0; 4]);
    code.push(0xba); // mov edx, len
    code.extend_from_slice(&u32::try_from(message.len()).unwrap_or(0).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&CODE); // pause forever
    let path_at = code.len();
    code.extend_from_slice(HVC_PATH);
    let message_at = code.len();
    code.extend_from_slice(message);
    let rel = |target: usize, field_at: usize| {
        i32::try_from(target).unwrap_or(0) - i32::try_from(field_at + 4).unwrap_or(0)
    };
    let to_path = rel(path_at, path_field);
    let to_message = rel(message_at, message_field);
    code[path_field..path_field + 4].copy_from_slice(&to_path.to_le_bytes());
    code[message_field..message_field + 4].copy_from_slice(&to_message.to_le_bytes());
    code
}

/// An initramfs with a `/dev/hvc0` device node (character device 229:0) and an `/init` that writes `message` to it
/// with `open` and `write` system calls, then sleeps forever. No libc, no shell.
#[must_use]
pub fn hvc_writer_initrd(message: &[u8]) -> Vec<u8> {
    cpio(&[
        ("dev", 0o040_755, (0, 0), &[]),
        ("dev/hvc0", 0o020_600, (229, 0), &[]),
        ("init", 0o100_755, (0, 0), &elf(&hvc_writer_code(message))),
    ])
}

/// The EtherType of the frame [`net_sender_initrd`]'s init sends: 0x88B5, IEEE 802 "local experimental ethertype 1"
/// (unconfirmed: from the author's memory, not read from a source).
pub const NET_PROBE_ETHERTYPE: u16 = 0x88b5;
/// The destination MAC of that frame (locally administered).
pub const NET_PROBE_DST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
/// Its source MAC: the address of `hypervkit-monitor`'s virtio-net device (its `pci_host::NET_MAC`; a test there keeps
/// the two equal).
pub const NET_PROBE_SRC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
/// Its payload.
const NET_PROBE_PAYLOAD: &[u8] = b"hvmkit raw frame over virtio-net";

/// The Ethernet frame the init of [`net_sender_initrd`] sends once a second: [`NET_PROBE_DST`], [`NET_PROBE_SRC`],
/// [`NET_PROBE_ETHERTYPE`], the payload, zero padding to 60 bytes (the minimum without the frame check sequence).
#[must_use]
pub fn net_probe_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&NET_PROBE_DST);
    frame.extend_from_slice(&NET_PROBE_SRC);
    frame.extend_from_slice(&NET_PROBE_ETHERTYPE.to_be_bytes());
    frame.extend_from_slice(NET_PROBE_PAYLOAD);
    frame.resize(frame.len().max(60), 0);
    frame
}

/// Where a `rip`-relative field points: a piece of the data that follows the code.
#[derive(Clone, Copy)]
enum Data {
    IfrUp,
    IfrIndex,
    SockAddr,
    Timespec,
    Frame,
}

/// The code of the network sender: open a raw packet socket, bring `eth0` up (`SIOCSIFFLAGS`), look up its index
/// (`SIOCGIFINDEX`), then once a second `sendto` the probe frame on that interface. No error is checked: the host sees
/// what arrived. The data follows the code and is written to (the index goes into the address), so the segment is
/// writable ([`net_sender_initrd`]).
fn net_sender_code() -> Vec<u8> {
    const LEA_RSI: [u8; 3] = [0x48, 0x8d, 0x35];
    const LEA_RDX: [u8; 3] = [0x48, 0x8d, 0x15];
    const LEA_RDI: [u8; 3] = [0x48, 0x8d, 0x3d];
    const LEA_R8: [u8; 3] = [0x4c, 0x8d, 0x05];
    const SYSCALL: [u8; 2] = [0x0f, 0x05];
    const MOV_RDI_R12: [u8; 3] = [0x4c, 0x89, 0xe7];
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFINDEX: u32 = 0x8933;
    const IFINDEX_AT: u32 = 16; // ifr_ifindex in struct ifreq
    let frame = net_probe_frame();
    let mut code: Vec<u8> = Vec::new();
    let mut fixups: Vec<(usize, Data, u32)> = Vec::new();
    // Emits `prefix` and a rel32 to `target` (+ `extra`).
    let mut reference = |code: &mut Vec<u8>, prefix: &[u8], target: Data, extra: u32| {
        code.extend_from_slice(prefix);
        fixups.push((code.len(), target, extra));
        code.extend_from_slice(&[0; 4]);
    };
    let imm = |code: &mut Vec<u8>, opcode: u8, value: u32| {
        code.push(opcode);
        code.extend_from_slice(&value.to_le_bytes());
    };
    // r12 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_...)).
    imm(&mut code, 0xb8, 41);
    imm(&mut code, 0xbf, 17);
    imm(&mut code, 0xbe, 3);
    imm(&mut code, 0xba, u32::from(NET_PROBE_ETHERTYPE.swap_bytes()));
    code.extend_from_slice(&SYSCALL);
    code.extend_from_slice(&[0x49, 0x89, 0xc4]); // mov r12, rax
    // ioctl(r12, SIOCSIFFLAGS, &ifr_up)
    imm(&mut code, 0xb8, 16);
    code.extend_from_slice(&MOV_RDI_R12);
    imm(&mut code, 0xbe, SIOCSIFFLAGS);
    reference(&mut code, &LEA_RDX, Data::IfrUp, 0);
    code.extend_from_slice(&SYSCALL);
    // ioctl(r12, SIOCGIFINDEX, &ifr_index); sockaddr.ifindex = ifr_index.ifindex
    imm(&mut code, 0xb8, 16);
    code.extend_from_slice(&MOV_RDI_R12);
    imm(&mut code, 0xbe, SIOCGIFINDEX);
    reference(&mut code, &LEA_RDX, Data::IfrIndex, 0);
    code.extend_from_slice(&SYSCALL);
    reference(&mut code, &[0x8b, 0x05], Data::IfrIndex, IFINDEX_AT); // mov eax, [ifr_index + 16]
    reference(&mut code, &[0x89, 0x05], Data::SockAddr, 4); // mov [sockaddr + 4], eax
    // loop: sendto(r12, frame, len, 0, &sockaddr, 20); nanosleep(&one_second, 0)
    let top = code.len();
    imm(&mut code, 0xb8, 44);
    code.extend_from_slice(&MOV_RDI_R12);
    reference(&mut code, &LEA_RSI, Data::Frame, 0);
    imm(&mut code, 0xba, u32::try_from(frame.len()).unwrap_or(60));
    code.extend_from_slice(&[0x45, 0x31, 0xd2]); // xor r10d, r10d
    reference(&mut code, &LEA_R8, Data::SockAddr, 0);
    code.extend_from_slice(&[0x41, 0xb9]); // mov r9d, sizeof(sockaddr_ll) up to the address
    code.extend_from_slice(&20u32.to_le_bytes());
    code.extend_from_slice(&SYSCALL);
    imm(&mut code, 0xb8, 35);
    reference(&mut code, &LEA_RDI, Data::Timespec, 0);
    code.extend_from_slice(&[0x31, 0xf6]); // xor esi, esi
    code.extend_from_slice(&SYSCALL);
    code.push(0xe9); // jmp top
    let back = i32::try_from(top).unwrap_or(0) - i32::try_from(code.len() + 4).unwrap_or(0);
    code.extend_from_slice(&back.to_le_bytes());

    let ifr = |flags: u16| {
        let mut ifr = [0u8; 40];
        ifr[..5].copy_from_slice(b"eth0\0");
        ifr[16..18].copy_from_slice(&flags.to_le_bytes());
        ifr
    };
    let at = |code: &mut Vec<u8>, bytes: &[u8]| {
        let place = code.len();
        code.extend_from_slice(bytes);
        place
    };
    let ifr_up = at(&mut code, &ifr(1)); // IFF_UP
    let ifr_index = at(&mut code, &ifr(0));
    let mut sockaddr = [0u8; 24];
    sockaddr[..2].copy_from_slice(&17u16.to_le_bytes()); // AF_PACKET
    sockaddr[2..4].copy_from_slice(&NET_PROBE_ETHERTYPE.to_be_bytes());
    sockaddr[11] = 6; // sll_halen
    sockaddr[12..18].copy_from_slice(&NET_PROBE_DST);
    let sockaddr_at = at(&mut code, &sockaddr);
    let mut timespec = [0u8; 16];
    timespec[..8].copy_from_slice(&1u64.to_le_bytes()); // one second
    let timespec_at = at(&mut code, &timespec);
    let frame_at = at(&mut code, &frame);
    for (field_at, target, extra) in fixups {
        let place = match target {
            Data::IfrUp => ifr_up,
            Data::IfrIndex => ifr_index,
            Data::SockAddr => sockaddr_at,
            Data::Timespec => timespec_at,
            Data::Frame => frame_at,
        };
        let rel = i32::try_from(place).unwrap_or(0) + i32::try_from(extra).unwrap_or(0)
            - i32::try_from(field_at + 4).unwrap_or(0);
        code[field_at..field_at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code
}

/// An initramfs of one file, `/init`: a static x86-64 ELF that brings `eth0` up and sends [`net_probe_frame`] on it
/// through an `AF_PACKET` socket once a second, with raw system calls (no libc, no shell, no device nodes: the
/// ioctls and the socket need none). The segment is readable, writable and executable because the program keeps its
/// data and patches the interface index into it.
#[must_use]
pub fn net_sender_initrd() -> Vec<u8> {
    cpio(&[(
        "init",
        0o100_755,
        (0, 0),
        &elf_with_flags(&net_sender_code(), 7),
    )])
}

/// The path the shutdown helpers write their marker to: the kernel log device (character device 1:11). A write to it is
/// a `printk`, which the kernel sends to the serial console at once. The first version wrote to `/dev/console` (the tty)
/// and the marker never appeared: a tty write is queued for the serial driver, which sends it from the transmitter-empty
/// interrupt, and the machine halted before that ran (`docs/vmbus-observed.md`). The kernel runs `/sbin/poweroff` with no
/// standard streams, so the helper opens the device itself.
const KMSG_PATH: &[u8] = b"/dev/kmsg\0";

/// `reboot(2)`'s two magic numbers.
const REBOOT_MAGIC1: u32 = 0xfee1_dead;
const REBOOT_MAGIC2: u32 = 672_274_793;
/// `LINUX_REBOOT_CMD_POWER_OFF`.
pub const REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
/// `LINUX_REBOOT_CMD_RESTART`.
pub const REBOOT_CMD_RESTART: u32 = 0x0123_4567;

/// The code of a shutdown helper: `open("/dev/kmsg", O_WRONLY)`, `write(fd, marker, len)`, then
/// `reboot(0xfee1dead, 0x28121969, command, 0)`, then sleep forever (the call returns when the kernel has no way to
/// power the machine off). Position independent; the path and the marker follow the code.
pub(crate) fn shutdown_helper_code(marker: &[u8], command: u32) -> Vec<u8> {
    let mut code = vec![0xb8, 2, 0, 0, 0, 0x48, 0x8d, 0x3d]; // mov eax, 2 (open); lea rdi, [rip + rel32]
    let path_field = code.len();
    code.extend_from_slice(&[0; 4]);
    code.extend_from_slice(&[0xbe, 1, 0, 0, 0]); // mov esi, O_WRONLY
    code.extend_from_slice(&[0x31, 0xd2]); // xor edx, edx
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&[0x48, 0x89, 0xc7]); // mov rdi, rax
    code.extend_from_slice(&[0xb8, 1, 0, 0, 0]); // mov eax, 1 (write)
    code.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + rel32]
    let marker_field = code.len();
    code.extend_from_slice(&[0; 4]);
    code.push(0xba); // mov edx, len
    code.extend_from_slice(&u32::try_from(marker.len()).unwrap_or(0).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&[0xb8, 169, 0, 0, 0]); // mov eax, 169 (reboot)
    code.push(0xbf); // mov edi, magic1
    code.extend_from_slice(&REBOOT_MAGIC1.to_le_bytes());
    code.push(0xbe); // mov esi, magic2
    code.extend_from_slice(&REBOOT_MAGIC2.to_le_bytes());
    code.push(0xba); // mov edx, command
    code.extend_from_slice(&command.to_le_bytes());
    code.extend_from_slice(&[0x45, 0x31, 0xd2]); // xor r10d, r10d
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&CODE); // pause forever
    let path_at = code.len();
    code.extend_from_slice(KMSG_PATH);
    let marker_at = code.len();
    code.extend_from_slice(marker);
    let rel = |target: usize, field_at: usize| {
        i32::try_from(target).unwrap_or(0) - i32::try_from(field_at + 4).unwrap_or(0)
    };
    let to_path = rel(path_at, path_field);
    let to_marker = rel(marker_at, marker_field);
    code[path_field..path_field + 4].copy_from_slice(&to_path.to_le_bytes());
    code[marker_field..marker_field + 4].copy_from_slice(&to_marker.to_le_bytes());
    code
}

/// What `/sbin/poweroff` writes to the console before it calls `reboot(2)`.
pub const POWEROFF_MARKER: &str = "hypervkit-helper: /sbin/poweroff ran\n";
/// What `/sbin/shutdown` writes.
pub const SHUTDOWN_MARKER: &str = "hypervkit-helper: /sbin/shutdown ran\n";
/// What `/sbin/reboot` writes.
pub const REBOOT_MARKER: &str = "hypervkit-helper: /sbin/reboot ran\n";

/// An initramfs for the shutdown test: `/init` sleeps forever (as [`sleeper_initrd`]'s does) and the three helpers the
/// kernel's orderly-poweroff path may run exist as static ELFs that write a marker line to `/dev/kmsg` and call
/// `reboot(2)`: `/sbin/poweroff` ([`POWEROFF_MARKER`]) and `/sbin/shutdown` ([`SHUTDOWN_MARKER`]) with
/// `LINUX_REBOOT_CMD_POWER_OFF`, `/sbin/reboot` ([`REBOOT_MARKER`]) with `LINUX_REBOOT_CMD_RESTART`. The Linux
/// `hv_utils` shutdown handler runs `/sbin/poweroff` (`orderly_poweroff`'s default `poweroff_cmd`). The archive carries
/// the `/dev/kmsg` node (1:11) the helpers write to.
#[must_use]
pub fn shutdown_responder_initrd() -> Vec<u8> {
    let helper = |marker: &str, command| elf(&shutdown_helper_code(marker.as_bytes(), command));
    let poweroff = helper(POWEROFF_MARKER, REBOOT_CMD_POWER_OFF);
    let shutdown = helper(SHUTDOWN_MARKER, REBOOT_CMD_POWER_OFF);
    let reboot = helper(REBOOT_MARKER, REBOOT_CMD_RESTART);
    cpio(&[
        ("dev", 0o040_755, (0, 0), &[]),
        ("dev/kmsg", 0o020_600, (1, 11), &[]),
        ("sbin", 0o040_755, (0, 0), &[]),
        ("sbin/poweroff", 0o100_755, (0, 0), &poweroff),
        ("sbin/shutdown", 0o100_755, (0, 0), &shutdown),
        ("sbin/reboot", 0o100_755, (0, 0), &reboot),
        ("init", 0o100_755, (0, 0), &sleeper_elf()),
    ])
}

/// How long, in seconds of the guest's monotonic clock, the KVP daemon helper waits for the driver before it powers off.
pub const KVP_DAEMON_SECONDS: u8 = 12;
/// What the KVP daemon helper writes to `/dev/kmsg` before each step (the line ends with a decimal result).
pub const KVP_MARKER_PREFIX: &str = "kvpd: ";

/// A tiny assembler for the KVP daemon helper: raw bytes, labels, and `rel32` fields that end an instruction.
struct Asm {
    code: Vec<u8>,
    labels: Vec<(&'static str, usize)>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn imm(&mut self, opcode: u8, value: u32) {
        self.code.push(opcode);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.code.len()));
    }

    /// `prefix`, then a `rel32` to `target` (the instruction ends with the field).
    fn to(&mut self, prefix: &[u8], target: &'static str) {
        self.code.extend_from_slice(prefix);
        self.fixups.push((self.code.len(), target));
        self.code.extend_from_slice(&[0; 4]);
    }

    fn string(&mut self, name: &'static str, text: &str) {
        self.label(name);
        self.code.extend_from_slice(text.as_bytes());
        self.code.push(0);
    }

    fn finish(mut self) -> Vec<u8> {
        for (field_at, target) in &self.fixups {
            let at = self
                .labels
                .iter()
                .find(|(name, _)| name == target)
                .map_or(0, |(_, at)| *at);
            let rel = i32::try_from(at).unwrap_or(0) - i32::try_from(field_at + 4).unwrap_or(0);
            self.code[*field_at..*field_at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        self.code
    }
}

/// The code of the KVP daemon helper (experiment E1 of `docs/kvp-investigation.md`), with raw system calls:
///
/// 1. `open("/dev/kmsg", O_WRONLY)` (the archive's node, opened before the mount hides it), then
///    `mount("devtmpfs", "/dev", "devtmpfs", 0, 0)`, then `open("/dev/vmbus/hv_kvp", O_RDWR)`;
/// 2. `write(fd, buf, 0x1d08)` with `buf[0] = 100`, the registration the driver's `kvp_on_msg` accepts (decoded in the
///    investigation, section 2.3);
/// 3. `poll` the device for a second at a time and `read` whatever the driver forwards, until `seconds`
///    have passed on `CLOCK_MONOTONIC` or a read fails;
/// 4. `reboot(POWER_OFF)`.
///
/// Every step writes one line to `/dev/kmsg`: the marker and the result of the call as a signed decimal (a negative
/// number is `-errno`): `kvpd: start 0`, `kvpd: mount -> n`, `kvpd: open hv_kvp -> fd`, `kvpd: write -> n`,
/// `kvpd: read -> n`, `kvpd: read first byte -> b`, `kvpd: exit 0`. The buffer lives on the stack, so the segment needs no
/// writable data and the program stays position independent.
#[allow(clippy::too_many_lines)] // one straight-line instruction listing
fn kvp_daemon_code(seconds: u8) -> Vec<u8> {
    const SYSCALL: [u8; 2] = [0x0f, 0x05];
    const LEA_RDI: [u8; 3] = [0x48, 0x8d, 0x3d];
    const LEA_RSI: [u8; 3] = [0x48, 0x8d, 0x35];
    const LEA_RDX: [u8; 3] = [0x48, 0x8d, 0x15];
    const CALL: [u8; 1] = [0xe8];
    const JMP: [u8; 1] = [0xe9];
    const JS: [u8; 2] = [0x0f, 0x88];
    const JNS: [u8; 2] = [0x0f, 0x89];
    const JZ: [u8; 2] = [0x0f, 0x84];
    const JNZ: [u8; 2] = [0x0f, 0x85];
    const JL: [u8; 2] = [0x0f, 0x8c];
    const JLE: [u8; 2] = [0x0f, 0x8e];
    const REGISTRATION: u32 = 0x1d08;
    const SYS_READ: u32 = 0;
    const SYS_WRITE: u32 = 1;
    const SYS_OPEN: u32 = 2;
    const SYS_POLL: u32 = 7;
    const SYS_REBOOT: u32 = 169;
    const SYS_MOUNT: u32 = 165;
    const SYS_CLOCK_GETTIME: u32 = 228;
    // Stack frame (rbx = its base): the 0x2000-byte buffer, a 0x100-byte line, a pollfd at +0x2100, a timespec at +0x2110.
    const LINE: u32 = 0x2000;
    const POLLFD: u32 = 0x2100;
    const TIMESPEC: u32 = 0x2110;
    const FRAME: u32 = 0x2200;
    let mut a = Asm::new();

    a.bytes(&[0x48, 0x81, 0xec]); // sub rsp, FRAME
    a.bytes(&FRAME.to_le_bytes());
    a.bytes(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    a.bytes(&[0x4c, 0x8d, 0xb4, 0x24]); // lea r14, [rsp + LINE]
    a.bytes(&LINE.to_le_bytes());
    a.bytes(&[0x48, 0x89, 0xe7, 0x31, 0xc0]); // mov rdi, rsp; xor eax, eax
    a.imm(0xb9, FRAME); // mov ecx, FRAME
    a.bytes(&[0xf3, 0xaa]); // rep stosb
    // r12 = open("/dev/kmsg", O_WRONLY)
    a.imm(0xb8, SYS_OPEN);
    a.to(&LEA_RDI, "kmsg");
    a.imm(0xbe, 1);
    a.bytes(&[0x31, 0xd2]);
    a.bytes(&SYSCALL);
    a.bytes(&[0x49, 0x89, 0xc4]); // mov r12, rax
    a.to(&LEA_RSI, "m_start");
    a.bytes(&[0x31, 0xc0]);
    a.to(&CALL, "log");
    // mount("devtmpfs", "/dev", "devtmpfs", 0, 0)
    a.imm(0xb8, SYS_MOUNT);
    a.to(&LEA_RDI, "s_devtmpfs");
    a.to(&LEA_RSI, "s_dev");
    a.to(&LEA_RDX, "s_devtmpfs");
    a.bytes(&[0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0]); // xor r10d, r10d; xor r8d, r8d
    a.bytes(&SYSCALL);
    a.to(&LEA_RSI, "m_mount");
    a.to(&CALL, "log");
    // r13 = open("/dev/vmbus/hv_kvp", O_RDWR)
    a.imm(0xb8, SYS_OPEN);
    a.to(&LEA_RDI, "kvp_path");
    a.imm(0xbe, 2);
    a.bytes(&[0x31, 0xd2]);
    a.bytes(&SYSCALL);
    a.bytes(&[0x49, 0x89, 0xc5]); // mov r13, rax
    a.to(&LEA_RSI, "m_open");
    a.to(&CALL, "log");
    a.bytes(&[0x4d, 0x85, 0xed]); // test r13, r13
    a.to(&JS, "exit");
    // write(r13, buf, REGISTRATION) with buf[0] = 100
    a.bytes(&[0xc6, 0x03, 100]); // mov byte [rbx], 100
    a.imm(0xb8, SYS_WRITE);
    a.bytes(&[0x4c, 0x89, 0xef, 0x48, 0x89, 0xde]); // mov rdi, r13; mov rsi, rbx
    a.imm(0xba, REGISTRATION);
    a.bytes(&SYSCALL);
    a.to(&LEA_RSI, "m_write");
    a.to(&CALL, "log");
    // r15 = monotonic seconds now + KVP_DAEMON_SECONDS
    a.imm(0xb8, SYS_CLOCK_GETTIME);
    a.imm(0xbf, 1);
    a.bytes(&[0x48, 0x8d, 0xb3]); // lea rsi, [rbx + TIMESPEC]
    a.bytes(&TIMESPEC.to_le_bytes());
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x8b, 0x83]); // mov rax, [rbx + TIMESPEC]
    a.bytes(&TIMESPEC.to_le_bytes());
    a.bytes(&[0x48, 0x83, 0xc0, seconds]); // add rax, seconds
    a.bytes(&[0x49, 0x89, 0xc7]); // mov r15, rax
    // pollfd { fd: r13d, events: POLLIN }
    a.bytes(&[0x44, 0x89, 0xab]); // mov [rbx + POLLFD], r13d
    a.bytes(&POLLFD.to_le_bytes());
    a.bytes(&[0x66, 0xc7, 0x83]); // mov word [rbx + POLLFD + 4], 1
    a.bytes(&(POLLFD + 4).to_le_bytes());
    a.bytes(&[1, 0]);
    a.label("poll");
    a.imm(0xb8, SYS_POLL);
    a.bytes(&[0x48, 0x8d, 0xbb]); // lea rdi, [rbx + POLLFD]
    a.bytes(&POLLFD.to_le_bytes());
    a.imm(0xbe, 1);
    a.imm(0xba, 1000);
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.to(&JLE, "time");
    a.imm(0xb8, SYS_READ);
    a.bytes(&[0x4c, 0x89, 0xef, 0x48, 0x89, 0xde]); // mov rdi, r13; mov rsi, rbx
    a.imm(0xba, 0x2000);
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x89, 0xc5]); // mov rbp, rax
    a.to(&LEA_RSI, "m_read");
    a.to(&CALL, "log");
    a.bytes(&[0x48, 0x85, 0xed]); // test rbp, rbp
    a.to(&JLE, "exit");
    a.bytes(&[0x0f, 0xb6, 0x03]); // movzx eax, byte [rbx]
    a.to(&LEA_RSI, "m_first");
    a.to(&CALL, "log");
    a.label("time");
    a.imm(0xb8, SYS_CLOCK_GETTIME);
    a.imm(0xbf, 1);
    a.bytes(&[0x48, 0x8d, 0xb3]);
    a.bytes(&TIMESPEC.to_le_bytes());
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x8b, 0x83]);
    a.bytes(&TIMESPEC.to_le_bytes());
    a.bytes(&[0x4c, 0x39, 0xf8]); // cmp rax, r15
    a.to(&JL, "poll");
    a.label("exit");
    a.to(&LEA_RSI, "m_exit");
    a.bytes(&[0x31, 0xc0]);
    a.to(&CALL, "log");
    a.imm(0xb8, SYS_REBOOT);
    a.imm(0xbf, REBOOT_MAGIC1);
    a.imm(0xbe, REBOOT_MAGIC2);
    a.imm(0xba, REBOOT_CMD_POWER_OFF);
    a.bytes(&[0x45, 0x31, 0xd2]);
    a.bytes(&SYSCALL);
    a.label("pause");
    a.bytes(&CODE);
    // log(rsi = text, rax = signed value): one line "text value\n" to the fd in r12, built in the buffer at r14.
    a.label("log");
    a.bytes(&[0x49, 0x89, 0xc1]); // mov r9, rax
    a.bytes(&[0x4c, 0x89, 0xf7]); // mov rdi, r14
    a.label("copy");
    a.bytes(&[0xac, 0x84, 0xc0]); // lodsb; test al, al
    a.to(&JZ, "number");
    a.bytes(&[0xaa]); // stosb
    a.to(&JMP, "copy");
    a.label("number");
    a.bytes(&[0x4c, 0x89, 0xc8]); // mov rax, r9
    a.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.to(&JNS, "digits");
    a.bytes(&[0xc6, 0x07, b'-', 0x48, 0xff, 0xc7, 0x48, 0xf7, 0xd8]); // mov byte [rdi], '-'; inc rdi; neg rax
    a.label("digits");
    a.bytes(&[0x31, 0xc9, 0x41, 0xb8, 10, 0, 0, 0]); // xor ecx, ecx; mov r8d, 10
    a.label("divide");
    a.bytes(&[0x31, 0xd2, 0x49, 0xf7, 0xf0]); // xor edx, edx; div r8
    a.bytes(&[0x80, 0xc2, b'0', 0x52, 0xff, 0xc1]); // add dl, '0'; push rdx; inc ecx
    a.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.to(&JNZ, "divide");
    a.label("emit");
    a.bytes(&[0x58, 0xaa, 0xff, 0xc9]); // pop rax; stosb; dec ecx
    a.to(&JNZ, "emit");
    a.bytes(&[0xb0, 10, 0xaa]); // mov al, 10; stosb
    a.bytes(&[0x48, 0x89, 0xfa, 0x4c, 0x29, 0xf2]); // mov rdx, rdi; sub rdx, r14
    a.bytes(&[0x4c, 0x89, 0xf6, 0x4c, 0x89, 0xe7]); // mov rsi, r14; mov rdi, r12
    a.imm(0xb8, SYS_WRITE);
    a.bytes(&SYSCALL);
    a.bytes(&[0xc3]); // ret
    a.label("kmsg");
    a.bytes(KMSG_PATH);
    a.string("kvp_path", "/dev/vmbus/hv_kvp");
    a.string("s_dev", "/dev");
    a.string("s_devtmpfs", "devtmpfs");
    a.string("m_start", "kvpd: start ");
    a.string("m_mount", "kvpd: mount devtmpfs -> ");
    a.string("m_open", "kvpd: open /dev/vmbus/hv_kvp -> ");
    a.string("m_write", "kvpd: write registration -> ");
    a.string("m_read", "kvpd: read -> ");
    a.string("m_first", "kvpd: read first byte -> ");
    a.string("m_exit", "kvpd: exit ");
    a.finish()
}

/// An initramfs for experiment E1 of `docs/kvp-investigation.md`: `/init` is `kvp_daemon_code`, a static no-libc ELF
/// that mounts devtmpfs, registers with the Linux `hv_kvp` driver through `/dev/vmbus/hv_kvp`, logs each step and each
/// read to `/dev/kmsg`, and powers the machine off after [`KVP_DAEMON_SECONDS`]. `/sbin/poweroff` (what the `hv_utils`
/// shutdown handler runs) is the same helper as in [`shutdown_responder_initrd`], so a host shutdown request also ends
/// the run. The archive carries the `/dev/kmsg` node (1:11).
#[must_use]
pub fn kvp_daemon_initrd() -> Vec<u8> {
    kvp_daemon_initrd_for(KVP_DAEMON_SECONDS)
}

/// As [`kvp_daemon_initrd`], powering off after `seconds` (at most 127) instead: experiment E2 waits past the driver's
/// 30 s request timeout. The daemon never answers a request it reads.
#[must_use]
pub fn kvp_daemon_initrd_for(seconds: u8) -> Vec<u8> {
    let poweroff = elf(&shutdown_helper_code(
        POWEROFF_MARKER.as_bytes(),
        REBOOT_CMD_POWER_OFF,
    ));
    cpio(&[
        ("dev", 0o040_755, (0, 0), &[]),
        ("dev/kmsg", 0o020_600, (1, 11), &[]),
        ("sbin", 0o040_755, (0, 0), &[]),
        ("sbin/poweroff", 0o100_755, (0, 0), &poweroff),
        ("init", 0o100_755, (0, 0), &elf(&kvp_daemon_code(seconds))),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(cpio: &[u8], record: usize, index: usize) -> usize {
        let at = record + 6 + 8 * index;
        usize::from_str_radix(std::str::from_utf8(&cpio[at..at + 8]).unwrap(), 16).unwrap()
    }

    #[test]
    fn the_archive_holds_an_executable_init_and_a_trailer() {
        let cpio = sleeper_initrd();
        assert_eq!(cpio.len() % 4, 0);
        assert_eq!(&cpio[..6], b"070701");
        // Header is 110 bytes; name "init\0" follows, padded to a multiple of 4 from the start of the archive.
        assert_eq!(field(&cpio, 0, 1), 0o100_755);
        assert_eq!(field(&cpio, 0, 11), "init".len() + 1);
        let data = (110 + 5usize).next_multiple_of(4);
        let size = field(&cpio, 0, 6);
        assert_eq!(&cpio[data..data + 4], b"\x7fELF");
        let next = (data + size).next_multiple_of(4);
        assert_eq!(&cpio[next..next + 6], b"070701");
        assert_eq!(&cpio[next + 110..next + 110 + 11], b"TRAILER!!!\0");
        assert_eq!(field(&cpio, next, 1), 0);
    }

    #[test]
    fn the_elf_enters_just_past_its_headers_and_loops() {
        let elf = sleeper_elf();
        assert_eq!(elf.len(), 0x78 + CODE.len());
        assert_eq!(
            u64::from_le_bytes(elf[24..32].try_into().unwrap()),
            0x40_0078
        );
        assert_eq!(&elf[0x78..], &CODE);
        // PT_LOAD maps the whole file.
        assert_eq!(
            u64::from_le_bytes(elf[0x60..0x68].try_into().unwrap()),
            elf.len() as u64
        );
    }

    #[test]
    fn the_console_writer_finds_its_path_and_message_by_relative_addresses() {
        let code = hvc_writer_code(b"hello");
        // `lea rdi` is at offset 5; its displacement is relative to the end of its own 4 bytes (offset 12).
        let rdi = i32::from_le_bytes(code[8..12].try_into().unwrap());
        let path = usize::try_from(12 + rdi).unwrap();
        assert_eq!(&code[path..path + HVC_PATH.len()], HVC_PATH);
        let lea_rsi = code
            .windows(3)
            .position(|w| w == [0x48, 0x8d, 0x35])
            .unwrap();
        let rsi = i32::from_le_bytes(code[lea_rsi + 3..lea_rsi + 7].try_into().unwrap());
        let message = usize::try_from(i32::try_from(lea_rsi + 7).unwrap() + rsi).unwrap();
        assert_eq!(&code[message..], b"hello");
        // `mov edx, 5` follows the second displacement.
        assert_eq!(code[lea_rsi + 7], 0xba);
        assert_eq!(code[lea_rsi + 8], 5);
    }

    #[test]
    fn the_console_archive_has_a_character_device_node_before_init() {
        let cpio = hvc_writer_initrd(b"x");
        let mut at = 0;
        let mut seen = Vec::new();
        loop {
            let name_len = field(&cpio, at, 11);
            let name = &cpio[at + 110..at + 110 + name_len - 1];
            seen.push((
                String::from_utf8(name.to_vec()).unwrap(),
                field(&cpio, at, 1),
                field(&cpio, at, 9),
            ));
            if name == b"TRAILER!!!" {
                break;
            }
            let data = (at + 110 + name_len).next_multiple_of(4);
            at = (data + field(&cpio, at, 6)).next_multiple_of(4);
        }
        assert_eq!(
            seen,
            [
                ("dev".to_string(), 0o040_755, 0),
                ("dev/hvc0".to_string(), 0o020_600, 229),
                ("init".to_string(), 0o100_755, 0),
                ("TRAILER!!!".to_string(), 0, 0),
            ]
        );
    }

    #[test]
    fn a_shutdown_helper_writes_its_marker_then_calls_reboot_with_its_command() {
        let code = shutdown_helper_code(b"marker\n", REBOOT_CMD_POWER_OFF);
        // `lea rdi` at offset 5: displacement at 8, relative to offset 12.
        let rdi = i32::from_le_bytes(code[8..12].try_into().unwrap());
        let path = usize::try_from(12 + rdi).unwrap();
        assert_eq!(&code[path..path + KMSG_PATH.len()], KMSG_PATH);
        assert!(code.ends_with(b"marker\n"));
        // The reboot call: eax 169, then the two magic numbers and the command, then syscall.
        let at = code
            .windows(5)
            .position(|w| w == [0xb8, 169, 0, 0, 0])
            .unwrap();
        assert_eq!(code[at + 5], 0xbf);
        assert_eq!(code[at + 6..at + 10], REBOOT_MAGIC1.to_le_bytes());
        assert_eq!(code[at + 11..at + 15], REBOOT_MAGIC2.to_le_bytes());
        assert_eq!(code[at + 16..at + 20], REBOOT_CMD_POWER_OFF.to_le_bytes());
        assert_eq!(code[at + 20..at + 25], [0x45, 0x31, 0xd2, 0x0f, 0x05]);
        let restart = shutdown_helper_code(b"m", REBOOT_CMD_RESTART);
        assert!(
            restart
                .windows(4)
                .any(|w| w == REBOOT_CMD_RESTART.to_le_bytes())
        );
    }

    #[test]
    fn the_responder_archive_has_the_kmsg_node_and_the_three_helpers_before_init() {
        let cpio = shutdown_responder_initrd();
        let mut at = 0;
        let mut seen = Vec::new();
        loop {
            let name_len = field(&cpio, at, 11);
            let name = &cpio[at + 110..at + 110 + name_len - 1];
            seen.push((
                String::from_utf8(name.to_vec()).unwrap(),
                field(&cpio, at, 1),
            ));
            if name == b"TRAILER!!!" {
                break;
            }
            let data = (at + 110 + name_len).next_multiple_of(4);
            at = (data + field(&cpio, at, 6)).next_multiple_of(4);
        }
        let names: Vec<_> = seen.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "dev",
                "dev/kmsg",
                "sbin",
                "sbin/poweroff",
                "sbin/shutdown",
                "sbin/reboot",
                "init",
                "TRAILER!!!"
            ]
        );
        assert_eq!(seen[1].1, 0o020_600);
        assert!(seen[3..7].iter().all(|(_, mode)| *mode == 0o100_755));
        for marker in [POWEROFF_MARKER, SHUTDOWN_MARKER, REBOOT_MARKER] {
            assert!(
                cpio.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "{marker:?} is not in the archive"
            );
        }
    }

    #[test]
    fn the_net_sender_is_a_writable_segment_that_ends_with_its_frame() {
        let code = net_sender_code();
        let frame = net_probe_frame();
        assert_eq!(frame.len(), 60);
        assert_eq!(&frame[12..14], [0x88, 0xb5]);
        assert!(code.ends_with(&frame));
        // socket(17, 3, htons(0x88b5)): mov eax, 41 ... mov edx, 0xb588 ... syscall.
        assert_eq!(code[..5], [0xb8, 41, 0, 0, 0]);
        assert_eq!(code[15..20], [0xba, 0x88, 0xb5, 0, 0]);
        // Every rip-relative reference resolves inside the image.
        let elf = elf_with_flags(&code, 7);
        assert_eq!(
            u32::from_le_bytes(elf[0x40 + 4..0x40 + 8].try_into().unwrap()),
            7
        );
        let cpio = net_sender_initrd();
        assert_eq!(&cpio[..6], b"070701");
    }

    #[test]
    fn the_kvp_daemon_registers_with_a_full_size_message_whose_first_byte_is_100() {
        let code = kvp_daemon_code(KVP_DAEMON_SECONDS);
        // mov byte [rbx], 100 ... mov edx, 0x1d08 ... syscall, in this order.
        let first = code
            .windows(3)
            .position(|w| w == [0xc6, 0x03, 100])
            .unwrap();
        let size = code
            .windows(5)
            .position(|w| w == [0xba, 0x08, 0x1d, 0, 0])
            .unwrap();
        assert!(first < size);
        assert_eq!(&code[size + 5..size + 7], [0x0f, 0x05]);
        // Every `lea rip` and `call`/`jmp` field resolves inside the code, and the strings are all there.
        for text in [
            "/dev/vmbus/hv_kvp\0",
            "devtmpfs\0",
            "kvpd: start ",
            "kvpd: read -> ",
            "kvpd: exit ",
        ] {
            assert!(
                code.windows(text.len()).any(|w| w == text.as_bytes()),
                "{text:?} is missing"
            );
        }
        assert!(code.ends_with(b"kvpd: exit \0"));
    }

    #[test]
    fn the_kvp_daemon_archive_has_the_kmsg_node_and_both_programs() {
        let cpio = kvp_daemon_initrd();
        let mut at = 0;
        let mut names = Vec::new();
        loop {
            let name_len = field(&cpio, at, 11);
            let name = &cpio[at + 110..at + 110 + name_len - 1];
            names.push(String::from_utf8(name.to_vec()).unwrap());
            if name == b"TRAILER!!!" {
                break;
            }
            let data = (at + 110 + name_len).next_multiple_of(4);
            at = (data + field(&cpio, at, 6)).next_multiple_of(4);
        }
        assert_eq!(
            names,
            [
                "dev",
                "dev/kmsg",
                "sbin",
                "sbin/poweroff",
                "init",
                "TRAILER!!!"
            ]
        );
    }
}
