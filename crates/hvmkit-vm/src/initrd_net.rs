//! An initramfs whose `/init` talks on the guest's virtio-net: it brings `eth0` up, opens an `AF_PACKET` socket on it
//! and runs three exchanges with the in-process peer of `hvworker run --net-switch --net-peer 10.0.2.2`: an ARP request
//! for the peer's address, a DHCP DISCOVER (waiting for the OFFER) and an ICMP echo request to the peer. Each result is
//! one line on the kernel log (`/dev/kmsg`, so on the serial console): fixed text, plus hexadecimal digits of the
//! interface address, the offered address and a few return codes. Nothing the guest receives is copied into a line
//! except those hexadecimal digits.
//!
//! The program is hand-assembled x86-64 in a static ELF, with raw system calls and no libc, like the other helpers in
//! [`crate::initrd`]. The segment is writable (it patches its own data: the interface index, the MAC address, the digits
//! of each line).

use crate::initrd::{
    POWEROFF_MARKER, REBOOT_CMD_POWER_OFF, cpio, elf, elf_with_flags, shutdown_helper_code,
};

/// The peer's IPv4 address the probe asks for (`--net-peer 10.0.2.2`).
pub const NET_PROBE_PEER_IP: [u8; 4] = [10, 0, 2, 2];
/// The address the probe puts in its requests as its own (the peer's pool starts at `.15`).
pub const NET_PROBE_OUR_IP: [u8; 4] = [10, 0, 2, 15];
/// The peer's MAC address (`docs/quickstart.md`), the destination of the echo request until an ARP reply says otherwise.
pub const NET_PROBE_PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
/// The DHCP transaction identifier of the DISCOVER ("HVNP").
pub const NET_PROBE_XID: [u8; 4] = *b"HVNP";
/// The identifier of the echo request.
pub const NET_PROBE_ECHO_ID: [u8; 2] = [0x48, 0x56];

/// A line the init writes first.
pub const NET_PROBE_START: &str = "net-probe: start";
/// Followed by the 12 hexadecimal digits of the MAC address the peer answered from.
pub const NET_PROBE_ARP_REPLY: &str = "net-probe: arp reply from ";
/// No ARP reply within the wait.
pub const NET_PROBE_NO_ARP: &str = "net-probe: no arp reply";
/// Followed by the 8 hexadecimal digits of the offered address.
pub const NET_PROBE_DHCP_OFFER: &str = "net-probe: dhcp offer ip ";
/// No DHCP OFFER within the wait.
pub const NET_PROBE_NO_DHCP: &str = "net-probe: no dhcp offer";
/// An echo reply from the peer came.
pub const NET_PROBE_ECHO_REPLY: &str = "net-probe: icmp echo reply";
/// No echo reply within the wait.
pub const NET_PROBE_NO_ECHO: &str = "net-probe: no icmp echo reply";
/// The interface did not appear (`SIOCGIFINDEX` kept failing).
pub const NET_PROBE_NO_INTERFACE: &str = "net-probe: no interface";
/// The last line before the power-off.
pub const NET_PROBE_DONE: &str = "net-probe: done";

/// Receive timeout of the packet socket, microseconds.
const RECV_TIMEOUT_US: u64 = 400_000;
/// Frames or timeouts one exchange waits through before it gives up (so about 3.2 s of silence).
const EXCHANGE_TRIES: u32 = 8;
/// Attempts (100 ms apart) to find `eth0`.
const FIND_TRIES: u32 = 25;
/// Receive buffer on the stack.
const RX_BYTES: u32 = 2048;

const MAC_AT_ETH_SRC: usize = 6;

/// A tiny assembler: raw bytes, labels in code and data, and `rel32` fields that end an instruction.
struct Asm {
    code: Vec<u8>,
    labels: Vec<(&'static str, usize)>,
    fixups: Vec<(usize, &'static str, i32)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn b(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    /// `opcode` then a 32-bit immediate (the `mov r32, imm32` family).
    fn imm(&mut self, opcode: &[u8], value: u32) {
        self.code.extend_from_slice(opcode);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.code.len()));
    }

    /// `prefix`, then a `rel32` to `target` + `extra`; the instruction ends with the field.
    fn rel_off(&mut self, prefix: &[u8], target: &'static str, extra: i32) {
        self.code.extend_from_slice(prefix);
        self.fixups.push((self.code.len(), target, extra));
        self.code.extend_from_slice(&[0; 4]);
    }

    fn to(&mut self, prefix: &[u8], target: &'static str) {
        self.rel_off(prefix, target, 0);
    }

    fn data(&mut self, name: &'static str, bytes: &[u8]) {
        self.label(name);
        self.code.extend_from_slice(bytes);
    }

    fn syscall(&mut self) {
        self.b(&[0x0f, 0x05]);
    }

    fn call(&mut self, target: &'static str) {
        self.to(&[0xe8], target);
    }

    fn jmp(&mut self, target: &'static str) {
        self.to(&[0xe9], target);
    }

    fn jz(&mut self, target: &'static str) {
        self.to(&[0x0f, 0x84], target);
    }

    fn jnz(&mut self, target: &'static str) {
        self.to(&[0x0f, 0x85], target);
    }

    fn js(&mut self, target: &'static str) {
        self.to(&[0x0f, 0x88], target);
    }

    fn jns(&mut self, target: &'static str) {
        self.to(&[0x0f, 0x89], target);
    }

    fn jb(&mut self, target: &'static str) {
        self.to(&[0x0f, 0x82], target);
    }

    /// `lea rsi, [rip + target]`.
    fn lea_rsi(&mut self, target: &'static str) {
        self.to(&[0x48, 0x8d, 0x35], target);
    }

    /// `lea rdi, [rip + target + extra]`.
    fn lea_rdi(&mut self, target: &'static str, extra: i32) {
        self.rel_off(&[0x48, 0x8d, 0x3d], target, extra);
    }

    /// `lea rdx, [rip + target]`.
    fn lea_rdx(&mut self, target: &'static str) {
        self.to(&[0x48, 0x8d, 0x15], target);
    }

    /// `mov edx, imm32`.
    fn mov_edx(&mut self, value: u32) {
        self.imm(&[0xba], value);
    }

    /// `mov eax, imm32`.
    fn mov_eax(&mut self, value: u32) {
        self.imm(&[0xb8], value);
    }

    /// `mov esi, imm32`.
    fn mov_esi(&mut self, value: u32) {
        self.imm(&[0xbe], value);
    }

    /// `cmp byte [rbx + offset], value` and `jne fail`.
    fn expect(&mut self, offset: usize, bytes: &[u8], fail: &'static str) {
        for (i, value) in bytes.iter().enumerate() {
            let at = i32::try_from(offset + i).unwrap_or(0);
            if at < 128 {
                self.b(&[0x80, 0x7b, u8::try_from(at).unwrap_or(0), *value]);
            } else {
                self.b(&[0x80, 0xbb]);
                self.b(&at.to_le_bytes());
                self.b(&[*value]);
            }
            self.jnz(fail);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for (field_at, target, extra) in &self.fixups {
            let at = self
                .labels
                .iter()
                .find(|(name, _)| name == target)
                .unwrap_or_else(|| panic!("label {target} is not defined"))
                .1;
            let rel =
                i32::try_from(at).unwrap_or(0) + extra - i32::try_from(field_at + 4).unwrap_or(0);
            self.code[*field_at..*field_at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        self.code
    }
}

/// The Internet checksum (RFC 1071) of `data`.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// An IPv4 header (no options) with its checksum filled in.
fn ipv4_header(
    total: usize,
    id: u16,
    flags: u16,
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&u16::try_from(total).unwrap_or(0).to_be_bytes());
    h.extend_from_slice(&id.to_be_bytes());
    h.extend_from_slice(&flags.to_be_bytes());
    h.extend_from_slice(&[64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h
}

/// The ARP request the init sends: who has [`NET_PROBE_PEER_IP`]? Broadcast; the source address and the sender
/// hardware address (offsets 6 and 22) are zero here and filled in from the interface at run time. 60 bytes.
#[must_use]
pub fn arp_request_frame() -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&NET_PROBE_OUR_IP);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&NET_PROBE_PEER_IP);
    f.resize(60, 0);
    f
}

/// The DHCP DISCOVER the init sends: UDP 68 to 67, from 0.0.0.0 to 255.255.255.255, broadcast flag set, the client
/// hardware address (offset 70) and the source address (offset 6) filled in at run time. Options: message type, a
/// parameter request list for the mask and the router.
#[must_use]
pub fn dhcp_discover_frame() -> Vec<u8> {
    let mut bootp = vec![1, 1, 6, 0];
    bootp.extend_from_slice(&NET_PROBE_XID);
    bootp.extend_from_slice(&[0, 0, 0x80, 0]); // secs, flags (broadcast)
    bootp.resize(236, 0);
    bootp.extend_from_slice(&[99, 130, 83, 99]);
    bootp.extend_from_slice(&[53, 1, 1, 55, 2, 1, 3, 255]);
    let mut udp = vec![0, 68, 0, 67];
    udp.extend_from_slice(&u16::try_from(8 + bootp.len()).unwrap_or(0).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // no UDP checksum (RFC 768)
    udp.extend_from_slice(&bootp);
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[0x08, 0]);
    f.extend_from_slice(&ipv4_header(
        20 + udp.len(),
        0x4856,
        0,
        17,
        [0; 4],
        [255; 4],
    ));
    f.extend_from_slice(&udp);
    f
}

/// The ICMP echo request the init sends to [`NET_PROBE_PEER_IP`]: 32 payload bytes `0..32`, identifier
/// [`NET_PROBE_ECHO_ID`], sequence 1. The Ethernet addresses (offsets 0 and 6) are filled in at run time.
#[must_use]
pub fn icmp_echo_frame() -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&NET_PROBE_ECHO_ID);
    icmp.extend_from_slice(&[0, 1]);
    icmp.extend((0..32u8).collect::<Vec<_>>());
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = NET_PROBE_PEER_MAC.to_vec();
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[0x08, 0]);
    f.extend_from_slice(&ipv4_header(
        20 + icmp.len(),
        0x4857,
        0x4000,
        1,
        NET_PROBE_OUR_IP,
        NET_PROBE_PEER_IP,
    ));
    f.extend_from_slice(&icmp);
    f
}

/// Interface request: the name `eth0`, then `flags` at offset 16 (`ifr_flags`), 40 bytes.
fn ifreq(flags: u16) -> [u8; 40] {
    let mut ifr = [0u8; 40];
    ifr[..5].copy_from_slice(b"eth0\0");
    ifr[16..18].copy_from_slice(&flags.to_le_bytes());
    ifr
}

/// A line of kernel-log text: its label and its text. Lines that carry hexadecimal digits end with `X` placeholders.
type Line = (&'static str, &'static str);

const L_START: Line = ("l_start", "net-probe: start\n");
const L_NO_SOCKET: Line = ("l_no_socket", "net-probe: no packet socket\n");
const L_NO_IF: Line = ("l_no_if", "net-probe: no interface\n");
const L_IFINDEX: Line = ("l_ifindex", "net-probe: ifindex=XXXXXXXX\n");
const L_IFUP: Line = ("l_ifup", "net-probe: ifup rc=XXXXXXXX\n");
const L_MAC: Line = ("l_mac", "net-probe: mac XXXXXXXXXXXX\n");
const L_BIND: Line = ("l_bind", "net-probe: bind rc=XXXXXXXX\n");
const L_ARP_OK: Line = ("l_arp_ok", "net-probe: arp reply from XXXXXXXXXXXX\n");
const L_ARP_NO: Line = ("l_arp_no", "net-probe: no arp reply\n");
const L_DHCP_OK: Line = ("l_dhcp_ok", "net-probe: dhcp offer ip XXXXXXXX\n");
const L_DHCP_NO: Line = ("l_dhcp_no", "net-probe: no dhcp offer\n");
const L_ECHO_OK: Line = ("l_echo_ok", "net-probe: icmp echo reply\n");
const L_ECHO_NO: Line = ("l_echo_no", "net-probe: no icmp echo reply\n");
const L_DONE: Line = ("l_done", "net-probe: done\n");

const LINES: [Line; 14] = [
    L_START,
    L_NO_SOCKET,
    L_NO_IF,
    L_IFINDEX,
    L_IFUP,
    L_MAC,
    L_BIND,
    L_ARP_OK,
    L_ARP_NO,
    L_DHCP_OK,
    L_DHCP_NO,
    L_ECHO_OK,
    L_ECHO_NO,
    L_DONE,
];

/// Offset of the first `X` placeholder of a line.
fn hex_at(line: Line) -> i32 {
    i32::try_from(line.1.find('X').unwrap_or(0)).unwrap_or(0)
}

fn line_len(line: Line) -> u32 {
    u32::try_from(line.1.len()).unwrap_or(0)
}

/// `say(line)`: `rsi` the text, `edx` its length.
fn say(a: &mut Asm, line: Line) {
    a.lea_rsi(line.0);
    a.mov_edx(line_len(line));
    a.call("say");
}

/// The hexadecimal digits of `count` bytes at `[rbx + offset]` into the placeholder of `line`, then the line.
fn say_hex_from_rx(a: &mut Asm, line: Line, offset: u8, count: u32) {
    a.lea_rdi(line.0, hex_at(line));
    a.b(&[0x48, 0x8d, 0x73, offset]); // lea rsi, [rbx + offset]
    a.mov_edx(count);
    a.call("hex");
    say(a, line);
}

/// The code of the probe. Registers: `r12` the packet socket, `rbx` the receive buffer (on the stack). A matcher takes
/// the frame at `rbx` and its length in `r9` and returns 1 in `eax` for the frame it waits for.
#[allow(clippy::too_many_lines)] // one straight-line instruction listing
fn net_probe_code() -> Vec<u8> {
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFHWADDR: u32 = 0x8927;
    const SIOCGIFINDEX: u32 = 0x8933;
    const MOV_RDI_R12: [u8; 3] = [0x4c, 0x89, 0xe7];
    let mut a = Asm::new();

    // ---- start: a receive buffer on the stack, then the socket and the interface.
    a.b(&[0x48, 0x81, 0xec]); // sub rsp, 4096 (the receive buffer)
    a.b(&4096u32.to_le_bytes());
    a.b(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    say(&mut a, L_START);
    // r12 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))
    a.mov_eax(41);
    a.imm(&[0xbf], 17);
    a.mov_esi(3);
    a.mov_edx(u32::from(3u16.swap_bytes()));
    a.syscall();
    a.b(&[0x49, 0x89, 0xc4]); // mov r12, rax
    a.b(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.js("no_socket");
    // setsockopt(r12, SOL_SOCKET, SO_RCVTIMEO, &timeval, 16)
    a.mov_eax(54);
    a.b(&MOV_RDI_R12);
    a.mov_esi(1);
    a.mov_edx(20);
    a.to(&[0x4c, 0x8d, 0x15], "timeval"); // lea r10, [rip + timeval]
    a.imm(&[0x41, 0xb8], 16); // mov r8d, 16
    a.syscall();
    // Find the interface: SIOCGIFINDEX until it answers (the driver may still be probing).
    a.imm(&[0x41, 0xbf], FIND_TRIES); // mov r15d, FIND_TRIES
    a.label("find");
    a.mov_eax(16);
    a.b(&MOV_RDI_R12);
    a.mov_esi(SIOCGIFINDEX);
    a.lea_rdx("ifr_index");
    a.syscall();
    a.b(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.jns("have_if");
    a.mov_eax(35); // nanosleep(&ts_100ms, 0)
    a.lea_rdi("ts_100ms", 0);
    a.b(&[0x31, 0xf6]); // xor esi, esi
    a.syscall();
    a.b(&[0x41, 0xff, 0xcf]); // dec r15d
    a.jnz("find");
    a.jmp("no_interface");

    a.label("have_if");
    // sockaddr.ifindex = ifr_index.ifindex; print it.
    a.rel_off(&[0x8b, 0x05], "ifr_index", 16); // mov eax, [ifr_index + 16]
    a.rel_off(&[0x89, 0x05], "sockaddr", 4); // mov [sockaddr + 4], eax
    a.lea_rsi(L_IFINDEX.0);
    a.mov_edx(line_len(L_IFINDEX));
    a.call("say_rc");
    // ioctl(r12, SIOCSIFFLAGS, &ifr_up): IFF_UP
    a.mov_eax(16);
    a.b(&MOV_RDI_R12);
    a.mov_esi(SIOCSIFFLAGS);
    a.lea_rdx("ifr_up");
    a.syscall();
    a.lea_rsi(L_IFUP.0);
    a.mov_edx(line_len(L_IFUP));
    a.call("say_rc");
    // ioctl(r12, SIOCGIFHWADDR, &ifr_hw): the MAC is at ifr_hw + 18.
    a.mov_eax(16);
    a.b(&MOV_RDI_R12);
    a.mov_esi(SIOCGIFHWADDR);
    a.lea_rdx("ifr_hw");
    a.syscall();
    a.lea_rdi(L_MAC.0, hex_at(L_MAC));
    a.rel_off(&[0x48, 0x8d, 0x35], "ifr_hw", 18); // lea rsi, [ifr_hw + 18]
    a.mov_edx(6);
    a.call("hex");
    say(&mut a, L_MAC);
    // bind(r12, &sockaddr, 20)
    a.mov_eax(49);
    a.b(&MOV_RDI_R12);
    a.lea_rsi("sockaddr");
    a.mov_edx(20);
    a.syscall();
    a.lea_rsi(L_BIND.0);
    a.mov_edx(line_len(L_BIND));
    a.call("say_rc");
    // The interface address into the three frames.
    for (frame, at) in [
        ("arp_frame", MAC_AT_ETH_SRC),
        ("arp_frame", 22),
        ("dhcp_frame", MAC_AT_ETH_SRC),
        ("dhcp_frame", 70),
        ("icmp_frame", MAC_AT_ETH_SRC),
    ] {
        a.rel_off(&[0x48, 0x8d, 0x35], "ifr_hw", 18); // lea rsi, [ifr_hw + 18]
        a.lea_rdi(frame, i32::try_from(at).unwrap_or(0));
        a.call("copy6");
    }

    // ---- ARP
    a.to(&[0x4c, 0x8d, 0x35], "arp_frame"); // lea r14, [rip + arp_frame]
    a.mov_edx(60);
    a.to(&[0x48, 0x8d, 0x2d], "match_arp"); // lea rbp, [rip + match_arp]
    a.call("exchange");
    a.b(&[0x85, 0xc0]); // test eax, eax
    a.jz("arp_none");
    a.lea_rdi(L_ARP_OK.0, hex_at(L_ARP_OK));
    a.lea_rsi("peer_mac");
    a.mov_edx(6);
    a.call("hex");
    say(&mut a, L_ARP_OK);
    a.jmp("dhcp");
    a.label("arp_none");
    say(&mut a, L_ARP_NO);

    // ---- DHCP
    a.label("dhcp");
    a.to(&[0x4c, 0x8d, 0x35], "dhcp_frame");
    a.mov_edx(u32::try_from(dhcp_discover_frame().len()).unwrap_or(0));
    a.to(&[0x48, 0x8d, 0x2d], "match_offer");
    a.call("exchange");
    a.b(&[0x85, 0xc0]);
    a.jz("dhcp_none");
    say_hex_from_rx(&mut a, L_DHCP_OK, 58, 4); // yiaddr: 14 + 20 + 8 + 16
    a.jmp("icmp");
    a.label("dhcp_none");
    say(&mut a, L_DHCP_NO);

    // ---- ICMP echo: the peer's MAC (learned from the ARP reply, else the documented one) is the destination.
    a.label("icmp");
    a.lea_rsi("peer_mac");
    a.lea_rdi("icmp_frame", 0);
    a.call("copy6");
    a.to(&[0x4c, 0x8d, 0x35], "icmp_frame");
    a.mov_edx(u32::try_from(icmp_echo_frame().len()).unwrap_or(0));
    a.to(&[0x48, 0x8d, 0x2d], "match_echo");
    a.call("exchange");
    a.b(&[0x85, 0xc0]);
    a.jz("echo_none");
    say(&mut a, L_ECHO_OK);
    a.jmp("done");
    a.label("echo_none");
    say(&mut a, L_ECHO_NO);
    a.jmp("done");

    a.label("no_socket");
    say(&mut a, L_NO_SOCKET);
    a.jmp("done");
    a.label("no_interface");
    say(&mut a, L_NO_IF);

    // ---- done: reboot(POWER_OFF), then wait for the power-off to take effect.
    a.label("done");
    say(&mut a, L_DONE);
    a.mov_eax(169);
    a.imm(&[0xbf], 0xfee1_dead);
    a.mov_esi(672_274_793);
    a.mov_edx(REBOOT_CMD_POWER_OFF);
    a.b(&[0x45, 0x31, 0xd2]); // xor r10d, r10d
    a.syscall();
    a.label("hang");
    a.mov_eax(34); // pause
    a.syscall();
    a.jmp("hang");

    // ---- exchange: r14 the frame to send, edx its length, rbp the matcher. Returns eax = 1 when a frame matched.
    // The frame is sent again after each receive timeout; every received frame and every timeout counts against
    // EXCHANGE_TRIES. r15 is the counter.
    a.label("exchange");
    a.to(&[0x89, 0x15], "tx_len"); // mov [tx_len], edx
    a.imm(&[0x41, 0xbf], EXCHANGE_TRIES); // mov r15d, EXCHANGE_TRIES
    a.label("ex_send");
    a.mov_eax(44); // sendto(r12, r14, tx_len, 0, 0, 0)
    a.b(&MOV_RDI_R12);
    a.b(&[0x4c, 0x89, 0xf6]); // mov rsi, r14
    a.to(&[0x8b, 0x15], "tx_len"); // mov edx, [tx_len]
    a.b(&[0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9]); // xor r10d, r8d, r9d
    a.syscall();
    a.label("ex_recv");
    a.mov_eax(45); // recvfrom(r12, rbx, RX_BYTES, 0, 0, 0)
    a.b(&MOV_RDI_R12);
    a.b(&[0x48, 0x89, 0xde]); // mov rsi, rbx
    a.mov_edx(RX_BYTES);
    a.b(&[0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9]);
    a.syscall();
    a.b(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.js("ex_timeout");
    a.b(&[0x49, 0x89, 0xc1]); // mov r9, rax
    a.b(&[0xff, 0xd5]); // call rbp
    a.b(&[0x85, 0xc0]); // test eax, eax
    a.jnz("ex_ret");
    a.b(&[0x41, 0xff, 0xcf]); // dec r15d
    a.jnz("ex_recv");
    a.jmp("ex_fail");
    a.label("ex_timeout");
    a.b(&[0x41, 0xff, 0xcf]); // dec r15d
    a.jnz("ex_send");
    a.label("ex_fail");
    a.b(&[0x31, 0xc0]); // xor eax, eax
    a.label("ex_ret");
    a.b(&[0xc3]);

    // ---- match_arp: an ARP reply (operation 2) from the peer's address.
    a.label("match_arp");
    a.imm(&[0x41, 0x81, 0xf9], 42); // cmp r9d, 42
    a.jb("arp_fail");
    a.expect(12, &[0x08, 0x06], "arp_fail");
    a.expect(20, &[0, 2], "arp_fail");
    a.expect(28, &NET_PROBE_PEER_IP, "arp_fail");
    a.b(&[0x48, 0x8d, 0x73, 22]); // lea rsi, [rbx + 22]  (sender hardware address)
    a.lea_rdi("peer_mac", 0);
    a.call("copy6");
    a.mov_eax(1);
    a.b(&[0xc3]);
    a.label("arp_fail");
    a.b(&[0x31, 0xc0, 0xc3]);

    // ---- match_offer: a DHCP OFFER for our transaction, from port 67 to port 68.
    a.label("match_offer");
    a.imm(&[0x41, 0x81, 0xf9], 285);
    a.jb("offer_fail");
    a.expect(12, &[0x08, 0], "offer_fail");
    a.expect(23, &[17], "offer_fail");
    a.expect(34, &[0, 67, 0, 68], "offer_fail");
    a.expect(42, &[2], "offer_fail");
    a.expect(46, &NET_PROBE_XID, "offer_fail");
    a.expect(282, &[53, 1, 2], "offer_fail");
    a.mov_eax(1);
    a.b(&[0xc3]);
    a.label("offer_fail");
    a.b(&[0x31, 0xc0, 0xc3]);

    // ---- match_echo: an ICMP echo reply from the peer with our identifier.
    a.label("match_echo");
    a.imm(&[0x41, 0x81, 0xf9], 42);
    a.jb("echo_fail");
    a.expect(12, &[0x08, 0], "echo_fail");
    a.expect(14, &[0x45], "echo_fail");
    a.expect(23, &[1], "echo_fail");
    a.expect(26, &NET_PROBE_PEER_IP, "echo_fail");
    a.expect(34, &[0, 0], "echo_fail");
    a.expect(38, &NET_PROBE_ECHO_ID, "echo_fail");
    a.mov_eax(1);
    a.b(&[0xc3]);
    a.label("echo_fail");
    a.b(&[0x31, 0xc0, 0xc3]);

    // ---- say: write the text at rsi, length edx, to /dev/kmsg. Opened for each line, because the kernel rate
    // limits a /dev/kmsg descriptor to ten records per five seconds. Clobbers rax, rcx, rdx, rsi, rdi, r8 to r11.
    a.label("say");
    a.b(&[0x49, 0x89, 0xf2]); // mov r10, rsi
    a.b(&[0x41, 0x89, 0xd1]); // mov r9d, edx
    a.mov_eax(2); // open("/dev/kmsg", O_WRONLY)
    a.lea_rdi("kmsg_path", 0);
    a.mov_esi(1);
    a.b(&[0x31, 0xd2]); // xor edx, edx
    a.syscall();
    a.b(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.js("say_ret");
    a.b(&[0x49, 0x89, 0xc0]); // mov r8, rax
    a.mov_eax(1); // write(r8, r10, r9d)
    a.b(&[0x4c, 0x89, 0xc7]); // mov rdi, r8
    a.b(&[0x4c, 0x89, 0xd6]); // mov rsi, r10
    a.b(&[0x44, 0x89, 0xca]); // mov edx, r9d
    a.syscall();
    a.mov_eax(3); // close(r8)
    a.b(&[0x4c, 0x89, 0xc7]);
    a.syscall();
    a.label("say_ret");
    a.b(&[0xc3]);

    // ---- say_rc: eax is a value, rsi a line, edx its length; the last eight characters before the newline become
    // the value in hexadecimal, then the line is written.
    a.label("say_rc");
    a.b(&[0x0f, 0xc8]); // bswap eax: the digits come out most significant first
    a.to(&[0x89, 0x05], "rc_word"); // mov [rc_word], eax
    a.b(&[0x49, 0x89, 0xf2]); // mov r10, rsi
    a.b(&[0x41, 0x89, 0xd1]); // mov r9d, edx
    a.b(&[0x4c, 0x89, 0xd7]); // mov rdi, r10
    a.b(&[0x4c, 0x01, 0xcf]); // add rdi, r9
    a.b(&[0x48, 0x83, 0xef, 9]); // sub rdi, 9
    a.lea_rsi("rc_word");
    a.mov_edx(4);
    a.call("hex");
    a.b(&[0x4c, 0x89, 0xd6]); // mov rsi, r10
    a.b(&[0x44, 0x89, 0xca]); // mov edx, r9d
    a.jmp("say");

    // ---- hex: rdi the destination, rsi the source, edx the byte count; two lowercase digits per byte.
    a.label("hex");
    a.to(&[0x4c, 0x8d, 0x05], "hex_digits"); // lea r8, [rip + hex_digits]
    a.label("hex_loop");
    a.b(&[0x0f, 0xb6, 0x06]); // movzx eax, byte [rsi]
    a.b(&[0x89, 0xc1]); // mov ecx, eax
    a.b(&[0xc1, 0xe8, 4]); // shr eax, 4
    a.b(&[0x83, 0xe1, 15]); // and ecx, 15
    a.b(&[0x41, 0x0f, 0xb6, 0x04, 0x00]); // movzx eax, byte [r8 + rax]
    a.b(&[0x88, 0x07]); // mov [rdi], al
    a.b(&[0x41, 0x0f, 0xb6, 0x0c, 0x08]); // movzx ecx, byte [r8 + rcx]
    a.b(&[0x88, 0x4f, 0x01]); // mov [rdi + 1], cl
    a.b(&[0x48, 0x83, 0xc7, 2]); // add rdi, 2
    a.b(&[0x48, 0xff, 0xc6]); // inc rsi
    a.b(&[0xff, 0xca]); // dec edx
    a.jnz("hex_loop");
    a.b(&[0xc3]);

    // ---- copy6: six bytes from [rsi] to [rdi].
    a.label("copy6");
    a.b(&[0x8b, 0x06]); // mov eax, [rsi]
    a.b(&[0x89, 0x07]); // mov [rdi], eax
    a.b(&[0x0f, 0xb7, 0x46, 0x04]); // movzx eax, word [rsi + 4]
    a.b(&[0x66, 0x89, 0x47, 0x04]); // mov [rdi + 4], ax
    a.b(&[0xc3]);

    // ---- data
    a.data("kmsg_path", b"/dev/kmsg\0");
    a.data("hex_digits", b"0123456789abcdef");
    a.data("ifr_index", &ifreq(0));
    a.data("ifr_up", &ifreq(1)); // IFF_UP
    a.data("ifr_hw", &ifreq(0));
    let mut sockaddr = [0u8; 20];
    sockaddr[..2].copy_from_slice(&17u16.to_le_bytes()); // AF_PACKET
    sockaddr[2..4].copy_from_slice(&3u16.to_be_bytes()); // ETH_P_ALL
    sockaddr[11] = 6; // sll_halen
    a.data("sockaddr", &sockaddr);
    let mut timeval = [0u8; 16];
    timeval[8..].copy_from_slice(&RECV_TIMEOUT_US.to_le_bytes());
    a.data("timeval", &timeval);
    let mut ts = [0u8; 16];
    ts[8..].copy_from_slice(&100_000_000u64.to_le_bytes());
    a.data("ts_100ms", &ts);
    a.data("rc_word", &[0; 4]);
    a.data("tx_len", &[0; 4]);
    a.data("peer_mac", &NET_PROBE_PEER_MAC);
    for line in LINES {
        a.data(line.0, line.1.as_bytes());
    }
    a.data("arp_frame", &arp_request_frame());
    a.data("dhcp_frame", &dhcp_discover_frame());
    a.data("icmp_frame", &icmp_echo_frame());
    a.finish()
}

/// The ELF of `/init`: `net_probe_code` in a read-write-execute segment.
#[must_use]
pub fn net_probe_elf() -> Vec<u8> {
    elf_with_flags(&net_probe_code(), 7)
}

/// An initramfs of the network probe (`--initrd builtin-net-probe`): the `/dev/kmsg` node (1:11) the init logs to,
/// `/sbin/poweroff` (the helper of [`crate::initrd::shutdown_responder_initrd`], so a host shutdown request ends the
/// run), and `/init` ([`net_probe_elf`]). It needs a guest with the virtio-net driver and a peer on the other end
/// (`--net-switch --net-peer 10.0.2.2`).
#[must_use]
pub fn net_probe_initrd() -> Vec<u8> {
    let poweroff = elf(&shutdown_helper_code(
        POWEROFF_MARKER.as_bytes(),
        REBOOT_CMD_POWER_OFF,
    ));
    cpio(&[
        ("dev", 0o040_755, (0, 0), &[]),
        ("dev/kmsg", 0o020_600, (1, 11), &[]),
        ("sbin", 0o040_755, (0, 0), &[]),
        ("sbin/poweroff", 0o100_755, (0, 0), &poweroff),
        ("init", 0o100_755, (0, 0), &net_probe_elf()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le32(b: &[u8], at: usize) -> i32 {
        i32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    /// The members of a newc archive: name, mode, device major, device minor, data.
    fn members(cpio: &[u8]) -> Vec<(String, usize, usize, usize, Vec<u8>)> {
        let field = |at: usize, i: usize| {
            usize::from_str_radix(
                std::str::from_utf8(&cpio[at + 6 + 8 * i..at + 14 + 8 * i]).unwrap(),
                16,
            )
            .unwrap()
        };
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            assert_eq!(&cpio[at..at + 6], b"070701");
            let name_len = field(at, 11);
            let name = String::from_utf8(cpio[at + 110..at + 110 + name_len - 1].to_vec()).unwrap();
            let data = (at + 110 + name_len).next_multiple_of(4);
            let size = field(at, 6);
            out.push((
                name.clone(),
                field(at, 1),
                field(at, 9),
                field(at, 10),
                cpio[data..data + size].to_vec(),
            ));
            if name == "TRAILER!!!" {
                return out;
            }
            at = (data + size).next_multiple_of(4);
        }
    }

    #[test]
    fn the_archive_has_the_kmsg_node_poweroff_and_init_in_order() {
        let archive = net_probe_initrd();
        assert_eq!(archive.len() % 4, 0);
        let m = members(&archive);
        let seen: Vec<_> = m
            .iter()
            .map(|(n, mode, ma, mi, _)| (n.as_str(), *mode, *ma, *mi))
            .collect();
        assert_eq!(
            seen,
            [
                ("dev", 0o040_755, 0, 0),
                ("dev/kmsg", 0o020_600, 1, 11),
                ("sbin", 0o040_755, 0, 0),
                ("sbin/poweroff", 0o100_755, 0, 0),
                ("init", 0o100_755, 0, 0),
                ("TRAILER!!!", 0, 0, 0),
            ]
        );
        assert_eq!(m[4].4, net_probe_elf());
    }

    #[test]
    fn the_elf_is_a_valid_static_executable_with_a_writable_segment() {
        let e = net_probe_elf();
        assert_eq!(&e[..4], b"\x7fELF");
        assert_eq!(e[4], 2); // 64-bit
        assert_eq!(u16::from_le_bytes([e[16], e[17]]), 2); // executable
        assert_eq!(u16::from_le_bytes([e[18], e[19]]), 0x3e); // x86-64
        assert_eq!(u64::from_le_bytes(e[24..32].try_into().unwrap()), 0x40_0078);
        assert_eq!(u32::from_le_bytes(e[68..72].try_into().unwrap()), 7); // p_flags rwx
        let filesz = u64::from_le_bytes(e[0x60..0x68].try_into().unwrap());
        let memsz = u64::from_le_bytes(e[0x68..0x70].try_into().unwrap());
        assert_eq!(filesz, e.len() as u64);
        assert_eq!(memsz, filesz);
    }

    #[test]
    fn the_program_stays_small_and_is_deterministic() {
        let e = net_probe_elf();
        assert!(e.len() < 3 * 1024, "{} bytes", e.len());
        assert!(net_probe_initrd().len() < 8 * 1024);
        assert_eq!(net_probe_initrd(), net_probe_initrd());
    }

    #[test]
    fn every_line_text_starts_with_its_public_constant_and_ends_in_a_newline() {
        let texts: Vec<&str> = LINES.iter().map(|l| l.1).collect();
        for (constant, wanted) in [
            (NET_PROBE_START, L_START),
            (NET_PROBE_ARP_REPLY, L_ARP_OK),
            (NET_PROBE_NO_ARP, L_ARP_NO),
            (NET_PROBE_DHCP_OFFER, L_DHCP_OK),
            (NET_PROBE_NO_DHCP, L_DHCP_NO),
            (NET_PROBE_ECHO_REPLY, L_ECHO_OK),
            (NET_PROBE_NO_ECHO, L_ECHO_NO),
            (NET_PROBE_NO_INTERFACE, L_NO_IF),
            (NET_PROBE_DONE, L_DONE),
        ] {
            assert!(wanted.1.starts_with(constant), "{constant}");
            assert!(texts.contains(&wanted.1));
        }
        for text in texts {
            assert!(text.ends_with('\n') && text.is_ascii());
            // Only X placeholders may follow the first X (up to the newline).
            if let Some(x) = text.find('X') {
                assert!(text[x..text.len() - 1].bytes().all(|c| c == b'X'), "{text}");
            }
        }
        // say_rc fills the eight characters before the newline.
        for line in [L_IFINDEX, L_IFUP, L_BIND] {
            assert_eq!(line.1.len() - 1 - hex_at(line).unsigned_abs() as usize, 8);
        }
        assert_eq!(
            L_MAC.1.len() - 1 - hex_at(L_MAC).unsigned_abs() as usize,
            12
        );
        assert_eq!(
            L_ARP_OK.1.len() - 1 - hex_at(L_ARP_OK).unsigned_abs() as usize,
            12
        );
        assert_eq!(
            L_DHCP_OK.1.len() - 1 - hex_at(L_DHCP_OK).unsigned_abs() as usize,
            8
        );
    }

    #[test]
    fn the_frames_are_well_formed() {
        let arp = arp_request_frame();
        assert_eq!(arp.len(), 60);
        assert_eq!(&arp[..6], &[0xff; 6]);
        assert_eq!(&arp[12..22], &[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
        assert_eq!(&arp[28..32], &NET_PROBE_OUR_IP);
        assert_eq!(&arp[38..42], &NET_PROBE_PEER_IP);

        let dhcp = dhcp_discover_frame();
        assert_eq!(checksum(&dhcp[14..34]), 0, "IPv4 header checksum");
        assert_eq!(
            u16::from_be_bytes([dhcp[16], dhcp[17]]) as usize,
            dhcp.len() - 14
        );
        assert_eq!(&dhcp[34..38], &[0, 68, 0, 67]);
        assert_eq!(
            u16::from_be_bytes([dhcp[38], dhcp[39]]) as usize,
            dhcp.len() - 34
        );
        assert_eq!(&dhcp[42..46], &[1, 1, 6, 0]);
        assert_eq!(&dhcp[46..50], &NET_PROBE_XID);
        assert_eq!(&dhcp[282 - 4..282], &[99, 130, 83, 99]);
        assert_eq!(&dhcp[282..285], &[53, 1, 1]);
        assert_eq!(*dhcp.last().unwrap(), 255);
        assert_eq!(dhcp.len(), 290);

        let icmp = icmp_echo_frame();
        assert_eq!(icmp.len(), 74);
        assert_eq!(&icmp[..6], &NET_PROBE_PEER_MAC);
        assert_eq!(checksum(&icmp[14..34]), 0);
        assert_eq!(checksum(&icmp[34..]), 0, "ICMP checksum");
        assert_eq!(&icmp[26..30], &NET_PROBE_OUR_IP);
        assert_eq!(&icmp[30..34], &NET_PROBE_PEER_IP);
        assert_eq!(&icmp[38..40], &NET_PROBE_ECHO_ID);
    }

    /// The position of `needle` in `hay`, which must be unique.
    fn find_unique(hay: &[u8], needle: &[u8]) -> usize {
        let hits: Vec<usize> = hay
            .windows(needle.len())
            .enumerate()
            .filter(|(_, w)| *w == needle)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(hits.len(), 1, "{needle:?}");
        hits[0]
    }

    #[test]
    fn rip_relative_references_land_on_their_data() {
        let code = net_probe_code();
        let target = |field_at: usize| {
            usize::try_from(le32(&code, field_at) + i32::try_from(field_at + 4).unwrap()).unwrap()
        };
        // The first `lea rdi` after `mov eax, 2` in `say` names the kmsg path.
        let path = find_unique(&code, b"/dev/kmsg\0");
        let say = code
            .windows(6)
            .position(|w| w == [0xb8, 2, 0, 0, 0, 0x48])
            .unwrap();
        assert_eq!(&code[say + 5..say + 8], &[0x48, 0x8d, 0x3d]);
        assert_eq!(target(say + 8), path);
        // The frames sit in the data at the end, in order, and the program ends with the ICMP frame.
        let icmp = icmp_echo_frame();
        assert_eq!(&code[code.len() - icmp.len()..], &icmp[..]);
        let dhcp = dhcp_discover_frame();
        let dhcp_at = find_unique(&code, &dhcp);
        assert_eq!(dhcp_at + dhcp.len() + icmp.len(), code.len());
        assert!(find_unique(&code, &arp_request_frame()) < dhcp_at);
    }

    #[test]
    fn the_expect_helper_uses_the_short_or_the_long_displacement() {
        let mut a = Asm::new();
        a.expect(12, &[8], "f");
        a.expect(282, &[53], "f");
        a.label("f");
        let c = a.finish();
        assert_eq!(&c[..4], &[0x80, 0x7b, 12, 8]);
        assert_eq!(&c[4..6], &[0x0f, 0x85]);
        assert_eq!(&c[10..12], &[0x80, 0xbb]);
        assert_eq!(i32::from_le_bytes(c[12..16].try_into().unwrap()), 282);
        assert_eq!(c[16], 53);
    }

    #[test]
    fn the_checksum_matches_a_known_header() {
        // The worked example of RFC 1071 section 3: 0001 f203 f4f5 f6f7 sums to ddf2 (complemented: 220d).
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
    }
}
