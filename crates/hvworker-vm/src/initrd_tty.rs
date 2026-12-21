//! An initramfs whose `/init` talks to a person or a test on `/dev/ttyS0`: it reads lines and echoes each one back.
//!
//! The program is hand-assembled x86-64 with raw system calls (no libc, no shell), as the other helpers of this crate are.
//! It mounts `/proc`, opens `/dev/ttyS0` (character device 4:64) read-write without making it a controlling terminal,
//! writes [`READY`] to it, and then loops: `read` one line and `write` [`GOT`] followed by the line. The line `exit` (or an
//! end of file, `Ctrl-D`) makes it copy `/proc/interrupts` and `/proc/tty/driver/serial` to the serial port and power the
//! machine off. The echo of what is typed is the tty's own (canonical mode), not the program's. What the program could or
//! could not do is also written to `/dev/kmsg`, so that a failure shows on the kernel's console.

use crate::initrd::{REBOOT_CMD_POWER_OFF, cpio, elf_with_flags};

/// Written to the serial port once it is open.
pub const READY: &str = "hvw-tty: ready; type a line and press Enter, or exit to power off\n";
/// What precedes each line written back.
pub const GOT: &str = "hvw-tty: got ";
/// Written to the kernel log when `/dev/ttyS0` could not be opened.
pub const OPEN_FAILED: &str = "hvw-tty: opening /dev/ttyS0 failed\n";
/// Written to the kernel log once [`READY`] has been handed to the tty.
pub const OPENED: &str = "hvw-tty: ttyS0 open, waiting for a line\n";

/// The longest line read at once (the tty hands out longer ones in pieces).
const LINE_CAP: u32 = 200;
/// The most bytes copied from one `/proc` file.
const DUMP_CAP: u32 = 2048;

const SYS_READ: u32 = 0;
const SYS_WRITE: u32 = 1;
const SYS_OPEN: u32 = 2;
const SYS_PAUSE: u32 = 34;
const SYS_NANOSLEEP: u32 = 35;
const SYS_MOUNT: u32 = 165;
const SYS_REBOOT: u32 = 169;

/// `O_RDWR | O_NOCTTY`.
const TTY_FLAGS: u32 = 0o402;

/// Code with `rip`-relative references to data appended after it.
#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    data: Vec<u8>,
    /// Position of a rel32 in the code, offset in the data, bytes of the instruction after the rel32.
    data_fixups: Vec<(usize, usize, usize)>,
}

impl Asm {
    fn put(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn blob(&mut self, bytes: &[u8]) -> usize {
        let at = self.data.len();
        self.data.extend_from_slice(bytes);
        at
    }

    /// `opcode` followed by a rel32 to `data` offset `at`, with `tail` bytes of the instruction after the rel32.
    fn data_ref(&mut self, opcode: &[u8], at: usize, tail: &[u8]) {
        self.put(opcode);
        self.data_fixups.push((self.code.len(), at, tail.len()));
        self.put(&[0; 4]);
        self.put(tail);
    }

    fn mov_eax(&mut self, value: u32) {
        self.put(&[0xb8]);
        self.put(&value.to_le_bytes());
    }

    fn mov_edi(&mut self, value: u32) {
        self.put(&[0xbf]);
        self.put(&value.to_le_bytes());
    }

    fn mov_esi(&mut self, value: u32) {
        self.put(&[0xbe]);
        self.put(&value.to_le_bytes());
    }

    fn mov_edx(&mut self, value: u32) {
        self.put(&[0xba]);
        self.put(&value.to_le_bytes());
    }

    fn lea_rdi(&mut self, at: usize) {
        self.data_ref(&[0x48, 0x8d, 0x3d], at, &[]);
    }

    fn lea_rsi(&mut self, at: usize) {
        self.data_ref(&[0x48, 0x8d, 0x35], at, &[]);
    }

    fn lea_rdx(&mut self, at: usize) {
        self.data_ref(&[0x48, 0x8d, 0x15], at, &[]);
    }

    fn syscall(&mut self, number: u32) {
        self.mov_eax(number);
        self.put(&[0x0f, 0x05]);
    }

    /// A forward or backward jump with a rel32; returns the place to [`Asm::land`] it.
    fn jump(&mut self, opcode: &[u8]) -> usize {
        self.put(opcode);
        let at = self.code.len();
        self.put(&[0; 4]);
        at
    }

    /// Makes the jump whose rel32 is at `at` go to `target`.
    fn land(&mut self, at: usize, target: usize) {
        let rel = i32::try_from(target).unwrap_or(0) - i32::try_from(at + 4).unwrap_or(0);
        self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }

    /// `write(fd, data, len)` with the descriptor in `r12` (the tty) or `r13` (the kernel log).
    fn write_str(&mut self, log: bool, text: &str) {
        let at = self.blob(text.as_bytes());
        self.put(&[0x4c, 0x89, if log { 0xef } else { 0xe7 }]); // mov rdi, r13 / r12
        self.lea_rsi(at);
        self.mov_edx(u32::try_from(text.len()).unwrap_or(0));
        self.syscall(SYS_WRITE);
    }

    fn finish(mut self) -> Vec<u8> {
        let base = self.code.len();
        for (place, at, tail) in std::mem::take(&mut self.data_fixups) {
            let rel = i32::try_from(base + at).unwrap_or(0)
                - i32::try_from(place + 4 + tail).unwrap_or(0);
            self.code[place..place + 4].copy_from_slice(&rel.to_le_bytes());
        }
        self.code.append(&mut self.data);
        self.code
    }
}

fn serial_echo_code() -> Vec<u8> {
    let mut a = Asm::default();
    let proc_name = a.blob(b"proc\0");
    let proc_path = a.blob(b"/proc\0");
    let kmsg_path = a.blob(b"/dev/kmsg\0");
    let tty_path = a.blob(b"/dev/ttyS0\0");
    let irq_path = a.blob(b"/proc/interrupts\0");
    let serial_path = a.blob(b"/proc/tty/driver/serial\0");
    let mut two_seconds = [0u8; 16];
    two_seconds[..8].copy_from_slice(&2u64.to_le_bytes());
    let timespec = a.blob(&two_seconds);
    // The prefix and the line are one buffer, so each echo is a single write.
    let reply = a.blob(GOT.as_bytes());
    let line = a.blob(&[0; LINE_CAP as usize]);
    let dump = a.blob(&[0; DUMP_CAP as usize]);

    // mount("proc", "/proc", "proc", 0, NULL)
    a.lea_rdi(proc_name);
    a.lea_rsi(proc_path);
    a.lea_rdx(proc_name);
    a.put(&[0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0]); // xor r10d, r10d; xor r8d, r8d
    a.syscall(SYS_MOUNT);
    // r13 = open("/dev/kmsg", O_WRONLY)
    a.lea_rdi(kmsg_path);
    a.mov_esi(1);
    a.mov_edx(0);
    a.syscall(SYS_OPEN);
    a.put(&[0x49, 0x89, 0xc5]); // mov r13, rax
    // r12 = open("/dev/ttyS0", O_RDWR | O_NOCTTY)
    a.lea_rdi(tty_path);
    a.mov_esi(TTY_FLAGS);
    a.mov_edx(0);
    a.syscall(SYS_OPEN);
    a.put(&[0x49, 0x89, 0xc4]); // mov r12, rax
    a.put(&[0x48, 0x85, 0xc0]); // test rax, rax
    let failed = a.jump(&[0x0f, 0x88]); // js
    a.write_str(false, READY);
    a.write_str(true, OPENED);

    let read_loop = a.code.len();
    a.put(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
    a.lea_rsi(line);
    a.mov_edx(LINE_CAP);
    a.syscall(SYS_READ);
    a.put(&[0x48, 0x85, 0xc0]); // test rax, rax
    let end_of_file = a.jump(&[0x0f, 0x8e]); // jle
    a.put(&[0x49, 0x89, 0xc6]); // mov r14, rax
    a.put(&[0x48, 0x83, 0xf8, 0x05]); // cmp rax, 5
    let not_five = a.jump(&[0x0f, 0x85]); // jne
    a.data_ref(
        &[0x81, 0x3d],
        line,
        &u32::from_le_bytes(*b"exit").to_le_bytes(),
    ); // cmp dword [line], "exit"
    let exit = a.jump(&[0x0f, 0x84]); // je
    let echo = a.code.len();
    a.land(not_five, echo);
    a.put(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
    a.lea_rsi(reply);
    a.put(&[0x49, 0x8d, 0x56]); // lea rdx, [r14 + disp8]
    a.put(&[u8::try_from(GOT.len()).unwrap_or(0)]);
    a.syscall(SYS_WRITE);
    let again = a.jump(&[0xe9]);
    a.land(again, read_loop);

    let done = a.code.len();
    a.land(end_of_file, done);
    a.land(exit, done);
    for path in [irq_path, serial_path] {
        a.lea_rdi(path);
        a.mov_esi(0);
        a.mov_edx(0);
        a.syscall(SYS_OPEN);
        a.put(&[0x48, 0x89, 0xc7]); // mov rdi, rax
        a.lea_rsi(dump);
        a.mov_edx(DUMP_CAP);
        a.syscall(SYS_READ);
        a.put(&[0x48, 0x89, 0xc2]); // mov rdx, rax
        a.put(&[0x48, 0x85, 0xd2]); // test rdx, rdx
        let skip = a.jump(&[0x0f, 0x8e]); // jle
        a.put(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
        a.lea_rsi(dump);
        a.syscall(SYS_WRITE);
        let after = a.code.len();
        a.land(skip, after);
    }
    let power_off = a.jump(&[0xe9]);

    let open_failed = a.code.len();
    a.land(failed, open_failed);
    a.write_str(true, OPEN_FAILED);

    let off = a.code.len();
    a.land(power_off, off);
    // Give the serial driver time to send what it queued, then reboot(magic1, magic2, POWER_OFF, 0).
    a.lea_rdi(timespec);
    a.mov_esi(0);
    a.syscall(SYS_NANOSLEEP);
    a.mov_edi(0xfee1_dead);
    a.mov_esi(672_274_793);
    a.mov_edx(REBOOT_CMD_POWER_OFF);
    a.put(&[0x45, 0x31, 0xd2]); // xor r10d, r10d
    a.syscall(SYS_REBOOT);
    let sleep = a.code.len();
    a.syscall(SYS_PAUSE);
    let back = a.jump(&[0xe9]);
    a.land(back, sleep);
    a.finish()
}

/// An initramfs with `/dev/ttyS0`, `/dev/kmsg`, an empty `/proc` and the `/init` this module describes. The segment is
/// readable, writable and executable because the program reads into buffers that follow its code.
#[must_use]
pub fn serial_echo_initrd() -> Vec<u8> {
    cpio(&[
        ("dev", 0o040_755, (0, 0), &[]),
        ("dev/ttyS0", 0o020_600, (4, 64), &[]),
        ("dev/kmsg", 0o020_600, (1, 11), &[]),
        ("proc", 0o040_555, (0, 0), &[]),
        (
            "init",
            0o100_755,
            (0, 0),
            &elf_with_flags(&serial_echo_code(), 7),
        ),
    ])
}

#[cfg(test)]
mod tests;
