//! [`with_log_replay`]: an archive whose `/init` first copies the kernel log that `/dev/hvc0` did not get to it, then
//! runs the archive's own `/init`.

use crate::{Asm, CODE, cpio, elf};

/// The line the copy starts with.
pub const REPLAY_START: &str = "--- kernel log from before this console ---\n";
/// The line the copy ends with.
pub const REPLAY_END: &str = "--- end of the earlier kernel log ---\n";
/// The kernel's line when the virtio console registers. The copy stops after it: what follows it reached the console
/// as it was logged. A log without it is copied whole.
pub const CONSOLE_ENABLED: &str = "console [hvc0] enabled";
/// Where the archive's own `/init` is moved to.
const NEXT: &str = "init.next";

/// `open("/dev/hvc0")`; `syslog(10)` for the log's size; `mmap`; `syslog(3)` (read all); drop each line's `<N>` priority
/// and stop after [`CONSOLE_ENABLED`]; `write` until all of it is taken (short writes and `EINTR` included); drain and
/// close; `execve("/init.next", argv, envp)`. Any failure goes straight to the `execve`. Raw system calls, x86-64.
#[allow(clippy::too_many_lines)] // one program, instruction by instruction
fn replay_code() -> Vec<u8> {
    const SYSCALL: [u8; 2] = [0x0f, 0x05];
    const JMP: [u8; 1] = [0xe9];
    const CALL: [u8; 1] = [0xe8];
    const JB: [u8; 2] = [0x0f, 0x82];
    const JAE: [u8; 2] = [0x0f, 0x83];
    const JE: [u8; 2] = [0x0f, 0x84];
    const JNE: [u8; 2] = [0x0f, 0x85];
    const JA: [u8; 2] = [0x0f, 0x87];
    const JS: [u8; 2] = [0x0f, 0x88];
    const JLE: [u8; 2] = [0x0f, 0x8e];
    let length = |text: &str| u32::try_from(text.len()).unwrap_or(0);
    let mut a = Asm::new();
    a.bytes(&[0x48, 0x89, 0xe3]); // mov rbx, rsp
    a.imm(0xb8, 2); // open
    a.to(&[0x48, 0x8d, 0x3d], "hvc"); // lea rdi, [rip + hvc]
    a.imm(0xbe, 0x101); // O_WRONLY | O_NOCTTY
    a.bytes(&[0x31, 0xd2]); // xor edx, edx
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
    a.to(&JS, "exec");
    a.bytes(&[0x49, 0x89, 0xc4]); // mov r12, rax
    a.imm(0xb8, 103); // syslog(SYSLOG_ACTION_SIZE_BUFFER)
    a.imm(0xbf, 10);
    a.bytes(&[0x31, 0xf6, 0x31, 0xd2]); // xor esi, esi; xor edx, edx
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x85, 0xc0]);
    a.to(&JLE, "close");
    a.bytes(&[0x49, 0x89, 0xc5]); // mov r13, rax
    a.imm(0xb8, 9); // mmap(0, size, READ | WRITE, PRIVATE | ANONYMOUS, -1, 0)
    a.bytes(&[0x31, 0xff]); // xor edi, edi
    a.bytes(&[0x4c, 0x89, 0xee]); // mov rsi, r13
    a.imm(0xba, 3);
    a.bytes(&[0x41, 0xba, 0x22, 0, 0, 0]); // mov r10d, 0x22
    a.bytes(&[0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff]); // mov r8, -1
    a.bytes(&[0x45, 0x31, 0xc9]); // xor r9d, r9d
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x85, 0xc0]);
    a.to(&JS, "close");
    a.bytes(&[0x49, 0x89, 0xc6]); // mov r14, rax
    a.imm(0xb8, 103); // syslog(SYSLOG_ACTION_READ_ALL)
    a.imm(0xbf, 3);
    a.bytes(&[0x4c, 0x89, 0xf6]); // mov rsi, r14
    a.bytes(&[0x4c, 0x89, 0xea]); // mov rdx, r13
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x85, 0xc0]);
    a.to(&JLE, "close");
    // In place: rsi reads, rdi writes, r8 is the end.
    a.bytes(&[0x49, 0x89, 0xc7]); // mov r15, rax
    a.bytes(&[0x4c, 0x89, 0xf6]); // mov rsi, r14
    a.bytes(&[0x4c, 0x89, 0xf7]); // mov rdi, r14
    a.bytes(&[0x4d, 0x89, 0xf0]); // mov r8, r14
    a.bytes(&[0x4d, 0x01, 0xf8]); // add r8, r15
    a.label("line");
    a.bytes(&[0x4c, 0x39, 0xc6]); // cmp rsi, r8
    a.to(&JAE, "filtered");
    a.bytes(&[0x80, 0x3e, b'<']); // cmp byte [rsi], '<'
    a.to(&JNE, "copy");
    a.label("priority");
    a.bytes(&[0x8a, 0x06]); // mov al, [rsi]
    a.bytes(&[0x48, 0xff, 0xc6]); // inc rsi
    a.bytes(&[0x3c, b'>']); // cmp al, '>'
    a.to(&JE, "copy");
    a.bytes(&[0x4c, 0x39, 0xc6]);
    a.to(&JB, "priority");
    a.to(&JMP, "filtered");
    a.label("copy");
    a.bytes(&[0x49, 0x89, 0xf9]); // mov r9, rdi (the line's start)
    a.label("byte");
    a.bytes(&[0x4c, 0x39, 0xc6]);
    a.to(&JAE, "ended");
    a.bytes(&[0x8a, 0x06]); // mov al, [rsi]
    a.bytes(&[0x88, 0x07]); // mov [rdi], al
    a.bytes(&[0x48, 0xff, 0xc6]); // inc rsi
    a.bytes(&[0x48, 0xff, 0xc7]); // inc rdi
    a.bytes(&[0x3c, b'\n']);
    a.to(&JNE, "byte");
    a.label("ended");
    a.bytes(&[0x4d, 0x89, 0xca]); // mov r10, r9
    a.label("scan");
    let needle = u8::try_from(CONSOLE_ENABLED.len()).unwrap_or(0);
    a.bytes(&[0x4d, 0x8d, 0x5a, needle]); // lea r11, [r10 + needle]
    a.bytes(&[0x49, 0x39, 0xfb]); // cmp r11, rdi
    a.to(&JA, "line");
    a.bytes(&[0x56, 0x57]); // push rsi; push rdi
    a.bytes(&[0x4c, 0x89, 0xd6]); // mov rsi, r10
    a.to(&[0x48, 0x8d, 0x3d], "needle");
    a.imm(0xb9, length(CONSOLE_ENABLED));
    a.bytes(&[0xf3, 0xa6]); // repe cmpsb
    a.bytes(&[0x5f, 0x5e]); // pop rdi; pop rsi
    a.to(&JE, "filtered");
    a.bytes(&[0x49, 0xff, 0xc2]); // inc r10
    a.to(&JMP, "scan");
    a.label("filtered");
    a.bytes(&[0x49, 0x89, 0xff]); // mov r15, rdi
    a.bytes(&[0x4d, 0x29, 0xf7]); // sub r15, r14
    a.to(&[0x4c, 0x8d, 0x2d], "start"); // lea r13, [rip + start]
    a.bytes(&[0x41, 0x57]); // push r15
    a.bytes(&[0x41, 0xbf]); // mov r15d, imm32
    a.bytes(&length(REPLAY_START).to_le_bytes());
    a.to(&CALL, "write");
    a.bytes(&[0x41, 0x5f]); // pop r15
    a.bytes(&[0x4d, 0x89, 0xf5]); // mov r13, r14
    a.to(&CALL, "write");
    a.to(&[0x4c, 0x8d, 0x2d], "end");
    a.bytes(&[0x41, 0xbf]);
    a.bytes(&length(REPLAY_END).to_le_bytes());
    a.to(&CALL, "write");
    a.imm(0xb8, 16); // ioctl(fd, TCSBRK, 1): wait until the output has gone
    a.bytes(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
    a.imm(0xbe, 0x5409);
    a.imm(0xba, 1);
    a.bytes(&SYSCALL);
    a.label("close");
    a.imm(0xb8, 3);
    a.bytes(&[0x4c, 0x89, 0xe7]);
    a.bytes(&SYSCALL);
    a.label("exec");
    a.imm(0xb8, 59); // execve(next, argv, envp)
    a.to(&[0x48, 0x8d, 0x3d], "next");
    a.bytes(&[0x48, 0x8d, 0x73, 0x08]); // lea rsi, [rbx + 8]
    a.bytes(&[0x48, 0x8b, 0x0b]); // mov rcx, [rbx]
    a.bytes(&[0x48, 0x8d, 0x54, 0xcb, 0x10]); // lea rdx, [rbx + rcx * 8 + 16]
    a.bytes(&SYSCALL);
    a.bytes(&CODE); // pause forever: PID 1 must not exit
    // write(r12, r13, r15) until r15 bytes are taken.
    a.label("write");
    a.bytes(&[0x4d, 0x85, 0xff]); // test r15, r15
    a.to(&JLE, "written");
    a.imm(0xb8, 1);
    a.bytes(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
    a.bytes(&[0x4c, 0x89, 0xee]); // mov rsi, r13
    a.bytes(&[0x4c, 0x89, 0xfa]); // mov rdx, r15
    a.bytes(&SYSCALL);
    a.bytes(&[0x48, 0x83, 0xf8, 0xfc]); // cmp rax, -EINTR
    a.to(&JE, "write");
    a.bytes(&[0x48, 0x85, 0xc0]);
    a.to(&JLE, "written");
    a.bytes(&[0x49, 0x01, 0xc5]); // add r13, rax
    a.bytes(&[0x49, 0x29, 0xc7]); // sub r15, rax
    a.to(&JMP, "write");
    a.label("written");
    a.bytes(&[0xc3]); // ret
    a.string("hvc", "/dev/hvc0");
    a.string("next", "/init.next");
    a.string("needle", CONSOLE_ENABLED);
    a.string("start", REPLAY_START);
    a.string("end", REPLAY_END);
    a.finish()
}

/// One member of a newc archive: name, mode, device number, contents.
type Read<'a> = (&'a str, u32, (u32, u32), &'a [u8]);

/// The members of a newc archive up to its trailer; `None` if it is not one, or if writing them out again would lose
/// something: bytes other than zero padding after the trailer (the kernel unpacks further archives there, `linuxdoc`
/// `driver-api/early-userspace/buffer-format`), or a hard link (a non-directory with `c_nlink` above 1, of which one
/// name alone may carry the data; [`cpio`] gives every member its own inode).
fn members(archive: &[u8]) -> Option<Vec<Read<'_>>> {
    let mut at = 0usize;
    let mut out = Vec::new();
    loop {
        let header = archive.get(at..at.checked_add(110)?)?;
        if &header[..6] != b"070701" {
            return None;
        }
        let field = |n: usize| {
            let text = std::str::from_utf8(&header[6 + n * 8..14 + n * 8]).ok()?;
            u32::from_str_radix(text, 16).ok()
        };
        let size = usize::try_from(field(6)?).ok()?;
        let name_size = usize::try_from(field(11)?).ok()?;
        let name_end = (at + 110).checked_add(name_size)?;
        let name = archive.get(at + 110..name_end.checked_sub(1)?)?;
        let name = std::str::from_utf8(name).ok()?;
        let data_at = name_end.next_multiple_of(4);
        let data = archive.get(data_at..data_at.checked_add(size)?)?;
        if name == "TRAILER!!!" {
            let rest = &archive[data_at + size..];
            return rest.iter().all(|&byte| byte == 0).then_some(out);
        }
        let mode = field(1)?;
        if mode & 0o170_000 != 0o040_000 && field(4)? > 1 {
            return None;
        }
        out.push((name, mode, (field(9)?, field(10)?), data));
        at = (data_at + size).next_multiple_of(4);
    }
}

/// `archive` with its `/init` moved to `/init.next` behind one that copies the earlier kernel log to `/dev/hvc0` first,
/// and with the `/dev/hvc0` node if it had none. `None` when `archive` is not a newc archive with an `init` in it, when it
/// already has an `init.next`, or when the rewrite would lose part of it (a second archive behind the trailer, a hard
/// link).
#[must_use]
pub fn with_log_replay(archive: &[u8]) -> Option<Vec<u8>> {
    let old = members(archive)?;
    let has = |name: &str| old.iter().any(|member| member.0 == name);
    if !has("init") || has(NEXT) {
        return None;
    }
    let replay = elf(&replay_code());
    let mut new: Vec<Read<'_>> = Vec::new();
    if !has("dev") {
        new.push(("dev", 0o040_755, (0, 0), &[]));
    }
    for &(name, mode, rdev, data) in &old {
        let name = if name == "init" { NEXT } else { name };
        new.push((name, mode, rdev, data));
    }
    if !has("dev/hvc0") {
        new.push(("dev/hvc0", 0o020_600, (229, 0), &[]));
    }
    new.push(("init", 0o100_755, (0, 0), &replay));
    Some(cpio(&new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::BUILT_INS;

    #[test]
    fn every_built_in_keeps_its_members_and_its_init_runs_after_the_copy() {
        for built_in in BUILT_INS {
            let plain = (built_in.build)();
            let before = members(&plain).unwrap();
            let replayed = with_log_replay(&plain).unwrap();
            let after = members(&replayed).unwrap();
            for &(name, mode, rdev, data) in &before {
                let name = if name == "init" { NEXT } else { name };
                assert!(
                    after.contains(&(name, mode, rdev, data)),
                    "{} {name}",
                    built_in.name
                );
            }
            let names: Vec<_> = after.iter().map(|member| member.0).collect();
            assert_eq!(names.iter().filter(|&&n| n == "init").count(), 1);
            assert_eq!(names.iter().filter(|&&n| n == "dev/hvc0").count(), 1);
            assert_eq!(names.iter().filter(|&&n| n == "dev").count(), 1);
        }
    }

    #[test]
    fn the_parser_gives_back_what_the_writer_wrote_and_refuses_what_is_not_an_archive() {
        let archive = cpio(&[("a", 0o100_644, (3, 4), b"xyz")]);
        assert_eq!(
            members(&archive).unwrap(),
            vec![("a", 0o100_644, (3, 4), &b"xyz"[..])]
        );
        assert_eq!(members(&archive[..archive.len() - 20]), None);
        assert_eq!(with_log_replay(&archive), None, "no init");
        assert_eq!(with_log_replay(b"not an archive"), None);
    }

    #[test]
    fn an_archive_the_rewrite_would_damage_is_refused() {
        let init: Read<'_> = ("init", 0o100_755, (0, 0), b"#!");
        let archive = cpio(&[init]);
        // Zero padding after the trailer is part of the format.
        let mut padded = archive.clone();
        padded.resize(512, 0);
        assert!(with_log_replay(&padded).is_some());
        // A second archive behind the first would be dropped.
        let mut two = padded;
        two.extend(cpio(&[("lib/modules", 0o100_644, (0, 0), b"more")]));
        assert_eq!(with_log_replay(&two), None, "concatenated");
        // A hard link's other name has no data of its own, and the rewrite gives every member its own inode.
        let mut linked = cpio(&[("bin/sh", 0o100_755, (0, 0), &[]), init]);
        linked[6 + 4 * 8 + 7] = b'2'; // c_nlink of the first member
        assert_eq!(with_log_replay(&linked), None, "hard link");
        // A directory's link count says nothing about hard links.
        let mut directory = cpio(&[("bin", 0o040_755, (0, 0), &[]), init]);
        directory[6 + 4 * 8 + 7] = b'2';
        assert!(with_log_replay(&directory).is_some());
        // The name the archive's own /init is moved to is already taken.
        let taken = cpio(&[init, (NEXT, 0o100_755, (0, 0), b"#!")]);
        assert_eq!(with_log_replay(&taken), None, "init.next");
    }

    #[test]
    fn the_init_carries_the_paths_and_the_two_marker_lines() {
        let code = replay_code();
        for text in ["/dev/hvc0\0", "/init.next\0", CONSOLE_ENABLED, REPLAY_START] {
            assert!(
                code.windows(text.len()).any(|w| w == text.as_bytes()),
                "{text}"
            );
        }
        assert!(CONSOLE_ENABLED.len() < 128, "the displacement is one byte");
    }
}
