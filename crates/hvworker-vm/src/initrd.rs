//! A one-file initramfs, built in memory, so that a kernel has a `/init` that stays alive.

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
fn elf(code: &[u8]) -> Vec<u8> {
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
    elf.extend_from_slice(&5u32.to_le_bytes()); // R+X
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
fn cpio(members: &[Member<'_>]) -> Vec<u8> {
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
}
