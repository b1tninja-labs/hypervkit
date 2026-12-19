//! A one-file initramfs, built in memory, so that a kernel has a `/init` that stays alive.

/// The code at the entry point: `mov eax, 34` (`pause`), `syscall`, `jmp` back.
const CODE: [u8; 9] = [0xb8, 0x22, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf5];

/// Size of the ELF header and the one program header.
const HEADERS: u64 = 0x78;

/// Load address of the program.
const LOAD_ADDRESS: u64 = 0x40_0000;

fn sleeper_elf() -> Vec<u8> {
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
    let size = HEADERS + u64::try_from(CODE.len()).unwrap_or(0);
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&size.to_le_bytes());
    elf.extend_from_slice(&0x1000u64.to_le_bytes());
    elf.extend_from_slice(&CODE);
    elf
}

fn pad4(cpio: &mut Vec<u8>) {
    while cpio.len() % 4 != 0 {
        cpio.push(0);
    }
}

/// An initramfs (newc cpio) of one file, `/init`: a static x86-64 ELF that sleeps forever, so the kernel stays up
/// instead of panicking when its init exits.
#[must_use]
pub fn sleeper_initrd() -> Vec<u8> {
    let elf = sleeper_elf();
    let mut cpio = Vec::new();
    for (name, mode, data) in [
        ("init", 0o100_755u32, elf.as_slice()),
        ("TRAILER!!!", 0, &[][..]),
    ] {
        let name_bytes = [name.as_bytes(), &[0]].concat();
        let field = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let fields = [
            1,
            mode,
            0,
            0,
            1,
            0,
            field(data.len()),
            0,
            0,
            0,
            0,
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
}
