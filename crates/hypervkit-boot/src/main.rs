//! Says what a kernel image is and where a boot would put it. No partition is made and nothing is written to disk.

use std::io::{Read, Write};
use std::process::ExitCode;

use hypervkit_boot::multiboot;
use hypervkit_boot::multiboot_layout::{
    MAX_KERNEL_FILE_BYTES, MultibootBoot, Smp, prepare_with_smp,
};
use hypervkit_boot::setup::SetupHeader;

const USAGE: &str = "usage: hypervkit-boot inspect <kernel> [--ram-mib <n>] [--cpus <n>]";

/// The guest memory a Multiboot plan is made for when `--ram-mib` is not given.
const DEFAULT_RAM_MIB: u64 = 64;

/// The I/O APIC base the processor-discovery tables name: the architectural default.
const IOAPIC_BASE: u32 = 0xFEC0_0000;

struct Options<'a> {
    kernel: &'a str,
    ram_mib: u64,
    cpus: Option<u8>,
}

fn options<'a>(args: &[&'a str]) -> Result<Options<'a>, String> {
    let ["inspect", kernel, rest @ ..] = args else {
        return Err(USAGE.to_string());
    };
    let mut o = Options {
        kernel,
        ram_mib: DEFAULT_RAM_MIB,
        cpus: None,
    };
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or_else(|| USAGE.to_string())?;
        let bad = || format!("{flag}: not a number in range: {value:?}");
        match *flag {
            "--ram-mib" => o.ram_mib = value.parse().map_err(|_| bad())?,
            "--cpus" => o.cpus = Some(value.parse().map_err(|_| bad())?),
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(o)
}

/// Describes `image`: a Multiboot kernel with the memory map and placement a boot would have, or a bzImage setup header.
fn inspect(
    image: Vec<u8>,
    ram_mib: u64,
    cpus: Option<u8>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let printed = |e: std::io::Error| format!("writing the output: {e}");
    match multiboot::find_header(&image) {
        Ok(header) => {
            writeln!(
                out,
                "multiboot header at file offset {:#x}, flags {:#010x}",
                header.offset, header.flags
            )
            .map_err(printed)?;
            let boot = MultibootBoot {
                kernel: image.into(),
                modules: Vec::new(),
                cmdline: String::new(),
                ram_mib,
            };
            boot.validate().map_err(|e| e.to_string())?;
            writeln!(out, "memory map:").map_err(printed)?;
            for r in boot.layout() {
                writeln!(
                    out,
                    "  {:#010x}..{:#010x} {:?}",
                    r.base,
                    r.base + r.len,
                    r.kind
                )
                .map_err(printed)?;
            }
            let bytes = usize::try_from(boot.ram_bytes()).map_err(|e| e.to_string())?;
            let mut ram = vec![0u8; bytes];
            let smp = cpus.map(|cpus| Smp {
                cpus,
                ioapic_base: IOAPIC_BASE,
            });
            let loaded =
                prepare_with_smp(&boot, ram.as_mut_slice(), smp).map_err(|e| e.to_string())?;
            write!(out, "{}", loaded.report.text()).map_err(printed)?;
        }
        Err(no_multiboot) => {
            let h = SetupHeader::parse(&image).map_err(|e| {
                format!("neither a Multiboot kernel ({no_multiboot}) nor a bzImage ({e:?})")
            })?;
            writeln!(
                out,
                "bzImage, boot protocol {}.{:02}",
                h.version >> 8,
                h.version & 0xFF
            )
            .map_err(printed)?;
            writeln!(
                out,
                "  setup sectors {}, protected-mode image at file offset {:#x}",
                h.setup_sects,
                h.protected_mode_offset()
            )
            .map_err(printed)?;
            writeln!(
                out,
                "  loadflags {:#04x}, xloadflags {:#06x}, handover offset {:#x}",
                h.loadflags, h.xloadflags, h.handover_offset
            )
            .map_err(printed)?;
            writeln!(
                out,
                "  payload at {:#x}, {} bytes",
                h.payload_offset, h.payload_length
            )
            .map_err(printed)?;
            writeln!(
                out,
                "  preferred address {:#x}, init size {} bytes",
                h.pref_address, h.init_size
            )
            .map_err(printed)?;
        }
    }
    Ok(())
}

/// The bytes of the file at `path`, refused if it is not a regular file or is longer than a kernel may be.
fn read_kernel(path: &str) -> Result<Vec<u8>, String> {
    let fail = |e: std::io::Error| format!("reading {path}: {e}");
    if !std::fs::metadata(path).map_err(fail)?.is_file() {
        return Err(format!("reading {path}: not a regular file"));
    }
    let mut image = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(MAX_KERNEL_FILE_BYTES + 1)
        .read_to_end(&mut image)
        .map_err(fail)?;
    if image.len() as u64 > MAX_KERNEL_FILE_BYTES {
        return Err(format!(
            "reading {path}: longer than {MAX_KERNEL_FILE_BYTES} bytes"
        ));
    }
    Ok(image)
}

fn run(args: &[&str], out: &mut dyn Write) -> Result<(), String> {
    let o = options(args)?;
    inspect(read_kernel(o.kernel)?, o.ram_mib, o.cpus, out)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args, &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("hypervkit-boot: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_boot::multiboot::{HEADER_MAGIC, checksum_for};

    /// An ELF32 kernel at 1 MiB with a Multiboot header at file offset 84.
    fn multiboot_kernel() -> Vec<u8> {
        let mut v = vec![0u8; 160];
        v[0..7].copy_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1, 1]);
        v[16..18].copy_from_slice(&2u16.to_le_bytes());
        v[18..20].copy_from_slice(&3u16.to_le_bytes());
        v[20..24].copy_from_slice(&1u32.to_le_bytes());
        v[24..28].copy_from_slice(&0x10_0060u32.to_le_bytes());
        v[28..32].copy_from_slice(&52u32.to_le_bytes());
        v[40..42].copy_from_slice(&52u16.to_le_bytes());
        v[42..44].copy_from_slice(&32u16.to_le_bytes());
        v[44..46].copy_from_slice(&1u16.to_le_bytes());
        for (j, w) in [1u32, 0, 0x10_0000, 0x10_0000, 160, 160, 5, 0x1000]
            .iter()
            .enumerate()
        {
            v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
        }
        v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
        v[88..92].copy_from_slice(&3u32.to_le_bytes());
        v[92..96].copy_from_slice(&checksum_for(3).to_le_bytes());
        v
    }

    fn output(image: Vec<u8>, cpus: Option<u8>) -> Result<String, String> {
        let mut out = Vec::new();
        inspect(image, 4, cpus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_multiboot_kernel_is_described_with_its_map_and_tables() {
        let text = output(multiboot_kernel(), Some(2)).unwrap();
        assert!(
            text.starts_with("multiboot header at file offset 0x54"),
            "{text}"
        );
        assert!(text.contains("0x0009f000..0x00100000 Reserved"), "{text}");
        assert!(text.contains("kernel: 0x00100000..0x001000a0"), "{text}");
        assert!(
            text.contains("multiboot smp tables: 2 cpus at 0x000e0000"),
            "{text}"
        );
    }

    #[test]
    fn a_bzimage_header_is_printed_and_anything_else_is_refused() {
        let mut image = vec![0u8; 0x300];
        image[0x1f1] = 31;
        image[0x202..0x206].copy_from_slice(b"HdrS");
        image[0x206..0x208].copy_from_slice(&0x020Fu16.to_le_bytes());
        let text = output(image, None).unwrap();
        assert!(text.starts_with("bzImage, boot protocol 2.15"), "{text}");
        assert!(text.contains("file offset 0x4000"), "{text}");
        let refused = output(vec![0u8; 0x300], None).unwrap_err();
        assert!(
            refused.starts_with("neither a Multiboot kernel"),
            "{refused}"
        );
    }

    #[test]
    fn options_are_checked() {
        let o = options(&["inspect", "k", "--ram-mib", "8", "--cpus", "4"]).unwrap();
        assert_eq!((o.kernel, o.ram_mib, o.cpus), ("k", 8, Some(4)));
        for bad in [
            &[][..],
            &["inspect"][..],
            &["inspect", "k", "--cpus"][..],
            &["inspect", "k", "--cpus", "300"][..],
            &["inspect", "k", "--other", "1"][..],
        ] {
            assert!(options(bad).is_err(), "{bad:?}");
        }
    }
}
