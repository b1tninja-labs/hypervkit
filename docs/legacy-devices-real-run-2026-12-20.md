# The small legacy PC devices on a real partition, 2026-12-20

The owner approved running the ignored partition tests (chat, 2026-12-20). The test is `crates/hvworker/tests/legacy_devices_real.rs`
(three ignored tests). It drives the built `hvworker` program (`run --multiboot-kernel <k> --mem-mib <n> --timeout-secs 20
--verbose`, with or without `--legacy-irq`) with a 2146-byte Multiboot kernel assembled in the test (`stub_asm/mod.rs`, read only)
that prints every probe result to COM1. Design and unconfirmed register facts: `docs/legacy-pc-devices-2026-12-20.md`.

## What ran

- Tree: a clean `git archive HEAD` copy (c09bd82) with only these files overlaid: the new chipset modules, `lib.rs`, the
  `chipset_host.rs` and `vm/handle.rs` hunks of this change, `chipset_host/pc_tests.rs`, the new test file and one line of
  `scripts/run-guest-tests.ps1`; its own `CARGO_TARGET_DIR`.
- Command: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter legacy_devices`. Log directory of the
  final run: `D:\temp\hvworker-guest-logs-20261220-133659`. All three tests **passed**, 1 to 2 s each.
- Envelope: 64 MiB (128 MiB in one), 1 vCPU, no disk, no network, no existing VM, no module.

## Measured, with `--legacy-irq`, 64 MiB

Exit code 0, `guest powered off` after 653 exits in about 30 ms (`io ports`: 0x3F8 575, 0x64 12, 0x60 10, 0x70 and 0x71 14 each,
0x92 7, 0x04 4, 0x3D4 2, 0x3D5 2, 0x3DA 2, the rest 1 each).

| Probe | Read |
|---|---|
| CMOS 0x0F, 0x10, 0x14 | 0x00, 0x00, 0x02 |
| CMOS 0x15, 0x16 | 0x80, 0x02 (640 KiB) |
| CMOS 0x17, 0x18 and 0x30, 0x31 | 0x00, 0xFC (64512 KiB = 63 MiB) |
| CMOS 0x34, 0x35 | 0x00, 0x03 (768 units of 64 KiB = 48 MiB) |
| CMOS 0x95 (NMI bit set in the index) | 0x80, the same as register 0x15 |
| CMOS 0x2E, 0x2F | 0x01, 0x80 |
| 8042 status at start | 0x14 |
| 8042 self-test 0xAA, then data | 0x55 |
| 8042 0xD0 (output port) at start | 0x03; port 0x92 reads 0x02 |
| after command 0xDD | 0xD0 reads 0x01, port 0x92 reads 0x00 |
| after 0xD1 then 0xDF | 0xD0 reads 0x03, port 0x92 reads 0x02 |
| port 0x92 written 0x00, then 0x02 | 0x92 reads 0x00 then 0x02; 0xD0 reads 0x01 then 0x03 |
| keyboard reset 0xFF | 0xFA then 0xAA |
| memory written 1 MiB apart with the gate flag off | the low word reads back unchanged (no aliasing) |
| DMA channel 2 address 0x1234 by two writes | reads 0x34 then 0x12; page register 0x81 reads back 0x5A; 0x08 reads 0 |
| VGA CRTC 0x0F written 0x21 | reads 0x21; 0x3DA reads 0x09 then 0x00 |
| word written to 0xB8000 | reads back 0x0F41 |
| 0x3F0, 0x3F4 (floppy), 0x2F9 (COM2), 0x379 (parallel) | 0xFF each |
| 8042 command 0xFE | guest continues (`alive`), report line below |

Report line (printed by `--verbose`): `chipset: legacy pc: kbc 22 port92 7 dma 10 vga 6 a20 on (changes 6) reset requests 1`.

## Measured, 128 MiB

CMOS 0x17, 0x18, 0x30, 0x31 = 0xFF (127 MiB saturates the 16-bit field at 65535 KiB); 0x34, 0x35 = 0x00, 0x07 (112 MiB);
0x15, 0x16 unchanged. (`--mem-mib` accepts 64 to 16384 only, so 32 MiB cannot be run.)

## Measured, without `--legacy-irq` (64 MiB): the baseline, and the Linux path

CMOS registers 0x0F to 0x35 and the NMI read all 0 (the bus's CMOS stub); the 8042 status, the self-test reply, 0x92, the
DMA registers, the page register, the VGA ports and the floppy, COM2 and parallel ports all read 0xFF; the RAM word at 0xB8000
still reads back. No `legacy pc:` line is printed. This is the state before the change and the state after it, which is the
evidence that the new devices cannot affect a run that does not ask for `--legacy-irq`.

## Mutation checks (unit and partition level)

1. `cmos_map::extended_kib` with `saturating_sub(1000)` instead of 1024: three `cmos_map` tests fail.
2. Port 0x92 writes no longer set the gate (`set_a20` given the current state): three `pcmisc` tests fail.
3. The `.with_legacy_pc(ram)` call in `vm/handle.rs` removed: the partition test
   `legacy_devices_answer_the_probes_of_a_mach_class_kernel_with_legacy_irq` fails (the unit tests, which call the builder
   themselves, cannot see it).
