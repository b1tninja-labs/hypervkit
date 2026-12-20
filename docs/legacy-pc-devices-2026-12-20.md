# Legacy PC platform devices a Multiboot kernel probes, 2026-12-20

Scope: what a Mach/gnumach-class Multiboot kernel, and GRUB-booted Linux or BSD-era kernels, touch at boot on the legacy PC
platform, whether `hvworker` answers it, and what was added. **Sources: none.** `primarysource_collections` (2026-12-20) serves
no PC/AT platform reference (no 8042, 8237, CMOS map, VGA register or system-control-port document; `uefi`, `tianocore`, `rfc`
and `openspecs` do not cover them). Every register fact below is **unconfirmed (from memory)**. What *was* measured is what the
guest read back from our models on a real partition: `docs/legacy-devices-real-run-2026-12-20.md`.

## Policy for an unclaimed port

Without `--legacy-irq` the chipset claims only the RTC ports (0x70, 0x71) when a chipset exists, and `PortBus` serves the rest
(COM1 0x3F8 to 0x3FF, PIT channel 2 and 0x61, the CMOS stub, PM1a and the sleep registers, the empty PCI bus). A port no device
owns **reads all ones of the access width and drops a write** (`bus.rs`). With `--legacy-irq` the 8259 pair, PIT channel 0,
COM1 and (with `--ide-disk`) the primary IDE channel are claimed by the chipset and answer byte accesses only; a wider access
to one of them is refused (reads all ones, counted, logged).

Consequence for a probing kernel: an absent device reads 0xFF, which is the right answer for a floppy controller, a second
serial port or a parallel port, and the wrong one for the 8042 status port: 0xFF has the input-buffer-full bit set, so a
loop that waits for it to clear ("wait until the controller accepts a command") spins until its own timeout.

## Gap table

"Before" is the state of `HEAD` (c09bd82); "after" is with this change and `--legacy-irq`. Every device added here is attached
only by `ChipsetHost::with_legacy_pc`, which `Vm` calls only on the `legacy_irq` path, so the Linux path (no `legacy_irq`) is
byte for byte unchanged (`linux_golden*.rs` pass untouched).

| Device | Ports / address | What a kernel does (unconfirmed) | Before | After |
|---|---|---|---|---|
| CMOS/RTC time | 0x70, 0x71 regs 0 to 9, 0x32 | reads the clock | answered (`hvworker-chipset::rtc`, host wall time) | unchanged |
| CMOS memory size | regs 0x15 to 0x18, 0x30, 0x31, 0x34, 0x35 | base memory 640 KiB, extended KiB (little endian), memory above 16 MiB in 64 KiB units | read 0 (RAM zeroed; without `--legacy-irq` the bus's CMOS stub answers 0) | filled from the guest RAM size (`cmos_map`), extended saturates at 65535 KiB |
| CMOS equipment, floppy, shutdown | 0x14, 0x10, 0x0F | floppy count, coprocessor bit, warm-boot flag | 0 | 0x14 = 0x02 (coprocessor), 0x10 = 0 (no floppy), 0x0F = 0 |
| CMOS checksum | 0x2E, 0x2F | sum of 0x10 to 0x2D, checked by some BIOS-era code | 0 | computed |
| NMI mask | bit 7 of the 0x70 write | set while the index is programmed | modelled (`Rtc::nmi_disabled`), no effect on the read | unchanged (measured: index 0x95 reads register 0x15) |
| 8042 status and data | 0x64 read, 0x60 | waits for input buffer empty, reads self-test and keyboard replies | **0xFF** (bit 1 set forever) | modelled (`i8042`), status never reports input buffer full |
| 8042 self-test, interface test | command 0xAA, 0xAB, 0xA9 | expects 0x55, 0x00 | no answer, 0xFF | 0x55, 0x00 |
| A20 gate by 8042 | 0xD1 + 0xDF, 0xDD, 0xDF, 0xD0 | enable/disable/read the gate | not modelled | flag, **starts enabled**; never aliases memory (measured) |
| System control port A | 0x92 | fast A20, fast reset | 0xFF | bit 1 shares the 8042's flag, bit 0 write counts a reset request |
| Reset pulse | 8042 0xFE, 0x92 bit 0 | reboot by pulsing reset | dropped | counted (`reset requests` in the report), **not performed**: the run goes on |
| Keyboard device | 0x60 after a data write | reset (0xFF), identify (0xF2), enable (0xF4), LEDs (0xED) | none | ACK, 0xAA, 0xAB 0x83 replies; never produces a key |
| PS/2 mouse (aux) | command 0xD4, 0xA7/0xA8 | probes and finds none | none | absent: bytes after 0xD4 are dropped, no reply |
| 8237 DMA | 0x00 to 0x0F, 0xC0 to 0xDE (even) | masks channels, programs floppy channel 2 | 0xFF reads, writes dropped | registers remember what was written (flip-flop modelled), no transfer ever |
| DMA page registers, POST | 0x80 to 0x8F | page bits; 0x80 is the delay and POST port | 0xFF | read back what was written |
| VGA text buffer | 0xB8000 | writes characters | ordinary guest RAM, measured to read back | unchanged (RAM is mapped from 0) |
| VGA CRTC, sequencer, graphics, attribute, DAC | 0x3B4/5, 0x3C0 to 0x3CF, 0x3D4/5 | cursor position, mode probes | 0xFF reads | register stubs; nothing is drawn |
| VGA input status 1 | 0x3DA, 0x3BA | waits for retrace start and end | 0xFF: a "wait while bit 3 set" loop never ends | alternates 0x09, 0x00 so both loops end |
| Floppy controller | 0x3F0 to 0x3F7 | probes for a drive | 0xFF (absent), except 0x3F6 with an IDE disk (IDE alternate status) | unchanged, deliberately absent |
| Second serial, parallel | 0x2F8 to 0x2FF, 0x378 to 0x37F | probes for a port | 0xFF (absent) | unchanged |
| POST diagnostic port | 0x80 write | delay | dropped | page-register stub, a write is harmless |
| Port B / speaker | 0x61 | PIT channel 2 gate, refresh bit | `PortBus` (existing) | unchanged |

## Not done, with the reason

- **A20 aliasing** is not emulated: a partition cannot mask address line 20 for a guest. The flag is state a kernel can read
  and write; a kernel that tests the gate by comparing memory 1 MiB apart always sees "enabled" (measured).
- **A reset request is only recorded.** Acting on it (ending the run or restarting the guest) needs a monitor change.
  `ChipsetHost::pc_reset_requested()` is the hook.
- **No interrupt** from the 8042 (no IRQ 1, no IRQ 12) or the RTC periodic path was added; the RTC's existing line on pin 8 is
  untouched.
- DMA transfers, VGA drawing, a PS/2 mouse, floppy and parallel ports are absent by design.
- CMOS 0x17 caps at 65535 KiB (about 64 MiB) as some emulators do; a BIOS that caps at 15 MiB would read differently. Both are
  unconfirmed; a kernel with a Multiboot memory map should use that.

## Files

New in `crates/hvworker-chipset/src`: `cmos_map.rs`, `i8042.rs`, `dma.rs`, `vga.rs`, `pcmisc.rs` (the decoder, port 0x92 and the
counters), each with `<name>/tests.rs`; `lib.rs` lists them. Wired in `hvworker-vm/src/chipset_host.rs`
(`with_legacy_pc`, `legacy_pc`, `pc_reset_requested`, the port branch and one report line,
`chipset: legacy pc: kbc .. port92 .. dma .. vga .. a20 on|off (changes ..) reset requests ..`, printed only when a device was
touched) and one call in `vm/handle.rs`. Unit tests of the wiring: `chipset_host/pc_tests.rs`.
