# Legacy target: the BIOS boot-sector method (the "first handoff")

Written 2026-12-20 at HEAD 4378ba6 (the status note below is newer). The `ROADMAP.md` row for this work is `hurd.bios` (deferred); it cites only `docs/hurd-plan.md` and still lists a full real-mode register set as work, which section 3.1 says is out of date. **Phase 1: a design document. Nothing was built, no source file was edited, no partition, VM or
Hyper-V command was run, nothing was downloaded, and nothing under `D:\hurd` was opened.** Other agents were editing `crates/`
while this was written (one file, `crates/hvmkit-boot/src/elf.rs`, was modified in the live tree and is not read here). Owner
decisions stay with the owner: every "default" below is the safe one, not a decision, and **no owner question is assumed answered**.

This is the companion of `docs/targets/legacy.md`, whose sections 2.3 (BIOS options A, B, C), 3 (CPU modes), 12.6 to 12.10 (layers, machine
profile, `BootPath`) and 14 (questions L2, Q7) it refines for one boot method. It does not edit that document, `linux.md` or
`windows.md`; questions for them are in section 13.

**Status at 2026-12-20 (later pass).** `legacy.md` section 16 (cedd0f3 and later) now records R6 done as a banner-only boot (6db610f, `docs/hurd-r6-gnumach-boot-2026-12-20.md`, `legacy.md` 16.1; `ROADMAP.md` row `hurd.boot.banner` stays `[open]` because its stated test was never written), IRQ14 shown with a stub (`docs/ide-irq-real-run-2026-12-20.md`) and the architecture note's decisions; all of that was checked by opening `legacy.md` section 16 for this pass. 16.2 records the register-count correction. 16.3 takes over, as proposals and not owner decisions, the architecture note's profile names (`linux`, `multiboot-pc`, `windows-hyperv`, `windows-pc`; `hurd-i386` is a preset of `multiboot-pc`) and its decisions D1 to D10 (the note has since added D11 and D12), including D2 (no new crate), which withdraws the `hvmkit-bios` crate idea for now. 16.3 and 16.4 accept `BiosBootSector` only as a **future** variant name (the note lists `LinuxDirect`, `MultibootDirect` and `Firmware`) and say a BIOS "hello" golden belongs to the step that builds this path. This document's own profile and crate wording below is a proposal subordinate to those. Rung names here are `BS0` to `BS8` and question names `LB-Q1` to `LB-Q12`, so they do not clash with the Windows boot note's `B1` to `B10` rungs and `B-Q1` to `B-Q11` questions.

**Status, 2026-12-21.** `legacy.md` has since gained 16.6 onward (what this pass read is listed in section 14; 16.20 onward comes from reviewer reports only; `legacy.md` keeps growing). Runs 16.36 to 16.41 on both legacy cards show the card enumerated but never driven; 16.42 plans a configuration trace, and 040cb03 added a bounded one (`MAX_CONFIG_TRACE` = 64, printed only with `--legacy-nic`). Since a5122f2 the project and its crates are named `hvmkit`/`hvmkit-*`; this document's paths use the new names, and an old-name path such as `crates/hvworker-vm/` reads `crates/hvmkit-monitor/` today. Decision D12 of the architecture note (2026-12-22) supersedes `hvmkit` with `hypervkit`, applied at its step S4 (not yet done); read `hvmkit-monitor` as `hypervkit-monitor` once that lands. On the **direct** path the Hurd servers run (16.11), gnumach's IDE driver and `ext2fs` read a generated disk (16.13), and the Debian GNU/Hurd installer from `mini.iso` reaches its dialogs on the serial console (16.18, 16.19). 16.18 and 16.19 were read for this note; 16.7 to 16.17 only by heading and excerpt. 16.20 to 16.36 record the installer stalling at `netcfg` (netdde), a legacy NIC model behind `--legacy-nic` (`LegacyPci`, opt-in) and the ne2000 runs from 16.36 on, read by reviewer passes only: the model answers the full PCI probe (16.45), yet netdde never drives the card and prints nothing, even hand-started (16.48); 16.49 reads its startup statically and suspects a wait on the mapped time before PCI (inferred, **unconfirmed**); 16.50 saw the guest clock advance with both netdde processes asleep; no frame has crossed the switch; 16.51 and 16.52 (a reviewer's report) show `devprobe eth0` returning at once (16.51 did not capture its status; 16.52 got status 1, what status 1 means being from memory, **unconfirmed**) and, in 16.52, netdde still asleep; 16.53 to 16.56 (a reviewer's report) add static netdde readings and two more runs: the stall is before any DDE thread exists, in a library init (`irqhelp_init` ranked first, 16.55), `fsysopts /dev/eth0` and `/hurd/netdde --help` gave no answer (16.56), and the card was still not driven; all of it is inference, **unconfirmed**; later sections were not read. None of it uses a BIOS, and without a working NIC the direct path still stops at `netcfg`, so no BIOS is needed for that either.

**Owner summary** (every line restates the sections named; none is a decision). This document designs a BIOS boot-sector path, where the host acts as firmware and a real GRUB then loads gnumach. Nothing is built and no BIOS-booted guest has run. The direct-Multiboot path already runs the Hurd servers, an ext2 disk and the installer dialogs on serial (`legacy.md` 16.11, 16.13, 16.18, 16.19). The recommendation is direct Multiboot first and BIOS second (section 6, LB-Q1). The one question that gates everything is LB-Q1, whether the BIOS method is wanted at all; its default is no. A yes means the section 9 ladder BS0 (an offline scan that needs the disk copy) and BS1 to BS6 (BS7 hardening and the optional BS8 follow only if asked), with the owner's word for every partition run from BS2, and a disk copy placed outside `D:\hurd` (LB-Q7 and LB-Q8, default no). BS1, the real-mode entry image and RAM plan, is pure code with no run. LB-Q3 to LB-Q6, LB-Q11 and LB-Q12 can stay at their defaults; LB-Q9 and LB-Q10 matter from BS4 and BS5 on, and their defaults are themselves answers (serial only, 18.2 Hz), and every BIOS fact here is unconfirmed except the E820 call and the MBR layout, which ACPI 6.6 §15 and UEFI 2.11 §5.2.1 source.

**Terms used before they are defined.** `BootPath` is the design name of what the code calls `machine::Boot` (section 7). `Minimal`, `Strict` and `Log` are the three BIOS service sets of section 7. L0 and L1, M0 to M7 and D1 to D12 are the layers, migration steps and decisions of `docs/architecture-layering-2026-12-20.md`. "Unreal mode" (section 3.1's real-or-unreal entry) means real-mode code running with protected-mode segment limits left large (from memory, unconfirmed). Other abbreviations: IVT = interrupt vector table, BDA = BIOS data area, DAP = disk address packet (the INT 13h extension's request block), EDD = enhanced disk drive services, E820 and `SMAP` = the BIOS memory-map call and its signature, A20 = the address-line-20 gate, the stacked-FLAGS rule = the rule that a service edits the FLAGS word `iret` pops (section 3.3); in the status note, netdde, netcfg and ne2000 are the Hurd's network driver server, the installer's network step and the legacy NIC model (as `legacy.md` describes them). **BS1 starting points (proposals, for BS1 to confirm or change, not decided):** a module `bios` inside `hvmkit-monitor` (no new crate, D2), the entry image as a typed struct that a thin function turns into register writes, the stub area in the option-ROM window at 0xC0000 to 0xDFFFF, `SP` = 0x7C00, and a layout test that imports no private constant (`ACPI_BASE` is private to `boot.rs`, so the test states 0xE0000 itself). The code pattern to follow is `Entry32` (`hvmkit-sys/src/regs.rs`, `registers()` handed to the `RegisterWriter` trait by `Prepared::apply`, `vm/multiboot_boot.rs`); `Entry32` itself is protected-mode only (selectors 0x10/0x18, CR0 PE), so a real-mode image is a new struct beside it, built from `RegisterValue::segment` and `RegisterValue::table`. The one real-mode precedent is the ignored partition test in `crates/hvmkit-sys/tests/cpuid.rs` (CS and DS with base 0 and limit 0xFFFF, RIP, RSP, RFLAGS; it writes no CR0, ES, SS or IDTR), so BS1 must write those itself, and whether WHP accepts an explicit real-mode CR0 is unknown until BS2 runs.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| **run** | recorded in a run document of 2026-12-20 on a real partition, with hand-assembled stub kernels only. No BIOS-booted guest has ever run |
| **code** | read in this repository by this pass (HEAD 4378ba6, or a document that says so) |
| **img** | a structural fact read from the first 1 MiB of the Hurd image by an earlier session and recorded in `docs/hurd-plan.md` section 1.2; this pass opened nothing there |
| **proposal** | a design suggestion of this document, not a fact and not an owner decision; it holds only until a run, a source or the owner says otherwise |
| **reported** | stated by another document or session and not re-checked by this pass (the `windows.md` and `legacy.md` statements are read by grep or by opening the cited section, as section 14 says) |
| **unconfirmed** | from memory or inference. **The default for every BIOS fact in this document**: register conventions, INT service numbers and return conventions, the BIOS data area layout, GRUB's boot.img/core.img behaviour, CHS translation rules (the E820 call itself is now sourced, section 0) |

**Source status, checked 2026-12-20.** `primarysource` was asked for its collection list through the tools served in this session.
The served names include `tianocore`, `uefi`, `elf`, `info` (GNU manuals), `man`, `msdocs`, `openspecs`, `rfc`, `virtio`; there is
**no collection for the IBM PC/AT BIOS, the INT 10h/13h/16h/1Ah services (or INT 15h apart from E820, see the correction below), EDD (BIOS Enhanced Disk Drive Services), the El
Torito CD-ROM boot specification, the PXE specification, ATA, the 8259 or the 8254**, and no
`multiboot_*` collection (the same gap as `docs/hurd-plan.md` section 0 and `legacy.md` section 0). `bootkit`'s `docs/sources.md`
records, **second-hand** (this pass read only its README and ROADMAP, not `docs/sources.md`), that El Torito 1.0 was read raw by that project (2026-12-13); its text is not served here. Consequence: **every service
number, register convention and memory location below is unconfirmed unless the cited section itself states it (a `uefi:`, `plan9:` or RFC ref covers only what that section says)**, and the one cheap way to turn guesses into facts is the
`info` collection if it holds a GRUB manual (not checked beyond the collection list; the GRUB *manual* describes behaviour, not the
BIOS interface GRUB's code uses) and, offline and read-only, `bootkit` over the boot sector (section 3.9). Do not cite any number
here to a reviewer as sourced.

**Correction (a later pass, 2026-12-20).** The served `uefi` corpus includes the ACPI 6.6 specification, whose section 15 (`uefi:acpi-6.6§15`, `§15.1`, `§15.2`, read for this pass) defines the INT 15h E820h call, its descriptor and what a BIOS reports; an earlier wording here said no E820 source was served. `uefi:uefi-2.11§5.2.1` gives the legacy MBR layout (also read). A second source check opened these and reported what each supports (not re-read here): `plan9:9boot.8§3.3`, the BIOS loads the first sector at 0x7C00 (not real mode, `55 AA`, `CS:IP`, `DL` or A20); `plan9:doc/bootpc§2`, the PC starts in real mode, BIOS calls work only there, A20 is normally off and is switched through the keyboard controller, INT 15h or port 0x92 (no function or register numbers), and BIOS code reads boot sectors or a TFTP network payload; `uefi:uefi-2.11§13.3.2.1`, only that a no-emulation El Torito image exists and that EFI treats it as an EFI System Partition (Platform ID 0xEF), the BIOS no-emulation load not being described (not sector 17, the load address, `DL` or the emulation types); `RFC5071§1` (informational), PXE is firmware-loaded, uses DHCP and loads a second stage (its TFTP sentence is about PXELINUX; not UNDI or INT 1Ah). It searched and found nothing for Multiboot, the INT 13h/EDD numbers and status codes, the INT 10h/16h/1Ah conventions, PIT and PIC constants, or GRUB's boot.img/core.img.

## 1. The two seams, and which one this path implements

A PC boot has two handoffs, and the project has built only the second.

| Seam | Who hands to whom | Standard | State in hvmkit |
|---|---|---|---|
| **First handoff: firmware to boot code** (description from memory, **unconfirmed**) | Firmware (BIOS) loads one sector, the MBR (boot sector 0), to physical 0x7C00, checks the `55 AA` signature at bytes 510 and 511, jumps to 0000:7C00 in **real mode** with `DL` = the BIOS drive number, and leaves the BIOS interrupt services (`INT 13h` and friends) callable. Boot code then loads its own next stage by calling those services | de facto (BIOS), El Torito for CDs, PXE for the network; **no BIOS specification in the catalogue** (partial mentions: section 0) | **not built**: no real-mode boot path, no IVT, no BIOS data area, no services (`legacy.md` section 1.1) |
| **Second handoff: loader to kernel** | A loader (GRUB, or the host) puts a kernel in memory and enters it in 32-bit protected mode with `EAX` = magic and `EBX` = an information block | Multiboot 1 (and 2) | **built and run with stub kernels**: the host is the loader (`hvmkit-boot::{multiboot, elf, loader, bootinfo}`, `hvmkit-monitor::multiboot_entry`, `--multiboot-kernel`; library path in `docs/multiboot-real-run-2026-12-20.md`, command-line path in `docs/multiboot-cli-real-run-2026-12-20.md`) |

**This document is about the first handoff only.** The path it designs, the **BIOS boot-sector path**, makes the host play the
*firmware*: it places a sector at 0x7C00 and starts the vCPU in real mode, then answers INT calls. The boot code's own stages (GRUB's
boot.img, its core image, GRUB's reading of `/boot/grub`) are the **guest's** code and run unmodified; GRUB then performs the second
handoff to gnumach itself (the Hyper-V Generation 1 boot of the image is **[reported]**, `hurd-plan` section 1.1, and the GRUB chain is inference, **unconfirmed**). In the direct-Multiboot path the host does both jobs and none of the
guest's boot code runs. The two are different work and different risk (sections 9 and 10).

A third shape sits between them: a **host stage 1** (section 6.1), where the host plays the firmware *and* the first part of GRUB.
It is a hybrid, not a separate seam.

## 2. What the Hurd image shows (img, unconfirmed inference)

From `docs/hurd-plan.md` section 1.2 (not re-read from the image here): an MBR disk of 8,192,000 sectors; `55 AA` at 510; the first
three bytes `EB 63 90` (how GRUB 2's `boot.img` starts, **unconfirmed**); the ASCII string `GRUB` at offset 384; **no** `LILO`,
`ISOLINUX`, `SYSLINUX` or "Boot error"; non-zero data from byte 512 to 57,855 and nothing after, up to 1 MiB (a post-MBR image of
about 56 KiB in the gap before partition 1, which starts at LBA 2048); partition 1 type 0x82 (swap) at LBA 2048, partition 2 type
0x83 at LBA 1,953,792, neither flagged active; LBA 1 is not a GPT header.

Reading, all **unconfirmed**: boot.img (sector 0) holds a block pointer to the **core image** (sectors 1 to about 113, found by a
sector list GRUB's installer wrote into boot.img), loads it at a fixed real-mode address with `INT 13h` extended reads, and jumps.
The core image (diskboot.img plus compressed `lzma_decompress`, a kernel and the embedded modules for ext2 and so on) switches to
protected mode itself, probably still using the BIOS through its real-mode trampoline for every disk read, `INT 10h` output,
`INT 16h` keys and `INT 15h` memory map. It then reads `grub.cfg` from partition 2's ext2 file system, shows a menu, and loads
`gnumach` and the two servers as Multiboot modules. **Whether a given GRUB 2 core image reads the disk by BIOS calls or by its own
`ata` module (ide driver on ports 0x1F0) depends on how it was installed (prefix modules) and is not known for this image.** If it
used native ATA, the INT 13h service in this document would matter far less and the existing `--ide-disk` model would carry most of
the load (section 3.5). Which one the image uses is something `bootkit`'s MBR digest cannot say (it does not interpret code) and a
partition run would show quickly (log the INT numbers and the port accesses): this is rung BS3's measurement.

## 3. Option B in depth: a minimal BIOS by trap-and-emulate in Rust

Option B of `legacy.md` section 2.3: build an interrupt vector table and BIOS data area in guest RAM, point every vector at a tiny
stub that traps to the host, and perform each service in Rust with the guest's registers.

### 3.1 Real-mode entry for the boot processor

- **Reset state is real mode.** The partition starts there (`spike.run`, five bytes of real-mode code to an I/O exit; `docs/hurd-plan.md` sections 2.1 and 3.1, not `legacy.md` section 3). Application processors
  already run a real-mode trampoline entered by SIPI on a real partition (**run**: `docs/ap-start-real-run-2026-12-20.md`, as recorded there, not re-read here). The string-MMIO runs
  (`docs/string-mmio-real-run-2026-12-20.md`; **run**, as that document records them, not re-read here) are **real or unreal mode entered from protected mode** (PE cleared with cached descriptors), not a boot from reset. So real-mode execution is shown, and real mode on the boot processor is also run by `spike.run` and by the real-mode guest at 0x400 in `crates/hvmkit-sys/tests/cpuid.rs` (`docs/partition-run-2026-12-20.md`; its registers are set by the test, so it is not a boot from the reset state).
  What does not exist is a boot path that *chooses* it for processor 0 (`Vm` boots 64-bit direct, or 32-bit through `Entry32`).
- **Register set (correction of an earlier claim).** `hvmkit-sys::regs::RegisterName` now lists **34** names including `Rax`, `Rcx`,
  `Rdx`, `Rbx`, `Rbp`, `Rsi`, `Rdi`, `R8` to `R15`, `Rflags`, all six segment registers, `Ldtr`, `Tr`, `Idtr`, `Gdtr`, `Cr0`, `Cr2`, `Cr3`, `Cr4`, `Cr8` and `Efer` (**code**: `crates/hvmkit-sys/src/regs.rs`). The earlier statement that the set lacks the full general
  registers was true of the 2026-12-19 tree and is out of date. What is still missing is not names but **logic**: a real-mode
  segment image (selector, base = selector << 4, limit 0xFFFF, 16-bit attributes; from memory, **unconfirmed**), the flags handling below, and a decoded-mode
  flag for the exit decoders (the port-I/O and MMIO decoders already treat real mode as 16-bit operand and address by default,
  **code**: `hvmkit-sys/src/io.rs`, `mmio_decode.rs`).
- **Entry image** for a boot sector (all **unconfirmed**): `CS:IP` = 0000:7C00 (or 07C0:0000; boot code is supposed not to care,
  and GRUB's boot.img is reported to start with a jump and then fix `CS` itself, which is why the choice matters little), `DL` = the
  drive number, `DS`/`ES`/`SS` = 0, `SP` in a safe place below 0x7C00 (a BIOS typically leaves 0x7C00 or a bit below; boot code sets
  its own), `CR0`: the x86 reset value is believed to be 0x60000010 (CD and NW set; **unconfirmed**), so clear CD and NW explicitly or caching stays disabled, and read the partition's reset state back instead of assuming; the reset CS has base 0xFFFF0000, so write a real-mode base of `selector << 4` for CS, DS, ES and SS, not only the selector, with real-mode segment attributes (present, writable data) and the interrupt-shadow and pending-interruption registers cleared (a proposal; whether WHP accepts each is unknown until BS2). Also: `IDTR` base 0, limit 0x3FF; EFLAGS bit 1 set; A20 enabled; the loaded sector's `55 AA` checked before the jump (a real BIOS refuses to boot without it); a valid stack, because INT stubs push FLAGS, CS and IP at once, kept out of the IVT and BDA. GRUB's core is believed to switch between real and protected mode for each BIOS call, so the hypervisor must tolerate `CR0.PE` toggling and `lgdt` in real mode, and the service layer must tolerate an unreal state with 4 GiB segment limits left by a visit to protected mode (from memory, unconfirmed). Also proposed: interrupts enabled (`IF` = 1, as a BIOS
  would leave them) or cleared (proposal: enabled). Whether the entry is "reset state plus a few writes" or a full image is for a pure
  `RealEntry` builder with a test first (rung BS1).
- **The GDT slot.** `multiboot_entry::DEFAULT_GDT_BASE` is 0x7000 (`crates/hvmkit-monitor/src/multiboot_entry.rs:24`), and the legacy
  chipset documents use low memory too. A BIOS-boot RAM plan (section 3.2) must not overlap them; since the two boot paths are
  mutually exclusive in a run (one `BootPath`), the Multiboot placement is untouched by construction, and BS1 proposes a test to pin it (none exists yet).

### 3.2 Guest-RAM layout the host must create (all unconfirmed)

| Region | Content | Notes |
|---|---|---|
| 0x0000 to 0x03FF | **IVT**: 256 four-byte vectors (offset, segment) | each vector points to a stub in the BIOS ROM area (below), not to RAM the guest may overwrite; boot code may hook vectors, which must keep working |
| 0x0400 to 0x04FF | **BIOS data area (BDA)** | see below |
| 0x0500 and up | free for the boot loader | GRUB and DOS-era loaders use it as scratch |
| 0x7C00 to 0x7DFF | the boot sector as loaded | |
| top of conventional memory | EBDA (optional) | memory size at 0x413 says where it ends |
| 0xA0000 to 0xBFFFF | VGA window | RAM in `hvmkit` today (the text buffer at 0xB8000 reads back, **run**: `legacy-devices-real-run-2026-12-20.md`, per `legacy-pc-devices-2026-12-20.md`); the VGA register stubs do not draw |
| 0xC0000 to 0xDFFFF | option ROM area | empty; the proposed home of the stub area (terms paragraph at the top), for the layout table of BS1 to confirm or change (next row) |
| 0xE0000 to 0xFFFFF | BIOS ROM area, **already used**: `hvmkit-boot::smp_tables` writes the MP floating pointer in 0xF0000 to 0xFFFFF and the RSDP/ACPI tables from 0xE0000; the Linux path places the RSDP at 0xE0000 (`ACPI_BASE`) | `smp_tables` is written only under `--multiboot-smp-tables`, which needs `--multiboot-kernel`, so it is absent from a BIOS-path run unless a later SMP-with-BIOS combination is proposed; only the 0xFFFF0 `jmp` needs this window, the stubs and handlers being proposed for the option-ROM window above, and a layout table with a test is rung BS1 |

BDA fields a loader reads, **unconfirmed** from memory: 0x400 COM port base addresses (words), 0x408 LPT bases, **0x410 equipment word**,
**0x413 memory size in KiB** (word), 0x417 keyboard flags, 0x41A and 0x41C keyboard buffer head and tail, 0x41E keyboard buffer (32
bytes), 0x449 video mode, 0x44A columns, **0x46C tick count** (a dword, the 18.2 Hz count since midnight), 0x470 midnight flag,
0x475 number of fixed disks, 0x484 rows minus one. A design review (from memory, unconfirmed) adds: **0x40E EBDA segment** (loaders read it; set it consistently with the EBDA decision and reserve the EBDA in E820), **0x472 warm-boot flag** (0x1234, written by GRUB's reboot), 0x474 last disk status (INT 13h AH=01h returns it), 0x44C page size, 0x450 cursor positions, 0x460 cursor shape, 0x462 active page, 0x463 CRTC base port, 0x471 break flag, 0x480/0x482 keyboard buffer start and end, 0x485 character height. INT 10h mode set and teletype keep the video fields current. Which of these GRUB or a 2.x-era boot sector reads is not known; the ones in
bold are the ones this document's sources (the Hurd plan) already named. The **proposed** contract is: **host writes the BDA once at boot, and
the tick count at 0x46C is advanced by the INT 08h handler, which is guest-executed code in the ROM area (3.6), not by the host on an INT 1Ah call**: real loaders and DOS programs poll 0x46C directly without calling INT 1Ah, so a host that advances it only on a call freezes those polls. The handler preserves all registers, rolls over at 0x1800B0 ticks (setting 0x470), chains `INT 1Ch` and sends EOI (all from memory, unconfirmed). INT 1Ah AH=00h returns the count and the midnight flag and clears the flag.

The memory size at 0x413 must agree with INT 12h, CMOS registers 0x15/0x16 and the first E820 entry. **Today the numbers differ:** the Multiboot loader's `mem_lower` is 0x27C KiB = 636 KiB (the loader's own choice, 0x9F000, **run**: `docs/multiboot-real-run-2026-12-20.md`; the mini-gnumach rehearsal also found 636 against 640 KiB, `legacy.md` 16.1), while the CMOS map reports 640 KiB base memory (`legacy-pc-devices-2026-12-20.md`). The 636 KiB figure belongs to the direct Multiboot loader, a different boot path that a BIOS-path run never uses. **Proposal:** within a BIOS-path run INT 12h, BDA 0x413, the CMOS map (as it is today, 640 KiB, so no chipset change) and the first E820 entry agree with each other, with no EBDA carved out initially (an EBDA, if one is wanted, lowers 0x413 and the E820 entry together); a pure test pins that. Whether GRUB or a kernel minds the difference from the Multiboot loader's 636 KiB is **unconfirmed**.

### 3.3 INT stubs: `out <port>, al; iret` and the port exit (proposed design)

Each vector points to a short sequence the host writes into the ROM area, in the shape the Hurd plan already described
(`docs/hurd-plan.md` section 3.1): `out <port>, al` then `iret` (the stub is `out imm8,al; iret`, the one-port-per-vector rule below; whether the service
returns flags is the proposal there). The port number identifies the vector, one port per INT number or one port plus the INT number in `AL`.
When the exit arrives, the monitor knows the vector from the port, reads the guest registers, does the service, writes the registers
back, and resumes at the `iret`. Proposed design rules (each from memory, **unconfirmed**, and a proposal until a run settles it):

- **Proposal: one port per vector, not the vector in `AL`.** `AL` is a live input to many services (the sector count of INT 13h AH=02h, the character of INT 10h AH=0Eh), so a stub that loads the vector into `AL` destroys guest input the host cannot recover from the exit; `out dx,al` is no better (`DX` carries the drive). Use `out imm8, al` with a distinct port per vector, which also makes dispatch free (the port is the vector). The ports must be below 0x100, avoid every claimed legacy port (0x20, 0x40 to 0x43, 0x60, 0x61, 0x64, 0x70, 0x71, 0x80, 0x92, 0xA0 and the DMA ports; the claimed set is larger than this list, since the DMA claims alone cover 0x00 to 0x0F, 0x80 to 0x8F and 0xC0 to 0xDE (even ports), so 256 vectors cannot each have a port: only vectors with a service get one, and every default stub shares one) and sit in a block the chipset leaves unclaimed (a quiet allocation under the all-ones unclaimed-port policy of `PortBus`, `crates/hvmkit-monitor/src/bus.rs`, which is where that policy lives). Dispatch is a table with a test per entry. A stub that must keep `AX` can instead `push ax; mov al,n; out p,al; pop ax` and have the host read `AX` from the stack, at the cost of more guest code.
- **Where the carry flag goes (a design rule, from memory, unconfirmed).** Most BIOS services return failure in CF (and `AH` = an error code). After `INT n` the stack holds IP at `SS:SP+0`, CS at +2 and the caller's FLAGS at +4 (offset computed 16-bit, `(SP+4)` masked, with the SS base). `iret` pops those FLAGS, so a service must **write its result flags into the stacked FLAGS word**. `retf 2` would discard the stacked word and leave the live FLAGS, which is why an earlier wording (a `retf 2` after editing the stack image) was muddled. Rule for every stub: `out imm8,al; iret`, and the host edits only the arithmetic flags (CF, PF, AF, ZF, SF, OF), preserving the caller's IF, TF and DF. Flags a service returns: CF for 13h, 15h, 1Ah and the error returns of the 10h family; ZF for 16h AH=01h/11h; CF and ZF for 15h AX=24xx. The same rule works for guest hooks that chain with `pushf; call far`. It needs a test that a service sets and clears each flag the caller observes, a register image that carries `Rflags` in and out, and a check that `SS:SP+4` lies in RAM before the stacked word is edited. The exit context carries no `SS`, so the monitor reads `SS`, `SP` and `CS` with `get_registers`, and under unreal mode the `SS` base may not be `selector << 4`, so the descriptor base is the one to use. Real BIOSes often return with `retf 2`; preserving the caller's IF is proposed as the safer choice, and rung BS2's hand-assembled sector confirms it by evidence.
- **RIP after the exit.** A port-I/O exit gives the instruction length in the exit context and the monitor advances RIP by it (`io_exit`, per `hurd-plan` section 2.1) so the guest resumes at the `iret`. Check this in BS2 before relying on it. The generic `io_exit` writes `RAX` and `RIP` in one register write, which would overwrite a service's `AX` with the unclaimed-port answer, so a BIOS port must be claimed before that write and make its own single write of results, stacked FLAGS and `RIP` (read in the code at review time, to be rechecked in BS2).
- **Does the exit decode?** A port exit gives `Rax`, `Rip` and the access width (**code**: `io_exit`). The stub's `out` is a single
  byte write, so the existing byte port path serves it. The service needs *all* the guest's registers, not only `AX`; `hvmkit-monitor`
  would read the full register file on this exit (one extra `get_registers` call per INT; cost measured later, not now).
- **Proposal: blocking services do not block in Rust.** INT 16h AH=00h/10h (wait for a key), INT 15h AH=86h (wait CX:DX microseconds) and AH=90h/91h wait in a real BIOS with `sti; hlt` or a poll loop. A host that waits inside the exit stops the vCPU, so the PIT tick never fires and the run hangs until its timeout. Make the stub real guest code that polls (`out p,al` returns a status in a flag and a `jz` loops with interrupts on), or return at once with a documented "timed out, no key" result. INT 15h AH=86h is a stub loop against the BDA tick, not a host wait.
- **Proposal: no re-entrancy.** A service does not call another INT stub. A service that needs a nested real-mode call (EDD, keyboard hooks, a
  boot code that hooks `INT 13h` and chains) is the guest's business, not the host's: the host always completes in one exit.
- **Interrupts during a service.** The service runs on the host while the vCPU is stopped at the `out`; there is no real-mode
  interrupt window inside it. The 8259 tick (3.6) is therefore delivered between guest instructions only, which is why a service must never wait.
- **Proposal: default stubs for every vector (from memory, unconfirmed).** Every vector gets a harmless stub: CPU exceptions 00h to 07h, NMI 02h, 05h and 1Bh `iret`; every unclaimed hardware vector (08h to 0Fh, 70h to 77h) sends EOI (the slave first, `out 0xA0,0x20`, then `out 0x20,0x20`) and `iret`, since a stub that forgets EOI wedges the PIC (spurious IRQ7 and IRQ15 are the risk). The pointers INT 1Eh (diskette parameter table, which DOS and Linux boot sectors read), 1Dh, 1Fh, 43h (video and font tables) and 41h/46h (fixed-disk tables) must point at valid data (unconfirmed).

### 3.4 The service list: what each stage needs (unconfirmed)

The table is a first reading from memory of what each class of boot code calls. It is the *work list* for the rungs, not a claim.
"G2" is a GRUB 2 stage1/core on a hard disk, "B" a 2.x-era hard-disk boot sector (the DOS/Linux/BSD boot sectors of the 1990s),
"D" DOS-era code.

| INT | Function (AH) | Used by (unconfirmed) | Minimal behaviour | Notes |
|---|---|---|---|---|
| **10h** video | 00h set mode, 02h cursor, 03h read cursor, 06h/07h scroll, 09h/0Ah write char, 0Eh teletype, 0Fh get mode, 1Ah/12h/11h info | G2 (menu, errors), B (messages), D | text mode 03h only; write to the VGA text buffer (RAM) and to a serial mirror the host can show; ignore everything else with "no change" | the output is a **host-visible sink**: the same console the guest's 16550 writes use, so an owner can read what GRUB prints on a serial-only run. Whether GRUB's `terminal_output` falls back to serial without a working VGA is **unconfirmed** |
| **11h** equipment list | return `AX` = BDA 0x410 | B, D | read the BDA word | trivial; in the `Minimal` set |
| **12h** memory size | return `AX` = KiB below 640 | B, D, G2 | read BDA 0x413 | agrees with E820 and CMOS inside a BIOS-path run (3.2) |
| **13h** disk | 00h reset, 01h last status, 02h read CHS, 03h write, 04h verify, 08h drive parameters, 15h disk type, 41h EDD install check, **42h extended read (LBA)**, 48h extended drive parameters | G2 uses 41h/42h/48h and 08h (unconfirmed); B uses 02h/08h; D uses 02h/03h | see 3.5 | the central service; **03h (write), 0Bh, 43h and the format functions are listed so they can be refused (write-protected, status 03h)**: `read-only` is an invariant (`legacy.md` section 9 item 3); 04h (verify) is answered as a successful check without moving data (a read-only function, so not in the refusal text of 3.5); a function the layer does not know is a different case, "unsupported" (`AH`=01h) |
| **14h** serial | 00h init, 01h send, 02h receive, 03h status | rarely a boot sector; GRUB's serial terminal talks to the port directly (unconfirmed) | stubbed "no port" or map to COM1 | only if a rung shows a call |
| **15h** system | 88h extended memory size (AX = KiB above 1 MiB, capped at a BIOS-chosen 15 or 63 MiB; ACPI 6.6 §15.1: if E820 reports ACPI or NVS ranges below 16 MiB, 88h and E801h must return the top of memory below them), E801h (AX=CX = KiB from 1 to 16 MiB, at most 3C00h; BX=DX = 64 KiB blocks above 16 MiB), **E820h memory map**, 24h A20 gate (support, status, enable, disable), C0h system configuration, 86h wait, 87h block move | G2 (E820 and 88h/E801h as fallbacks, A20), B (88h), loaders that enter protected mode (87h) | E820 entries from the same map `bootinfo` builds (the Multiboot map is already derived from RAM size); 2400h/2401h/2402h/2403h disable, enable, report and describe the same A20 flag the chipset already models (it starts enabled, reads back what is written and never aliases memory on a partition, **run**: `legacy-devices-real-run-2026-12-20.md`; so an A20-off wraparound can be neither tested nor emulated here, and INT 15h AX=2400h must either fail or leave the flag enabled, a proposal); the 8042 commands 0xD0, 0xD1, 0xDD, 0xDF and port 0x92 exist in `hvmkit-chipset` (`legacy-pc-devices-2026-12-20.md`), so the service and the ports share one flag (GRUB is believed to enable and test A20 itself before touching memory above 1 MiB, **unconfirmed**) | the E820 call is specified by ACPI 6.6 (`uefi:acpi-6.6§15.1`): in `EAX`=0xE820, `EDX`=`'SMAP'` (the hex value 0x534D4150 is from memory), `EBX`=continuation (0 first), `ECX`=buffer size (at least 20), `ES:DI`=buffer; out `CF`=0, **`EAX`=`'SMAP'`** (not `EDX`), `ECX`=bytes returned (at least 20), `EBX`=next (0 means this was the last; the BIOS may instead report the end by returning `CF`=1 on the following call, and the caller ignores everything else when `CF` is set). Entry: base qword, length qword, type dword (`§15`: 1 usable, 2 reserved, 3 ACPI reclaim, 4 ACPI NVS, 5 unusable, higher values also defined), and at offset 20 an extended-attributes dword whose bit 0 is reserved and must be 1. What to report (`§15.2`): all of lower memory as normal memory; the firmware's own ROM areas and baseboard devices such as the APICs as reserved; unused chipset-defined address holes as reserved; **not** the video window 0xA0000 to 0xBFFFF, nor PCI device mappings. Proposal: also reserve the stub and table area this layer writes (which includes `smp_tables`) and any EBDA. An earlier wording here asked for 0x9F000 to 0xFFFFF and the PCI hole to be reserved entries, which goes further than `§15.2`: unused holes are reserved, device mappings are omitted. The UEFI memory map is a different structure, so do not borrow from it. An unsupported INT 15h function returns `CF`=1, `AH`=86h (80h on some generations; from memory, unconfirmed) |
| **16h** keyboard | 00h/10h read key (wait), 01h/11h key available, 02h/12h shift flags | G2 (menu timeout, escape), B, D | read the BDA keyboard buffer; the **8042 never produces a key today** (`legacy-pc-devices`), so the buffer stays empty and a menu with a timeout proceeds by its timer | to *press a key*, the host needs a way to inject scancodes (not built; hurd-plan Q9 default is serial, and a serial-only GRUB does not call INT 16h at all, **unconfirmed**). Host input to COM1 does exist since `8e0d52c` and `c5a5967` (`--serial-stdin`, `docs/console-attach-2026-12-20.md`), so a GRUB reading a serial terminal could be typed at; INT 16h still gets no keys |
| **19h** bootstrap | reboot / load boot sector again | boot failure paths | **proposed:** end the run as `GuestReset`-like (see 3.8) | |
| **18h** | no bootable device (the original IBM PC ran ROM BASIC, from memory, **unconfirmed**; later BIOSes treat it as "boot failed, try the next device") | boot failure paths | **proposed:** end the run with a named ending | named so a test can pin it |
| **1Ah** time | 00h tick count, 02h RTC time, 04h RTC date | B, D, some loaders | 00h: `CX:DX` = ticks, `AL` = midnight flag, cleared on read; 02h: `CH` hours, `CL` minutes, `DH` seconds as packed BCD, `CF`=1 if the RTC is not running; 04h: `CH` century, `CL` year, `DH` month, `DL` day, BCD; 01h/03h/05h (set) refused; from the CMOS RTC model the chipset already has | the CMOS may be binary or BCD per register B bit 2 and the update-in-progress bit (register A bit 7) must be waited out; `legacy.md` 16.2 records that the RTC is seeded from host wall time for any run with a chipset and then advances with the monitor clock (it is not re-read), so the clock-source question (L6) is not specific to this path; a PCI BIOS probe (AH=B1h) must fail cleanly with `CF`=1 |
| **08h** (IRQ0), **1Ch** | the timer tick and the user tick hook | boot code that hooks 1Ch, DOS-era | the tick is *guest-visible* through the 8259 route | 3.6 |
| **09h** (IRQ1), **0Dh** etc. | hardware interrupt vectors | | PC IRQ vectors 08h to 0Fh and 70h to 77h are at BIOS-chosen numbers; the PIC's vector base is a BIOS decision, so *this layer sets it* | the 8259 model starts with whatever the guest programs, but the **BIOS-programmed base is a fact boot code relies on** (**unconfirmed**) |
| **1Bh** | Ctrl-Break | | `iret` | |
| **40h** | floppy hook (BIOS relays to disk) | old boot code with a floppy | `iret` or 13h relay | only if shown |
| **4Ah, 70h, 1Fh, 41h/46h** | user alarm, font and fixed-disk parameter table pointers | B, DOS | 4Ah: `iret`; 70h is a hardware vector: EOI then `iret` (3.3); 1Fh, 41h and 46h are data pointers; **41h/46h** (fixed disk parameter table, a pointer in the IVT, not a call) must point at a valid table because some old boot code reads it | `unconfirmed`; ties to 3.5's geometry |

Services *not* in the list return "unsupported" in the way the caller can tell (from memory, **unconfirmed**: INT 10h no change and no CF; INT 13h `AH`=01h, `CF`=1; INT 15h `AH`=86h, `CF`=1; unknown video probes such as VBE AH=4Fh fail cleanly) and are **counted by INT number and AH function in the report** (section 8), never silently dropped. The
service layer is a pure function from `(vector, registers, memory view) -> (registers, effects)` so that all of this is testable
without a partition.

### 3.5 Disk: CHS, LBA, and the relation to `--ide-disk`

The one disk the guest has is the `BlockBackend` the IDE model already uses (**code**: `BlockBackend` of `hvmkit-virtio::blk` with
`len_sectors`, `read`, `write`, `flush`, `read_only`; `IdeBackend` in `chipset_host.rs` wraps a `Box<dyn BlockBackend + Send>`;
`config.rs`'s `ReadOnlyFile` opens a regular file of whole 512-byte sectors read-only; the CLI path policy refuses network and
device paths). The INT 13h layer is **a second front end onto the same backend**, not a second disk:

- Both front ends hold the same `Arc`/handle or the backend sits behind one owner in the chipset host and the INT layer reaches it
  through a small trait (`DiskRead`: `read_sectors(lba, count) -> Result<..>`, `len_sectors()`), so there is **one** file handle, one
  path-policy check, one set of counters, and the read-only rule is enforced in one place. A second `open` of the same file would
  double the attack and counter surface, so this document proposes to avoid it. Note (`legacy.md` 16.2): the path policy refuses network and device paths and reserved names, **not** a path under `D:\hurd` by name; the BIOS path would inherit that policy unchanged and does not fix it.
- **Read-only is absolute.** `INT 13h` AH=03h, 0Bh, 43h and format commands return "write protected" (status 03h, from memory, **unconfirmed**; other codes: 01h invalid function, 04h sector not found, 07h bad parameters, AAh drive not ready, 80h timeout) and are counted; the file is opened read-only (**code**: already). A boot loader that writes (GRUB's `grubenv` update, a
  DOS write) gets an error; GRUB treats a failed `grubenv` save as non-fatal (**unconfirmed**), and a measured run shows what else.
- **Addressing.** The INT 13h services address by **CHS** (from memory: `CH` = cylinder low 8 bits, `CL` bits 7 to 6 = cylinder bits 9 to 8, `CL` bits 5 to 0 = sector 1 to 63 (sector 0 is "sector not found", 04h), `DH` head, `DL` drive, `ES:BX` buffer, `AL` count; success returns `AL` = sectors read, `AH`=0, `CF`=0; the AH=08h reply packs the maximum cylinder (count minus 1) in `CH` and `CL` bits 7 to 6, sectors per track in `CL` bits 5 to 0, the maximum head (254 for 255 heads) in `DH` and the number of fixed drives in `DL`) or by **LBA** (EDD: AH=41h tests for it, 42h reads from a *disk address packet* in `DS:SI`, 48h returns drive
  parameters). The geometry reported by AH=08h/48h for a 4,194,304,000-byte image (8,192,000 sectors; about 509 cylinders at 16,065 sectors per cylinder, so the 1024-cylinder cap is moot here) is a host decision: the usual translation
  ("255 heads, 63 sectors per track, cylinders = sectors / 16065, capped at 1024") **is unconfirmed**. It is not critical for a
  GRUB-style loader that uses LBA, **but** boot.img is believed to fall back to AH=08h geometry plus AH=02h when EDD (41h) is absent, so a wrong 08h answer is then fatal (unconfirmed). Bound a CHS request against the *reported* geometry, not only the file length, so CHS cannot reach LBAs past the reported maximum cylinder. It is critical for a 2.x-era sector that does `INT 13h AH=02h` with CHS from its own table: a mapping from
  CHS to LBA must be exact and symmetrical to the BIOS the boot sector expects, else the sector reads the wrong sectors without
  any error. **Pure test: CHS to LBA and back for the corners (cylinder 0 head 0 sector 1; the last sector of the CHS-addressable
  area; the last CHS of the *reported* geometry (about cylinder 508, head 254, sector 63 for this image) and one past it, which must fail) with the numbers from the same translation function the 08h answer uses.**
- **The DAP is guest-controlled.** The disk address packet of AH=42h (layout from memory, **unconfirmed**): byte 0 size (0x10 or 0x18, anything else rejected), byte 1 reserved, word 2 block count (always 16 bits), word 4 buffer **offset**, word 6 buffer **segment** (offset first), qword 8 starting LBA, and for size 0x18 a qword 16 flat 64-bit buffer address used when the segment:offset is FFFF:FFFF. A failed or partial transfer writes the count actually transferred back into word 2. AH=41h (in `BX`=55AAh, `DL`=drive; out `BX`=AA55h, `AH`=version, `CX` bit 0 = extended read, `CF`=0) and AH=48h (a result buffer whose first word is the caller's size, 1Ah, 1Eh or 42h, which the host honours and never writes beyond; flags word, cylinders, heads and sectors per track as dwords, total sectors as a qword, bytes per sector 0x200, an EDD pointer of FFFFFFFFh for sizes 1Eh and up) complete the set; answering 1Ah or 1Eh is enough. Bounds: the LBA must be below `len_sectors()` (else an error, not a clamp); the count
  has a cap (the host's choice; many real BIOSes cap at 127, and a fixed cap with a **short count written back** is more faithful than an error; propose 127, **host's choice**); the
  buffer `seg:off` range must lie in RAM and the host refuses the case that matters, **offset wrap** (`offset + bytes` above 0x10000 within the segment). Whether a transfer that crosses a physical 64 KiB boundary without wrapping the offset is allowed is **unconfirmed**; that restriction is a floppy/DMA one and refusing it may break legitimate loaders, so it is a measured question (rung BS3), not a default refusal.
  Every one is a refusal counter by reason (section 8).
- **Partition awareness: none (proposal).** The BIOS knows a *disk*, not partitions: LBA 0 is the MBR. A boot sector reads the partition table
  itself. The host does not parse the MBR in this path (that is the hybrid of 6.1).
- **Drive numbers.** Proposal: the boot drive is 0x80 (the first fixed disk, **unconfirmed**; GRUB maps it to `hd0`); `INT 13h` for any other number, **including probes of 0x81 to 0x8F and the floppies by AH=08h/41h/48h**, answers a clean `CF`=1 "no such
  drive" (anything else produces ghost disks) and the BDA's "number of fixed disks" is 1. A floppy (0x00) is absent by design (the chipset's floppy policy is "absent").
- **Relation to the IDE model's timing:** none. A BIOS read completes in one exit with the data already in guest memory; there is no
  PIO loop and no IRQ14. IRQ14 delivery has since been shown with a stub (`docs/ide-irq-real-run-2026-12-20.md`), but a BIOS read involves no IRQ14 either way, so a BIOS-boot rung does not depend on it, and it proves *nothing* about the
  IDE model, which a Multiboot kernel's own driver exercises later (the two paths touch the same backend, not the same device
  model).

### 3.6 Interrupts and time during the BIOS phase

Real-mode boot code assumes the PIC is initialised (BIOS-chosen vector base 08h for the master, 70h for the slave on a PC/AT,
**unconfirmed**), the PIT channel 0 runs at about 18.2 Hz in mode 3 with a divisor of 0 (meaning 65536), and `INT 08h` increments the BDA
tick. The chipset models (PIC, PIT, `vm::extint` injecting vectors into processor 0) exist and **run** for 32-bit stubs with the base the stub
set. A BIOS-boot path adds:

- a **BIOS-style PIC and PIT initialisation** done by the host at boot (writes through the existing port bus, so the models see them):
  the base values are a data choice and a test pins them;
- **proposal:** an `INT 08h` handler that is **real guest code in the ROM area** (a few bytes: preserve registers, `inc` the BDA tick with the 0x1800B0 midnight roll, `int 1Ch`, `out 0x20, 0x20`) rather than a trap: a trap on every tick doubles the exit count and the tick counter must advance without a service call (3.2). The default IRQ stubs of 3.3 send EOI for the rest. Port 0x61 bit 4 (the refresh toggle, used by real-mode code as a delay timer) and bit 5 (channel 2 output) must also read plausibly (unconfirmed);
- **the timer rate and the BDA tick scale (proposal).** The BDA tick counts INT 08h arrivals, so it is 18.2 Hz time only if the PIT delivers at 18.2 Hz. The BIOS-style init above programs divisor 0 (65536), so inside the BIOS phase the tick is 18.2 Hz and the BDA scale is right; once GRUB or a kernel reprograms the PIT (a kernel may choose 100 Hz), the BDA tick follows it, as on a real BIOS. The 1 ms system timer period the project holds for a run with the legacy devices is a host timer granularity, so that a halted guest gets ticks at the *rate the guest programmed*; it does not set that rate, and whether it delivers 18.2 Hz correctly is **unconfirmed** (BS4 measures it). So the two defaults agree: the BIOS-path default is 18.2 Hz by the BIOS-style init, and LB-Q10 asks only whether to change it. What has been measured (`b84a057`, `docs/pit-rate-2026-12-20.md`, per `legacy.md` 16.1: stub kernels then measured 99 to 100 Hz for a 100 Hz programme, and gnumach still got only 65 to 70 Hz until the interrupt-window fix of `6db610f`, after which it got about 95 Hz (`docs/hurd-r6-gnumach-boot-2026-12-20.md`); a delivery rate, not a BIOS tick). A BIOS tick of 18.2 Hz (divisor 0 = 65536, 1,193,182 / 65,536 = 18.2065 Hz, from memory, **unconfirmed**) is a **different PIT divisor**; whether this path uses it or 100 Hz is LB-Q10, with 18.2 Hz as the proposed default, and the `tick_hz` sketch below agrees.

Whether GRUB 2 needs any hardware tick before it enables its own timer is **unconfirmed**; the usual use is a menu timeout counted from
the BDA tick or by its own TSC calibration against PIT channel 2 (the channel 2 model and port 0x61 exist; `legacy.md` section 4 lists them as design choices and records channel 0 ticks as run, and `docs/hurd-rehearsal-real-run-2026-12-20.md` records the channel 2 one-shot's OUT going high through port 0x61, **run** with a stub kernel).

### 3.7 What the other half of the guest sees afterwards

When boot code loads a Multiboot kernel via GRUB, GRUB (not hvmkit) builds the Multiboot information block from the E820 map and drive
info that the host's BIOS gave it. So **the BIOS layer's E820 and drive data become what gnumach sees**: the "`boot_device`" field,
the BIOS drive number, the `mem_lower`/`mem_upper` pair GRUB computes. They need not equal what `--multiboot-kernel` builds directly; that
difference is exactly what a BIOS-boot run would measure (it is a **second independent confirmation** of the Multiboot info
structure when it works, since the information block would be written by GRUB 2's code, not by `hvmkit-boot`).

### 3.8 Failure, reboot and reset

Today only the 8042 command `0xFE` and port 0x92 bit 0 end the run, as `Ending::GuestReset` (`docs/guest-reset-real-run-2026-12-20.md`); a triple fault is a different path and is unchanged. INT 18h and 19h do not exist today, so ending the run on them is a **proposed mapping**. Reset paths boot code actually uses (from memory, **unconfirmed**) also need handling: GRUB's `reboot` writes 0x1234 to BDA 0x472 and far-jumps to FFFF:0000 (physical 0xFFFF0), so the ROM area at 0xFFFF0 must hold a `jmp` to a stub that ends the run; port 0xCF9 resets (0x06, 0x0E; 0xCF9 is claimed today by the PCI configuration ports 0xCF8 to 0xCFF and answers byte 1 of the 0xCF8 address latch (0x28 only after a latch of 0x8001_2800, in `empty_pci/tests.rs`), so a reset through it needs a claim that wins over the empty-PCI one and a pin that the Linux and Multiboot paths keep the old answer); port 0x92 bit 0; the 8042 pulse. The BIOS path reuses
that and adds two named endings (`BiosNoBootDevice`, `BiosReboot`) only if the owner wants them distinguished in the exit code: the
default is that they map to the existing endings (`legacy.md` section 14 L4: ends, no restart).

### 3.9 Learning by iteration against real GRUB: the cost

The sources are missing (section 0), so the service list is learned. The loop is:

1. Run the guest boot sector with every INT trapped and **logged** (vector, `AX`/`BX`/`CX`/`DX`/`SI`/`DI`, `ES:DI`, and the bytes at
   `DS:SI` for EDD), answering "unsupported" for everything.
2. Read the log, implement the first service, repeat.

Each pass is a **partition run**, and **each needs the owner's word in chat** (the 2026-12-20 approval covered the ignored tests run
that day, not new runs; `AGENTS.md`). The pure model can not tell the next service GRUB asks for. A realistic count (a guess, **not
measured**) is ten to thirty passes, each a few minutes. The first pass is cheap: a stub boot sector that only prints "hello" through
`INT 10h` already proves the trap path (rung BS2). The way to cut passes without a run is **offline reading**: `bootkit` examines the
boot sector's 440-byte code region (`uefi:uefi-2.11§5.2.1`: the structure says 440 bytes, its table says 424) and the post-MBR gap as bytes, read-only, and can show the `55 AA`, the partition records and the
extent of non-zero code (`mbr.code.region`, `mbr.code.empty`, `mbr::isohybrid`; it never executes or disassembles). It
cannot tell which INT numbers the code uses; a disassembler could, and **none is in the tree and none may be added without the
owner's word** (no binary or dump in the tree). A hand scan of the 440 bytes for `CD 13`, `CD 10`, `CD 15`, `CD 16` (the two-byte
`INT n` encoding, **unconfirmed** from memory) is a few lines of throwaway code outside the repository and would give the first
service list for boot.img with no partition run; **boot.img and the diskboot sector only**: the core image is compressed, and GRUB's real-mode call helper is believed to patch the INT number into a placeholder at run time, so a scan of the core finds `CD 00` and not the real numbers (unconfirmed). The core's INT set comes from the logged run of BS3. Nothing in this document says that scan was done.

### 3.10 The trust surface

Every BIOS service is a new guest-controlled parser: the registers are guest input, the DAP of AH=42h is a guest-written struct in
guest memory, the buffer addresses are guest-chosen, and the E820 continuation value is state the guest echoes back. Rules in the
project's own style (`AGENTS.md`), all **proposals**:

- **One pure function per service**, input = register image plus a bounded memory view, output = register image plus a list of
  memory writes; the monitor applies the writes and counts. No service holds a pointer into guest memory beyond the call.
- **Every count, address and length is bounded before use** and every refusal is counted by reason in a `RunReport` field that
  **saturates** (`saturating_add`): sectors per call (cap 127, host's choice, a proposal), writes (always refused), buffer outside RAM, buffer
  range wrapping 64 KiB, an LBA beyond the disk, a DAP with an unknown size field, an E820 continuation that is not one the host
  issued, unsupported `AH` per INT, unsupported INT number.
- **A per-run INT budget**: a boot sector in a loop of `INT 13h` must not turn the run into a denial of service on the host; a cap
  on total BIOS calls (host's choice; the timeout already bounds wall time), a counter `bios_calls_refused_budget`.
- **Proposal: services only from real mode inside the stub range.** The trap ports stay live after GRUB enters protected mode and after gnumach starts. The proposal is to accept a service only when the CPU is in real mode, `CR0.PE` is clear, `CS` is a 16-bit segment and the linear address `cs.base + rip` (from `IoPortContext.cs`, not `RIP` alone, since the guest may reach the stubs through any `CS:IP` alias) is inside the stub range, and to count and refuse anything else, and treat the ports as unclaimed again (reads all ones, writes dropped) once the guest leaves real mode. The stubs live in guest RAM and the guest may overwrite them, which is harmless but stated; write-back of results sets only the 16- or 32-bit register halves the service owns, clearing the upper halves consistently.
- **No host path in any answer**: the disk model's "path printed nowhere" rule holds; the INT 13h parameter and EDD answers carry no
  file name, and the host's identity strings in 48h (if the EDD "device path" fields are filled) are fixed constants.
- **Fuzzing in the project's style**: a seeded fuzz suite that feeds random register images and DAPs to the pure service function
  (`docs/fuzz-coverage-2026-12-20.md` is the template) and a mutation-audit row, each a rung before the service counts as done.
- **A test that cannot fail is not a test**: every service rung records "broke the code once, watched it fail".

## 4. What the default and the other paths must not see

**Proposal, following the rules `legacy.md` section 8 and `AGENTS.md` already state for every opt-in path (**code**/rules as recorded there; nothing of the BIOS path exists to test yet).** The BIOS path adds **nothing** to a run that does not select it. Every field and flag it needs is off by default and a pin per default
exists or is added first (the `linux_golden` tests of `legacy.md` section 8 are the model): the IVT and BDA are written only when `BootPath` is
`BiosBootSector`; no port is claimed for the BIOS trap otherwise (so the unclaimed-port rule, "reads all ones, drops writes", is
byte-for-byte what it is now); the report prints no BIOS line unless a counter is non-zero; the Linux transcripts stay byte-identical.

## 5. Option C: a firmware image (SeaBIOS or similar)

**What it would need** (all **unconfirmed**; no source here describes it): the firmware as a binary mapped read-only at the top of the 4 GiB
or 1 MiB address space (the legacy 0xF0000 to 0xFFFFF window and its alias just below 4 GiB), the vCPU started at the reset vector in
real mode, and a platform contract the firmware expects: the 8259, 8254, 8042, CMOS, VGA at least as stubs (**exist**, with the
unconfirmed facts); `fw_cfg`-style host-to-firmware data if the build is the QEMU-shaped one (**not built**); the option ROM area; a
PCI bus the firmware enumerates (`PciHost` routes only the configuration ports and no I/O BAR, so a firmware that assigns I/O BARs
for IDE or VGA gets nothing, **code**: `legacy.md` section 4; only the opt-in `LegacyPci` (2b33e9c, one NIC, host-placed BARs, `legacy.md` 16.33) routes I/O BARs, and no firmware bus enumeration exists); SMBIOS and ACPI tables the firmware may generate or expect; and a boot
disk it finds through its own ATA driver (the IDE PIO model, **run** for two commands only), or a legacy IDE PCI function.

**Why it is blocked, and for what the tree could hold.**

- **No downloads** without the owner's yes with source, filename and size (`AGENTS.md`, `legacy.md` invariant 6).
- **No binaries in the tree** (`AGENTS.md` invariant): not a firmware image, not a kernel, not a disk, not a decompiler dump. The
  firmware project's source would be a *source tree*, a download, and a build of a large C codebase on a Windows host is a toolchain
  decision (no compiler outside Rust is in this project, and a dependency-free workspace is part of its character).
- **Owner decision** (`Q7`'s second half: "is a firmware blob ever acceptable", default **no**; Windows' F-A to F-D routes in
  `windows.md` section 1.1 are the same family).
- It also **changes what the path proves**: a run that passes through a real firmware tells us the platform models answer a *firmware's*
  probes, not that our own BIOS layer works; it is a different experiment, and it makes the Hurd boot a test of SeaBIOS plus hvmkit.

**Could the tree hold a documented build recipe without the blob?** Yes, as a **document**, if the owner approves the document and
nothing more: a section naming the firmware project and a version, a pinned source revision or release (to be filled by the owner or
by a fetch the owner approves), the build steps and toolchain it needs, the expected output file name, its size and a hash recorded
*after* the owner builds it outside the tree, and the `VmConfig` field a run would read the path from (the file stays outside the
tree, read in place like the WSL kernel; **never copied, patched, committed**). This is the existing pattern for the kernel and the
Microsoft binaries (`AGENTS.md`: "read in place, never copied"). A recipe is text; it adds no binary and downloads nothing. **What it
cannot honestly contain today** is the version, the hash, the build flags or even the exact platform contract, because none of them is
read from a source in this repository. It would be a plan with blanks, and this document does not write it. Gate: owner question LB-Q3
(section 12).

## 6. Hybrids

### 6.1 Host-side stage 1: the host parses the MBR, partition table and core image, and jumps past stage 1

Instead of running boot.img (sector 0) in real mode, the host plays the first stage of the guest's boot chain *by reading the same
bytes*: find the boot sector, identify GRUB's boot.img, read the core image sector list, load the core image to the address
boot.img would, set the registers boot.img would leave (`DL`, a pointer into the embedded sector list, **unconfirmed**), and start
the vCPU at the core image's entry. The core image still needs the BIOS (for `INT 13h` at minimum) unless it uses its own `ata`
module.

| | Full BIOS from sector 0 (option B) | Host-side stage 1 (hybrid) |
|---|---|---|
| Guest code that runs | boot.img, then the core image | the core image only |
| Host parsing the guest controls | the INT layer (3.10) | the MBR, the boot.img sector list, **and** the INT layer for the core image |
| Needs the GRUB on-disk format | no | yes: the boot.img-to-core.img block-list fields and how it loads (**unconfirmed**; GRUB's source is not served; the `info` collection's GRUB manual does not describe it) |
| Fragility | high number of passes (3.9) | changes with GRUB versions; a host that mimics boot.img must match it byte for byte in effect |
| What it proves | a real boot sector runs | that the core image runs, which is the part that reads `/boot/grub` |

**Verdict (not a decision):** the hybrid saves one stage of INT 13h calls and costs a new parser of a guest-controlled sector list. A
host that does *not* run boot.img also hides the very thing the target is for (what a real boot sector asks of a BIOS). This
document proposes it is not a first rung and is kept only as a fallback if rung BS3 shows boot.img's use of INT 13h is the only obstacle. Needs its own
owner question (LB-Q5).

### 6.2 Booting the Hurd copy through GRUB versus direct Multiboot from files

| | Through GRUB (this document) | Direct Multiboot (built) |
|---|---|---|
| Kernel source | the copy of the image's own ext2 `/boot` (**unconfirmed**, `hurd-plan` 3.2) | owner-extracted `gnumach`, `ext2fs.static`, `exec.static` outside `D:\hurd` (`hurd-plan` Q4) |
| Needs | the BIOS layer, GRUB running, an ext2 read by **GRUB's** code, and the whole disk copy as the IDE disk | the host's loader and a disk for the root file system only |
| Module command lines | read from `grub.cfg` by GRUB; **the strings the image really uses would be exercised for free** if the `grub.cfg` is as inferred (**unconfirmed**) | the owner or a doc supplies them, from `hurd-plan` section 3.2, **unconfirmed** |
| Host code that parses guest-controlled bytes | the BIOS layer (small, bounded), no ext2 reader | the ELF loader (built); an ext2 reader only on route (ii) of `hurd-plan` |
| Order (proposal) | later; a **verification** of the direct path | first; its banner-only R6 is done (`legacy.md` 16.1; the ROADMAP row `hurd.boot.banner` stays `[open]`), and the servers and the installer have since run on it (16.11, 16.18) |

Both paths land at the same gnumach, so a successful BIOS boot also *tests the direct path's module command lines* by giving the
real ones. They share the backend, the PIC/PIT and the console. The recommendation of `legacy.md` (section 2.3) and the proposal of this document is
**direct Multiboot first, BIOS second**; it is a recommendation, not an owner decision (LB-Q1).

### 6.3 El Torito (CD-ROM boot)

A second first-seam standard (description from memory, **unconfirmed**): the firmware reads a boot catalog from a CD (the boot record volume descriptor at sector 17, a catalog of
entries, each naming a load RBA, a sector count and an emulation type), loads the named image (a floppy or hard-disk emulation or
"no emulation") to a memory address (usually 0x7C00) and jumps in real mode with `DL` a CD drive number. **Source status:** El Torito is
not in the catalogue; `bootkit` reads the catalog fields (`eltorito.record`, `.validation`, `.entry`, `.section`, all `[ok]`, read
raw from the specification on 2026-12-13 by that project). For hvmkit: a CD needs an **ATAPI** device (packet commands; the IDE
model has no packet interface, **code**) and `INT 13h` extended calls for CD drive numbers, so it is not a free extension of the disk
model: it is a different device (the ATAPI mention in `windows.md` section 1.1 and the AHCI model row in its section 7 are the same piece of work; **reported**, read by grep). The Hurd
`mini.iso` and `netinst.iso` that `hurd-plan` section 1.1 lists use it and are **not** downloaded; any CD boot is a separate owner
decision.

### 6.4 PXE (network boot)

A third first-seam standard (description from memory, **unconfirmed**): the firmware's network ROM obtains an address by DHCP, TFTPs a boot program to 0x7C00 or higher, and
exposes the PXE/UNDI API (an INT 1Ah-based or far-call interface; **unconfirmed**) for the loaded code. For hvmkit it would need
a legacy NIC (`hurd.nic`, `[open]`; a model exists and is wired opt-in as `--legacy-nic`, 58d225f, but no frame has crossed the switch, `legacy.md` 16.36 to 16.56 by reviewer passes), the DHCP and TFTP services the project's own `hvmkit-netpeer` (ARP, ICMP, DHCP only) does not
have, and the PXE API. The project's sibling kits (`pxekit`, `tftpkit`, `dhcpkit`) exist as other sessions' work; **this pass did not
read them** and takes nothing from them. Not designed here; listed so a reader knows it is a first-seam choice and not a variant of this
one.

## 7. Where this sits in the layers and the machine profile (`legacy.md` 12.6 to 12.10, as superseded by 16.3: the profile is `multiboot-pc`, with `hurd-i386` a preset)

**Layer placement.** The BIOS layer is **L1 platform** (it is "what machine the guest believes it is on": a firmware): the boot path,
the IVT and BDA builder, the memory-map policy and the service table. The services need L0 traits only (`GuestMemory`, a register
image, `BlockBackend`, the console sink, the chipset's RTC reading) and **do not name an L2 device**: the disk is reached through a
trait the platform supplies, not through the IDE model's type (12.7 rules 2 and 3). The pure part (service functions, layout,
translation tables) has no `unsafe` and no WHP dependency; the real-mode entry image is data; the only monitor change is the exit
dispatch for the BIOS port and the choice of entry state. **Proposal:** the INT logic is a module named for what it is, inside an existing crate. A new crate such as `hvmkit-bios` would **conflict with decision D2 of the architecture note (no new crate)**, which `legacy.md` 16.3 says withdraws that idea for now, unless a second consumer exists (the note's amendment after the D7 reversal keeps D2 for M1 to M3 only and has M4 extract one low crate; D11 of 2026-12-22 puts the profile data in its own crate `hypervkit-machine` at L3 and the L0 traits later in another, which still provide for no BIOS crate); the same holds for a shared `hvmkit-fw` (hypothetical, absent from D12's name table; the Windows document's name for the crate that loads guest firmware, places the reset vector and holds the variable store; its route F-B is itself a guest firmware image). The two firmware families share the idea "a thing the VMM does that real firmware did" but not code (open question, section 13).

**`BootPath`.** `legacy.md` 12.8 sketches `boot: BootPath` with `LinuxDirect | MultibootDirect | BiosTrap (future) | Firmware (future)`
and 12.10's M-steps leave the variants as names. This document **proposes the rename `BiosTrap` to `BiosBootSector`** (`legacy.md` 16.3 and 16.4 accept it as a future variant name; the name says what is handed over, not how, and keeps room for `Firmware` as the other way to supply the same seam). Proposed
shape, a sketch and not an API:

```
BootPath::BiosBootSector {
    // run inputs (stay flags):
    disk: PathBuf,               // the same --ide-disk path, or a separate --bios-disk; see below
    boot_drive: u8,              // 0x80 default
    // platform choices (profile members):
    services: BiosServiceSet,    // Minimal (10h text, 11h, 12h, 13h, 15h, 16h stub, 1Ah) | Strict (not yet defined; BS2 defines it) | Log (all unsupported, logged)
    geometry: Geometry,          // Chs { heads: 255, sectors: 63 } (default, unconfirmed) | Fixed(..)
    tick_hz: TickRate,           // Bios18_2 (default: BIOS-style PIT init, divisor 0) | Hz100 (LB-Q10; the field exists only if LB-Q10 is yes, otherwise the BIOS-style 18.2 Hz is fixed)
    int_budget: u32,             // total BIOS calls before refusal; host's choice
}
```

- **Flags/fields it needs**, each off by default: a `VmConfig` field naming the boot path (it replaces nothing; `multiboot: None` and
  `legacy_irq: false` are the defaults and stay); a CLI spelling such as `--bios-boot` (owner question Q11/LB-Q4 covers flag
  names; default: no new flag until the owner names it) that takes the disk path from the existing `--ide-disk` rather than a
  second path; **combination rules** stated once in the profile validator (the architecture note's M2 `validate`; `legacy.md` 16.3): `BiosBootSector` requires the legacy platform set that `multiboot-pc` uses (PIC/PIT/CMOS/8042/A20), a disk (BS3 onward; BS2 needs none), no Hyper-V surface *requested* (as today, the leaves are still shown), and refuses
  `--multiboot-kernel`, the Linux kernel flags, PCI devices, framebuffer, VMBus and every Windows option, **exactly** as
  `--multiboot-kernel` does. **The current gates forbid this** (**code**): `legacy_pc` without `multiboot` is refused, `--legacy-irq` needs `--multiboot-kernel`, `--ide-disk` needs `--legacy-irq`, and `legacy_nic` needs `legacy_pc` (`vm/config.rs`), so a BIOS path must widen those checks and the `legacy_pc` derivation; and it must keep `--serial-stdin` on the legacy COM1, since without `--multiboot-kernel` that flag now takes the Linux path (`c5a5967`).
- **It must not push into Linux or Windows paths:** no new default; no new port claim outside the path; no changed counter or report line
  unless non-zero; no change to `check_multiboot`'s semantics (the combination is a *different* boot path with its own check); no
  use of the BIOS layer by the Windows firmware path (`windows.md`'s F-routes bring a UEFI firmware, which is believed not to call
  INT, **unconfirmed**; a *legacy-mode* Windows firmware (CSM) would; `windows.md` says "Deliberately not proposed: a BIOS for Windows", **reported**, `windows.md` line 163).
  The existing pins are the model: `linux_golden.rs` and `linux_golden_cli.rs` (Linux transcripts byte-identical; named in `legacy.md` section 8 and `AGENTS.md`), the Multiboot determinism and Windows model tests (`multiboot_real`, `windows_guest_model.rs`; names taken from `AGENTS.md`, not opened here). The BIOS path has no pin of its own yet.
- **Path P (Windows plain PC)** shares this platform: if a Windows legacy-boot were ever wanted (no UEFI, an MBR, `bootmgr`),
  it would use the *same* `BiosBootSector` path, so the service set would grow (Windows' own boot code calls far more of INT 13h/15h
  than GRUB does, **unconfirmed**) and an E820 map built as in 3.4 (not from a UEFI memory map, which is a different structure). `windows.md` says (**reported**, `windows.md` line 27)
  Windows 11 is generation 2 only (UEFI) and a BIOS path "is the thing not to build"; this document keeps that and records that the
  platform would be shared if the owner ever decided otherwise.

## 8. Counters and report lines (all new ones default to zero, print only when non-zero, saturate)

`bios_calls_total`, `bios_calls_by_int` (a small fixed table of the vectors this layer knows), `bios_unsupported_int`,
`bios_unsupported_func` (by INT), `bios_disk_reads`, `bios_disk_sectors`, `bios_disk_refused` by reason (lba past end, count over cap,
buffer outside RAM, 64 KiB wrap, write attempt, unknown drive, bad DAP size), `bios_e820_calls`, `bios_e820_refused`,
`bios_budget_refused`, `bios_vector_hooked` (boot code rewrote an IVT entry, observed, not refused), `bios_ivt_unreachable` (a vector
the host never wrote jumped to 0000:0000). A new cap gets a counter and a test that fails first (`AGENTS.md`).

## 9. The staged ladder

Each rung has a **pure-model test first**, a **gate** (owner word, source or evidence) and an **exit**. No rung starts a partition
without the owner's word in chat. BS1 is pure and needs no run, but it starts only on a yes to LB-Q1 (default no). BS0 needs a disk copy the owner places (LB-Q7, LB-Q8; default no), and BS2 needs the owner's word for one partition run.

| Rung | What | Pure test first | Gate | Exit |
|---|---|---|---|---|
| **BS0** | **Offline read of the boot code** (no run): a throwaway scan outside the repository of the Hurd copy's boot sector for `CD 10`/`13`/`15`/`16`/`1A` byte pairs and a note of what the core-image gap holds; an `info`-collection look for a GRUB manual that names prerequisites | none (a document) | the owner places a **copy**; nothing is read from `D:\hurd` by this work | `docs/bios-boot-sector-notes-<date>.md` with the INT list **unconfirmed**; or "boot.img uses INT 13h and 10h only" |
| **BS1** | **`RealEntry` builder**: a pure function building the real-mode register image (segments, `CS:IP` 0000:7C00, `DL`, `SP`, flags) and a **BIOS RAM plan** (IVT, BDA, boot sector, stub area) as data; a table test (the layout test lives here, not in BS2) that nothing overlaps the Multiboot GDT slot (0x7000, `DEFAULT_GDT_BASE`; the plan under test includes that slot, so moving a stub into it fails the test), the SMP-table window (0xE0000 to 0xFFFFF; the reset-vector `jmp` at 0xFFFF0 is the one deliberate entry inside it, and the table lists it as such; a proposal, and the reset path that needs it is from memory, **unconfirmed**), the VGA window | yes: the layout table and the entry image | owner yes on LB-Q1; no run | module compiled, tests pass, nothing wired |
| **BS2** | **The trap path and one service**: INT stubs in the ROM area; the port exit to a pure `bios::dispatch`; INT 10h AH=0Eh (teletype) to the console sink; INT 18h/19h endings; unknown INT counted; `BiosServiceSet::Strict` defined. A hand-assembled boot sector (the project's `stub_asm` pattern, `crates/hvmkit/tests/stub_asm/mod.rs`) prints "hello" and ends | yes: dispatch, flags/CF round trip, each unsupported counter | **owner word for one partition run** (the envelope of 2026-12-20 for ignored tests is **not** assumed to cover a new test; ask) | `docs/bios-hello-real-run-<date>.md`; the stacked-FLAGS rule of 3.3 (designed in advance) confirmed by evidence; the hello sector must also read `CF` after a refused call (proposed: `CF`=1), or nothing observes the rule |
| **BS3** | **INT 13h read-only** (AH 00h, 01h, 02h, 04h, 08h, 15h, 41h, 42h, 48h) plus the tables INT 1Eh and 41h/46h point at, over the shared backend; geometry; the DAP bounds and every refusal reason; the BDA fixed-disk count; a boot sector that reads LBA 1 and CHS 0/0/2 and compares to the file; **the real boot.img run with all other INTs logged and refused** to measure what it asks | yes: CHS/LBA corners, DAP fuzz, "write is refused", one handle | owner word for run(s); the disk copy placed outside `D:\hurd` (hurd-plan Q3) | measured list of INT calls boot.img, the diskboot sector and the first core step make (the core cannot go further without A20 and E820, which BS4 adds); the gap between the guess and the log recorded |
| **BS4** | **A20, time and interrupts**: the 8042 commands (0xD0, 0xD1, 0xDD, 0xDF) and port 0x92 consistent with INT 15h AX=24xx so GRUB's A20 enable-and-test passes; BIOS-style PIC/PIT init, INT 08h tick and BDA tick count, INT 1Ah (00h, 02h, 04h), INT 11h/12h, INT 14h (clean "no port"), INT 15h 86h/87h/88h/E801h/E820h/24h (88h and E801h report the top of memory below any ACPI or NVS range under 16 MiB, §15.1), INT 16h non-blocking with an empty buffer; a boot sector that waits N ticks | yes: E820 entries ordered and non-overlapping (the video window is absent, so the map has a hole), `SMAP`, tick increments, consistency of INT 12h, BDA 0x413, `cmos_map` and the first E820 entry (3.2) | owner word for run(s); the disk copy (LB-Q7) for its real-GRUB runs; E820 per `uefi:acpi-6.6§15.1` | core image gets past its own memory-map probe |
| **BS5** | **GRUB to a menu**: the real copy booted to a GRUB prompt or menu on the serial-mirrored INT 10h; keyboard stubbed; menu timeout | yes: serial-mirror sink bound and counted | owner word; the disk copy (LB-Q7); hurd-plan Q9 default serial; whether the image's `grub.cfg` may be read from the copy (hurd-plan Q10, default no) | a menu or an error text read back from the console |
| **BS6** | **GRUB loads gnumach and its modules** and jumps (its own second handoff); gnumach's first output | none new; every service is in place | owner word; the disk copy (LB-Q7); the direct-Multiboot gnumach banner (R6, done banner-only at 6db610f per `legacy.md` 16.1) is the comparison for the same kernel; a root file system (R7) is not required first | gnumach banner via BIOS path; module command lines recorded from the real `grub.cfg` as **observed** |
| **BS7** | **Hardening**: fuzz suite for the remaining service functions (the DAP fuzz and caps are BS3's), a mutation-audit round, `int_budget` and caps tests | yes | none | a `docs/mutation-audit-*` row set and `fuzz-coverage` entry; survivors killed |
| **BS8** | **Optional**: host-side stage 1 (6.1), El Torito/ATAPI (6.3), a keyboard injection path for `INT 16h` | yes | separate owner questions LB-Q5, LB-Q6 and LB-Q9 | only if asked |

Ordering notes: BS1 is cheap and pure, and starts only on a yes to LB-Q1; BS0 needs no run but does need the disk copy (LB-Q7, LB-Q8); BS2 is the first partition run; BS3 is the first one that runs
from the owner's disk copy and is where most of the learning cost sits (3.9). **BS6 has its comparison already**: the direct-Multiboot gnumach banner (R6, done banner-only at 6db610f, `legacy.md` 16.1; the ROADMAP row `hurd.boot.banner` stays `[open]` because its stated test was never written) makes the kernel side known. This matters because BS6 changes two things at once (the loader and the BIOS). Nothing
here is scheduled; the order of work between this method and the other Hurd rungs is the owner's.

## 10. Risk list

| # | Risk | Evidence | Mitigation |
|---|---|---|---|
| 1 | The whole service list is unconfirmed; there is no BIOS/EDD/El Torito source here (E820 alone is sourced, from ACPI 6.6) | section 0 | rung BS0 offline scan, BS3 log-first runs; keep every number tagged **unconfirmed** |
| 2 | The number of partition runs needed to learn what GRUB asks (3.9) may be many, each needing the owner's word | `AGENTS.md` | log-everything first pass; offline scan; the one-pass-per-service discipline of rungs BS3 and BS4 |
| 3 | **Stacked-flags handling wrong** makes every error path of every service misbehave in a way that looks like a service bug | 3.3 | BS2 settles it with a hand-assembled sector before any real code runs |
| 4 | **CHS translation wrong** gives silent wrong reads for CHS-using code | 3.5 | corner tests; a boot sector comparing CHS and LBA reads of the same sector |
| 5 | A second front end onto the disk backend doubles the path-policy and counter surface | 3.5 | one handle behind a trait; a test that a refusal in one front end is visible in both counters |
| 6 | Every service is a new guest-controlled parser | 3.10 | pure functions, caps, counters, fuzz, mutation audit |
| 7 | Stubs placed in the BIOS ROM area (the 0xFFFF0 `jmp` must be there) collide with the SMP tables and the Linux RSDP window | 3.2; `smp_tables` writes at 0xE0000 to 0xFFFFF | layout table test (BS1); the two boot paths are exclusive in one run |
| 8 | A real-mode path for processor 0 reuses the Multiboot GDT slot (0x7000) | `multiboot_entry::DEFAULT_GDT_BASE` | exclusivity by `BootPath` plus a pin |
| 9 | The interrupt route of a real-mode guest (IF=1, interrupt shadow, nested PIC interrupts) is only shown for 32-bit stubs | `legacy.md` section 5 item 4 | rung BS4's boot sector with a tick handler is the cheapest check |
| 10 | The image's core image may use native ATA instead of INT 13h, so BS3 builds a service that GRUB never calls while the `--ide-disk` model gets its first real-driver use | section 2 | BS0/BS3 log first; do not build services the log does not ask for |
| 11 | GRUB may need VGA or keyboard behaviour the stubs do not give (no keys, no drawing) and stall at a menu | `legacy-pc-devices` | serial terminal if the image's configuration allows (**unconfirmed**); hurd-plan Q9 and Q10 |
| 12 | Scope creep to a full BIOS and from there to firmware (Option C) | `legacy.md` section 2.3 | service set grows only by evidence from a log; option C is a separate decision |
| 13 | A BIOS path for one guest hides platform facts a Multiboot kernel will need (E820 differs from Multiboot's map; the BIOS programs vector bases) | 3.7 | record both views and compare in BS6 |
| 14 | Concurrent agents in the tree (HEAD once failed to compile) | `AGENTS.md` | gate on `git archive`; stage named files |
| 15 | The profile and `BootPath` proposals are the architecture note's and not yet built (M0 landed as a snapshot oracle, `2f0bc51`, and M1 as the machine profile in pure data, `07442b3`, whose enum is `machine::Boot` = `LinuxDirect | MultibootDirect | Firmware` with no BIOS variant, and which D11 moves into the planned `hypervkit-machine`; the note's order M1 to M7 is in `legacy.md` 16.3); `BiosBootSector` is only an accepted future variant name | `legacy.md` 16.3, 16.4 | do not add `BiosBootSector` before the note's M1/M2 and the owner's say-so; until then it is a design name |
| 16 | **IP wrap after a port exit.** `next_rip` (`vm/run_loop.rs`) is a plain 64-bit add, with no 16-bit IP wrap, so a stub at offset 0xFFFE or 0xFFFF resumes at the wrong address (the 16-bit wrap is x86 behaviour from memory, **unconfirmed**) | code | stubs sit below offset 0xFFF0; BS2 pins that `out; iret` resumes at the `iret` |
| 17 | **HLT in real mode.** `EXIT_HALT` ends the run (`vm/exits.rs`); a real-mode `sti; hlt` idle needs the tick to wake the processor, shown so far only for 32-bit stubs (`vm/extint.rs`) | code | BS4 includes a real-mode `sti; hlt` woken by a PIT tick, and the Halt ending is pinned |
| 18 | **Ticks across a service.** The PIC holds one request per line until the vector is injected (`chipset_host.rs`); ticks can arrive while the host is inside a service, and an injected IRQ needs a valid stack for the pushed FLAGS, CS and IP (from memory, **unconfirmed**) | code | ticks folded into the pending request across a service are counted; an IRQ with an unusable `SP`/`SS` is counted and refused; the PIC init precedes the first tick |
| 19 | **A20 and the 1 MiB wrap.** With A20 off, `FFFF:xxxx` wraps to low memory (from memory, **unconfirmed**); section 3.5 covers only the offset wrap. A guest may also overwrite the stubs, the IVT or the BDA, which breaks the service path silently (**unconfirmed**) | 3.2, 3.5, 3.10 | the INT 13h buffer's linear address is computed from the A20 state with a test for A20 off; a stub-integrity check at each exit, counted (name proposed: `bios_stub_clobbered`) |
| 20 | **E820 against the loader's layout and the VGA window.** A usable range could overlap the stub, ACPI or `smp_tables` area; the VGA range is RAM today, so a 16-bit string operation on it raises no exit (`hvmkit-chipset` `vga.rs`) | 3.4, 3.2 | a BS4 test that no usable E820 range overlaps the stub or table area; confirm the VGA range stays RAM before BS5 |
| 21 | **Ladder order.** BS3 runs a real `boot.img` before A20, E820 and the PIC/PIT init, which BS4 holds; BS0 and BS3 both need the disk copy (LB-Q7, LB-Q8); BS5 and BS6 need the keyboard decision (LB-Q9) | section 9 | read BS3's exit as only "`boot.img` reaches the core"; BS0 blocks BS3, and BS3 blocks the real-GRUB runs of BS4; the DAP fuzz and caps belong to BS3; each rung shows a test that fails first (BS1: move a stub into the GDT slot; BS4: drop the EOI from a default stub and the tick test must fail by timeout; BS5, BS6: a golden of the logged INT sequence) |
| 22 | **High memory and the reset vector.** `FFFF:xxxx` addressing needs RAM above 1 MiB mapped contiguously, and 0xFFFF0 lies inside the `smp_tables` window (section 3.8) | code (review) | a BS1 layout test that the reset-vector `jmp` and the SMP tables do not collide, and a check that the RAM map is contiguous to 1 MiB + 64 KiB (**unconfirmed** for WHP) |
| 23 | **Nested ticks in the INT 08h handler.** `INT` clears `IF`; if the guest handler chains `int 1Ch` with `IF` set, further PIC vectors can nest, and `extint` delivers into that window | 3.6, code (review) | the tick test runs a handler that sets `IF` and counts nesting; the queue cap of risk 18 applies |

## 11. Sources status (summary)

| Needed | Served here | Notes |
|---|---|---|
| IBM PC/AT BIOS interface, INT 10h/13h/15h/16h/1Ah, BDA layout | **no** | all numbers in section 3 are **unconfirmed (from memory)** |
| EDD (INT 13h extensions) | **no** | |
| The E820 `SMAP` call and record | **yes**: `uefi:acpi-6.6§15`, `§15.1`, `§15.2` | read in a later pass |
| Legacy MBR layout | **yes**: `uefi:uefi-2.11§5.2.1` | read in a later pass |
| El Torito, PXE/UNDI | **partly**: only that a no-emulation El Torito image exists and that EFI reads it as an ESP (`uefi:uefi-2.11§13.3.2.1`; the BIOS no-emulation load is not described), DHCP (`RFC5071`) and TFTP (PXELINUX only, `RFC5071`; `plan9:doc/bootpc` for its own TFTP payload); not the El Torito specification itself or UNDI | section 0 |
| Multiboot 1 and 2 | **no** (`multiboot_*` not served; a sibling note read 0.6.96 from an unmerged branch) | affects section 3.7 |
| GRUB 2 boot.img/core.img format | **no**; the `info` collection holds GNU manuals (not checked for a GRUB manual in this pass) | GRUB's source is not served |
| ATA, 8259, 8254, 8042, CMOS | **no** | `legacy-pc-devices-2026-12-20.md` already says so |
| WHP register names, exit contexts | **yes, in the SDK headers on the host**, read in place (`docs/sources.md` S9) | real-mode entry through them is **run** for application processors |
| `bootkit` (read-only examiner of MBR code extent, `grub.cfg` text, El Torito, FAT VBR) | a sibling project; this pass read its README and ROADMAP only | it **describes**; it does not disassemble or emulate, and it adds no dependency here |

Further sources a reader would need (named from memory, not found in the served collections): the EDD (T13) specification for the DAP and AH=41h/42h/48h, and the El Torito specification. Closing the gap is an owner step (restart or extend `primarysource`, or approve a named fetch), not something this work does.

## 12. Open owner questions, with safe defaults (none assumed answered)

| Q | Question | Default | Yes / no |
|---|---|---|---|
| **LB-Q1** | Is the BIOS boot-sector method wanted at all, or is direct Multiboot enough for the Hurd and the legacy class? (restates `legacy.md` L2/Q7) | not wanted yet; direct Multiboot first (a recommendation, not an owner decision, section 6; `legacy.md` 16.18 shows the installer running on the direct path, which weakens the case for BIOS) | yes: the section 9 ladder may start (BS1 is pure code); no: this document stays a design and nothing is built |
| **LB-Q2** | Option **B** (minimal trap-and-emulate in Rust) if wanted: accept the ladder of section 9 (BS2 to BS6 each need a partition run; many runs, count **unconfirmed**, risk 2) asking for the owner's word each? | no runs without the word | yes: partition runs from BS2 are asked for one at a time; no: only BS1 and offline work proceed |
| **LB-Q3** | Option **C**, two separate decisions: (a) is a firmware image ever acceptable (a blob is a prebuilt firmware binary in the tree; no blob, no download, owner builds outside the tree)? (b) may the tree hold a **build recipe document**? | (a) no blob; (b) no recipe | (a) yes: option C is designed further, still blocked by the no-blob rule; (a) no: option C stays a record of why it is out; (b) yes: a recipe document with blanks may be written (section 5, version and hash unknown); (b) no: no recipe |
| **LB-Q4** | Names for the CLI spelling (`--bios-boot`?) and whether the disk is the existing `--ide-disk` or a separate option (the `--machine` spelling is set by the architecture note's D3, and the `BiosBootSector` variant name is accepted as a future name, `legacy.md` 16.3) | no new flag; reuse `--ide-disk` when built | yes: a flag and a disk option are designed; no: BS3 onward reuse `--ide-disk` (BS2 uses no disk); in both cases the gates of section 7 (`--ide-disk` needs `--legacy-irq`, which needs `--multiboot-kernel`) must be widened |
| **LB-Q5** | Is the host-side stage-1 hybrid (6.1; the host reads GRUB's first stage, `boot.img`, itself instead of running it) worth considering if BS3 shows boot.img is the only obstacle? | no | yes: section 6.1 is designed after BS3; no: the loader stays inside the guest |
| **LB-Q6** | CD (El Torito/ATAPI) and PXE (6.3, 6.4) as first-seam standards: out of scope or separate targets? | out of scope | yes: El Torito and PXE become targets of their own (El Torito needs an ATAPI model; PXE needs a NIC, DHCP/TFTP services and the PXE API; all descriptions **unconfirmed**, 6.3 and 6.4); no: they stay recorded only |
| **LB-Q7** | May a **disk copy** be placed outside `D:\hurd` for BS0, BS3 and later, and who makes it (restates hurd-plan Q3 and `legacy.md` Q3; the two ids must be answered together, `legacy.md`'s answer governs)? | no disk | yes: BS0 and BS3 onward can run; no: BS0, BS3, BS5, BS6 and BS4's real-GRUB runs stay blocked, while BS1, BS2 and BS4's stub-sector checks need no disk (each run still needs the owner's word) |
| **LB-Q8** | May BS0's offline scan read the **copy's** first 1 MiB (the owner's earlier allowance covered the original, once)? This is the BIOS-specific half of `legacy.md` Q10 and is conditional on LB-Q7. | no, until the copy exists | yes: BS0's offline scan can read the copy; no: GRUB's needs stay a guess until a run logs them |
| **LB-Q9** | Keyboard: may a host-injected scancode path exist for INT 16h, or is the console serial only (restates hurd-plan Q9)? | serial only (typed input via the existing `--serial-stdin`); no key injection (`legacy.md` Q9 already defaults to serial; withdrawn unless the owner raises it) | yes: a scancode path is designed (new surface, new counters); no: a GRUB menu needing keys may stall (risk 11 of section 10; whether the image's configuration allows a serial terminal is **unconfirmed**) |
| **LB-Q10** | Tick rate for this path: BIOS-style 18.2 Hz (default, set by the BIOS-path init) or 100 Hz (a rate stub kernels programmed and measured, `b84a057`)? 18.2 Hz is what BIOS init would program (from memory, unconfirmed); the question is only whether 100 Hz may be an override, which would add a profile `tick_hz` field | BIOS-style 18.2 Hz by the BIOS-path PIT init; the 1 ms timer hold is unchanged | yes: a `tick_hz` profile field is added; no: the BIOS-path tick is 18.2 Hz |
| **LB-Q11** | Failure endings: map `INT 18h`/`19h` to existing `GuestReset`-style endings (`GuestReset` ends the run with exit code 0), or add named ones with exit codes (parent: `legacy.md` L4, still only a default, "no; ends")? | existing endings | yes: new endings and exit codes (owner-visible); no: `INT 18h`/`19h` end the run as an existing ending |
| **LB-Q12** | A fixed **per-run BIOS call budget** and sector cap (3.10): host's-choice numbers (127 sectors per call, from memory, **unconfirmed**; no budget figure is proposed yet, BS2 would set one)? | adopt them as the host's choice, a proposal (`AGENTS.md` leaves such caps to the host), with a `RunReport` counter and a test that fails first | yes: adopted; no: another cap is chosen, which is a code change with a counter and a test that fails first |

## 13. Cross-target questions

Questions this document would put to the sibling target documents, not edits to them:

1. **To `legacy.md`** (answered by its 16.2 to 16.4, kept for the record; mark answered): the rename `BiosTrap` to `BiosBootSector` is accepted as a future variant name, and the register-count correction is recorded. Still open there: the section 1.1 row "Real-mode entry for a boot sector" could point here.
2. **To `windows.md`:** do Windows' F-routes want a *legacy-mode* (CSM or BIOS) boot at all? Its answer (its text: "Deliberately not proposed: a BIOS for Windows", in `windows.md`, the firmware section; line numbers drift) is read here as a no (a reading, not a decision). Does it want the firmware reset-vector start (`win.fw.reset-spike`) and this
   document's real-mode entry builder to be **one** piece of work, since both need "start processor 0 in real mode at an address with
   given registers"? Proposal (the owner's call): one pure `RealEntry` builder, owned by L1 platform. (`legacy.md` 16.4 answers the Windows firmware-ownership question with "legacy owns nothing here: its BIOS path is `legacy-bios.md`".)
3. **To `windows.md`, firmware ownership (its open-questions lists, item 7 of the first and item 1 of the second; cited by list, not line):** a BIOS service layer (this document) and the loader of a guest firmware (its F-B, `hvmkit-fw`)
   both take over part of what a machine's firmware does. Should they share code at all? Proposal (decision D2 already rules out a new crate, so only the sharing is open): two modules in existing crates, sharing at most the real-mode entry and the memory-layout table, not the service code.
4. **To `windows.md`, ATAPI:** El Torito and any Windows ISO boot need ATAPI. Is the ATAPI model of its `win.disk.ahci` row one the
   legacy IDE could also use, so that one crate serves both? (answered in part: `legacy.md` section 13 item 6, marked stale there; `legacy.md` 16.4 says AHCI is Windows' and has no legacy consumer, and decision D2 argues against a new storage crate without a second consumer.)
5. **To `linux.md`:** nothing is pushed into the Linux path; the only shared surface is `RunReport` (new lines print only when non-zero)
   and the unclaimed-port rule. Does Linux's UEFI stage ("Linux through UEFI") want the E820-style map builder, or does UEFI's own memory
   map make that irrelevant? (It is a different structure.) **Answered:** `linux.md` says its plan has no UEFI stage and Linux boots by direct protocol, so nothing is asked of the map builder unless the Linux target adopts an EFI-stub row.
6. **To all three:** the byte-identical Linux transcript pin should be run as the *first* test of any change here; does an additional
   golden for a BIOS-boot run (the "hello" sector) belong to the legacy target's pins, or the profile's M0 oracle? `legacy.md` 16.4 position: it belongs to the step that builds that path, so this document proposes one case when BS2 lands.

## 14. What was read, and how

Documents read in full or in relevant part: `AGENTS.md` (workspace and project, from the session context); `docs/targets/legacy.md` sections 1 to 15 in
full and, in a later pass, **section 16 (16.1 to 16.5) opened and read in full**, and in this pass 16.6, 16.18 and 16.19 (16.20 onward by reviewer reports only, never read by this pass, and `legacy.md` keeps growing); `docs/hurd-plan.md` sections 0 to 3 (the first 140 lines) including 1.2 and 3.1 to 3.4; `docs/targets/windows.md` by grep of its
firmware, Path P and boot sections (not read in full); `docs/legacy-pc-devices-2026-12-20.md` in full; `docs/smp-startup-2026-12-20.md`
(opening 40 lines). **Not read:** `README.md` and `docs/layout.md` in this pass (their statements are taken from `AGENTS.md` and `legacy.md`),
`docs/multiboot-*.md` beyond the first lines of `multiboot-real-run-2026-12-20.md` and by grep (the results of `ap-start-real-run`, `string-mmio-real-run` and `multiboot-cli-real-run` are used here as `legacy.md` records them, then checked by a reviewer pass), `docs/windows-boot-prerequisites.md`, the
sibling notes in the shared notes folder (none existed for this task). Code: `crates/hvmkit-sys/src/regs.rs` (register name list), the
constant `DEFAULT_GDT_BASE` in `multiboot_entry.rs`, the `BlockBackend` trait in `hvmkit-virtio/src/blk.rs`, the `IdeBackend` and
`ReadOnlyFile` declarations, and a grep for real-mode and 0x7C00 references. `bootkit`'s `README.md` and `ROADMAP.md` (heads and grep; its `docs/sources.md` was not read), no
source and no dependency added. `primarysource` was consulted for the `uefi` collection (`acpi-6.6§15`, `§15.1`, `§15.2` and `uefi-2.11§5.2.1` read in the correction pass; `§13.3.2.1`, `plan9:9boot.8§3.3`, `plan9:doc/bootpc§2` and `RFC5071§1` re-read in a citation audit on 2026-12-22) and otherwise only through its served collection names. Nothing under `D:\hurd` was
touched; no source file was edited; no partition, VM or Hyper-V command was run; nothing was downloaded or pushed.
