# Legacy target: the BIOS boot-sector method (the "first handoff")

Written 2026-12-20, HEAD 4378ba6. **Phase 1: a design document. Nothing was built, no source file was edited, no partition, VM or
Hyper-V command was run, nothing was downloaded, and nothing under `D:\hurd` was opened.** Other agents were editing `crates/`
while this was written (one file, `crates/hvworker-boot/src/elf.rs`, was modified in the live tree and is not read here). Owner
decisions stay with the owner: every "default" below is the safe one, not a decision, and **no owner question is assumed answered**.

This is the companion of `docs/targets/legacy.md`, whose sections 2.3 (BIOS options A, B, C), 3, 12.6 to 12.10 (layers, machine
profile, `BootPath`) and 14 (questions L2, Q7) it refines for one boot method. It does not edit that document, `linux.md` or
`windows.md`; questions for them are in section 13.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| **run** | recorded in a run document of 2026-12-20 on a real partition, with hand-assembled stub kernels only. No BIOS-booted guest has ever run |
| **code** | read in this repository by this pass (HEAD 4378ba6, or a document that says so) |
| **img** | a structural fact read from the first 1 MiB of the Hurd image by an earlier session and recorded in `docs/hurd-plan.md` section 1.2; this pass opened nothing there |
| **unconfirmed** | from memory or inference. **The default for every BIOS fact in this document**: register conventions, INT service numbers and return conventions, the BIOS data area layout, GRUB's boot.img/core.img behaviour, CHS translation rules, E820 layout |

**Source status, checked 2026-12-20.** `primarysource` was asked for its collection list through the tools served in this session.
The served names include `tianocore`, `uefi`, `elf`, `info` (GNU manuals), `man`, `msdocs`, `openspecs`, `rfc`, `virtio`; there is
**no collection for the IBM PC/AT BIOS, the INT 10h/13h/15h/16h/1Ah services, EDD (BIOS Enhanced Disk Drive Services), the El
Torito CD-ROM boot specification, the PXE specification, the ACPI/E820 memory-map convention, ATA, the 8259 or the 8254**, and no
`multiboot_*` collection (the same gap as `docs/hurd-plan.md` section 0 and `legacy.md` section 0). `bootkit`'s `docs/sources.md`
records that El Torito 1.0 was read raw by that project (2026-12-13); its text is not served here. Consequence: **every service
number, register convention and memory location below is unconfirmed**, and the one cheap way to turn guesses into facts is the
`info` collection if it holds a GRUB manual (not checked beyond the collection list; the GRUB *manual* describes behaviour, not the
BIOS interface GRUB's code uses) and, offline and read-only, `bootkit` over the boot sector (section 3.9). Do not cite any number
here to a reviewer as sourced.

## 1. The two seams, and which one this path implements

A PC boot has two handoffs, and the project has built only the second.

| Seam | Who hands to whom | Standard | State in hvworker |
|---|---|---|---|
| **First handoff: firmware to boot code** | Firmware (BIOS) loads one sector, the MBR (boot sector 0), to physical 0x7C00, checks the `55 AA` signature at bytes 510 and 511, jumps to 0000:7C00 in **real mode** with `DL` = the BIOS drive number, and leaves the BIOS interrupt services (`INT 13h` and friends) callable. Boot code then loads its own next stage by calling those services | de facto (BIOS), El Torito for CDs, PXE for the network; **none in the catalogue** | **not built**: no real-mode boot path, no IVT, no BIOS data area, no services (`legacy.md` section 1.1) |
| **Second handoff: loader to kernel** | A loader (GRUB, or the host) puts a kernel in memory and enters it in 32-bit protected mode with `EAX` = magic and `EBX` = an information block | Multiboot 1 (and 2) | **built and run with stub kernels**: the host is the loader (`hvworker-boot::{multiboot, elf, loader, bootinfo}`, `hvworker-vm::multiboot_entry`, `--multiboot-kernel`; `docs/multiboot-real-run-2026-12-20.md`) |

**This document is about the first handoff only.** The path it designs, the **BIOS boot-sector path**, makes the host play the
*firmware*: it places a sector at 0x7C00 and starts the vCPU in real mode, then answers INT calls. The boot code's own stages (GRUB's
boot.img, its core image, GRUB's reading of `/boot/grub`) are the **guest's** code and run unmodified; GRUB then performs the second
handoff to gnumach itself, the way it does on real Hyper-V. In the direct-Multiboot path the host does both jobs and none of the
guest's boot code runs. The two are different work and different risk (section 9).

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
partition run would show quickly (log the INT numbers and the port accesses): this is rung B3's measurement.

## 3. Option B in depth: a minimal BIOS by trap-and-emulate in Rust

Option B of `legacy.md` section 2.3: build an interrupt vector table and BIOS data area in guest RAM, point every vector at a tiny
stub that traps to the host, and perform each service in Rust with the guest's registers.

### 3.1 Real-mode entry for the boot processor

- **Reset state is real mode.** The partition starts there (`spike.run`, `docs/targets/legacy.md` section 3). Application processors
  already run a real-mode trampoline on a real partition (`docs/ap-start-real-run-2026-12-20.md`), and string MMIO in real mode with
  16- and 32-bit addressing is **run** (`docs/string-mmio-real-run-2026-12-20.md`), so real mode as an execution environment is shown.
  What does not exist is a boot path that *chooses* it for processor 0 (`Vm` boots 64-bit direct, or 32-bit through `Entry32`).
- **Register set (correction to the task note).** `hvworker-sys::regs::RegisterName` now lists **34** names including `Rax`, `Rcx`,
  `Rdx`, `Rbx`, `Rbp`, `Rsi`, `Rdi`, `R8` to `R15`, `Rflags`, all six segment registers, `Ldtr`, `Tr`, `Idtr`, `Gdtr`, `Cr0` to
  `Cr8` and `Efer` (**code**: `crates/hvworker-sys/src/regs.rs`). The earlier statement that the set lacks the full general
  registers was true of the 2026-12-19 tree and is out of date. What is still missing is not names but **logic**: a real-mode
  segment image (selector, base = selector << 4, limit 0xFFFF, 16-bit attributes), the flags handling below, and a decoded-mode
  flag for the exit decoders (the port-I/O and MMIO decoders already treat real mode as 16-bit operand and address by default,
  **code**: `hvworker-sys/src/io.rs`, `mmio_decode.rs`).
- **Entry image** for a boot sector (all **unconfirmed**): `CS:IP` = 0000:7C00 (or 07C0:0000; boot code is supposed not to care,
  and GRUB's boot.img is reported to start with a jump and then fix `CS` itself, which is why the choice matters little), `DL` = the
  drive number, `DS`/`ES`/`SS` = 0, `SP` in a safe place below 0x7C00 (a BIOS typically leaves 0x7C00 or a bit below; boot code sets
  its own), `CR0` = 0x10 or whatever the partition's reset state is (read back, do not assume), interrupts enabled (`IF` = 1, as a BIOS
  would leave them) or cleared (see 3.6). Whether the entry is "reset state plus a few writes" or a full image is for a pure
  `RealEntry` builder with a test first (rung B1).
- **The GDT slot.** `multiboot_entry::DEFAULT_GDT_BASE` is 0x7000 (`crates/hvworker-vm/src/multiboot_entry.rs:24`), and the legacy
  chipset documents use low memory too. A BIOS-boot RAM plan (section 3.2) must not overlap them; since the two boot paths are
  mutually exclusive in a run (one `BootPath`), the Multiboot placement is untouched by construction, and a test pins it.

### 3.2 Guest-RAM layout the host must create (all unconfirmed)

| Region | Content | Notes |
|---|---|---|
| 0x0000 to 0x03FF | **IVT**: 256 four-byte vectors (offset, segment) | each vector points to a stub in the BIOS ROM area (below), not to RAM the guest may overwrite; boot code may hook vectors, which must keep working |
| 0x0400 to 0x04FF | **BIOS data area (BDA)** | see below |
| 0x0500 and up | free for the boot loader | GRUB and DOS-era loaders use it as scratch |
| 0x7C00 to 0x7DFF | the boot sector as loaded | |
| top of conventional memory | EBDA (optional) | memory size at 0x413 says where it ends |
| 0xA0000 to 0xBFFFF | VGA window | RAM in `hvworker` today (the text buffer at 0xB8000 reads back, `legacy-pc-devices-2026-12-20.md`); the VGA register stubs do not draw |
| 0xC0000 to 0xEFFFF | option ROM area | empty; the stub area could sit at 0xF0000 or 0xE0000 (see next row) |
| 0xE0000 to 0xFFFFF | BIOS ROM area, **already used**: `smp_tables` writes MP and ACPI tables here; the Linux path places the RSDP at 0xE0000 | the stubs need room beside them; a layout table with a test is rung B2 |

BDA fields a loader reads, **unconfirmed** from memory: 0x400 COM port base addresses (words), 0x408 LPT bases, **0x410 equipment word**,
**0x413 memory size in KiB** (word), 0x417 keyboard flags, 0x41A and 0x41C keyboard buffer head and tail, 0x41E keyboard buffer (32
bytes), 0x449 video mode, 0x44A columns, **0x46C tick count** (a dword, the 18.2 Hz count since midnight), 0x470 midnight flag,
0x475 number of fixed disks, 0x484 rows minus one. Which of these GRUB or a 2.x-era boot sector reads is not known; the ones in
bold are the ones this document's sources (the Hurd plan) already named. The contract is: **host writes the BDA once at boot, and
the tick count is advanced by the host (INT 08h/INT 1Ch or on INT 1Ah call), never by the guest's own `inc`**, because the timer
tick vector is a BIOS service too (3.6).

The memory size at 0x413 must agree with the Multiboot-visible `mem_lower` (**code**: 0x27C KiB measured on the stubs) and the CMOS
map the chipset already writes (`cmos_map`): three views of the same number, a consistency test in the pure model.

### 3.3 INT stubs: `out <port>, al; iret` and the port exit

Each vector points to a short sequence the host writes into the ROM area, in the shape the Hurd plan already described
(`docs/hurd-plan.md` section 3.1): `out <port>, al` then `iret` (or `iret` after a far return fix, depending on whether the
service returns flags). The port number identifies the vector, one port per INT number or one port plus the INT number in `AL`.
When the exit arrives, the monitor knows the vector from the port, reads the guest registers, does the service, writes the registers
back, and resumes at the `iret`. Open design choices:

- **One port or many.** One port (say a BIOS-private port outside every device window; **unconfirmed** which are free; the legacy
  chipset's unclaimed-port policy makes any unused port read all ones and drop writes, so a quiet allocation is easy) with the vector
  in `AL` is the smaller surface; many ports make the dispatch free. Either way the dispatch is a table with a test per entry.
- **Where the carry flag goes.** Most BIOS services return failure in CF (and `AH` = an error code). The `iret` pops the *caller's*
  FLAGS from the stack, overwriting CF. The stub must therefore either return with `retf 2` (discarding the saved flags) after
  the host has written the new flags into the caller's stack image, or the host edits the stacked FLAGS word at `SS:SP+4`. **Which
  is right, and whether services that the old BIOS returned with `iret` and others with `retf 2`, is a place where a memory-based
  guess breaks real code.** This is the "flags handling for carry-flag errors" the task named: it needs a test that a service can
  set and clear CF, ZF and the other flags the caller observes, and a register image that carries `Rflags` in and out.
- **Does the exit decode?** A port exit gives `Rax`, `Rip` and the access width (**code**: `io_exit`). The stub's `out` is a single
  byte write, so the existing byte port path serves it. The service needs *all* the guest's registers, not only `AX`; `hvworker-vm`
  would read the full register file on this exit (one extra `get_registers` call per INT; cost measured later, not now).
- **Re-entrancy.** A service must not call another INT stub. A service that needs a nested real-mode call (EDD, keyboard hooks, a
  boot code that hooks `INT 13h` and chains) is the guest's business, not the host's: the host always completes in one exit.
- **Interrupts during a service.** The service runs on the host while the vCPU is stopped at the `out`; there is no real-mode
  interrupt window inside it. The 8259 tick (3.6) is therefore delivered between guest instructions only.

### 3.4 The service list: what each stage needs (unconfirmed)

The table is a first reading from memory of what each class of boot code calls. It is the *work list* for the rungs, not a claim.
"G2" is a GRUB 2 stage1/core on a hard disk, "B" a 2.x-era hard-disk boot sector (the DOS/Linux/BSD boot sectors of the 1990s),
"D" DOS-era code.

| INT | Function (AH) | Used by (unconfirmed) | Minimal behaviour | Notes |
|---|---|---|---|---|
| **10h** video | 00h set mode, 02h cursor, 03h read cursor, 06h/07h scroll, 09h/0Ah write char, 0Eh teletype, 0Fh get mode, 1Ah/12h/11h info | G2 (menu, errors), B (messages), D | text mode 03h only; write to the VGA text buffer (RAM) and to a serial mirror the host can show; ignore everything else with "no change" | the output is a **host-visible sink**: the same console the guest's 16550 writes use, so an owner can read what GRUB prints on a serial-only run. Whether GRUB's `terminal_output` falls back to serial without a working VGA is **unconfirmed** |
| **11h** equipment list | return `AX` = BDA 0x410 | B, D | read the BDA word | trivial |
| **12h** memory size | return `AX` = KiB below 640 | B, D, G2 | read BDA 0x413 | must agree with E820 and CMOS |
| **13h** disk | 00h reset, 01h last status, 02h read CHS, 03h write, 04h verify, 08h drive parameters, 15h disk type, 41h EDD install check, **42h extended read (LBA)**, 48h extended drive parameters | G2 uses 41h/42h/48h and 08h (unconfirmed); B uses 02h/08h; D uses 02h/03h | see 3.5 | the central service; **03h and 43h (writes) are refused**: `read-only` is an invariant (`legacy.md` section 9 item 3) |
| **14h** serial | 00h init, 01h send, 02h receive, 03h status | rarely a boot sector; GRUB's serial terminal talks to the port directly (unconfirmed) | stubbed "no port" or map to COM1 | only if a rung shows a call |
| **15h** system | 88h extended memory size, E801h memory above 1 MiB, **E820h memory map**, 24h A20 gate (support, status, enable, disable), C0h system configuration, 86h wait, 87h block move | G2 (E820 and 88h/E801h as fallbacks, A20), B (88h), loaders that enter protected mode (87h) | E820 entries from the same map `bootinfo` builds (the Multiboot map is already derived from RAM size); 24h reports "enabled" always (A20 never aliases on a partition, **run**) | the E820 record layout (base, length, type; the `SMAP` signature in `EDX`; continuation in `EBX`; 24- and 20-byte forms) is **unconfirmed** from memory; `uefi`/`tianocore` collections describe the UEFI memory map, which is a different structure, so do not borrow from them |
| **16h** keyboard | 00h/10h read key (wait), 01h/11h key available, 02h/12h shift flags | G2 (menu timeout, escape), B, D | read the BDA keyboard buffer; the **8042 never produces a key today** (`legacy-pc-devices`), so the buffer stays empty and a menu with a timeout proceeds by its timer | to *press a key*, the host needs a way to inject scancodes (not built; owner question Q9 default is serial, and a serial-only GRUB does not call INT 16h at all, **unconfirmed**) |
| **19h** bootstrap | reboot / load boot sector again | boot failure paths | end the run as `GuestReset`-like (see 3.8) | |
| **18h** | no bootable disk: ROM BASIC historically | boot failure paths | end the run with a named ending | named so a test can pin it |
| **1Ah** time | 00h tick count, 02h RTC time, 04h RTC date | B, D, some loaders | 00h from the BDA tick; 02h/04h from the CMOS RTC model the chipset already has (host time under `--legacy-irq`, **L6**) | the clock-source question (L6) applies |
| **08h** (IRQ0), **1Ch** | the timer tick and the user tick hook | boot code that hooks 1Ch, DOS-era | the tick is *guest-visible* through the 8259 route | 3.6 |
| **09h** (IRQ1), **0Dh** etc. | hardware interrupt vectors | | PC IRQ vectors 08h to 0Fh and 70h to 77h are at BIOS-chosen numbers; the PIC's vector base is a BIOS decision, so *this layer sets it* | the 8259 model starts with whatever the guest programs, but the **BIOS-programmed base is a fact boot code relies on** (**unconfirmed**) |
| **1Bh** | Ctrl-Break | | `iret` | |
| **40h** | floppy hook (BIOS relays to disk) | old boot code with a floppy | `iret` or 13h relay | only if shown |
| **4Ah, 70h, 1Fh, 41h/46h** | user alarm, font and fixed-disk parameter table pointers | B, DOS | `iret`; **41h/46h** (fixed disk parameter table, a pointer in the IVT, not a call) must point at a valid table because some old boot code reads it | `unconfirmed`; ties to 3.5's geometry |

Services *not* in the list return "unsupported" in the way the caller can tell (`CF` = 1, `AH` = 0x86 or 0x01 depending on the
service; **unconfirmed**) and are **counted by INT number and AH function in the report** (section 8), never silently dropped. The
service layer is a pure function from `(vector, registers, memory view) -> (registers, effects)` so that all of this is testable
without a partition.

### 3.5 Disk: CHS, LBA, and the relation to `--ide-disk`

The one disk the guest has is the `BlockBackend` the IDE model already uses (**code**: `BlockBackend` of `hvworker-virtio::blk` with
`len_sectors`, `read`, `write`, `flush`, `read_only`; `IdeBackend` in `chipset_host.rs` wraps a `Box<dyn BlockBackend + Send>`;
`config.rs`'s `ReadOnlyFile` opens a regular file of whole 512-byte sectors read-only; the CLI path policy refuses network and
device paths). The INT 13h layer is **a second front end onto the same backend**, not a second disk:

- Both front ends hold the same `Arc`/handle or the backend sits behind one owner in the chipset host and the INT layer reaches it
  through a small trait (`DiskRead`: `read_sectors(lba, count) -> Result<..>`, `len_sectors()`), so there is **one** file handle, one
  path-policy check, one set of counters, and the read-only rule is enforced in one place. A second `open` of the same file would
  double the attack and counter surface and is rejected.
- **Read-only is absolute.** `INT 13h` AH=03h, 0Bh, 43h and format commands return "write protected" (a specific error code, **unconfirmed**
  which) and are counted; the file is opened read-only (**code**: already). A boot loader that writes (GRUB's `grubenv` update, a
  DOS write) gets an error; GRUB treats a failed `grubenv` save as non-fatal (**unconfirmed**), and a measured run shows what else.
- **Addressing.** The INT 13h services address by **CHS** (AH=02h, 08h: cylinder 10 bits, head 8 bits, sector 6 bits packed in `CX`/`DH`,
  sectors counted from 1) or by **LBA** (EDD: AH=41h tests for it, 42h reads from a *disk address packet* in `DS:SI`, 48h returns drive
  parameters). The geometry reported by AH=08h/48h for a 4,194,304,000-byte image is a host decision: the usual translation
  ("255 heads, 63 sectors per track, cylinders = sectors / 16065, capped at 1024") **is unconfirmed**, but it is not critical for a
  GRUB-style loader that uses LBA. It is critical for a 2.x-era sector that does `INT 13h AH=02h` with CHS from its own table: a mapping from
  CHS to LBA must be exact and symmetrical to the BIOS the boot sector expects, else the sector reads the wrong sectors without
  any error. **Pure test: CHS to LBA and back for the corners (cylinder 0 head 0 sector 1; the last sector of the CHS-addressable
  area; and the "all ones" CHS 1023/254/63 value) with the numbers from the same translation function the 08h answer uses.**
- **The DAP is guest-controlled.** The disk address packet of AH=42h carries a 16-bit sector count (or an extended 64-bit form, **unconfirmed**), a
  segment:offset transfer buffer, and a 64-bit LBA. Bounds: the LBA must be below `len_sectors()` (else an error, not a clamp); the count
  has a cap (the host's choice, same family as the IDE model's per-command cap; start at 128 sectors per call, **host's choice**); the
  buffer `seg:off` range must lie in RAM and must not wrap the 16-bit offset in the way a real BIOS would not (the exact behaviour of
  a transfer that crosses a 64 KiB boundary is **unconfirmed** and the host refuses it with an error, counted, rather than guess).
  Every one is a refusal counter by reason (section 8).
- **Partition awareness: none.** The BIOS knows a *disk*, not partitions: LBA 0 is the MBR. A boot sector reads the partition table
  itself. The host does not parse the MBR in this path (that is the hybrid of 6.1).
- **Drive numbers.** The boot drive is 0x80 (the first fixed disk, **unconfirmed**); `INT 13h` for any other number answers "no such
  drive" and the BDA's "number of fixed disks" is 1. A floppy (0x00) is absent by design (the chipset's floppy policy is "absent").
- **Relation to the IDE model's timing:** none. A BIOS read completes in one exit with the data already in guest memory; there is no
  PIO loop and no IRQ14. This is why a BIOS-boot rung can run before IRQ14 delivery is shown, and also why it proves *nothing* about the
  IDE model, which a Multiboot kernel's own driver exercises later (the two paths touch the same backend, not the same device
  model).

### 3.6 Interrupts and time during the BIOS phase

Real-mode boot code assumes the PIC is initialised (BIOS-chosen vector base 08h for the master, 70h for the slave on a PC/AT,
**unconfirmed**), the PIT channel 0 runs at about 18.2 Hz in mode 3 with a divisor of 0 (meaning 65536), and `INT 08h` increments the BDA
tick. The chipset models (PIC, PIT, `vm::extint` injecting vectors into processor 0) exist and **run** for 32-bit stubs with the base the stub
set. A BIOS-boot path adds:

- a **BIOS-style PIC and PIT initialisation** done by the host at boot (writes through the existing port bus, so the models see them):
  the base values are a data choice and a test pins them;
- an `INT 08h` handler (a stub like the others) whose service is "increment BDA tick, chain INT 1Ch, send EOI"; the host performs the
  increment and EOI in Rust at the trap, or the stub is real code in the ROM area (a few bytes: `inc` in memory plus `out 0x20, 0x20`).
  **Using real code for IRQ stubs is likely safer** than a trap, since a trap on every tick doubles the exit count; the choice is
  measured, not guessed (rung B4);
- the timer rate: a 100 Hz tick is already held by the project (`b84a057`, "hold a 1 ms system timer period during a legacy-irq run");
  a BIOS tick of 18.2 Hz is **a different PIT divisor** and a different cost, a configurable constant with a test.

Whether GRUB 2 needs any hardware tick before it enables its own timer is **unconfirmed**; the usual use is a menu timeout counted from
the BDA tick or by its own TSC calibration against PIT channel 2 (which already exists, **run**: `legacy.md` section 4).

### 3.7 What the other half of the guest sees afterwards

When boot code loads a Multiboot kernel via GRUB, GRUB (not hvworker) builds the Multiboot information block from the E820 map and drive
info that the host's BIOS gave it. So **the BIOS layer's E820 and drive data become what gnumach sees**: the "`boot_device`" field,
the BIOS drive number, the `mem_lower`/`mem_upper` pair GRUB computes. They need not equal what `--multiboot-kernel` builds directly; that
difference is exactly what a BIOS-boot run would measure (it is a **second independent confirmation** of the Multiboot info
structure when it works, since the information block would be written by GRUB 2's code, not by `hvworker-boot`).

### 3.8 Failure, reboot and reset

`INT 19h`, `INT 18h`, a triple fault and 8042 `0xFE` end the run today by `Ending::GuestReset` or a fault ending; the BIOS path reuses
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
`INT 10h` already proves the trap path (rung B2). The way to cut passes without a run is **offline reading**: `bootkit` examines the
boot sector's 440-byte code region and the post-MBR gap as bytes, read-only, and can show the `55 AA`, the partition records and the
extent of non-zero code (`mbr.code.region`, `mbr.code.empty`, `mbr::isohybrid`; it never executes or disassembles). It
cannot tell which INT numbers the code uses; a disassembler could, and **none is in the tree and none may be added without the
owner's word** (no binary or dump in the tree). A hand scan of the 440 bytes for `CD 13`, `CD 10`, `CD 15`, `CD 16` (the two-byte
`INT n` encoding, **unconfirmed** from memory) is a few lines of throwaway code outside the repository and would give the first
service list for boot.img with no partition run; the core image's code is compressed or relocated and a byte scan does not see it
all. Nothing in this document says that scan was done.

### 3.10 The trust surface

Every BIOS service is a new guest-controlled parser: the registers are guest input, the DAP of AH=42h is a guest-written struct in
guest memory, the buffer addresses are guest-chosen, and the E820 continuation value is state the guest echoes back. Rules in the
project's own style (`AGENTS.md`), all **proposals**:

- **One pure function per service**, input = register image plus a bounded memory view, output = register image plus a list of
  memory writes; the monitor applies the writes and counts. No service holds a pointer into guest memory beyond the call.
- **Every count, address and length is bounded before use** and every refusal is counted by reason in a `RunReport` field that
  **saturates** (`saturating_add`): sectors per call (cap 128, host's choice), writes (always refused), buffer outside RAM, buffer
  range wrapping 64 KiB, an LBA beyond the disk, a DAP with an unknown size field, an E820 continuation that is not one the host
  issued, unsupported `AH` per INT, unsupported INT number.
- **A per-run INT budget**: a boot sector in a loop of `INT 13h` must not turn the run into a denial of service on the host; a cap
  on total BIOS calls (host's choice; the timeout already bounds wall time), a counter `bios_calls_refused_budget`.
- **No host path in any answer**: the disk model's "path printed nowhere" rule holds; the INT 13h parameter and EDD answers carry no
  file name, and the host's identity strings in 48h (if the EDD "device path" fields are filled) are fixed constants.
- **Fuzzing in the project's style**: a seeded fuzz suite that feeds random register images and DAPs to the pure service function
  (`docs/fuzz-coverage-2026-12-20.md` is the template) and a mutation-audit row, each a rung before the service counts as done.
- **A test that cannot fail is not a test**: every service rung records "broke the code once, watched it fail".

## 4. What the default and the other paths must not see

The BIOS path adds **nothing** to a run that does not select it. Every field and flag it needs is off by default and a pin per default
exists or is added first (`legacy.md` section 8 and the `linux_golden` tests): the IVT and BDA are written only when `BootPath` is
`BiosBootSector`; no port is claimed for the BIOS trap otherwise (so the unclaimed-port rule, "reads all ones, drops writes", is
byte-for-byte what it is now); the report prints no BIOS line unless a counter is non-zero; the Linux transcripts stay byte-identical.

## 5. Option C: a firmware image (SeaBIOS or similar)

**What it would need** (all **unconfirmed**; no source here describes it): the firmware as a binary mapped read-only at the top of the 4 GiB
or 1 MiB address space (the legacy 0xF0000 to 0xFFFFF window and its alias just below 4 GiB), the vCPU started at the reset vector in
real mode, and a platform contract the firmware expects: the 8259, 8254, 8042, CMOS, VGA at least as stubs (**exist**, with the
unconfirmed facts); `fw_cfg`-style host-to-firmware data if the build is the QEMU-shaped one (**not built**); the option ROM area; a
PCI bus the firmware enumerates (`PciHost` routes only the configuration ports and no I/O BAR, so a firmware that assigns I/O BARs
for IDE or VGA gets nothing, **code**: `legacy.md` section 4); SMBIOS and ACPI tables the firmware may generate or expect; and a boot
disk it finds through its own ATA driver (the IDE PIO model, **run** for two commands only), or a legacy IDE PCI function.

**Why it is blocked, and for what the tree could hold.**

- **No downloads** without the owner's yes with source, filename and size (`AGENTS.md`, `legacy.md` invariant 6).
- **No binaries in the tree** (`AGENTS.md` invariant): not a firmware image, not a kernel, not a disk, not a decompiler dump. The
  firmware project's source would be a *source tree*, a download, and a build of a large C codebase on a Windows host is a toolchain
  decision (no compiler outside Rust is in this project, and a dependency-free workspace is part of its character).
- **Owner decision** (`Q7`'s second half: "is a firmware blob ever acceptable", default **no**; Windows' F-A to F-D routes in
  `windows.md` section 1.1 are the same family).
- It also **changes what the path proves**: a run that passes through a real firmware tells us the platform models answer a *firmware's*
  probes, not that our own BIOS layer works; it is a different experiment, and it makes the Hurd boot a test of SeaBIOS plus hvworker.

**Could the tree hold a documented build recipe without the blob?** Yes, as a **document**, if the owner approves the document and
nothing more: a section naming the firmware project and a version, a pinned source revision or release (to be filled by the owner or
by a fetch the owner approves), the build steps and toolchain it needs, the expected output file name, its size and a hash recorded
*after* the owner builds it outside the tree, and the `VmConfig` field a run would read the path from (the file stays outside the
tree, read in place like the WSL kernel; **never copied, patched, committed**). This is the existing pattern for the kernel and the
Microsoft binaries (`AGENTS.md`: "read in place, never copied"). A recipe is text; it adds no binary and downloads nothing. **What it
cannot honestly contain today** is the version, the hash, the build flags or even the exact platform contract, because none of them is
read from a source in this repository. It would be a plan with blanks, and this document does not write it. Gate: owner question B-Q3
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
host that does *not* run boot.img also hides the very thing the target is for (what a real boot sector asks of a BIOS). Not
recommended as a first rung; keep only as a fallback if rung B3 shows boot.img's use of INT 13h is the only obstacle. Needs its own
owner question (B-Q5).

### 6.2 Booting the Hurd copy through GRUB versus direct Multiboot from files

| | Through GRUB (this document) | Direct Multiboot (built) |
|---|---|---|
| Kernel source | the copy of the image's own ext2 `/boot` | owner-extracted `gnumach`, `ext2fs.static`, `exec.static` outside `D:\hurd` (`hurd-plan` Q4) |
| Needs | the BIOS layer, GRUB running, an ext2 read by **GRUB's** code, and the whole disk copy as the IDE disk | the host's loader and a disk for the root file system only |
| Module command lines | read from `grub.cfg` by GRUB; **the strings the image really uses are exercised for free** | the owner or a doc supplies them, from `hurd-plan` section 3.2, **unconfirmed** |
| Host code that parses guest-controlled bytes | the BIOS layer (small, bounded), no ext2 reader | the ELF loader (built); an ext2 reader only on route (ii) of `hurd-plan` |
| Order | later; a **verification** of the direct path | first; the measuring milestone (R6) |

Both paths land at the same gnumach, so a successful BIOS boot also *tests the direct path's module command lines* by giving the
real ones. They share the backend, the PIC/PIT and the console. The recommendation of `legacy.md` and of this document is
**direct Multiboot first, BIOS second** (unchanged).

### 6.3 El Torito (CD-ROM boot)

A second first-seam standard: the firmware reads a boot catalog from a CD (the boot record volume descriptor at sector 17, a catalog of
entries, each naming a load RBA, a sector count and an emulation type), loads the named image (a floppy or hard-disk emulation or
"no emulation") to a memory address (usually 0x7C00) and jumps in real mode with `DL` a CD drive number. **Source status:** El Torito is
not in the catalogue; `bootkit` reads the catalog fields (`eltorito.record`, `.validation`, `.entry`, `.section`, all `[ok]`, read
raw from the specification on 2026-12-13 by that project). For hvworker: a CD needs an **ATAPI** device (packet commands; the IDE
model has no packet interface, **code**) and `INT 13h` extended calls for CD drive numbers, so it is not a free extension of the disk
model: it is a different device (the Windows doc's AHCI/ATAPI plan, `windows.md` section 1.1, is the same piece of work). The Hurd
`mini.iso` and `netinst.iso` that `hurd-plan` section 1.1 lists use it and are **not** downloaded; any CD boot is a separate owner
decision.

### 6.4 PXE (network boot)

A third first-seam standard: the firmware's network ROM obtains an address by DHCP, TFTPs a boot program to 0x7C00 or higher, and
exposes the PXE/UNDI API (an INT 1Ah-based or far-call interface; **unconfirmed**) for the loaded code. For hvworker it would need
a legacy NIC (`hurd.nic`, `[open]`), the DHCP and TFTP services the project's own `hvworker-netpeer` (ARP, ICMP, DHCP only) does not
have, and the PXE API. The project's sibling kits (`pxekit`, `tftpkit`, `dhcpkit`) exist as other sessions' work; **this pass did not
read them** and takes nothing from them. Not designed here; listed so a reader knows it is a first-seam choice and not a variant of this
one.

## 7. Where this sits in the layers and the machine profile (`legacy.md` 12.6 to 12.10)

**Layer placement.** The BIOS layer is **L1 platform** (it is "what machine the guest believes it is on": a firmware): the boot path,
the IVT and BDA builder, the memory-map policy and the service table. The services need L0 traits only (`GuestMemory`, a register
image, `BlockBackend`, the console sink, the chipset's RTC reading) and **do not name an L2 device**: the disk is reached through a
trait the platform supplies, not through the IDE model's type (12.7 rules 2 and 3). The pure part (service functions, layout,
translation tables) has no `unsafe` and no WHP dependency; the real-mode entry image is data; the only monitor change is the exit
dispatch for the BIOS port and the choice of entry state. The INT logic belongs in a **new pure crate or a module named for what it
is** (`hvworker-bios` is a proposal, not a move; the Windows doc proposes a firmware crate `hvworker-fw` for the UEFI-style loader and
this is the other firmware family: the two share the idea "a thing the VMM does that real firmware did" but not code, and they
should not be one crate; open question, section 13).

**`BootPath`.** `legacy.md` 12.8 sketches `boot: BootPath` with `LinuxDirect | MultibootDirect | BiosTrap (future) | Firmware (future)`
and 12.10's M-steps leave the variants as names. This document **adopts the rename `BiosTrap` to `BiosBootSector`** (the doc suggested
it; the name says what is handed over, not how, and keeps room for `Firmware` as the other way to supply the same seam). Proposed
shape, a sketch and not an API:

```
BootPath::BiosBootSector {
    // run inputs (stay flags):
    disk: PathBuf,               // the same --ide-disk path, or a separate --bios-disk; see below
    boot_drive: u8,              // 0x80 default
    // platform choices (profile members):
    services: BiosServiceSet,    // Minimal (10h text, 12h, 13h, 15h, 16h stub, 1Ah) | Strict (adds nothing) | Log (all unsupported, logged)
    geometry: Geometry,          // Chs { heads: 255, sectors: 63 } (default, unconfirmed) | Fixed(..)
    tick_hz: TickRate,           // Bios18_2 (default for this path) | Hz100 (as the legacy-irq run holds it)
    int_budget: u32,             // total BIOS calls before refusal; host's choice
}
```

- **Flags/fields it needs**, each off by default: a `VmConfig` field naming the boot path (it replaces nothing; `multiboot: None` and
  `legacy_irq: false` are the defaults and stay); a CLI spelling such as `--bios-boot` (owner question L9/B-Q4 covers flag
  names; default: no new flag until the owner names it) that takes the disk path from the existing `--ide-disk` rather than a
  second path; **combination rules** stated once in the profile validator (12.8): `BiosBootSector` requires `legacy_irq` platform
  devices (PIC/PIT/CMOS/8042/A20), a disk, no Hyper-V surface *requested* (as today, the leaves are still shown), and refuses
  `--multiboot-kernel`, the Linux kernel flags, PCI devices, framebuffer, VMBus and every Windows option, **exactly** as
  `--multiboot-kernel` does.
- **It must not push into Linux or Windows paths:** no new default; no new port claim outside the path; no changed counter or report line
  unless non-zero; no change to `check_multiboot`'s semantics (the combination is a *different* boot path with its own check); no
  use of the BIOS layer by the Windows firmware path (`windows.md`'s F-routes bring a UEFI firmware, which does not call
  INT; a *legacy-mode* Windows firmware (CSM) would, and `windows.md` already says "a BIOS for Windows" is deliberately not proposed).
  The existing pins stay exact: `linux_golden.rs` and `linux_golden_cli.rs` (Linux transcripts byte-identical), `multiboot_real`
  determinism, `windows_guest_model.rs`.
- **Path P (Windows plain PC)** shares this platform: if a Windows legacy-boot were ever wanted (no UEFI, an MBR, `bootmgr`),
  it would use the *same* `BiosBootSector` path, so the service set would grow (Windows' own boot code calls far more of INT 13h/15h
  than GRUB does, **unconfirmed**) and an E820 map the host builds from the same map UEFI-style memory maps use. `windows.md` says
  Windows 11 is generation 2 only (UEFI) and a BIOS path "is the thing not to build"; this document keeps that and records that the
  platform is shared if the owner ever decides otherwise.

## 8. Counters and report lines (all new ones default to zero, print only when non-zero, saturate)

`bios_calls_total`, `bios_calls_by_int` (a small fixed table of the vectors this layer knows), `bios_unsupported_int`,
`bios_unsupported_func` (by INT), `bios_disk_reads`, `bios_disk_sectors`, `bios_disk_refused` by reason (lba past end, count over cap,
buffer outside RAM, 64 KiB wrap, write attempt, unknown drive, bad DAP size), `bios_e820_calls`, `bios_e820_refused`,
`bios_budget_refused`, `bios_vector_hooked` (boot code rewrote an IVT entry, observed, not refused), `bios_ivt_unreachable` (a vector
the host never wrote jumped to 0000:0000). A new cap gets a counter and a test that fails first (`AGENTS.md`).

## 9. The staged ladder

Each rung has a **pure-model test first**, a **gate** (owner word, source or evidence) and an **exit**. No rung starts a partition
without the owner's word in chat. Rungs B0 to B2 are pure and can start with no owner input beyond this document being accepted.

| Rung | What | Pure test first | Gate | Exit |
|---|---|---|---|---|
| **B0** | **Offline read of the boot code** (no run): a throwaway scan outside the repository of the Hurd copy's boot sector for `CD 10`/`13`/`15`/`16`/`1A` byte pairs and a note of what the core-image gap holds; an `info`-collection look for a GRUB manual that names prerequisites | none (a document) | the owner places a **copy**; nothing is read from `D:\hurd` by this work | `docs/bios-boot-sector-notes-<date>.md` with the INT list **unconfirmed**; or "boot.img uses INT 13h and 10h only" |
| **B1** | **`RealEntry` builder**: a pure function building the real-mode register image (segments, `CS:IP` 0000:7C00, `DL`, `SP`, flags) and a **BIOS RAM plan** (IVT, BDA, boot sector, stub area) as data; a table test that nothing overlaps the Multiboot GDT slot, the SMP-table window (0xE0000), the VGA window | yes: the layout table and the entry image | none | module compiled, tests pass, nothing wired |
| **B2** | **The trap path and one service**: INT stubs in the ROM area; the port exit to a pure `bios::dispatch`; INT 10h AH=0Eh (teletype) to the console sink; INT 18h/19h endings; unknown INT counted. A hand-assembled boot sector (the project's `stub_asm` pattern, `crates/hvworker/tests/stub_asm/mod.rs`) prints "hello" and ends | yes: dispatch, flags/CF round trip, each unsupported counter | **owner word for one partition run** (the envelope of 2026-12-20 for ignored tests is **not** assumed to cover a new test; ask) | `docs/bios-hello-real-run-<date>.md`; the CF/iret choice (3.3) settled by evidence |
| **B3** | **INT 13h read-only** (AH 00h, 01h, 02h, 08h, 15h, 41h, 42h, 48h) over the shared backend; geometry; the DAP bounds and every refusal reason; the BDA fixed-disk count; a boot sector that reads LBA 1 and CHS 0/0/2 and compares to the file; **the real boot.img run with all other INTs logged and refused** to measure what it asks | yes: CHS/LBA corners, DAP fuzz, "write is refused", one handle | owner word for run(s); the disk copy placed outside `D:\hurd` (hurd-plan Q3) | measured list of INT calls boot.img and the first core-image instructions make; the gap between the guess and the log recorded |
| **B4** | **Time and interrupts**: BIOS-style PIC/PIT init, INT 08h tick and BDA tick count, INT 1Ah (00h, 02h, 04h), INT 11h/12h, INT 15h 88h/E801h/E820h/24h, INT 16h empty-buffer; a boot sector that waits N ticks | yes: E820 contiguity and `SMAP`, tick increments, consistency with `cmos_map` and `mem_lower` | owner word for run(s); source status of E820 layout (read from where?) | core image gets past its own memory-map probe |
| **B5** | **GRUB to a menu**: the real copy booted to a GRUB prompt or menu on the serial-mirrored INT 10h; keyboard stubbed; menu timeout | yes: serial-mirror sink bound and counted | owner word; Q9 default serial; whether the image's `grub.cfg` may be read from the copy (Q10, default no) | a menu or an error text read back from the console |
| **B6** | **GRUB loads gnumach and its modules** and jumps (its own second handoff); gnumach's first output | none new; every service is in place | owner word; direct-Multiboot rung R6 (gnumach banner) should have been done first so the same kernel is the comparison | gnumach banner via BIOS path; module command lines recorded from the real `grub.cfg` as **observed** |
| **B7** | **Hardening**: fuzz suite for the service function and DAP, a mutation-audit round, `int_budget` and caps tests | yes | none | a `docs/mutation-audit-*` row set and `fuzz-coverage` entry; survivors killed |
| **B8** | **Optional**: host-side stage 1 (6.1), El Torito/ATAPI (6.3), a keyboard injection path for `INT 16h` | yes | separate owner questions B-Q5, B-Q6 | only if asked |

Ordering notes: B0 and B1 are cheap and can proceed without a run; B2 is the first partition run; B3 is the first one that touches
the owner's disk copy and is where most of the learning cost sits (3.9). **B6 should not start before the direct-Multiboot gnumach
banner (R6) exists**, because B6 changes two things at once (the loader and the BIOS) and R6 makes the kernel side known. Nothing
here is scheduled; the order of work between this method and the other Hurd rungs is the owner's.

## 10. Risk list

| # | Risk | Evidence | Mitigation |
|---|---|---|---|
| 1 | The whole service list is unconfirmed; there is no BIOS/EDD/El Torito/E820 source here | section 0 | rung B0 offline scan, B3 log-first runs; keep every number tagged **unconfirmed** |
| 2 | The number of partition runs needed to learn what GRUB asks (3.9) may be many, each needing the owner's word | `AGENTS.md` | log-everything first pass; offline scan; the one-pass-per-service discipline of rungs B3 and B4 |
| 3 | **CF/iret handling wrong** makes every error path of every service misbehave in a way that looks like a service bug | 3.3 | B2 settles it with a hand-assembled sector before any real code runs |
| 4 | **CHS translation wrong** gives silent wrong reads for CHS-using code | 3.5 | corner tests; a boot sector comparing CHS and LBA reads of the same sector |
| 5 | A second front end onto the disk backend doubles the path-policy and counter surface | 3.5 | one handle behind a trait; a test that a refusal in one front end is visible in both counters |
| 6 | Every service is a new guest-controlled parser | 3.10 | pure functions, caps, counters, fuzz, mutation audit |
| 7 | The BIOS ROM-area stubs collide with the SMP tables and the Linux RSDP window | 3.2; `smp_tables` writes at 0xE0000 to 0xFFFFF | layout table test (B1); the two boot paths are exclusive in one run |
| 8 | A real-mode path for processor 0 reuses the Multiboot GDT slot (0x7000) | `multiboot_entry::DEFAULT_GDT_BASE` | exclusivity by `BootPath` plus a pin |
| 9 | The interrupt route of a real-mode guest (IF=1, interrupt shadow, nested PIC interrupts) is only shown for 32-bit stubs | `legacy.md` section 5 item 4 | rung B4's boot sector with a tick handler is the cheapest check |
| 10 | The image's core image may use native ATA instead of INT 13h, so B3 builds a service that GRUB never calls while the `--ide-disk` model gets its first real-driver use | section 2 | B0/B3 log first; do not build services the log does not ask for |
| 11 | GRUB may need VGA or keyboard behaviour the stubs do not give (no keys, no drawing) and stall at a menu | `legacy-pc-devices` | serial terminal if the image's configuration allows (**unconfirmed**); owner's Q9 and Q10 |
| 12 | Scope creep to a full BIOS and from there to firmware (Option C) | `legacy.md` section 2.3 | service set grows only by evidence from a log; option C is a separate decision |
| 13 | A BIOS path for one guest hides platform facts a Multiboot kernel will need (E820 differs from Multiboot's map; the BIOS programs vector bases) | 3.7 | record both views and compare in B6 |
| 14 | Concurrent agents in the tree (HEAD once failed to compile) | `AGENTS.md` | gate on `git archive`; stage named files |
| 15 | The profile and `BootPath` proposals are `legacy.md`'s and not yet built (M0 landed as a snapshot oracle; M1 onward are not) | git log: `2f0bc51` | do not add `BiosBootSector` before M1/M2; until then it is a design name |

## 11. Sources status (summary)

| Needed | Served here | Notes |
|---|---|---|
| IBM PC/AT BIOS interface, INT 10h/13h/15h/16h/1Ah, BDA layout | **no** | all numbers in section 3 are **unconfirmed (from memory)** |
| EDD (INT 13h extensions) and the E820 `SMAP` record | **no** | |
| El Torito, PXE/UNDI | **no** (bootkit read El Torito raw, not served) | |
| Multiboot 1 and 2 | **no** (`multiboot_*` not served; a sibling note read 0.6.96 from an unmerged branch) | affects section 3.7 |
| GRUB 2 boot.img/core.img format | **no**; the `info` collection holds GNU manuals (not checked for a GRUB manual in this pass) | GRUB's source is not served |
| ATA, 8259, 8254, 8042, CMOS | **no** | `legacy-pc-devices-2026-12-20.md` already says so |
| WHP register names, exit contexts | **yes, in the SDK headers on the host**, read in place (`docs/sources.md` S9) | real-mode entry through them is **run** for application processors |
| `bootkit` (read-only examiner of MBR code extent, `grub.cfg` text, El Torito, FAT VBR) | a sibling project; this pass read its README and ROADMAP only | it **describes**; it does not disassemble or emulate, and it adds no dependency here |

Closing the gap is an owner step (restart or extend `primarysource`, or approve a named fetch), not something this work does.

## 12. Open owner questions, with safe defaults (none assumed answered)

| Q | Question | Default |
|---|---|---|
| **B-Q1** | Is the BIOS boot-sector method wanted at all, or is direct Multiboot enough for the Hurd and the legacy class? (restates `legacy.md` L2/Q7) | not wanted yet; direct Multiboot first |
| **B-Q2** | Option **B** (minimal trap-and-emulate in Rust) if wanted: accept the ladder of section 9, ten-plus partition runs asking for the owner's word each? | no runs without the word |
| **B-Q3** | Option **C**: is a firmware image ever acceptable, and may the tree hold a **build recipe document** (no blob, no download, owner builds outside the tree)? | no blob; no recipe |
| **B-Q4** | Names for the CLI spelling (`--bios-boot`?) and whether the disk is the existing `--ide-disk` or a separate option; and the machine-profile `BootPath::BiosBootSector` name (L9 covers `--machine`) | no new flag; reuse `--ide-disk` when built |
| **B-Q5** | Is the host-side stage-1 hybrid (6.1) worth considering if B3 shows boot.img is the only obstacle? | no |
| **B-Q6** | CD (El Torito/ATAPI) and PXE (6.3, 6.4) as first-seam standards: out of scope or separate targets? | out of scope |
| **B-Q7** | May a **disk copy** be placed outside `D:\hurd` for B3 and later, and who makes it (restates hurd-plan Q3)? | no disk |
| **B-Q8** | May B0's offline scan read the **copy's** first 1 MiB (the owner's earlier allowance covered the original, once)? | no, until the copy exists |
| **B-Q9** | Keyboard: may a host-injected scancode path exist for INT 16h, or is the console serial only (restates Q9)? | serial only; no key injection |
| **B-Q10** | Real-mode tick rate for this path: BIOS-style 18.2 Hz or the 100 Hz the legacy run holds (`b84a057`)? | the legacy run's existing hold; no change to it |
| **B-Q11** | Failure endings: map `INT 18h`/`19h` to existing `GuestReset`-style endings, or add named ones with exit codes (L4)? | existing endings |
| **B-Q12** | A fixed **per-run BIOS call budget** and sector cap (3.10): accept host's-choice numbers (128 sectors per call; a budget over the timeout)? | yes, as host's choice, documented |

## 13. Cross-target questions

Questions this document would put to the sibling target documents, not edits to them:

1. **To `legacy.md`:** adopt the rename `BiosTrap` to `BiosBootSector` in 12.8 and add `BiosBootSector` as a boot-path variant that
   *requires* the legacy platform and a disk; correct the statement in section 2.3 that the register set lacks full general
   registers (`regs.rs` lists 34 names now). Update section 1.1's "Real-mode entry for a boot sector" row to point here.
2. **To `windows.md`:** do Windows' F-routes want a *legacy-mode* (CSM or BIOS) boot at all? Its answer ("a BIOS for Windows is
   deliberately not proposed") is taken here as no. Does it want the firmware reset-vector start (`win.fw.reset-spike`) and this
   document's real-mode entry builder to be **one** piece of work, since both need "start processor 0 in real mode at an address with
   given registers"? Proposed: yes, one pure `RealEntry` builder, owned by L1 platform.
3. **To `windows.md`, firmware ownership (its question 7):** a BIOS service layer (this document) and a UEFI-style loader (its F-B)
   are both "the VMM plays firmware". Should they share a crate (`hvworker-fw`) or stay as two? Proposed: two modules inside one L1 crate
   at most, sharing only the real-mode entry and the memory-layout table, not the service code.
4. **To `windows.md`, ATAPI:** El Torito and any Windows ISO boot need ATAPI. Is the ATAPI model of its `win.disk.ahci` row one the
   legacy IDE could also use, so that one crate serves both? (`legacy.md` question 6, `hvworker-storage`.)
5. **To `linux.md`:** nothing is pushed into the Linux path; the only shared surface is `RunReport` (new lines print only when non-zero)
   and the unclaimed-port rule. Does Linux's UEFI stage ("Linux through UEFI") want the E820-style map builder, or does UEFI's own memory
   map make that irrelevant? (It is a different structure; the document assumes irrelevant.)
6. **To all three:** the byte-identical Linux transcript pin should be run as the *first* test of any change here; does an additional
   golden for a BIOS-boot run (the "hello" sector) belong to the legacy target's pins, or the profile's M0 oracle? Proposed: the M0
   oracle's goldens gain one case when B2 lands.

## 14. What was read, and how

Documents read in full or in relevant part: `AGENTS.md` (workspace and project, from the session context); `docs/targets/legacy.md` in
full; `docs/hurd-plan.md` sections 0 to 3 (the first 140 lines) including 1.2 and 3.1 to 3.4; `docs/targets/windows.md` by grep of its
firmware, Path P and boot sections (not read in full); `docs/legacy-pc-devices-2026-12-20.md` in full; `docs/smp-startup-2026-12-20.md`
(opening 40 lines). **Not read:** `README.md` and `docs/layout.md` in this pass (their statements are taken from `AGENTS.md` and `legacy.md`),
`docs/multiboot-*.md` beyond the first lines of `multiboot-real-run-2026-12-20.md` and by grep, `docs/windows-boot-prerequisites.md`, the
sibling notes in the shared notes folder (none existed for this task). Code: `crates/hvworker-sys/src/regs.rs` (register name list), the
constant `DEFAULT_GDT_BASE` in `multiboot_entry.rs`, the `BlockBackend` trait in `hvworker-virtio/src/blk.rs`, the `IdeBackend` and
`ReadOnlyFile` declarations, and a grep for real-mode and 0x7C00 references. `bootkit`'s `README.md` and `ROADMAP.md` (heads and grep), no
source and no dependency added. `primarysource` was consulted only through its served collection names. Nothing under `D:\hurd` was
touched; no source file was edited; no partition, VM or Hyper-V command was run; nothing was downloaded or pushed.
