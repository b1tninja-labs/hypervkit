# Target: legacy (Multiboot and BIOS-era PC guests), with Debian GNU/Hurd i386 as the first member

> Layering, the machine profile, dependency rules and the migration order are decided in `docs/architecture-layering-2026-12-20.md`; this document keeps its per-target content and defers those subjects to that note.

Written 2026-12-20 at 76797ae (HEAD). **Phase 1: a design and organisation document. Nothing was built, no source file was edited, no
partition, VM or Hyper-V command was run, nothing was downloaded, and nothing under `D:\hurd` was opened.** Other agents had uncommitted
edits in `crates/` while this was written (an IDE IRQ14 pass and a mini-gnumach rehearsal pass; see section 11); their results are not
reflected here and this document says where to look for them. Owner decisions stay with the owner: every "default" below is the safe
one, not a decision.

**Status: sections 1 to 15 were written at 76797ae; section 16 (at 6db610f) supersedes them where they disagree** (R6 done, the architecture note adopted, six corrections).

Siblings: `docs/targets/linux.md` and `docs/targets/windows.md` are written in parallel by other sessions. Neither existed when this was
written; conflicts with them are collected in section 13 and must be re-checked by whoever reads both.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| **run** | recorded in a run document of 2026-12-20 on a real partition, with hand-assembled stub kernels only (no gnumach, no Hurd, no BIOS-booted guest has ever run); the document is named |
| **code** | read in the repository at 76797ae by this pass, or taken from a repo document that says so |
| **unconfirmed** | from memory or inference; no source and no run. The default for every register, protocol and gnumach fact in this document |
| **sibling** | stated by another session's note in the shared notes folder, not read by this pass through a served tool |

Source status, checked 2026-12-20: `primarysource` does not serve a `multiboot_*` collection in this session (the tool list has no such
tool; `docs/hurd-plan.md` section 0 records the same for the PC/AT, ATA, 8259, 8254, PCI and NIC references). A sibling note,
`multiboot-refs.md` in the shared notes folder, says another session read the Multiboot 0.6.96 text from an unmerged `primarysource`
branch (GRUB `multiboot` branch commit 45f169e, `doc/multiboot.texi`) and gives section refs: header `multiboot§3.1.1` to `§3.1.4`, machine
state `§3.2`, information structure `§3.3`. That is **sibling** evidence: until the collection is served here (the owner restarts
`primarysource`; `ROADMAP.md` row `hurd.sources.multiboot` is `[open]` and is not a step hvmkit can take) the Multiboot constants in
`hvmkit-boot` stay **unconfirmed against the text** in this repository's own records. Multiboot **2** is not in that note and is not
covered anywhere in this repository (section 2.2).

## 1. The class and what a member needs

"Legacy" here means a guest that expects a PC/AT-style machine and **no Hyper-V enlightenments**: it will not use VMBus, SynIC or
hypercalls (the Hyper-V CPUID leaves hvmkit shows to every guest are, for such a guest, noise; whether they hurt gnumach is
**unconfirmed**, and the `[reported]` Hyper-V Generation 1 boot of the image shows the same leaves, `docs/hurd-plan.md` section 1.1).
Its devices are the ones the chipset crate models, its disk is IDE, and its clock tick is the 8254.

Members, in the order they are worth thinking about (only the first has any work behind it):

| Member | Boot protocol | Needs beyond the first | Status |
|---|---|---|---|
| Hand-assembled Multiboot ELF32 stubs | Multiboot 1 | none: they are the rehearsal (section 5) | **run**, many |
| GNU Mach + Hurd servers (gnumach, `ext2fs.static`, `exec.static` as modules) | Multiboot 1, ELF32 | PIT tick, PIC, serial with receive, IDE PIO, CMOS, PCI probe, optional NIC, optional SMP | **R6 banner run done, no disk (section 16)**; the rest planned (section 6) |
| Other Multiboot 1 ELF32 kernels (OS-dev toys, test kernels, NetBSD/FreeBSD-style loaders with the Multiboot stage) | Multiboot 1 | probably the same small set; per-kernel unknowns | **unconfirmed**; no kernel chosen |
| Multiboot **2** kernels (modern GRUB-targeted hobby kernels, the 64-bit variants) | Multiboot 2 (tag-based information, a different header and magic) | a second header parser, a tag builder, and for EFI-flavoured tags a firmware story | **not designed** (section 4, owner question L3) |
| BIOS-booted PC/AT guests (a disk with an MBR and GRUB 2, DOS-era and 2.x-era Linux/BSD from a boot sector) | MBR at 0x7C00 in real mode, then BIOS `INT` services | a BIOS: real-mode services by trap-and-emulate, or a firmware image | **not built**; the Hurd image itself boots this way on real Hyper-V (section 1.2 of the plan) |
| Flat binaries and raw kernels at a fixed load address (no header) | none; the host picks entry state | a way to say "load this here, enter in this mode" | **not designed** (section 2.2 for the header question; a flat binary needs only a load address and an entry mode) |

The boundary: **a legacy guest asks the monitor to be a PC, not to be Hyper-V.** Everything below is an opt-in field behind
`--multiboot-kernel` or `--legacy-irq`; nothing is on by default (section 9).

### 1.1 What each need maps to today

| Need | Where it lives today | State |
|---|---|---|
| Multiboot 1 header search, ELF32 `PT_LOAD` loader, module placement, info structure, memory map | `hvmkit-boot`: `multiboot.rs`, `elf.rs`, `loader`, `bootinfo` (pure; d14979a) | **code**; constants **unconfirmed against the text** |
| 32-bit protected-mode entry (EAX magic, EBX info, flat segments, paging off, IF clear), GDT placement | `hvmkit-monitor::multiboot_entry`, `vm::multiboot_boot`, `Vm::boot_multiboot_with_config`, `hvmkit-sys` `Entry32` | **run** (`docs/multiboot-real-run-2026-12-20.md`: CR0 0x11, EFLAGS 0x46, EAX 0x2BADB002, a readable info block, a module and a command line read back) |
| Real-mode entry for a boot sector or a BIOS-less real-mode image | WHP's reset state is real mode (`spike.run`); **no real-mode boot path exists** | not built |
| BIOS `INT 10h/13h/15h/16h/1Ah` | nothing | not built (`hurd.bios`, `[open]`) |
| A20 | state only: 8042 command and port 0x92 bit, "starts enabled", never aliases memory (a partition cannot mask line 20) | **run**, `docs/legacy-devices-real-run-2026-12-20.md`; every register fact **unconfirmed** |
| 8259 pair, 8254 channel 0 and 2, tick delivery | `hvmkit-chipset` `pic`, `pit`; `vm::extint` queues PIC vectors and writes a pending interruption into processor 0 | **run**: three ticks counted while halted, running, and after `sti` (`dev.pit.delivery`, `hurd.pit-delivery`, both `[ok]`); a guest that enables its local APIC, an interrupt shadow, a second processor and gnumach's own clock are **not** shown |
| CMOS (memory size map, equipment, checksum), 8042 + keyboard replies, port 0x92, 8237 DMA registers and page registers, VGA register stubs, floppy/COM2/LPT absent | `hvmkit-chipset` `cmos_map`, `i8042`, `dma`, `vga`, `pcmisc`; `ChipsetHost::with_legacy_pc` | **run** (read-back of the designed values), all **unconfirmed** facts (`docs/legacy-pc-devices-2026-12-20.md`) |
| Guest reset (8042 `0xFE`, port 0x92 bit 0) | ends the run as `Ending::GuestReset`, exit code 0; no restart | **run** (`docs/guest-reset-real-run-2026-12-20.md`) |
| 16550 COM1 with receive and IRQ4 | `hvmkit-chipset::uart::Uart16550Rx`; input capped at 4096 bytes, overflow counted | model + wiring; **IRQ4 delivery to a guest not shown**; the stubs poll |
| IDE PIO disk (0x1F0 to 0x1F7, 0x3F6, IRQ14), read-only, `--ide-compat strict|legacy` | `hvmkit-virtio::ata::AtaDisk` over `BlockBackend`, attached by the chipset host behind `--legacy-irq` and `--ide-disk` | **run** for IDENTIFY and READ SECTORS by polling with `rep insw` (`docs/multiboot-cli-real-run-2026-12-20.md`); **IRQ14 shown with a stub guest (section 16.1; was "in progress" when written)**; the model's command semantics are **unconfirmed** (`docs/ata-libata-crosscheck-2026-12-20.md`: neither libata source nor the ATA specification was readable) |
| String port I/O (`rep insw`) and string MMIO (`movs`, `stos`) | `vm::string_io`, `vm::mmio_string` | **run** for 16- and 32-bit code with paging off (`docs/string-mmio-real-run-2026-12-20.md`); 64-bit and paging-on code are refused by design and counted |
| Wide MMIO decoder, a refusal ends the run and is counted by name | `hvmkit-sys::mmio_decode`, `vm::mmio_bridge` | **code** |
| SMP: MP floating pointer and `PCMP` table, ACPI RSDP/RSDT/XSDT/MADT at 0xE0000 to 0xFFFFF | `hvmkit-boot::smp_tables`, placed by `--multiboot-smp-tables` (needs `--cpus` of 2 or more) | **run**: a stub found every table with checksum 0 at 2 and 4 CPUs (`docs/multiboot-smp-tables-real-run-2026-12-20.md`); the MP layout is **unconfirmed (from memory)**, the ACPI half was read from the specification |
| SMP: starting an application processor | the hypervisor owns INIT and SIPI under xApic emulation; a freshly created processor other than 0 is suspended until a start event | **run**: a stub started 1, 3 and 4 APs through the memory-mapped local APIC with no monitor change (`docs/smp-startup-2026-12-20.md`, `docs/ap-start-real-run-2026-12-20.md`) |
| Legacy NIC | none | not built (`hurd.nic`, `[open]`); candidate datasheets are in the sibling note `nic-datasheets.md` (not read in detail here) |
| VGA text, PS/2 keyboard device producing keys | VGA register stubs only; the 8042 never produces a key | not built; the Hurd plan chooses a serial console (owner question Q9) |

### 1.2 What the legacy class does **not** need

No VMBus, no SynIC use, no hypercalls, no PCI MSI-X, no virtio, no ACPI beyond what an SMP kernel may scan, no UEFI. A legacy member
that wants any of those is a different target.

## 2. Boot: the questions that shape the class

### 2.1 Multiboot 1 (done in shape, unconfirmed in text)

Direct load as the Linux path does: the host is the boot loader. **Built** (`hurd.boot.multiboot-mode`, `[part]`). Flags that reach the
guest on the measured stubs: `0x24D` with a module (memory, command line, module list, memory map, loader name), `mem_lower` 0x27C KiB,
`mem_upper` the rest below the 256 MiB or 64 MiB the test used. **Not measured:** a drive/boot-device field, an ELF section header table
field, a video block (gnumach may want none), any kernel using the a.out kludge (header address fields; the loader is ELF only,
**code**: unconfirmed whether it refuses or ignores them; **section 16.2: ignored**).

### 2.2 Multiboot 2

Different magic and header, tag-based information, and an architecture field; the tags a GRUB-targeted kernel expects include a
memory map, a module list, a command line, a framebuffer and, for 64-bit kernels, an EFI system table pointer. **Nothing exists.** The
design question is whether it is a second parser in `hvmkit-boot` beside `multiboot.rs` (recommended if wanted at all: same loader,
a second info builder) and which of the tags may be left out. Gate: a Multiboot 2 kernel the owner wants run. Owner question L3.

### 2.3 BIOS services: the "minimal BIOS or never" decision

This is the one boundary decision that costs the most and decides whether "GRUB 2 from the disk" is in the class. Options:

| Option | What it is | Cost | Risk |
|---|---|---|---|
| **A. Never** | Only direct-load targets (Multiboot with the host as loader, flat binaries). The Hurd image is booted by loading `gnumach` and its two modules from files the owner provides | zero | the installed disk's own boot path is never exercised; kernel and servers must come from outside the image |
| **B. Minimal BIOS by trap-and-emulate in Rust** | Build an IVT and BIOS data area in guest RAM; point every vector at a 2-byte stub that does `out <port>, al; iret`; the monitor performs the service on the port exit using the guest's registers and flags. Services GRUB 2 and 2.x kernels use (all **unconfirmed**): `INT 10h` text, `INT 13h` drive parameters and extended read (AH=42h), `INT 15h` memory map (E820, E801, 88h) and A20, `INT 16h` keyboard, `INT 1Ah` time | thousands of lines; iterative real runs against real GRUB to learn what it calls | the largest unconfirmed surface in the project; every service is a new guest-controlled parser |
| **C. A firmware image (SeaBIOS or similar)** | load a blob and let it do the services | small code, but a download and a binary in the tree's neighbourhood | **not approved**; `AGENTS.md` forbids binaries in the tree and downloads need the owner's yes |

Recommendation for the design (not a decision): **A first, B only as the last rung and only if the owner wants a guest that cannot be
direct-loaded**; C is out unless the owner changes the download rule. The plan's own verdict is the same (`docs/hurd-plan.md` section
3.1: "last"). What B would additionally need, listed so it is not underestimated: a real-mode entry (reset state is real mode; the
register set in `hvmkit-sys::reg` (section 16.2: the general registers exist; what is missing is real-mode entry) needs flags handling for carry-flag errors), an INT
dispatch that does not confuse the exit decoder, a BIOS data area (memory size at 0x413, tick count at 0x46C), and the PIT, PIC and A20
that real-mode code uses (all of which exist now behind `--legacy-irq`).

## 3. CPU modes

| Mode at entry | Who | State |
|---|---|---|
| 32-bit protected, flat, paging off, IF clear, EAX/EBX set (Multiboot) | the class's main case | **run** |
| 16-bit real or unreal (boot sector, SIPI target, BIOS-era code) | boot sectors, AP trampolines | APs **run** (the trampoline starts in real mode at the SIPI vector); a real-mode boot processor is **not built**; string MMIO in real and unreal mode **run** |
| 32-bit protected with paging on (a kernel after its own `mov cr0`) | every real kernel, after entry (section 16.5: gnumach has not hit the refusal) | string MMIO and string I/O are refused here by design; a refusal ends the run and is counted by name (`RunReport::mmio_refusals`). gnumach turns paging on early, so this is **the** next surface a real kernel will hit (risk 2, section 10) |
| 64-bit | not legacy | refused for string MMIO; belongs to Linux/Windows targets |

Register facts the entry did **not** read back (ES, FS, GS, LDTR, TR, IDTR, GDTR, CR4, EFER, segment attributes) are **unverified**
(`docs/hurd-plan.md` section 14); the mini-gnumach rehearsal (section 11) is the cheapest place to read them.

## 4. PC/AT devices: the legacy device choices

Policy already in `docs/legacy-pc-devices-2026-12-20.md` (and kept here as the class rule): **an unclaimed port reads all ones and drops
writes**; with `--legacy-irq` the chipset claims the 8259 pair, PIT channel 0, COM1 and (with a disk) the primary IDE channel, answering
byte accesses only, except the IDE data port 0x1F0, which takes 1, 2 or 4 bytes (any other width is refused, counted and logged).

Design choices the class has to hold, each with the owner or evidence gate:

| Device | Choice now | Alternatives | Gate |
|---|---|---|---|
| Interrupt controller | 8259 pair, vectors injected into processor 0 as a pending interruption (`vm::extint`; the PIC is acknowledged when the vector is injected, so nothing is queued) | I/O APIC route for an APIC build of the kernel (delivered ttyS0 IRQ4 to a Linux guest with `--serial-stdin`, section 16.6; no Multiboot guest has used it) | a guest that enables its local APIC (not run); which build Debian gnumach is is **unconfirmed** |
| Timer | PIT channel 0 (mode 2 and 3), channel 2 and port 0x61 | local APIC timer (not modelled for legacy), HPET (undiscoverable: no ACPI table) | gnumach's use of the latch for microsecond reads is **unconfirmed** |
| Clock | CMOS RTC from host wall time; memory map bytes derived from RAM size | none | the guest clock policy for Windows (W15) is **not** applied to the legacy target; the RTC reads host time (section 16.2: for any chipset run, not only `--legacy-irq`) (`ROADMAP.md` row `dev.chipset.attach`, verified in section 16.2 and 16.6); whether that conflicts with W15's "no time sample unless set" is a cross-target question (section 13) |
| Console | COM1 16550 with receive and IRQ4 | VGA text + 8042 keys (not built; the register stubs do not draw, the 8042 never produces a key) | owner question Q9 (serial default) |
| Disk | IDE PIO at 0x1F0, read-only, `strict` or `legacy` command set | PCI IDE with bus-master DMA, AHCI (no model), floppy (absent) | gnumach's driver choice **unconfirmed**; `--ide-disk` needs `--legacy-irq`; policy P2 (RAM overlay) of the plan is **not built** |
| NIC | none | NE2000 (smallest, port I/O only), RTL8139, PCnet, DEC 21140 "tulip" (the one the reported Hyper-V boot used; **unconfirmed**) | Q8; needs PCI I/O BAR routing in `PciHost` (today only the configuration ports are routed) |
| PCI | configuration mechanism 1, empty bus or host bridge | pre-assigned BARs and interrupt-line bytes as a BIOS leaves them | **unconfirmed** whether gnumach needs them |
| Floppy, parallel, COM2, PS/2 mouse, DMA transfers, VGA drawing | absent by design; DMA registers remember writes | models | only if a kernel's probe stalls |
| A20 | flag only, never aliases | none possible on a partition | nothing: a kernel that tests the gate by comparing memory always sees "enabled" (**run**, a stub only) |

## 5. What the hand-assembled rehearsals prove, and what a real gnumach still has to

The stubs are 2 KiB kernels assembled in Rust (`crates/hvmkit/tests/common/mod.rs`, `stub_asm/mod.rs`); no binary is in the
repository. They are **not drivers** and some poll where a kernel would wait; the IRQ14, serial and rehearsal stubs take interrupts.

**Proved (one real partition each, 2026-12-20, owner-approved partition runs):**
- WHP accepts the Multiboot entry state and runs 32-bit code with paging off; the loader, info block, module and command line reach a guest.
- `rep insw` string port I/O through the IDE model delivers two sectors and `IDENTIFY` correctly to a stub.
- The 8259/PIT tick reaches a halted, running, or interrupts-just-enabled processor 0 (after three real bugs were found by runs).
- `movs` and `stos` against device windows complete in 32-bit and real mode, including a write-back at the 4096-element cap.
- The CMOS map, 8042, port 0x92, DMA registers and VGA stubs answer as designed; without `--legacy-irq` they read 0xFF and the Linux path is unchanged.
- A guest reset ends the run cleanly.
- A stub brought up 1, 3 and 4 application processors through the local APIC, and found the MP and ACPI tables.

**Not proved, and what only a real gnumach (or a faithful mini-gnumach rehearsal) can show (items 1, 2 and 4 are partly answered by the R6 banner run and the IRQ14 stub run: section 16.1; the same section updates risk 6):**
1. **That any of the unconfirmed register facts match what a real kernel needs.** The stubs read back what the model was designed to say; a kernel checks it against its own idea of the chip. This is the most important limit.
2. **Paging-on behaviour.** Every real kernel enables paging within its first instructions; string I/O and string MMIO are refused there, and no gnumach MMIO access has been shown through the wide decoder.
3. **A guest that programs the local APIC** (an APIC-timer or I/O APIC build, SMP bring-up by the kernel's own code).
4. **IRQ14 (IDE) and IRQ4 (serial) delivery** (both since shown with stubs, not with gnumach: sections 16.1 and 16.6), an interrupt shadow, nested interrupts, and EOI behaviour under a long-running guest.
5. **Command sequences a real IDE driver sends** (the model's `legacy` set is "all unconfirmed from memory").
6. **gnumach's memory-map handling, its use of `mem_lower`/`mem_upper`, its modules' bootstrap command-line protocol, and whether it stops on a missing BIOS data area.**
7. **MSRs and CPUID a real i386 kernel reads** (an unknown MSR is a counted `#GP`; the table is data, `--unknown-msr` selects the policy).
8. **Whether the Hyper-V CPUID leaves confuse it**, and whether 256 MiB is enough.
9. **Duration.** The 60 s run cap is likely too short for a Hurd boot (owner question Q6).

## 6. The Hurd ladder R0 to R11, re-planned in this structure

The plan (`docs/hurd-plan.md` section 9, notes 14 to 16) has 12 rungs, and some have moved since it was written. This section restates
them in the legacy-target structure with **current status**. "Gate" names what a rung needs that is not code: an owner answer
(`Qn`, the plan's own numbering), a source, or the owner's word to start a partition. **I assume no Hurd question is answered**: the
owner's chat on 2026-12-19 gave an order ("Windows first, Hurd second", recorded in `ROADMAP.md`) and on 2026-12-20 approved partition
runs of the ignored tests (and the widening of the envelope as needed), but neither answers Q1 to Q12 in the plan's terms (section 16.1: the R6 document records the owner approving the three Debian ports files, which is Q4 in effect).

| Rung | What | Status at 76797ae | Gate |
|---|---|---|---|
| **R0** | Obtain and cite the Multiboot spec, and optionally the ATA, 8259, 8254, PCI, NIC references | **`[open]`.** Multiboot text exists in a sibling session's fetched copy but is not served here; nothing else exists in any catalogue (`hurd.sources`, `hurd.sources.multiboot`) | owner restarts `primarysource` (not hvmkit's step); Q2 for anything fetched |
| **R1** | Multiboot header, ELF32 loader, modules, info structure, memory map | **built, run** (stubs only); layouts unconfirmed against the text | none further; verify against the text when served |
| **R2** | 32-bit entry (`Entry32`, registers, decoder mode) | **built, run**; some registers not read back | none |
| **R2b** | real run of the entry | **done** (`docs/multiboot-real-run-2026-12-20.md`) | superseded |
| **R3** | string port I/O | **built, run** (paging off, 16 and 32 bit) | paging-on and 64-bit refused by design |
| **R4** | ATA PIO model | **built, run by polling**; IRQ14 run with a stub (section 16); semantics unconfirmed | Q3 for a disk in a real boot (the CLI already has `--ide-disk`, read-only, a path policy refusing network and device paths; it does **not** refuse a path under `D:\hurd` by name: sections 16.2 and 16.6) |
| **R4b** | backing: read-only file, bounded RAM overlay (P1, P2) | P1 is what `--ide-disk` is; **P2 overlay not built**; P3 never | Q3 |
| **R5** | interrupt path: PIC, PIT, a delivery route | **built, run with a stub** (`hurd.pit-delivery` `[ok]`); I/O APIC route and a guest-enabled local APIC not run | none further for processor 0 |
| **R5b** | serial receive and IRQ4 | **built, run**: a Multiboot stub through the 8259, Linux through the I/O APIC (section 16.6); not gnumach | none further for stubs |
| **R6** | gnumach banner on serial, no disk | **superseded by section 16: done as a banner-only boot (6db610f)**; was `[open]` (`hurd.boot.banner`) | **Q1**, **Q4** (the three files), **Q12** (partition run), and note the envelope is widened as needed by the owner's 2026-12-20 word |
| **R7** | root filesystem read-only through the IDE model | `[open]` (`hurd.boot.root`) | Q3, Q4, R6 |
| **R8** | `login:` on serial, writes to a bounded overlay | `[open]` (`hurd.boot.login`) | Q3 (P2), Q6 (time, RAM) |
| **R9** | a legacy NIC on the switch | `[open]` (`hurd.nic`) | Q8; PCI I/O BAR routing |
| **R10** | BIOS services and GRUB | `[open]` (`hurd.bios`), deferred | Q7 and section 2.3 |
| **R11** | SMP | `[part]`: AP start and the tables **run** with stubs; no gnumach SMP | Q6; whether gnumach finds its processors from these tables is unknown |

**The next five rungs, in order** (what to do next, not a schedule; each is independently verifiable and none starts a partition without
the owner's word where the plan says so):

1. **R0 for Multiboot:** verify the constants in `hvmkit-boot` and every statement in `docs/hurd-plan.md` section 3.2 against the
   text once `primarysource` serves it, and cite refs (documents only; a pass of an hour). Until then every Multiboot fact is
   unconfirmed here. Gate: the owner's restart.
2. **[done, see section 16]** **R5c, IDE IRQ14 delivery** with the stub kernel (read `docs/ide-irq-real-run-*.md` when it lands). Gate: a partition run, within the already approved envelope.
3. **The mini-gnumach rehearsal** (read `docs/hurd-rehearsal-*.md` when it lands): a stub that behaves like a kernel (turns paging on, programs the APIC, reads back every register, uses PIC and PIT and IDE interrupts together). Its job is to move items 2, 3, 4 and the register read-back of section 5 from "unknown" to "measured" **before** a real kernel is tried. Gate: partition runs.
4. **Paging-on string I/O and string MMIO**, if the rehearsal or a real kernel shows the refusal is hit: a decision, not an assumption (the refusal is deliberate; lifting it needs a translation story: `WHvTranslateGva` exists in `hvmkit-sys`, **code**). Gate: evidence from item 3, then a failing test first.
5. **[done, see section 16; the five rungs are restated in 16.5]** **R6, the gnumach banner on serial, no disk.** Gate: Q1, Q4 (the owner places the kernel and the two server files outside `D:\hurd`; hvmkit reads them in place, as it reads the WSL kernel), Q12. This is the measuring milestone: it replaces the unconfirmed list with observations. R7 (read-only root) follows with Q3.

## 7. Legacy-only versus shared core

Derived from `docs/layout.md` and the module tree (**code**); the target a crate serves, not a proposal to move files:

| Piece | Where today | Class |
|---|---|---|
| `hvmkit-sys` (WHP bindings, run loop, registers, interrupts, decoders, `Entry32`) | one crate | **shared** (the only `unsafe`); the wide decoder, `Entry32`, string I/O context and `final_path` serve legacy but are generic |
| `hvmkit-boot`: bzImage, framebuffer | | **Linux-shaped** (ACPI and `smp_tables` stay shared at the top of the crate: section 16.3) |
| `hvmkit-boot`: `multiboot`, `elf`, `loader`, `bootinfo`, `smp_tables` | same crate | **legacy-only** by content; sits in a crate named "boot" with Linux code |
| `hvmkit-chipset`: `pic`, `pit`, `uart`, `cmos_map`, `i8042`, `dma`, `vga`, `pcmisc` | one crate | **legacy-only** |
| `hvmkit-chipset`: `ioapic`, `hpet`, `rtc` | same crate | **shared** (Windows plans use them; the legacy path uses the RTC) |
| `hvmkit-virtio`: `ata` | beside virtio devices | **legacy-only**, in a crate whose name says otherwise (the model depends only on `BlockBackend`) |
| `hvmkit-monitor`: `multiboot_entry`, `vm::multiboot_boot`, `vm::extint`, `vm::mmio_string`, `vm::string_io`, `chipset_host` (legacy parts) | one crate | **legacy-only** modules inside the monitor |
| `hvmkit-monitor`: hypercall, SynIC, VMBus wiring, IC, storvsc, netvsc | | **Hyper-V guests** (Linux and Windows) |
| `hvmkit-pci`, `hvmkit-netswitch`, `-netport`, `-netpeer` | | **shared**; a legacy NIC would add a model beside them |
| CLI flags `--multiboot-*`, `--legacy-irq`, `--ide-*` | `hvmkit/src/cli.rs` | **legacy-only** |

## 8. Cross-target boundary

**What legacy must not push into Linux or Windows paths** (each is a rule, and most are already enforced by a pinned test):

1. No default change. `VmConfig::multiboot` is `None`, `legacy_irq` false, `ide` `None`, `multiboot_smp_tables` false; a Linux run is byte-identical, pinned by `crates/hvmkit-monitor/tests/linux_golden.rs` and `crates/hvmkit/tests/linux_golden_cli.rs`. Any new legacy field is off by default and needs the same pin.
2. No legacy flag changes the Windows profile and no Windows flag changes a legacy run (the combination rules are usage errors: `--ide-disk` needs `--legacy-irq`, `--legacy-irq` and `--multiboot-smp-tables` need `--multiboot-kernel`, `--multiboot-kernel` refuses every Linux, PCI, framebuffer, VMBus and Windows option).
3. No new unclaimed-port policy for Linux: the "unclaimed reads all ones" policy is global; the 8042, port 0x92, DMA and VGA answers exist **only** under `with_legacy_pc`. A change to the global policy (for example answering 0 for CMOS) would change Linux transcripts.
4. The memory-access exit has one decoder (`mmio_bridge::emulate`); string MMIO is reached only for an exit the bridge refused as a string operation. Legacy work extends the decoder behind that rule and does not add a parallel path.
5. Counters a guest can drive saturate; every new cap gets a `RunReport` counter and a test that fails first (AGENTS rule).
6. The guest clock: the legacy RTC reading host time is a legacy-only behaviour; it must not become the way a Windows guest gets time (`VmConfig::guest_clock`, W15).
7. `GuestReset` ends a run only when a legacy PC device records the request; the Linux path never records one.
8. Linux's `Vm` offers the Hyper-V interface to every guest; the legacy target accepts that (it does not ask for a different CPUID). If gnumach misbehaves on it, the fix is a legacy-only CPUID profile behind a flag, not a change to the default.

**What legacy takes from the shared core and must keep stable:** `hvmkit-sys`'s run loop and exit decode, the `Hypervisor` trait, `GuestMemory`, the chipset `Clock`/`TimeSource` traits, `BlockBackend`, `PortBus`, `RunReport` and the monitor loop.

## 9. Invariants of this target

1. Everything is opt-in under `--multiboot-kernel` or `--legacy-irq` and leaves the default untouched (`--serial-stdin` also attaches the receiving UART to a Linux guest); a test pins each default.
2. Linux transcripts stay byte-identical (the two golden tests).
3. The disk is read-only, never written, its path printed nowhere, a regular file of whole 512-byte sectors; a write policy beyond that (P2 overlay) is an owner decision; P3 (a write to a file) is never built without a separate decision.
4. Nothing under `D:\hurd` is read, written or deleted by a run, a test or this document; any boot would use a **copy** the owner places elsewhere. This is a rule for people and agents; the program does not enforce it (section 16.2).
5. No binary, kernel, initrd, disk image, firmware or decompiler dump in the tree; stub kernels are assembled in Rust at test time.
6. No download without the owner's yes with source, filename and size; no partition without the owner's word (the approved envelope: one partition at a time; widened by the owner on 2026-12-20 for the ignored tests; records in the run documents).
7. Every register or protocol fact that no source here confirms stays **unconfirmed**; a model that matches its own reading is not evidence (`docs/hurd-plan.md` risk 2).
8. A refused instruction ends the run and is counted by name; no silent skip or retry policy.
9. A guest-controlled count has a cap, a counter and a test that fails first.

## 10. Risk list

| # | Risk | Evidence | Mitigation |
|---|---|---|---|
| 1 | Models verified only against themselves; a real kernel finds the first wrong register | every legacy register fact is from memory; the ATA cross-check could not read libata | rehearsal rungs (section 6), then R6 as the measurement; keep "unconfirmed" labels |
| 2 | Paging on ends the run at the first string access, and the wide decoder has not seen kernel code | string I/O and string MMIO refuse `CR0.PG` (no gnumach refusal seen) | rung 4 above, only on evidence |
| 3 | A guest that enables its local APIC changes the interrupt route | for Multiboot only PIC-injected PIT, IRQ14 and IRQ4 into processor 0; Linux has taken IRQ4 through the I/O APIC | rehearsal covers it before gnumach |
| 4 | SMP: only processor 0 receives the 8259; whether gnumach finds its processors from the MP and ACPI tables is unknown; the MP layout is from memory | `docs/multiboot-smp-tables-real-run-2026-12-20.md` | start with 1 vCPU (Q6) |
| 5 | The IDE model's behaviour for an old driver (`legacy` command set) is a guess | `docs/ata-libata-crosscheck-2026-12-20.md` | rehearsal and R7 |
| 6 | Time and RAM: the envelope's 60 s and 256 MiB may be too small for a Hurd boot | plan section 7 | Q6 |
| 7 | Image safety: two Hyper-V VMs use the Hurd disks | `docs/hurd-plan.md` sections 1.1 and 6.2 | the copy rule; never open `D:\hurd` |
| 8 | `hvmkit-boot` and `hvmkit-virtio` hold legacy code under Linux-shaped names, so a Linux reviewer may touch legacy files | section 7 | the RFC below |
| 9 | The boot-protocol surface is Multiboot 1 only; the class advertises more | section 1 | owner question L3 |
| 10 | A reset ends the run; a kernel that expects a reboot (some installers) stops | `docs/guest-reset-real-run-2026-12-20.md` | a restart design is an owner question, not built |
| 11 | A new parser of an untrusted disk (an ext2 reader, route (ii) of the plan) | plan risk 8 | bounded and fuzzed if ever built; Q4 prefers owner-extracted files |
| 12 | Concurrent agents in the tree broke HEAD once (3a7dbdd) | `AGENTS.md` | gate on `git archive`; stage named files |

## 11. In-flight work and where its results will land

**Resolved: both documents exist now; see section 16.**

Another pass is working an **IDE IRQ14** run and another a **mini-gnumach rehearsal**; neither had a document at this writing
(`docs/ide-irq-real-run-*.md` and `docs/hurd-rehearsal-*.md` did not exist at 76797ae, and the working tree had uncommitted edits to
`crates/hvmkit-monitor/src/vm/{config,handle}.rs`, `multiboot_boot.rs`, `crates/hvmkit/src/cli.rs` and three `survivors6_*` test files
that this pass did not read). When those documents appear, update section 1.1 (IRQ14, serial IRQ4, register read-back), section 5 and
the status column of section 6. Nothing here assumes their outcome.

## 12. RFC: organising code per target

**The main proposal of this document is sections 12.6 to 12.10 (section 16.3 supersedes 12.10, the profile names and some rules in favour of the architecture note)** (layers, dependency rules, the machine profile, the legacy and hyperhurd profile, and a migration path that keeps the Linux golden tests byte-identical); 12.1 to 12.5 are the options it chooses among.

Offered for the other target sessions and the owner to respond to. **No code moves in phase 1.** The facts that drive it: the workspace
has **no Cargo features** at all (**code**: no `[features]` table in `Cargo.toml` or any `crates/*/Cargo.toml`); the target is selected at
run time by `VmConfig` fields and CLI flags; the guest-OS identity is currently split across `GuestDialect {Linux, Windows}`,
`multiboot: Option<MultibootBoot>`, `legacy_irq: bool` and a handful of Windows booleans; and legacy code lives in crates named for
other things (section 7).

### 12.1 Proposal L-A: a profile enum on top, flags below (recommended)

Introduce one orthogonal selector the CLI and `VmConfig` already almost have: a **machine profile** `Profile {Direct, LegacyPc, VmbusOnly,
...}` (the vocabulary is `ROADMAP.md`'s `vm.profile` row and `AR5` of `docs/architecture-review-2026-12-19.md`), and keep the opt-in
fields as profile *members*: selecting `LegacyPc` implies the legacy chipset and demands a Multiboot or BIOS boot; `--legacy-irq` becomes
the profile's spelling and stays as an alias. `GuestDialect` stays as the Hyper-V enlightenment profile (Linux, Windows) and is meaningless
for `LegacyPc`. Validation of illegal combinations moves from scattered flag checks into one function per profile (the combination rules
of section 8 item 2 become a table). Benefit: a new guest OS is a new variant plus a table row, not a new flag trail; the byte-identical
rule is one place to pin.

### 12.2 Proposal L-B: module layout, no new crates yet

Keep crates; add namespaces that say the target: `hvmkit-chipset::pc` (legacy devices, re-exporting `pic`, `pit`, `cmos_map`, `i8042`,
`dma`, `vga`, `pcmisc`, `uart`) beside `hvmkit-chipset::apic` (`ioapic`, `hpet`, `rtc`); `hvmkit-boot::multiboot` (header, loader,
bootinfo, smp_tables) beside `hvmkit-boot::linux` (bzImage, acpi build for Linux); `hvmkit-monitor::legacy` for `multiboot_entry`,
`multiboot_boot`, `extint`, `mmio_string`, `string_io`. These are renames of module paths with `pub use` shims at the old paths so no test
or documentation reference breaks in one step. Benefit: grep-by-target, review ownership; cost: churn in `docs/` that cite module paths
(the docs cite them heavily).

### 12.3 Proposal L-C: a crate per target, only when a second member forces it

Do **not** split now. Create `hvmkit-legacy` (or `hvmkit-pcat`) only if (a) a second legacy-class member needs code the first does
not, or (b) the dependency direction needs it: `hvmkit-virtio::ata` is the existing case where a legacy-only model sits in the virtio
crate; moving it to a `hvmkit-ata` crate (the plan's R4 name) is a clean first step, because the model depends only on `BlockBackend`.
Nothing else moves until a second member exists.

### 12.4 Feature flags: recommend **not** now

Cargo features multiply the gate (`cargo test` for each combination, the MSRV check, the golden tests) and the workspace has none; the
opt-in is a run-time choice today and the "Linux unchanged" proof is a golden test, not a build configuration. If the owner wants a
build without legacy code, that is a later decision, and L-B's module layout is the precondition for it.

### 12.5 What the other targets are asked

See section 13.

### 12.6 The layers (the main proposal; 12.1 to 12.5 above are the options it chooses among)

The owner's direction (relayed 2026-12-20) is to make the per-target structure the main deliverable: layers, a first-class machine
profile, dependency rules and a migration path. Everything here is a **design**; no code moved. Facts it starts from (**code**, read
from `Cargo.toml` files and the module tree at 76797ae): `hvmkit-monitor` depends on `-sys`, `-boot`, `-hv`, `-vmbus`, `-netvsc`,
`-pci`, `-chipset` and `-virtio`; `hvmkit-sys` (the only `unsafe`) depends on `-boot`, `-hv` and `-vmbus` (**wrong: dev-dependencies only, section 16.2**; the reason was **not
checked** here; a layering rule in 12.7 would forbid it); the target is chosen at run time by `VmConfig` fields (`dialect`,
`multiboot`, `legacy_irq`, `legacy_pc`, `ide`, `ide_compat`, `com1_input`, `multiboot_smp_tables`, a dozen `windows_*` fields) whose
legality is spread over `check_multiboot`, `check_multiboot_smp`, `check_legacy` and `check_windows` in `vm/config.rs`, and over the
CLI parser, which holds the same rules a second time.

| Layer | Question it answers | Contains (today's location in brackets) |
|---|---|---|
| **L0 core** | how a guest runs on WHP at all | WHP bindings and exit decode (`hvmkit-sys`); guest memory; the `Hypervisor` trait and run loop, exit dispatch, scheduling and the monitor (`vm/{hypervisor,run_loop,schedule,monitor,exits}`); the port and MMIO **bus mechanism** (`bus`, `mmio_bridge`, `string_io`, `mmio_string`); `RunReport` and its counters; the backend **traits** (`BlockBackend`, the net `FrameSink`/`SwitchPort`, the console sink); the serial text pipe |
| **L1 platform** | what machine the guest believes it is on | boot path: `LinuxDirect` (`hvmkit-boot::boot`, `setup`), `MultibootDirect` (`multiboot`, `elf`, `loader`, `bootinfo`, `vm::multiboot_*`), later `BiosTrap` or firmware; tables (`acpi`, `smp_tables`); memory-map policy (`ram_limit`, reserved windows, A20 policy); CPU policy (`clock_mask`, `msr`, `--unknown-msr`, whether Hyper-V CPUID leaves are shown); interrupt controller (local APIC emulation mode, 8259 injection `vm::extint`, I/O APIC); timers (PIT, HPET, RTC, reference TSC); PCI topology (`pci_host` empty bus, host bridge, MCFG); chipset glue (CMOS map, 8042, port 0x92, DMA, VGA stubs: `hvmkit-chipset`) |
| **L2 guest interface** | what the guest's drivers talk to | **hyperv**: `hvmkit-hv` (constants, IC codecs and engine), `hvmkit-vmbus`, `-netvsc`, hypercall table, SynIC, `storvsc`, `synthdev`, offers; **virtio**: `hvmkit-virtio` transports and devices, `-testkit` (dev only); **legacy PC**: 16550 with receive, IDE PIO (`ata`), the future legacy NIC; network backends `-netswitch`, `-netport`, `-netpeer`; `-guestlink` |
| **L3 machine** | which combination, declared once | the new `MachineProfile` (12.8): data only; presets; one validator; the assembler that builds a `Vm` from a profile and backends |
| **L4 front end** | how a person or test names it | `hvmkit` CLI (`cli.rs`): flags become a profile name plus overrides |

A layer is a **dependency level, not a crate**. The split into crates stays as it is until 12.7's rules find a violation worth a move.

### 12.7 Dependency direction rules

1. **Downward only**: L4 → L3 → L2 → L1 → L0. A lower layer never names a higher one. `hvmkit-sys` (L0) must not depend on `hvmkit-hv`, `hvmkit-vmbus` or `hvmkit-boot`; if it needs a constant from them, the constant moves down or is passed in (to be checked in phase 2: why the dependency exists is unread).
2. **Siblings talk through L0 traits.** An L2 family (hyperv, virtio, legacy PC) does not import another family. A device gets its interrupt line through an `IrqLine`-style trait the platform supplies (the `chipset_host` already routes IRQ 4 and 14 this way for the legacy devices); it gets its memory through the guest-memory trait; its disk through `BlockBackend`. The `ata` model, which today sits in `hvmkit-virtio` and only needs `BlockBackend`, is the one existing sibling-in-the-wrong-home (12.3).
3. **L1 never imports L2.** A platform component (a PIC, a table builder) must not know a Hurd or a VMBus. Platform code that must host an L2 device (PCI host, port bus) holds it behind a trait object.
4. **A profile is data.** L3's `MachineProfile` has no behaviour, no `unsafe`, no clock reads and no third-party dependency (the workspace has none; serde is not proposed). "Declarative" here means Rust values and a single `match`-free assembler, not a file format (owner question L8).
5. **Behaviour switches live in the layer they change.** A flag that alters bytes of a wire format is an enum in the crate that writes the bytes (`IcProfile`, `StorProfile`, as the Windows document's 7.2 says), and L3 only selects the variant. A flag that is really a platform choice (the legacy chipset) is not a field of an L2 type.
6. **Default means unchanged.** The profile for today's behaviour (`linux-direct`) is the all-default value; no layer may read "which target is this" to decide a default; it reads its own selection.
7. **Enforcement** (section 16.3: the architecture note lands it with M1; was "phase 2, not now"): a test that parses `cargo metadata --no-deps` and fails on a dependency edge that the layer table forbids, with today's violations listed as a dated allow-list that only shrinks, in the style of the project's mutation-audit and fuzz-coverage documents.

### 12.8 The machine profile (L3)

A **machine profile** is the declared answer to "what machine is this run": boot path, platform set, guest-interface set, backends,
limits. It replaces the truth that today is spread over fields, flags and four `check_*` functions with one value and one validator.
A sketch, not an API (field names are proposals; each member is an enum whose first variant is today's default):

```
MachineProfile {
    name:       &'static str,                 // "linux-direct", "windows-hyperv", "legacy-pc", "hurd-i386"
    boot:       BootPath,                     // LinuxDirect | MultibootDirect | BiosTrap (future) | Firmware (future)
    cpu:        CpuPolicy,                    // entry mode, show_hyperv_leaves, unknown_msr, clock_mask / frequency MSRs
    platform:   PlatformSet {
                    interrupts: Interrupts,   // LapicOnly | Pic8259Inject | IoApic | Both
                    timers:     Timers,       // bitset: Pit0, Pit2, Hpet, Rtc, RefTsc
                    tables:     Tables,       // AcpiLinux | AcpiProfileL (Windows doc) | MpAndAcpi | None
                    pci:        Pci,          // None | Empty | HostBridge | Mcfg
                    pc_misc:    bool,         // CMOS map, 8042+A20, 0x92, DMA, VGA stubs
                    reset:      ResetPolicy,  // EndRun (today, legacy) | Ignore | Restart (L4)
                },
    interface:  InterfaceSet {
                    hyperv:  Option<HypervProfile>,   // dialect + the per-wire-format profiles (the Windows document's ProfileSet)
                    virtio:  VirtioSet,               // console, net, balloon, gpu, vsock: today's PCI fields
                    legacy:  LegacySet,               // com1_rx, ide {compat}, nic: Option<LegacyNic>
                },
    limits:     Limits,                       // memory, vCPUs, timeout: the envelope, as data
}
```

- **`GuestDialect` becomes `HypervProfile.dialect`** (and keeps selecting the five wire-format profiles through the Windows document's single `dialect.rs` table). `hyperv: None` is the Windows document's "Path P" surface: a Windows-on-plain-PC machine is then **a combination** (`legacy` platform set, `AcpiProfileL`, no Hyper-V), not a new target, which is why section 12.9's legacy platform is also the Windows document's Path P platform.
- **One validator** `MachineProfile::validate() -> Result<(), ProfileError>` holds every rule that is now a usage error ("`--ide-disk` needs `--legacy-irq`", "`--windows-disk` needs the Windows dialect", "`--multiboot-kernel` refuses every Linux, PCI, framebuffer, VMBus and Windows option"). A rule becomes a property of a combination (`boot = MultibootDirect` forbids `hyperv: Some(_)`, `pci: HostBridge` forbids `LinuxDirect`'s framebuffer, and so on) stated once, tested once as a table.
- **Presets** are `const` values; a preset's tests are its pin (12.10).
- **Overrides** are the CLI's remaining flags (`--mem-mib`, `--cpus`, `--ide-compat`, a disk path): they modify a preset, and `validate` runs after.
- **What the profile does not hold:** file paths, secrets, host addresses (those are run inputs, as `--kernel` is), and any per-run state.

### 12.9 The legacy (hyperhurd) machine profile

`legacy-pc` is the **class** profile; `hurd-i386` is a preset of it with the Hurd's choices. Both are proposals; each member is gated as
section 6 and the owner questions say, and every register fact in the models is **unconfirmed**.

| Member | `legacy-pc` (the class) | `hurd-i386` (hyperhurd) |
|---|---|---|
| **boot** | `MultibootDirect`: ELF32 kernel, modules, command line; Multiboot 1 | same; the kernel, `ext2fs.static` and `exec.static` are owner-supplied files outside `D:\hurd` (Q4); module command lines are data copied faithfully; `BiosTrap` is a later variant (L2, Q7) |
| **cpu** | 32-bit protected flat entry, paging off, IF clear; default Hyper-V leaves unchanged; `unknown_msr = Fault` | same; 1 vCPU first (Q6); `show_hyperv_leaves` stays default until gnumach is seen to mind |
| **interrupts** | `Pic8259Inject` into processor 0 | same; a local APIC / I/O APIC build is a later variant |
| **timers** | PIT channels 0 and 2, RTC with the CMOS map | same |
| **tables** | none (uniprocessor), or `MpAndAcpi` when `cpus ≥ 2` (**the automatic choice is withdrawn: section 16.3**) | none first; `MpAndAcpi` with the SMP rung (R11) |
| **pci** | `Empty` (or `HostBridge` once a NIC needs it) | `Empty` first; `HostBridge` with the NIC (Q8) |
| **pc_misc** | on: CMOS map, 8042 with A20, port 0x92, DMA registers, VGA stubs | on |
| **reset** | `EndRun` | `EndRun` (a reboot ends the run; L4) |
| **hyperv** | `None` surface requested; today the monitor still exposes the leaves to every guest (12.9 note below) | same |
| **virtio** | none | none |
| **legacy interface** | COM1 with receive and IRQ4; IDE PIO read-only, `strict`; no NIC | COM1 console (Q9), IDE over a **copy** (Q3: P1 read-only now, P2 overlay later), `ide_compat = legacy` **only if** a run shows the old driver needs it |
| **limits** | 64 MiB default for stubs; 1 vCPU | 256 MiB first, then Q6's answer; a run cap above 60 s only by Q6 |

**Flags it replaces or absorbs** (the flags remain as aliases, below): `--legacy-irq` (becomes "the platform set of this profile";
legal only with `boot = MultibootDirect`, as `check_legacy` says today), `--multiboot-smp-tables` (becomes `tables = MpAndAcpi`, chosen
automatically when `--cpus ≥ 2` under this profile, off with an explicit override), `--ide-compat` (a field of `legacy.ide`), and
the cross-flag usage errors above. **Flags it keeps** because they name run inputs and not machine shape: `--multiboot-kernel <path>`,
`--multiboot-module <path>=<string>`, `--multiboot-cmdline`, `--ide-disk <path>`, `--mem-mib`, `--cpus`, `--timeout-secs`,
`--verbose`, `--follow`.

Note on the Hyper-V surface: the profile can *declare* `hyperv: None`, but **today the monitor offers the Hyper-V CPUID leaves, SynIC
and VMBus to every guest** (`docs/hurd-plan.md` section 2.1). Honouring the declaration is a behaviour change that needs its own
default-off field and a failing test first, and is only worth doing if gnumach is seen to misbehave on the leaves (**unconfirmed**).
Until then the profile records the intent and the assembler does not act on it.

### 12.10 Migration path (each step a separate commit; `linux_golden` byte-identical at every step)

Pins that already exist and gate every step: `crates/hvmkit-monitor/tests/linux_golden.rs`, `crates/hvmkit/tests/linux_golden_cli.rs`,
the Windows "changes nothing but its own fields" tests, the four gates, and `cargo +1.85 check`. No step starts a partition. No step
mixes a rename with a behaviour change.

| Step | Change | Proves | Risk |
|---|---|---|---|
| **M0** | pin before moving: a test that `VmConfig::default()` plus today's CLI defaults equals the `linux-direct` value the profile will have (a table of fields and expected values), and one test per existing opt-in combination that records the `check_*` result (an allow/deny matrix of the current rules) | the rules are written down in a test before anything moves | none; tests only |
| **M1** | add `MachineProfile`, the enums and `into_config(&self) -> VmConfig` as **data and a conversion only**, in a new module of `hvmkit-monitor` (not a crate); nothing calls it | `profile.into_config()` equals the hand-written `VmConfig` for each preset, field by field | a second copy of the truth for a while; mitigated by the equality tests |
| **M2** | `MachineProfile::validate` ported from `check_multiboot`, `check_legacy`, `check_windows`, with the M0 matrix as its test; the old `check_*` functions call it and stay | one source for the rules, old entry points unchanged | message text may differ; keep the strings that tests and the CLI print |
| **M3** | the CLI builds a profile: `--machine <name>` (default `linux-direct`, implicit), with every present flag kept as an alias and parsed to the same `VmConfig` as before; `device_combinations.rs`-style tests assert alias equivalence (`--legacy-irq` + Multiboot flags ≡ `--machine legacy-pc`) | the new front end is a pure re-spelling | help text, usage-error wording |
| **M4** | `Vm` boots from `profile.into_config()`; `VmConfig` remains the internal form and public for tests | the assembler path is exercised by the golden tests | the largest behavioural surface; the golden tests are the guard |
| **M5** | module namespaces of 12.2 with `pub use` shims at the old paths | greppable layers | doc churn (docs cite module paths) |
| **M6** | extractions of 12.3: `ata` out of `hvmkit-virtio`; cut `hvmkit-sys`'s edges to higher layers if rule 1's check finds them removable | rule 1 and 2 hold | cross-crate moves; one per commit |
| **M7** | the layer check of rule 7 as a test, allow-list dated | the rules cannot rot silently | an over-strict test blocks unrelated work: allow-list first |

Rollback is a revert of one commit. M0 to M3 add code only; M4 is the first step that changes a call path, and by then M0, M2 and M3
have made the equality of old and new a tested fact. **The Linux transcript never depends on the new code until M4, and at M4 it
depends on a conversion that M1's tests have already shown to be the identity for `linux-direct`.**

### 12.11 Where this agrees and disagrees with the Windows document's section 7

(`docs/targets/windows.md` section 7, read 2026-12-20; the Linux document did not exist.)

- **Agree:** no Cargo features for behaviour (their 7.3, my 12.4); profile enums stay with their wire format (7.2, my rule 5); one table selects them (7.2's `dialect.rs` is the `hyperv` member of the profile); a pin per target (7.6, my 12.10); device crates named for the device (7.4, the `hvmkit-ata` suggestion).
- **Extend:** their two axes (boot method and dialect) become members of one profile (`boot`, `hyperv`), plus the platform set the third axis they call "opt-in devices". Their `hypervisor_surface: {Hyper-V, None}` is my `hyperv: Option<_>`, and I suggest it is added with the profile, not "only when Path P is built", because the legacy profile needs to *say* `None` even before the monitor acts on it.
- **Differ:** their recommendation is L1 (status quo) for wire formats and L2 (`vm/target/{windows,legacy}/`) for monitor glue when a target's glue exceeds a few hundred lines. I propose layer namespaces (12.2, step M5) instead of per-target directories, because the legacy platform is shared with Windows' Path P: a `target/legacy/` directory would make Windows import from it. Per-layer paths avoid that. If the Windows session prefers per-target glue, the two can coexist as long as rule 3 (L1 never imports L2) holds.
- **Open between us:** whether the profile validator replaces or sits beside their `ProfileSet` test ("the Linux `ProfileSet` equals the all-`Default` set"); proposed: the same test, placed in M0.

## 13. Cross-target questions

(Stale: section 16.4 answers the questions the sibling documents have since asked of legacy.) Neither `docs/targets/linux.md` nor `docs/targets/windows.md` existed when this was written; the questions below are asked, not
conflicts found. Re-read both and replace this section's status when they land.

1. **Profile enum (12.1).** Do Linux and Windows want one profile selector with `GuestDialect` nested under it, or keep `GuestDialect` as the only selector and leave `legacy_irq`/`multiboot` as side flags? A different answer from the Windows document changes 12.1.
2. **Guest clock.** The legacy path reads host wall time into the RTC under `--legacy-irq`; Windows has W15 (no time sample unless `guest_clock` is set). Is the RTC a counter-example to W15, or is W15 only about the Hyper-V time-sync IC? The legacy target proposes: RTC from host time is acceptable for a legacy guest, and W15 stays Windows-only.
3. **Shared chipset models.** The Windows target uses the chipset crate's I/O APIC, HPET and RTC. If the module split (12.2) happens, who owns `rtc`? Proposed: `apic` namespace, shared.
4. **The Hyper-V CPUID leaves for a non-Hyper-V guest.** Would Linux or Windows object to a legacy-only CPUID profile that hides the 0x40000000 leaves? Needed only if gnumach misbehaves on them (unconfirmed).
5. **Decoder and string I/O.** The legacy target needs paging-on string I/O if a real kernel hits the refusal. Windows (64-bit) will also hit string MMIO. Should that be one design owned by the Windows document or by this one?
6. **Disk model naming.** If `ata` leaves `hvmkit-virtio` (12.3), does the Windows document's storage plan (AHCI, ATA/ATAPI, SCSI) want a shared `hvmkit-storage` crate instead of a legacy-only `hvmkit-ata`?
7. **Partitions per process** (two guests need two processes, `AR2`): a legacy guest plus another is a common test; the legacy target has no opinion beyond "one at a time".

## 14. Open owner questions

**Hurd Q1 to Q12 of `docs/hurd-plan.md` section 12, none assumed answered when written (section 16.1: Q4 is in effect answered, Q1 is not recorded):**

| Q | Question | Default |
|---|---|---|
| Q1 | Go ahead with the Hurd target at all? (the order "Windows first, Hurd second" is recorded, not read as the answer) | no |
| Q2 | May the Multiboot spec (and optionally ATA, 8259, 8254, PCI, a NIC datasheet) be fetched; which source, filename, size? | no download; rows stay unconfirmed |
| Q3 | May a disk device exist for this guest: location of the **copy** outside `D:\hurd`, who makes it, a size cap, the write policy (P1 read-only, P2 bounded RAM overlay, P3 never), may hvmkit read the copy outside a run | no disk |
| Q4 | Where do the kernel, `ext2fs.static` and `exec.static` come from: owner-extracted files read in place, an ext2 reader in hvmkit, or a download | none (**in effect answered**: the owner approved fetching the three Debian ports files, recorded in the R6 document, section 16) |
| Q5 | May a gzip inflate exist (hand-written or a dependency) | no; uncompressed only |
| Q6 | Envelope for this guest: RAM above 256 MiB, a run over 60 s, more than one vCPU | 256 MiB, 60 s, 1 vCPU |
| Q7 | Is a BIOS by trap-and-emulate for GRUB wanted later; is a firmware blob ever acceptable | no, no |
| Q8 | Which legacy NIC, if any | none |
| Q9 | Console: serial or VGA plus keyboard | serial |
| Q10 | May the image's `grub.cfg` and `/boot` listing be read from the copy | no |
| Q11 | Names for the CLI flags and whether a Hurd preset is wanted | none added |
| Q12 | May the partition tests of R2b, R6, R7, R8, R9 be run one at a time | per the standing rule, with the word in chat (the 2026-12-20 approval covered the runs recorded in the run documents) |

**New questions this document adds:**

| Q | Question | Default |
|---|---|---|
| L1 | Is the legacy class wider than Multiboot 1 plus Hurd at all (section 1's table), or is it "Hurd and nothing else until it logs in"? | Hurd only |
| L2 | BIOS option: **A never**, **B minimal trap-and-emulate**, or **C a firmware image** (section 2.3) | A |
| L3 | Is Multiboot 2 wanted, and for which kernel? | no |
| L4 | Should a guest reset restart the guest (today it ends the run)? | no; ends |
| L5 | Is the module-path split of 12.2 and/or the `hvmkit-ata` extraction of 12.3 wanted now, or after R6? | after R6 |
| L6 | Should the legacy RTC read host time by default under `--legacy-irq` (today it does) or be set like `guest_clock`? | unchanged |
| L7 | May the legacy run cap be raised for a Hurd boot, and to what? (part of Q6) | 60 s |
| L8 | Is a machine profile Rust data only (recommended: no dependency), or a text file the program reads (a parser of owner-edited input, and a dependency or a hand parser)? | Rust data |
| L9 | May the program grow `--machine <name>` with the existing flags kept as aliases (12.10 step M3)? | no new flag until the owner says |
| L10 | Is a layer-check test (12.7 rule 7) wanted, with a dated allow-list? | no |

## 15. What was read, and how

Documents: `AGENTS.md`; `README.md`; `ROADMAP.md` (rows named in this document, by grep); `docs/hurd-plan.md` in full including notes 14 to
16; `docs/multiboot-real-run`, `multiboot-cli-real-run`, `legacy-devices-real-run`, `guest-reset-real-run`, `ap-start-real-run`,
`multiboot-smp-tables-real-run` (each 2026-12-20, opening and results); `docs/legacy-pc-devices-2026-12-20.md`; `docs/smp-startup-2026-12-20.md`
(first 60 lines); `docs/smp-tables-2026-12-20.md` (headings); `docs/ata-libata-crosscheck-2026-12-20.md` (section 1 and headings);
`docs/layout.md`; the sibling note `multiboot-refs.md` and the opening of `cpu-arch-sources-research.md` in the shared notes folder.
Code: the module tree of `crates/hvmkit-boot`, `-chipset` and `-vm`, the `VmConfig` field list, the flag table in `cli.rs`, and the
absence of `[features]` tables. Not read: `smp-plan.md` beyond its existence, `docs/pit` documents (none exists under that name; the PIT/ExtINT
material is in `docs/multiboot-cli-real-run-2026-12-20.md`, `hurd-plan.md` notes 15 and 16 and the `dev.pit.delivery` row), the source of
`hvmkit-boot`'s Multiboot code, and the uncommitted working-tree edits. No `multiboot_*` tool was available. Nothing under `D:\hurd` was
touched. No source file was edited.

## 16. Status update, 2026-12-20 (HEAD 6db610f), and reconciliation with the merged architecture note

Written after three read-only checks (cross-target documents, evidence since 76797ae, code claims). **Where this section and an earlier
section of this document disagree, this section wins**; earlier text is left in place and marked. Sources: `docs/hurd-r6-gnumach-boot-2026-12-20.md`
(6db610f), `docs/hurd-rehearsal-real-run-2026-12-20.md` (61b4d50), `docs/ide-irq-real-run-2026-12-20.md`, `docs/ide-irq-gap-2026-12-20.md`,
`docs/pit-rate-2026-12-20.md` (b84a057), `docs/architecture-layering-2026-12-20.md` (f0dc391, "the architecture note", decisions D1 to D10 and
steps M0 to M7), `docs/targets/migration-m0-2026-12-20.md`, `docs/targets/{linux,windows,legacy-bios}.md`. Figures below are those documents' own;
this pass re-ran nothing.

### 16.1 Evidence that supersedes sections 1.1, 5, 6 and 10

- **A real gnumach reached its banner (R6).** Debian ports `gnumach` (inflated, 1,247,192 bytes), `ext2fs.static` and `exec.static`, read in
  place from `D:\temp\hvmkit-hurd-files` (nothing under `D:\hurd`), with `--multiboot-kernel`, two `--multiboot-module`, `--multiboot-cmdline
  "root=device:hd0s1 console=com0"`, `--legacy-irq`, 256 and 512 MiB, one CPU, no disk, no network, a 120 s deadline. Serial showed `GNU Mach
  1.8+git20260224-up-486`, the biosmem map, a PCI mechanism 1 probe, floppy and SCSI probes, `RTC time is 2026-12-20 ...` and `2 multiboot
  modules`; then COM1 stayed silent for the rest of the run with the clock ticking. No panic, no `#GP`. The module strings and `root=` were guesses
  (no `grub.cfg`), and without `console=com0` the console is VGA, which is not modelled. What the two Hurd servers did is not visible (their
  output does not reach COM1: gap G4 of that document). The Multiboot specification text is still unread by that run (gap G3).
- **Bugs that real runs found:** gnumach's `e_entry` is virtual while `p_paddr` is 0x01000000, so the first run took an instruction-fetch fault at
  0xC1000000; fixed in `hvmkit-boot/src/elf.rs` (entry shifted by `p_paddr - p_vaddr`). The PIT tick arrived at 65 to 70 Hz for a 100 Hz
  programme because the window request was never cleared; fixed in `chipset_host.rs` and `hvmkit-sys::TimerResolution` (a 1 ms timer period is
  held only when the chipset has the legacy devices), about 95 to 99 Hz afterwards, the remaining few per cent unexplained. A mini-gnumach rehearsal
  (23 steps, 1 and 2 CPUs with `--multiboot-smp-tables`) found `mem_lower` 636 vs 640 KiB and that a PCI bus with only the host bridge
  `1B36:0008` is what it sees.
- **IRQ14 is shown with a stub guest** (`--legacy-irq --ide-disk`, PIO reads, nIEN, PIC masks and cascade). Not shown: gnumach's own IDE driver, IRQ15,
  a write interrupt, HPET, SMP. IRQ4, an enabled local APIC and the I/O APIC were also unshown when this was written; 8e0d52c and c5a5967 changed that for IRQ4 and, for Linux only, the other two (section 16.6).
- **Rung status:** R6 is done as a banner-only boot with no disk (section 6's R6 row, "`[open]`", is stale); R5c (IRQ14) done with a stub; R5
  tick rate fixed; the R4 row's "IRQ14 not run" and the section 1.1 IDE row's "in progress" are stale (the R5b row is about IRQ4: section 16.6); R0, R7 to R11 unchanged. `ROADMAP.md` had no diff since 76797ae when the evidence check ran; HEAD 501f80b ("Doc pass 8") has since added roadmap rows and banner evidence on
  `hurd.boot.banner`, so that gap is closed there (this pass did not diff it).
- **Section 5 "not proved" items 1, 2 and 4 are partly answered:** gnumach's PCI, RTC, floppy/SCSI/IDE and PIT probes were accepted by the models
  with no unhandled exit; gnumach runs with paging on and the run reported none; item 3 (an enabled local APIC), 5 (the IDE command sequences of
  gnumach's own driver), 6 (module protocol), 7 (MSRs) and 9 (duration of a full boot) stand. Section 10 risks 3 and 6 are partly outdated
  (runs used 120 s and 512 MiB without trouble).
- **Section 11 (in flight) is resolved:** both documents exist (above).
- **Approvals recorded in the R6 document** (the owner, in chat, 2026-12-20): fetching the three Debian ports files and running tests one at a time.
  That is Q4 in effect and part of Q12; **Q1 is still not recorded as answered**, and R7 (a disk) still needs Q3. Section 14's Q4 default "none" is
  therefore stale and Q12's note should read "the R6 runs were approved".
- **`legacy_pc` is now derived in `cli.rs`** as `legacy_irq && multiboot.is_some()` (778fcb2), so `--legacy-irq` without a Multiboot kernel does not
  attach the 8042 and similar devices.

### 16.2 Corrections to claims of this document

- **`hvmkit-sys` dependencies (section 12.6 and rule 1 of 12.7) are wrong as written.** `hvmkit-boot`, `hvmkit-hv` and `hvmkit-vmbus` are
  `[dev-dependencies]` of `hvmkit-sys` only, used by tests (`regs/tests.rs`, `tests/apic.rs`, `tests/linux.rs`); the non-test mentions are
  doc comments. There is no layering violation to cut; M6's "cut sys's edges" has nothing to do. The architecture note found the same.
- **The legacy RTC reading host time (sections 4 and 13, L6)** is not specific to `--legacy-irq`: `wall_seconds()` seeds the RTC for any run with
  `config.chipset` (`vm/handle.rs`, `vm/platform.rs`), and the calendar then advances with the monitor clock; it is not re-read from the host.
- **`--ide-disk` and `D:\hurd` (section 6, R4):** the path policy refuses network and device paths (and a colon beyond the drive letter and reserved
  device names), **not** a path under `D:\hurd` by name. A `D:\hurd` path would be accepted; the plan's defence in depth (refuse by name) was not built.
  Whether to build it is an owner-visible hardening question, not assumed.
- **Section 2.3 and the register set:** `hvmkit-sys` has 34 register names including `Rbx`, `Rcx`, `Rdi`, `Fs`, `Gs`, `Idtr`. What a real-mode boot
  path lacks is a real-mode entry and flags (carry) logic, not general registers (also noted in `legacy-bios.md`).
- **Multiboot flag bit 16** (the a.out address fields): parsed, **ignored** by the loader, which uses ELF `PT_LOAD` and the ELF entry
  (`hvmkit-boot/src/loader.rs`); the precedence is documented there as not implemented.
- **The "Siblings" preamble near the top and 12.11's "Linux document did not exist" are stale:** all three target documents and `legacy-bios.md` exist.

### 16.3 Reconciliation with the architecture note (its decisions D1 to D10 are decided under the owner's delegation, so they win)

| Topic | This document (12.6 to 12.10) | Architecture note | Resolution |
|---|---|---|---|
| Profile names | `linux-direct`, `legacy-pc`, `hurd-i386` | `linux`, `multiboot-pc`, `windows-hyperv`, `windows-pc`; `hurd-i386` is a preset (an override set), not a type | **adopt the note's names**; `hurd-i386` is a preset of `multiboot-pc` |
| Dialect | `hyperv: Option<HypervProfile>` inside `interface: InterfaceSet` | the dialect is its own slot beside boot, platform, devices, limits (D1) | adopt: legacy and virtio fields I put in `InterfaceSet` move to **devices** |
| Windows plain PC (Path P) | a combination (`hyperv: None` plus legacy platform) | `windows-pc` is a separate profile value | adopt the note; the shared piece is the platform set, not a profile |
| Layer rules | L1 never imports L2 | L1 and L2 are siblings with no edge between them; no layer below L3 names a target (rules 2 and 3) | adopt; my rule 3 is stricter than needed |
| Layer check | deferred to phase 2 (L10 default "no") | lands with M1, allow-list only shrinks | adopt; L10 is answered by the note |
| `--machine` | proposed, default "no new flag" (L9) | D3: `--machine` is additive, flags desugar into overrides, old command lines resolve to unchanged goldens | adopt; the note's M3 row says the owner sees the flag before it lands |
| Data vs file (L8) | Rust data | D3: the same; serialisation deferred until a supervisor exists | answered |
| Crates | `hvmkit-ata` (12.3) and a possible per-target crate | D2: no new crate; the ATA extraction happens at M5 only if a second consumer exists | adopt; this also withdraws the `hvmkit-bios` crate idea of `legacy-bios.md` for now |
| Auto `MpAndAcpi` at cpus ≥ 2 | proposed (12.9) | D3 forbids a flag changing a default silently | **withdraw**: the tables stay an explicit override (`--multiboot-smp-tables`) |
| Migration order | M0 matrix, M1 data, M2 validate, M3 flags, M4 boot, M5 namespaces, M6 extractions, M7 layer check | M0 done as an oracle (2f0bc51, f238694); M1 data plus layer check; M2 validate and `effective_*`; M3 `main.rs` logic into the library plus `--machine`; M4 in three commits after an exit-cost measurement; M5 module moves; M6 new profile values refused with blockers; M7 closes the allow-list | adopt the note's order; my section 12.10 is superseded |
| Boot variants | `BiosTrap` to `BiosBootSector` | `LinuxDirect`, `MultibootDirect`, `Firmware` | the legacy-bios rename `BiosBootSector` is a **future** variant the note does not list; add when that path is wanted |
| Module namespaces | `pc`, `apic`, `multiboot`, `legacy` (12.2) | per layer; Windows 7.9 chose layer namespaces too; Linux 7.8 keeps ACPI and `smp_tables` shared at the top of `hvmkit-boot` | adopt layer namespaces; **12.2's "Linux owns ACPI" is withdrawn** (ACPI and `smp_tables` stay shared) |

M0's findings the owner must rule on and this document did not mention: the RAM limit (4076 vs 4095 MiB) and the `--ic-host-shaped` CLI versus library disagreement
(`docs/targets/migration-m0-2026-12-20.md`). Neither changes the legacy path; the 256 MiB figure of 12.9 stands.

### 16.4 Questions other targets asked of legacy, with legacy's position (positions, not decisions)

| From | Question | Position |
|---|---|---|
| windows.md 8 Q1 | Firmware ownership and a shared `fw.*` rung | legacy owns nothing here: its BIOS path is `legacy-bios.md`; a UEFI firmware rung is Windows' and Linux-visible; share only the "load a blob" owner decision |
| windows.md 8 Q2 | Can legacy own the I/O APIC, HPET and EOI proof and Windows consume it? | yes for the I/O APIC route **if** the owner wants an APIC-build Hurd; today legacy uses the 8259 only, so the proof would be built for Windows first; legacy would reuse it |
| windows.md 8 Q3 | One ACPI, FADT and HPET builder variant for both | yes; the tables stay shared at the top of `hvmkit-boot` (Linux 7.8, this section) |
| windows.md 8 Q4 | AHCI or ATA PIO | legacy needs ATA PIO (gnumach's own driver is unconfirmed); AHCI is Windows' and has no legacy consumer yet |
| windows.md 8 Q5 | A `GuestDialect::Legacy` | no: legacy is a profile (`multiboot-pc`) with `hyperv: None`, not a dialect |
| windows.md 8 Q7 | Unknown-MSR policy | legacy keeps the default `Fault` (a counted `#GP`); the R6 run saw none |
| windows.md 8 Q8 | A two-tier envelope | legacy accepts it: stubs at 64 MiB, a Hurd boot at 256 to 512 MiB and 120 s |
| windows.md 8 Q10 and its section 13 item 5 | Path P: Windows requests, legacy builds; string MMIO design | legacy will build the platform pieces on request; legacy owns the string-I/O and string-MMIO design (paging-on is its next surface) |
| linux.md 6.4 Q4 | One `FileBackend` and path policy | yes, with the finding above (no refusal by `D:\hurd` name today) |
| linux.md 6.4 Q5 | Shared `smp_tables` owner and Linux opt-in to the MP half | shared; the MP layout is unconfirmed (from memory), so a Linux opt-in is the owner's call |
| linux.md 6.4 Q10 | `--guest-clock` | the legacy RTC is host-seeded already (16.2); the owner's W15 policy decides whether that stays |
| legacy-bios.md 13 | the rename; a BIOS "hello" golden in M0 | rename accepted as a future variant name; a golden belongs to the step that builds that path |

### 16.5 The next five rungs, restated at 6db610f

1. **R0 for Multiboot:** still blocked on the `primarysource` restart; gap G3 of the R6 document. Documents only.
2. **R6b, make the servers visible:** gap G4: what `ext2fs.static` and `exec.static` do is not on COM1. Find which console or log path carries them (the module command strings are guesses without `grub.cfg`); needs Q10 (reading `grub.cfg` from a copy) or a source for the Hurd boot protocol. Partition runs only inside the approved envelope.
3. **Paging-on string I/O and string MMIO**, only if a real kernel hits the refusal (gnumach has not, so far).
4. **R7, a read-only root through IDE** with gnumach's own driver: needs Q3 (a copy outside `D:\hurd`, the policy P1) and a path-by-name refusal decision (16.2). First run that exercises command sequences gnumach's driver really sends (the `--ide-compat legacy` question).
5. **R8, `login:` on serial**, writes to a bounded overlay (P2, not built; Q3, Q6).

### 16.6 Further update at c5a5967: console input, R6b leads, the `D:\hurd` refusal and the question order

From three read-only subagent checks and one string scan of the fetched files. Nothing was built, run or downloaded.

**Console input** (`docs/console-attach-2026-12-20.md`, figures are that document's). `--serial-stdin` types into COM1. A
Multiboot stub took IRQ4 through the 8259; a Linux guest took it through the I/O APIC (`IR-IO-APIC 4-edge ttyS0`), with no RTC
attached on that path (`vm/handle.rs`). gnumach was sent input at 12 s and gave no sign of reading any of it; that run does
not say whether it reads the console when it prompts.

**R6b leads.** Read from the strings of `gnumach` and `ext2fs.static` in `D:\temp\hvmkit-hurd-files`, in place. A string shows
that a message or word exists, not when it is used.

- `gnumach` holds the boot-script word `prompt-task-resume` beside `task-create`.
- `gnumach` holds `start %s: ` beside `%d multiboot modules`. The R6 console has no `start` line. Whether that message is on the
  success path is **unconfirmed**.
- `ext2fs.static` holds the option text `Pause for keystroke before starting bootstrap programs` and the message
  `Hurd server bootstrap: %s[%s]`.

The cheapest next run is the R6 command line with `$(prompt-task-resume)` in place of `$(task-resume)` (that the two are
interchangeable is **unconfirmed**). A prompt on COM1 would show that the script reached the resume step; its absence would
point at script execution. It needs one partition run and no code. After it, in order: a probe module in place of one server
(no code); an end-of-run dump of guest RAM, including 0xB8000 (a small monitor accessor); a disk (Q3). The repository
distinguishes none of the explanations for the silence today.

**Refusing a path under `D:\hurd`** (outline only, not built, the owner's call). `path_policy` and `open_judged` in
`hvmkit-monitor/src/vm/config.rs` judge the given text before any file access and the open handle's final path after it. A rule
would apply at both points, ignore case, normalise `/` and `\\?\`, and compare whole components (`D:\hurdle` passes). Placed
there it covers every input file; an IDE-only rule needs its own wrapper around the disk open. It needs an error variant that
does not print the path, and tests that touch nothing under `D:\hurd`. It would not catch a hard link or a copy elsewhere, and
`open_judged` skips the final-path check where that is unsupported.

**Open owner questions, in the order they block the ladder.** Q2 (fetch the Multiboot text; or the `primarysource` restart)
blocks the R0 verification. Q10 (read `grub.cfg` from a copy) would replace the guessed module strings at R6b. Q12 covers each
further partition run. Q3 (a disk copy outside `D:\hurd`) blocks R7 and R8, and Q6 (memory, time, vCPUs) R8 and R11: the
widened envelope of section 9 item 6 was given for test runs, and this document does not read it as an answer for a Hurd boot
with a disk. Q9, Q8 and LB-Q1 (`legacy-bios.md`: is a BIOS path wanted) come after. L5, L8, L9 and L10 are answered by the
architecture note (16.3). Q1 is still not recorded.

### 16.7 The `prompt-task-resume` run (2026-12-20, one partition, owner's word in chat)

The R6 command line with `$(task-resume)` replaced by `$(prompt-task-resume)` in the `ext2fs.static` module string, plus
`--serial-stdin`, on a release build of a `git archive` copy of d0e8639 outside the repository: 256 MiB, one CPU, no disk, no
network, `--timeout-secs 60`. The three files were read in place from `D:\temp\hvmkit-hurd-files`. One carriage return was
written to stdin at 20 s.

**Observed.** The kernel printed both module lines, the first showing the new word, then `2 multiboot modules`, and nothing
more: no prompt, no `start` line, no `missing symbol` error, no panic. COM1 carried 1,650 bytes (the R6 text was 1,643; the
word is seven characters longer). COM1's data port was accessed 1,651 times, so there is no sign that the Enter was read. The
run ended at the deadline after 61,582 exits; 5,048 timer interrupts were injected and 1,603 deferred.

**Reading (unconfirmed).** The script raised no missing-symbol error for the word, unlike the undefined `exec-task` of R6 run 2.
If gnumach prints its prompt before it resumes the task, the script never reached that step, and the stop is inside gnumach's
own script execution, before either server runs. That would move the first suspect from the servers and their missing root
disk to the kernel or the monitor under it. It is not shown: the word may not prompt the way this assumes, and this run does
not say where the processor was.

The R6 tick-fix run reported 39 deferred ticks; this one reports 1,603, on a later commit and with `--serial-stdin`. Unexplained.

**Next.** Record processor 0's instruction pointer, privilege level and interrupt flag at the end of the run (a small monitor
change, so outside this documents-only phase) and match the address against `gnumach`'s symbols if the file has them
(**not checked**).

### 16.8 Where gnumach stops (2026-12-20, one partition, owner's word in chat)

The run of section 16.7 repeated on 335550f, which adds a `--verbose` report of processor 0 at the end of a Multiboot run.
Same command line, the same three files, 256 MiB, one CPU, 60 s. The console was the same: nothing after `2 multiboot modules`.
The run ended at the deadline after 63,817 exits, with 5,793 timer interrupts injected and 33 deferred (16.7 had 1,603
deferred; the large figure did not repeat and is still unexplained).

**Observed.** `eip 0xc101f5cc`, CPL 0, `IF` set, paging on, `esp 0xcf855fb0`, `ebp 0`. The code and stack read failed: the
translation was asked for with no validation flag, changed to `VALIDATE_READ` afterwards and **not yet run on a partition**.

**Read from the `gnumach` file** (in place, not run): the byte before that address is `f4` (`hlt`). The other branch of the
same small function passes `machine_idle`, `../i386/i386at/model_dep.c` and `cpu == cpu_number ()` to an error call, so the
function is `machine_idle`. One direct call to it was found, at `0xc1046315`.

**Reading.** At the sample the kernel was idle: neither spinning nor crashed. That is what a system looks like when every
thread is waiting. It is one sample, so it does not show that the kernel was idle throughout, and it does not say which
thread waits or for what. Together with 16.7 (no prompt, no `start` line) the likeliest place is a thread blocked before the
boot script reaches the resume step (**unconfirmed**).

**Next.** Read `bootstrap_create` in the file, starting from the references to the `%d multiboot modules` string, to find what
it calls next and what can block there. That is static analysis and needs no partition.

### 16.9 What `gnumach` does after listing the modules (static reading, 2026-12-20, no partition)

**Superseded in part by 16.10:** nothing is blocked. The reading of the code below stands; its list of possible causes does not.

`gnumach` was imported into the shared Ghidra project as `/hurd/gnumach` and read there; nothing was run. The addresses are
this build's. Names in brackets are inferred from the strings each function passes to its error calls.

- `bootstrap_create` (`0xc103a3a0`) parses one script line per module, prints `%d multiboot modules`, then calls the script
  executor (`0xc1047cc0`).
- For each module with a program, the executor resolves the arguments and calls `boot_script_exec_cmd` (`0xc103a950`). That
  creates a thread in the module's task, sets it to run `user_bootstrap` (`0xc103a2b0`), resumes it, and **sleeps until that
  thread reports done**.
- `user_bootstrap` loads the module's program (`0xc1047280`), then prints `task loaded:` with the arguments.
- Only after every module has done this does the executor run the deferred actions. `0xc103ab80` (the prompting resume)
  prints `Pausing for %s...` and `Hit <return> to resume bootstrap.`; it and the plain resume (`0xc103ab20`) print
  `start %s: `.

**What this settles.** None of `task loaded:`, `Pausing` or `start` was printed in the runs of 16.7 and 16.8, and no error
was. So the stop is **before the first module's program is loaded and announced**. That corrects 16.7's "before either server
runs" to the earlier and narrower point, and confirms that the prompting word was never reached.

**What can still be the cause (none shown).** The executor blocks while preparing the first task's arguments; the new thread
never runs; or it blocks inside the program load. With the kernel idle (16.8), some thread is waiting for a wake-up that does
not come.

**Next.** A blocked kernel thread keeps its return addresses on its stack (assumed, not checked for this build). Saving guest
RAM at the end of a run and searching it for return addresses into these functions would say which of the three it is. That
needs a small monitor change and one partition run.

### 16.10 The cause: quoted `$(...)` words are literal text (2026-12-21, one partition, owner's word in chat)

The command line of 16.7 once more (with `$(prompt-task-resume)`), on 1afb0de plus a scratch patch, not committed, that wrote
the 256 MiB of guest RAM to a file at the end of the run. The console and stop address were as before; the stack read of
efb9bc1 now works on a partition. 3,588 timer interrupts were deferred (33 and 1,603 in the runs before: it varies, and is
unexplained).

**Observed in the memory image.** One page holds the boot thread's old stack. It has a return address (`0xc103a62f`) inside the
loop of `bootstrap_create` that frees the module pages, which runs after the script executor returns. So the executor
returned; the image was searched for return addresses only, and a stale stack word is evidence that a call happened, not of
when.

**Read from the parser** (`0xc1047740`). A word that starts with `$(` or `${` is evaluated. Inside any other word the parser
splits only at `${`, never at `$(`. So in `'$(task-create)'`, `'$(prompt-task-resume)'` and `'$(exec-task=task-create)'` the
leading quote makes the whole word literal text. `'${host-port}'` and the other brace symbols are still substituted, with the
quotes kept. The executor (16.9) skips, without a message, any module whose command has no task.

**Conclusion.** No Hurd server was ever started because this project's command line never asked `gnumach` to create a task.
The quotes came from the unconfirmed recollection of the Debian boot entry (R6 document). It is not a monitor fault, and the
idle kernel of 16.8 is what follows from having nothing to run. The reading is static: **the run without the quotes has not
been made.**

One thing does not fit yet: the R6 document reports `missing symbol 'exec-task'` for an earlier spelling, which needs the
first module to have had a task. Its run 2 may have differed from the command line it prints (**not checked**).

**Next.** The same command line with the quotes removed from the `$(...)` words (and, to keep the values clean, from the
`${...}` words). One partition run, no code.

### 16.11 The Hurd servers run (2026-12-21, one partition, owner's word in chat)

The R6 command line with every single quote removed from the module strings, on a release build of a clean `git archive` copy
of 0a33cf9: 256 MiB, one CPU, no disk, no network, 60 s, `--legacy-irq --serial-stdin`. The module strings were:

    ext2fs.static=ext2fs --readonly --multiboot-command-line=${kernel-command-line} --host-priv-port=${host-port} --device-master-port=${device-port} --exec-server-task=${exec-task} -T typed ${root} $(task-create) $(task-resume)
    exec.static=exec $(exec-task=task-create)

**Observed** on COM1, after `2 multiboot modules`:

    task loaded: ext2fs --readonly --multiboot-command-line=root=device:hd0s1 console=com0 --host-priv-port=1 --device-master-port=2 --exec-server-task=3 -T typed device:hd0s1
    task loaded: exec

    start ext2fs: ext2fs: device:hd0s1: No such device or address

This confirms 16.10. Both boot tasks are created and loaded, `ext2fs.static` is resumed and runs user-mode code far enough to
open its root device, and its error reaches COM1. It is the expected failure with no disk. The run ended at the deadline with
the kernel idle at the same address as before (3,559 timer interrupts deferred).

**What this changes.** Gap G4 of the R6 document ("the servers' output is invisible") is closed, and with it rung R6b. The
command line printed in the R6 document carries the quotes and should not be copied; that document has not been edited here.
The next rung is R7, a read-only root: it needs Q3 (a disk copy outside `D:\hurd`, who makes it, its size and write policy)
and the decision on refusing a `D:\hurd` path (16.6).

### 16.12 A blank disk: gnumach reaches paging-on string I/O (2026-12-21, one partition, owner's word in chat)

The command of 16.11 plus `--ide-disk` with a 64 MiB image of zeros generated in the session scratch directory (not under
`D:\hurd`, not in the tree), `--ide-compat` left at `strict`, and `root=device:hd0` (the whole disk, a blank image having no
partition). Release build of 0a33cf9.

**Observed.** COM1 carried `Probing PCI hardware.` and `intnull(14)`. The run ended after 924 ms and 2,906 exits, exit code
4: `string I/O with paging on (CR0.PG): linear addresses are not translated`, port `0x1F0`, `rip 0xc1069c1e`, where the
bytes are `f3 66 6d` (`rep insw`). The guest had made 2 accesses to `0x1F6`, 4 to `0x1F7` and 2 to `0x3F6`. The image was
unchanged. The PIC had injected 55 interrupts.

**Reading.** gnumach's own IDE driver drives the model and gets as far as reading a sector with a string instruction, so
this is the first evidence for rung 4 (paging-on string I/O and string MMIO, restated in 16.5): every real kernel read of this
disk goes through it. `intnull(14)` is the kernel's text for an interrupt 14 nothing had claimed, presumably the disk's,
raised during the probe (**unconfirmed**). Whether `strict` is enough for the rest of the driver is not yet known.

**Next.** Translate the guest's linear address for string port I/O when `CR0.PG` is set (`WHvTranslateGva` is already bound in
`hvmkit-sys`), page by page, ending the run as now when a page does not translate; a failing test first. String MMIO with
paging on stays refused until something hits it.

### 16.13 With paging-on string I/O, `ext2fs` reads the disk (2026-12-21, one partition, owner's word in chat)

The command of 16.12 on a release build of the tree committed as 5efe53a (string port I/O translates linear addresses), a
new 64 MiB image of zeros, `--ide-compat` `strict`. Four gates, and `cargo +1.85 check`, passed on a clean copy first
(2,803 passed, 0 failed, 106 ignored).

**Observed** on COM1:

    hd0: hvmkit ATA disk, 8063MB w/0kB Cache, CHS=16383/16/63
    Partition check (DOS partitions):
     hd0:hd0: recal_intr: status=0x51 { DriveReady SeekComplete Error }
    hd0: recal_intr: error=0x04 { DriveStatusError }
     unknown partition table
    start ext2fs: ext2fs: device:hd0: panic: get_hypermetadata: bad magic number 0 (should be 0xef53)

The run ended at the deadline with the kernel idle. The image was unchanged.

**Reading.** The whole path works: gnumach's IDE driver identifies the disk, reads it with `rep insw`, and `ext2fs.static`
gets the sectors and rejects them because a blank disk has no file system. This is the expected end of this rung; a real
root (R7) is now limited by having an image, not by the monitor, as far as this run goes. Writes were not exercised.

**Two things seen, not acted on.**

* The `recal_intr` errors are the driver's RECALIBRATE being refused by `strict`; `--ide-compat legacy` completes that
  command (not tried in this run).
* The driver reports 8063MB, `CHS=16383/16/63`, for a 64 MiB image. Those are the usual capped geometry values; whether the
  model's IDENTIFY data reports them for a small disk on purpose has **not been checked**.

### 16.14 A generated ext2 root mounts; boot stops in the exec handover (2026-12-21, one partition, owner's word in chat)

As 16.13 (same release build, 5efe53a's code, `strict`, `root=device:hd0`), with a 16 MiB ext2 image written by a throwaway
script in the session scratch directory, not committed: the whole disk, revision 1, 4 KiB blocks, no features, creator
Hurd, holding empty `lost+found`, `dev`, `etc`, `servers` and one text file. The script's on-disk layout is from memory
(**unconfirmed**); no file system checker was run on it.

**Observed** on COM1:

    start ext2fs: Hurd server bootstrap: ext2fs[device:hd0] exec
    ext2fs: ../../libdiskfs/boot-start.c:449: diskfs_execboot_fsys_startup: Unexpected error: No such file or directory.

(The console text runs the two lines together.) The run ended at the deadline with the kernel idle, and the image was
unchanged.

**Reading.** `ext2fs.static` accepted the superblock, mounted the root and began the server bootstrap, and the `exec` task
answered it. A lookup in the root then failed. The likely path is `/servers/exec`, the node the exec server is attached to,
which the image does not have (**unconfirmed**: from memory of the Hurd sources, not read here).

**Next.** Add an empty file `servers/exec` to the image and run again. No monitor change. Further missing paths are to be
expected after it, up to the point where real Hurd binaries are needed, which is where a disk supplied by the owner (Q3)
takes over.

### 16.15 With `/servers/exec`, the boot asks for `/hurd/startup` (2026-12-21, one partition, owner's word in chat)

As 16.14, with one change to the generated image: an empty regular file `servers/exec`.

**Observed** on COM1:

    start ext2fs: Hurd server bootstrap: ext2fs[device:hd0] exec
    Cannot find startup program `hurd/startup': No such file or directory
    ext2fs: ../../libdiskfs/boot-start.c:275: diskfs_start_bootstrap: Unexpected error: No such file or directory.

The image was unchanged and the run ended at the deadline with the kernel idle.

**Reading.** The exec handover of 16.14 now succeeds, which confirms that the missing node was `/servers/exec`. The next
thing wanted is a program. `/hurd/startup` is a real Hurd binary with its own libraries, which a generated image cannot
supply.

**Where the legacy target stands.** With the command line of 16.11 and a generated disk, gnumach, its IDE driver, `ext2fs`
and `exec` all run as far as a file system without Hurd programs allows. Going further needs a Hurd root file system: Q3, a
copy made by the owner outside `D:\hurd`, with its size and write policy, and the decision on refusing a `D:\hurd` path
(16.6). The disk model is read-only; whether a full boot needs writes is **not known**.

### 16.16 Direct boot of the installer: what `mini.iso` asks for (2026-12-21, download approved in chat, nothing run)

Downloaded with the owner's word from `cdimage.debian.org/cdimage/ports/latest/hurd-i386/20260314/mini.iso` to
`D:\temp\hvmkit-hurd-files\mini-20260314\` (outside the tree): 43,059,200 bytes, SHA-256
`e8400fa60f333854701eee82654be76b35651265fb9a18ca9e1b75977ad45767`. Debian's checksum files in those directories list the
netinst image but not this one, so **no published checksum was compared**.

**Read from `boot/grub/grub.cfg`**, the text install entry: `multiboot gnumach.gz TERM=mach-gnu-color`, then these modules:

    module --nounzip /boot/initrd.gz initrd '$(ramdisk-create)'
    module ext2fs.static ext2fs --multiboot-command-line='${kernel-command-line}' --host-priv-port='${host-port}'
        --device-master-port='${device-port}' --exec-server-task='${exec-task}' -T typed gunzip:device:rd0
        '$(task-create)' '$(task-resume)'
    module exec.static exec '$(exec-task=task-create)'

The single quotes are GRUB's own quoting and are removed by GRUB, which confirms 16.10: the module string must not carry
them. There is no `root=`, no ACPI or PCI arbiter module and no disk.

* `gnumach.gz`, `ext2fs.static` and `exec.static` are byte-identical to the files already used here.
* `initrd.gz` is passed compressed (`--nounzip`) and `ext2fs` inflates it itself (`gunzip:device:rd0`), so no inflate is
  needed in the monitor. Uncompressed it is 122,613,760 bytes, ext2 with 4 KiB blocks, and contains the strings
  `hurd/startup` and `servers/exec`.
* So the installer needs no disk copy (Q3) to get past 16.15. Whether 256 MiB is enough with a 117 MiB RAM disk, and
  whether the monitor's devices satisfy the installer, is **not known** until it is run.

**Next.** One run with the gzip file as a third, first module (`initrd $(ramdisk-create)`), `--multiboot-cmdline
"console=com0 TERM=mach-gnu-color"`, 512 MiB, no `--ide-disk`.

### 16.17 The installer's Hurd system starts from the RAM disk (2026-12-21, one partition, owner's word in chat)

The three modules of 16.16, `--multiboot-cmdline "console=com0 TERM=mach-gnu-color"`, 512 MiB, one CPU, no disk, no network,
`--timeout-secs 120`, release build of 5efe53a's code, one CR on stdin at 20 s.

**Observed** on COM1:

    rd0: 17334272 bytes @e1fa5000
    3 multiboot modules
    start ext2fs: Hurd server bootstrap: ext2fs[gunzip:device:rd0] exec startup proc auth.
    /usr/libexec/console-run: /dev/console: Read-only file system
    /usr/libexec/console-run: /hurd/term: Read-only file system
    /usr/libexec/console-run: /tmp/console: Read-only file system
    /usr/libexec/console-run: /hurd/term: Read-only file system
    /usr/libexec/console-run: Cannot start console terminal

The run ended at the deadline with the kernel idle.

**Reading.** The whole Hurd bootstrap runs: `ext2fs` inflates and mounts the RAM disk, then `exec`, `startup`, `proc` and
`auth`, and a user program (`console-run`). The read-only errors are **this run's own fault**: the `ext2fs` line kept
`--readonly` from the earlier disk command, and the menu of 16.16 does not have it.

**Next.** The same run without `--readonly`. A RAM disk is written in guest memory, so nothing on the host is writable.

### 16.18 The Debian GNU/Hurd installer runs (2026-12-21, one partition, owner's word in chat)

16.17 again without `--readonly`; nothing else changed.

**Observed** on COM1, in order: the Hurd bootstrap (`exec startup proc auth`), `Setting up translators: ... /hurd/pci-arbiter
/hurd/acpi /hurd/shutdown.`, `Creating device nodes: ...`, `syslogd, klogd`, then the installer's full-screen interface: a
"Low memory" notice, and after the one CR sent at 20 s (the screen appeared at about 34 s) the **"Select your location"**
dialog with its continent list, above a `screen` status line with `installer`, two shells and a log window. The run ended
at the deadline (138,581 exits, 120 s) with the kernel idle, waiting for input.

**Reading.** On this monitor the Hurd boots to an interactive program on the serial line, from the unmodified files of
`mini.iso`, with the legacy PC devices only: no disk, no network, no ACPI tables, no PCI. This is past every earlier stop
on this ladder. That the CR is what dismissed the notice is inferred from the order of events.

**Not shown.** No key other than CR has been sent; nothing was installed; the installer's memory notice says 512 MiB counts
as low. Installing would need a writable disk (the model is read-only) and probably a network card (none under
`--legacy-irq`): both are design decisions for the owner.

### 16.19 The installer takes keys: past location and keyboard, then a blank screen (2026-12-21, one partition, owner's word in chat)

16.18's command again, with a scratch driver that sends CR when the console looks settled, so every dialog gets its default.

**Observed** (the saved console replayed through a small terminal emulator): "Low memory", then **"Select your location"**
with the Africa country list, then **"Configure the keyboard"** with `American English` first. After the keyboard dialog the
installer window shows nothing but the status line until the 120 s deadline (172,261 exits).

**Not known.** Whether it was still loading components or had stopped: the log window was not looked at. The driver's idea of
"settled" was wrong (the console arrives in small pieces), so its nine CRs went out within a few seconds and some may have
been consumed by screens that were still drawing.

**Next.** A longer run, one CR per dialog, and a switch to the `log` window (`screen`'s window 4) to read what the installer
says it is doing. The console printer writes ESC as `.` in the `--follow` stream, which any screen reader must undo.

### 16.20 The installer stops in network configuration (2026-12-21, one partition, owner's word in chat)

The installer again for 300 s (the owner approved the longer run), one CR per settled dialog, with `screen`'s log window
read about once a minute.

**Observed.** Four CRs answered "Low memory", the continent, the country (defaults: Africa, Algeria) and the keyboard.
`main-menu` then selected `console-setup-udeb`, `ethdetect` and `netcfg`; the last log line is
`19:48:07 netcfg[3469]: INFO: Starting netcfg v.1.202`. The log, read four more times up to 284 s, showed nothing newer and
the installer window showed no dialog. 252,655 exits.

**Reading.** 16.19's blank screen is `netcfg`, not a slow load. No network card is emulated under `--legacy-irq`. Why
`netcfg` neither asks nor gives up with none is **not known**; `ethdetect` returning without a complaint is also unexplained.

**Next.** Either look at what is waiting from the installer's shell window (`ps`), with no code change; or emulate a network
card gnumach's drivers know, which is new code and an owner decision.

### 16.21 The installer's shell works; the first question about `netcfg` is unanswered (2026-12-21, one partition, owner's word in chat)

The same boot and answers as 16.20 (four CRs, 512 MiB, no disk, no network, 300 s), then, 100 s after the last answer, the
driver switched to `screen`'s window 2 (a shell) and typed commands.

**Observed.** The shell is BusyBox v1.37.0 (Debian 1:1.37.0-6) `ash`; it takes keys and prints. `ps -ax` was refused
(`invalid option -- 'a'`, usage `ps`), so no process list was read. `tail -n 15 /var/log/syslog` ended, at 21:03 on the
status clock, with `21:02:06 main-menu[3261]: INFO: Menu item 'netcfg' selected` and `21:02:06 netcfg[3469]: INFO: Starting
netcfg v.1.202`: nothing from `netcfg` in the 57 s after it started, and the earlier lines show the answers recorded
(country `DZ`, locale `C`). The run ended at its deadline (exit 0).

**Reading.** Confirms 16.20 by a second route: the log has nothing after `netcfg` starts. Still **not known** what it waits
on.

**Next.** One more run with plain `ps` (no options) in window 2, and perhaps `cat /proc/net/dev`-style checks if that
exists on Hurd; no code change. Otherwise the network-card question (new code, owner's decision).

### 16.22 `netcfg` is waiting on `netdde`, which runs out of memory (2026-12-21, one partition, owner's word in chat)

The same boot and answers as 16.20 and 16.21 (four CRs, 512 MiB, no disk, no network, 300 s), then in window 2 plain `ps`,
`ls /dev` and `cat /proc/net/dev`.

**Observed.** `ps` shows, besides the installer and its terminals, `udpkg --configure --force-configure netcfg`, `netcfg`,
`/hurd/pfinet -6 /servers/socket/26`, `/hurd/devnode -M /dev/net eth0` and `/hurd/netdde`, all in state S. Then `ls /dev`
(which looks at `eth0`) printed the start-up banner of a NetBSD rump kernel, `NetBSD 10.99.12 (RUMP-ROAST)` with
`total memory = unlimited (host limit)`, and then `vm_page warning: unable to recycle any page` (gnumach's message). The shell
did not return from `ls /dev` before the run ended, and the last command did not run. The clock in the window read Dec 22
4:04, so it is not tied to the host's time.

**Reading.** `netcfg` is not stuck on its own: it started `pfinet`, a device node for `eth0` and `netdde` (the Hurd's network
drivers, taken from NetBSD), and `netdde` is where it waits. The page warning says gnumach has no page to give while the
rump kernel starts; with 512 MiB and the installer's RAM disk (122,613,760 bytes) already resident that is plausible, but it is
**not shown** that memory is the cause, only that the warning appears when `netdde` starts. Whether `netdde` would find a card
once started is a separate question: none is emulated.

**Next.** A run with more guest memory (the envelope allows 512 MiB; 1 GiB would be outside it and is the owner's call), or
the installer's `Low memory` mode already chosen (it was: the first dialog), or skipping network setup from the installer's
menu. No code change is implied by any of them.

### 16.23 The same installer with 1 GiB: a different dialog sequence, and the run ended before `netcfg` (2026-12-21, one partition, owner's word in chat)

The 16.22 boot with `--mem-mib 1024` instead of 512 (the owner's word for 1 GiB, given in chat for this one run), 300 s, the same driver.

**Observed.** The boot log reports `DIRECTMAP 219136 pages (856M)` and `HIGHMEM 38912 pages (152M)`. The installer did **not** show the
"Low memory" notice, so the first dialog was "Select a language" (list `C`, `English`), and three CRs were answered by
140 s: the language, the country and the keyboard. The keyboard dialog was still the one on screen at 140 s; the run ended
at its deadline (300 s) with the driver having sent only three CRs, so its step that opens window 2 (which waits for a
fourth) never ran. `vm_page warning: unable to recycle any page` does not appear in this run's console stream, and neither
does any line from `netcfg` or `netdde`, because the log window was not read. The end-of-run state shows processor 0 in user mode
(cpl 3, paging on) with 20,462 legacy interrupts injected and 19,963 deferred.

**Reading.** **Inconclusive** for the question of 16.22. The absence of the warning is not evidence that memory was the
cause, since the run may not have reached `netdde`. What it does show is that the installer's path depends on the memory it
is given (the low-memory mode is skipped), and that the dialogs took longer in wall time at 1 GiB: the keyboard dialog
came at 140 s, against 38 s at 512 MiB.

**Next.** The same run with the driver changed to expect three dialogs (not four) before opening window 2, and a longer
deadline (it would be beyond the 300 s the owner approved, so the owner's word first); or accept 512 MiB and test `netdde`
alone from window 2 with `ps` and the syslog.

### 16.24 With 1 GiB `netdde` still stops after the rump kernel's first lines; memory is not the cause (2026-12-21, one partition, owner's word in chat)

The 16.23 boot (`--mem-mib 1024`, no disk, no network) for 420 s (the owner's word in chat), three CRs (language, country,
keyboard, at 18, 82 and 166 s), then window 2 at 274 s with `ps`, `tail -n 8 /var/log/syslog` and `ls /dev`.

**Observed.** `ps` shows the same set as 16.22: `udpkg --configure --force-configure netcfg`, `netcfg`,
`/hurd/pfinet -6 /servers/socket/26`, `/hurd/devnode -M /dev/net eth0` and `/hurd/netdde`, all state S. The syslog ends with
`main-menu: Menu item 'ethdetect' selected` and `'netcfg' selected` at 04:17:04 and `netcfg[3605]: INFO: Starting netcfg
v.1.202`, with nothing later (the screen was read at 04:18, so at least 56 s). `ls /dev` printed the same NetBSD rump
banner as 16.22 and stopped at `kern.module.path=/stand/i3...`; the screen was captured before the line ended, the shell did
not return, and no `vm_page warning` appears anywhere in this run's console stream (0 matches).

**Reading.** The 16.22 guess is **refuted for the warning, not for the stall**: with 1 GiB the warning is gone and the rump
kernel still prints nothing after `kern.module.path` for the rest of the run. So `netdde` waits for something other than
free pages. Which thing is **not known**; the rump kernel's next step after the module path would be probing its buses, and
whether it reaches a PCI configuration read or an interrupt we do not deliver was not looked at. No network card is emulated.

**Next.** Reading the rump start-up path of `netdde` (static, in `D:\temp\hvmkit-hurd-files`, no run) to see what follows
`kern.module.path`; or give the guest a card its drivers know (new code, the owner's decision).

### 16.25 What `netdde` is, and a correction to 16.22 and 16.24 (2026-12-21, static reading, no run)

Read: `hurd/netdde` (2,204,596 bytes) extracted with 7-Zip from the raw ext2 of `initrd.gz` of `mini.iso` into
`D:\temp\hvmkit-hurd-files\nd\` (outside every repository); the 122 MB raw image was deleted after the extraction. Only the
strings were read, no decompilation.

**Correction.** 16.22 and 16.24 say that `ls /dev` started the NetBSD rump kernel through `netdde`. The strings say
otherwise: `netdde` is the Hurd's **DDE-Linux 2.6** network driver server (`libdde-linux26`, `libddekit/pci.c`), not a rump
user, and the initrd holds the rump libraries for the *disk* translator `hurd/rumpdisk` (`librumpdev_ata`, `_piixide`,
`_ahcisata`, `_umass`, `_pci`...). The installer's device-node list names `rumpdisk` among the translators `ls /dev`
visits, so the banner is most likely `rumpdisk` starting, **not** `netdde`. This is an inference from names, not a
run: `ps` before and after `ls /dev` would show it. The `vm_page` warning at 512 MiB was likewise seen after `ls /dev`, so it
is not tied to `netdde` either. What 16.22 and 16.24 observed (`netcfg` has started `pfinet`, a device node for `eth0` and
`netdde`, and logs nothing for minutes) stands; the rump banner and `rumpdisk` are a **second** stall, in a program that
`netcfg` does not wait for.

**What `netdde` contains.** Drivers compiled in (from the source paths in its strings): `3c59x`, `8139cp`, `8139too`,
`atl1c`, `atl1e`, `atl2`, `e1000`, `e1000e`, `igbvf`, `ixgb`, `ne2k-pci`, `netxen`, `ns83820`, `r8169`, `sc92031`, `skge`,
`sky2`, `smsc9420`, `starfire`, `tc35815`, `tehuti`, `tg3`, `de2104x`, `xircom_cb`, `vmxnet3`, `yellowfin`, with `pcnet32`,
`e100`, `tlan` and others named in message strings. It imports `libpciaccess` (`pci_system_init`) and asserts on
`ddekit_pci_buses`/`ddekit_pci_devs` in its own PCI code, so what it needs from the machine is a PCI bus with an Ethernet
function it knows, found through `pci-arbiter` (`/servers/bus/pci`, `hurd/pci-arbiter` is in the initrd).

**Reading.** With no PCI network function in the guest, `netdde` probes and finds nothing; whether it then waits instead of
exiting, and on what, is **not known**. Our PCI host exists only with `--net-*`/virtio options that the legacy path does not
combine; which PCI devices `pci-arbiter` sees in this run was not looked at.

**Next, an owner decision.** To give `netcfg` something to find, emulate one function that `netdde` already has a driver
for. The cheapest candidates from the list are an NE2000 PCI (`ne2k-pci`, programmed I/O, small register set) or an Intel
`e1000` (the best-known, much larger); both are new code in a model crate and are not started.

### 16.26 Plan: an NE2000 PCI card for the legacy target (2026-12-21, a plan only: no code, no run)

The owner chose NE2000 (Q8 of `docs/hurd-plan.md`, section 8; ROADMAP row `hurd.nic`). This section fits that row to what 16.25
found and to what the tree has; it does not replace `docs/hurd-plan.md` section 8 or `docs/ethernet-nic-plan.md`.

**What the tree already has.** The frame side: `hvmkit-netport::SwitchPort`, the in-process switch (`hvmkit-netswitch`) and
the protocol peer (`hvmkit-netpeer`: ARP, ICMP echo, DHCP), used by virtio-net today with no host network.
A pure PCI model (`hvmkit-pci`: `PciBus`, `Function`/`FunctionBuilder`, BARs, `BarHandler`) and `PciHost`, which answers the
configuration ports and BAR memory for virtio functions. What it lacks, as ROADMAP `hurd.nic` already says, is **I/O BAR
routing** (only the configuration ports are routed), and `--multiboot-kernel` refuses every PCI option
(`cli.rs`, the combination check), so a Multiboot guest today sees an empty bus or no bus (which of the two the legacy path
installs was not checked here).

**What 16.25 adds.** `netdde` reaches PCI through `libpciaccess` and `ddekit_pci`, and has `ne2k-pci` among its drivers. The
register set and the PCI id of the card it matches are **not read from a source**: the catalogue has no DP8390 or RTL8029
document (`nicdocs` was not served; `docs/hurd-plan.md` says the same). Two ways to a source, either needing the owner's word:
read the driver's own code in the extracted `netdde` with Ghidra (static, no run), or a datasheet the owner supplies. Until
then every register, the PCI id (`10ec:8029` is from memory) and the 16 KiB on-card buffer layout stay **unconfirmed**.

**Steps, each ending in tests that run without a partition.**

0. *(Optional, needs a run: one partition, the installer's shell.)* `lspci` and `ls /servers/bus` in window 2, to see whether
   `pci-arbiter` ran and what the guest finds on the bus today. It decides whether the stall in 16.22 to 16.24 is "no card
   found, then waits" or earlier. No code change.
1. *Source the card.* Read `ne2k-pci` and the 8390 core in `netdde` (strings are in 16.25; decompilation would be new) to list
   the PCI ids it probes, the registers it touches in order, the remote-DMA protocol and the receive-ring page arithmetic;
   record each with its address in the binary and mark what was only inferred.
2. *The model, pure.* A new crate (name for the owner: `hvmkit-nic-ne2k`, no `unsafe`, no dependency but `hvmkit-pci` for
   the function builder): the 8390 register pages 0 to 2, the 16 KiB buffer, remote DMA through the data port, the receive
   ring, transmit to a bounded frame queue, a PROM with the MAC. Every length a guest gives (transmit byte count, remote DMA
   count, ring boundary pages) is checked against the buffer before any copy, with a counter for each refusal (AGENTS.md: a
   new cap needs a counter and a test that fails first). Tests: reset and PROM read, a frame out, a frame in, a
   wrap-around, and a hostile-guest file in the style of `hvmkit-virtio/tests/fuzz_ata.rs`.
3. *PCI wiring.* The function with BAR 0 as an I/O range, I/O BAR routing in `PciHost` (the part ROADMAP names), and the
   interrupt line and pin set so the guest's `pci_dev->irq` is a pin the 8259 pair already delivers (the PIC path of
   `vm::extint` exists; which line a Hurd driver reads from configuration space, and who would write it with no firmware, is
   **unknown** and is the first thing to settle in step 1).
4. *The join.* The model owns one `SwitchPort` (`send` for transmit, `take` for receive) and the peer answers ARP and ICMP in
   memory, checked by a test with no guest: ARP request in, reply out through the model.
5. *The command line.* One opt-in flag, off by default, with `--legacy-irq` and `--multiboot-kernel` required (a usage error
   otherwise), written so that the Linux path and every existing golden stay unchanged; `resolved_config_snapshot` goldens
   change with any new `VmConfig` field, so they are regenerated in the same commit and the diff is read.
6. *One run.* The 512 MiB installer boot of 16.20 with the card, no host network (the in-process peer only), 300 s, read in
   window 4 and window 2 as before; then a second look at whether `netcfg` asks for an interface or gives up. Needs the owner's
   word in chat.

**Cost and risk, said plainly.** Steps 1 to 5 are code (a few hundred lines for the model, less for the wiring) and may be
done in this session once the owner says so; step 1 comes first because the whole plan stands on the card's real behaviour,
which nothing here has read. If the driver's probe needs something the legacy path does not give (a PCI bus that
`pci-arbiter` can enumerate, a card interrupt the guest can route), the card alone will not end the stall.

**Not decided.** The crate name and flag spelling; whether to give the card a fixed MAC (the virtio-net `NET_MAC` is
`02:00:...`); whether the peer's DHCP should hand out an address on this port. All are the owner's.

### 16.27 Which NIC candidates have a served source (2026-12-21, searches only, no run, no code)

The owner suggested fanning out for any candidate card we have documentation for. Checked with the `primarysource` tools:
`primarysource_collections` serves 38 collections, none a NIC datasheet collection (`nicdocs` and `nicsrc`, named in
`docs/ethernet-nic-plan.md`, are still not served). Searches for the DP8390/NE2000, RTL8139, PCnet, tulip/21140 and e1000
names in `chm`, `info`, `man`, `msdocs` and `openspecs` found nothing about those chips (the hits were unrelated; `openspecs`
returned none; `msdocs` mentions only Hyper-V's "legacy network adapter" without naming a chip). `ieee802` has no 802.3
(`802.1X-2020` and `802E-2020` only), so the Ethernet frame and FCS rules are not there either. The one NIC with a served
specification is **virtio-net** (`virtio`), and `netdde` has **no** virtio driver (0 matches for `virtio` in its strings),
so that specification cannot make the installer's network work.

**Reading.** There is no documentation-backed candidate to fan out on. The card's behaviour can only come from the driver
code in `netdde` (16.26 step 1) or from a datasheet the owner supplies. Ghidra is one shared instance, so several readers
at once would switch each other's current program; reading drivers one after another (or one subagent per driver, one at a
time) is the safe form.

### 16.28 What `netdde`'s NE2000 driver does, read from the binary (2026-12-21, static Ghidra reading, no run)

Step 1 of 16.26 for the NE2000: `hurd/netdde` imported into the shared Ghidra project as `/hurd/netdde` (x86 32-bit, base
`0x08048000`; the first analysis found 216 functions, a second `reanalyze` 4,326; the program stays in the project and the
current program was put back to `webauthn.dll`). Functions are unnamed (`FUN_...`); the names below are mine, from the strings
they print. Every statement is **from decompile**; no datasheet was read and nothing was run, so an interpretation of a register
by its usual 8390 name is **unconfirmed** and marked "reading".

**The PCI side.** The driver struct (`name` at `0x8247fe8`, string `ne2k-pci`) has probe `FUN_081878ba` and an id table at
`0x8248060` of 28-byte entries, subvendor and subdevice `0xffffffff`: `10ec:8029` (RealTek RTL-8029, `driver_data` 0),
`1050:0940` (Winbond 89C940), `11f6:1401` (Compex RL2000), `8e2e:3000` (KTI ET32P2), `4a14:5000` (NetVin NV5000SC),
`1106:0926` (Via 86C926), `10bd:0e34` (SureCom NE34), `1050:5a5a` (Winbond W89C940F), `12c3:0058` (Holtek HT80232),
`12c3:5598` (Holtek HT80229), `8c4a:1980` (Winbond W89C940, misprogrammed); then the zero entry. The chip-name table at
`0x8261220` (name, flags) gives the RTL-8029 flags `0x40`, and **bits 0x4 and 0x8 of the flags choose the data-port width**; the
RTL-8029 has neither, so its data port is read and written in 32-bit units.

**What the probe needs, in order (`FUN_081878ba`).** BAR 0 must be an I/O range (flag bit 0 set) and a region of **0x20
bytes** is requested there; otherwise it logs `no I/O resource at PCI BAR #0` and fails. Then, with `base` the BAR:

1. `in(base+0)`; the value `0xff` means no card (it then fails without writing anything).
2. `out(base+0, 0x61)`; read `base+0xd` and keep it; `out(base+0xd, 0xff)`; `out(base+0, 0x20)`; read `base+0xd` twice and
   **require the second read to be 0**; otherwise it writes the saved values back and fails. Reading: a page-1 register
   keeps a written value and the page-0 counter at the same offset is cleared by a read.
3. Reset: `x = in(base+0x1f); out(base+0x1f, x)`, then poll `in(base+7)` until bit 7 is set, within about 2 timer ticks, else
   `Card failure (no reset ack)`; then `out(base+7, 0xff)`. Reading: `0x1f` is the reset port and `7` the interrupt status.
4. Thirteen (value, offset) writes, from the table in the probe: `0x21->0x00`, `0x49->0x0e`, `0x00->0x0a`, `0x00->0x0b`,
   `0x00->0x0f`, `0xff->0x07`, `0x20->0x0c`, `0x02->0x0d`, `0x20->0x0a`, `0x00->0x0b`, `0x00->0x08`, `0x00->0x09`,
   `0x0a->0x00`. Reading: stop, word-wide DCR, clear byte counts and interrupt mask and status, monitor and loopback modes,
   then a 32-byte remote read from address 0 started.
5. The 32 bytes are read from the data port `base+0x10` (32 byte reads when the flags have no 0x4, four dword reads when
   they do) as the station PROM; the **first six bytes become the MAC address**. Then `out(base+0xe, 0x49)`.
6. The driver records the page layout: a transmit start page `0x40`, a receive start page `0x4c` and a stop page `0x80`
   (`0x60` when flag bit 8 is set). Reading: pages are 256 bytes, so the buffer is `0x40` pages, 16 KiB, as `docs/hurd-plan.md`
   expected.
7. It registers the device and prints `<chip name> found at <base>, IRQ <n>, <mac>`. The `IRQ` is the PCI device's interrupt
   field (the value the PCI layer read from configuration offset `0x3c`, **reading**, not checked).

**Data paths.** Block input (`FUN_080d3ea0`): `out(base,0x22)`, remote byte count to offsets `0x0a`/`0x0b`, remote start
address to `0x08`/`0x09`, `out(base,0x0a)`, then `count>>2` dword reads from the data port (with a rounding of the count up to
a multiple of 4 when flag 0x4 is set), then `out(base+7, 0x40)` (acknowledge remote-DMA complete). Block output
(`FUN_080d4060`): `out(base,0x22)`, `out(base+7,0x40)`, byte count and start address, `out(base,0x12)`, dword writes to the
data port, then **polls `in(base+7)` for bit 0x40 within about 2 ticks** and on a timeout logs `timeout waiting for Tx RDC`
and resets the card. The ring header read (`FUN_080d3df0`) is the same read with a count of 4. Reset (`FUN_080d3fd0`) is the
`0x1f` port as in step 3, with the same bit-7 poll and the log line `ne2k_pci_reset_8390() did not complete`.

**Not read.** The 8390 core that these routines are hooked into (the open, start, receive-ring walk, transmit start and the
interrupt handler, entered through the function pointers the probe stores) was not decompiled. So the model's transmit-page
start, the receive-ring pointers (page-0 `BNRY` and page-1 `CURR`), the interrupt-status bits it expects and the multicast
filter writes are still **unknown**. They are the next reading, before step 2 of 16.26.

**A note from the owner.** The owner observed that the e1000 is also very well supported by Windows. That is **unconfirmed here**
(no source read), but it matters for the choice: `netdde` has an `e1000` driver too (16.25), so one e1000 model could serve the
Hurd, Linux and Windows targets, where an NE2000 serves only the Hurd. The cost is a larger model (descriptor rings in guest
memory, DMA, an EEPROM and a PHY) and no served datasheet (16.27); the same kind of reading of the driver would stand in for it.
Which card is the owner's decision (`docs/hurd-plan.md` Q8).

### 16.29 What `netdde`'s e1000 driver needs, read from the binary (first pass) (2026-12-21, static Ghidra reading, no run)

The same imported program as 16.28 (`/hurd/netdde`; the current program was put back to `webauthn.dll` afterwards). The driver
is the Linux 2.6 `e1000` (its own strings say `e1000_probe`, `e1000_sw_init`, `e1000_init_hw_struct`). Everything is **from
decompile**; register names are mine from the usual Intel names and are **unconfirmed** without the datasheet, which is not
served (16.27).

**Matching.** The `pci_driver` is at `0x82458a0` (name `e1000` at `0x8245d84`, probe `FUN_0817ed99`, id table `0x8245940`).
The table has 36 Intel (`8086`) device ids: `1000 1001 1004 1008 1009 100c 100d 100e 100f 1010 1011 1012 1013 1014 1015 1016
1017 1018 1019 101a 101d 101e 1026 1027 1028 1075 1076 1077 1078 1079 107a 107b 107c 108a 1099 10b5`. The id to MAC-type map
(`FUN_080889d0`) sends `100e` (the 82540EM that QEMU and VMware-style emulators present) to **type 5**, with `1015 1016 1017
101e`; `100f` and `1011` to type 6; `1010 1012 101d` to type 8; `1076 1077 1078 107c` to 11 (`1075` to 13). Type 5 is the
smallest family in the table that is not a first-generation part.

**Probe, in order.**
1. The ids in the set `{1008, 1009, 100c..., 1076..1078, 107c...}` select the *I/O and memory* BAR mask (`0x300`) and
   `pci_enable_device`; the rest select memory only (`0x200`). By the bit test in the code (`0x61fff3` shifted by `id-0x1008`),
   **`100e` is in the first group**, so it expects both an I/O BAR and a memory BAR.
2. It maps the memory BAR (`FUN_08168cf0(dev, 0, ...)`, the register block) and, for the first group, takes the first BAR
   with the I/O flag as its I/O base. DMA masks: it tries 64-bit then 32-bit (`No usable DMA configuration, aborting` if neither).
3. It allocates its tables, reads the EEPROM parameters, resets the device, **validates the EEPROM checksum**
   (the error text computes `0xBABA - sum` of the first 63 words, so a valid image sums to `0xBABA` over words 0..0x3f),
   then reads the **MAC address from EEPROM words 0, 1, 2** (each word low byte first). A first byte with bit 0 set, or six
   zero bytes, logs `Invalid MAC Address` but the probe continues. A bad checksum logs the long "EEPROM Checksum Is Not Valid"
   block, **zeroes the MAC** and continues.
4. It prints `(PCI:33MHz:32-bit) <mac>` and registers `eth0` (name pattern `eth%d`).

**Reset (`FUN_08089840`).** Writes `0xffffffff` to register `0xd8` (interrupt mask clear), `0` to `0x100` (receive control),
`8` to `0x400` (transmit control), sleeps 10 ms, then sets bit `0x04000000` of register `0x0` (the device reset bit), sleeps 5 ms
and, for the older types, writes bit `0x2000` of `0x18` and sleeps again; it writes `0xd8` once more at the end. Reading: `0xd8`
is the interrupt mask clear, `0x0` the device control, `0x18` the extended control.

**The EEPROM interface the driver uses (type 5).** Not the EEPROM-read register (`0x14`) but **bit-banging**: `FUN_0808ad30`
requests access (`FUN_080884c0`), then for each word shifts out two command groups and shifts in 16 bits
(`FUN_08088570`, `FUN_080887a0`, `FUN_08088630`), then releases it (`FUN_08088700`). The size comes from register `0x10` bit
`0x200`: **set means 256 words and 8 address bits, clear means 64 words and 6**. The bits of register `0x10` that the helpers
toggle (clock, select, data in, data out and the request and grant bits) are **not read yet**.

**Not read yet.** The EEPROM helper bit values; the PHY access (type 5 may use the MDIC register `0x20` or bit-banging);
`e1000_configure` and `e1000_setup_*_resources` (the receive and transmit descriptor ring registers, buffer sizes and the
receive control bits); the interrupt cause register and its bits (the guest's interrupt line comes from `pci_dev->irq` as
with the NE2000); link status reporting (`STATUS`, `0x8`). These decide the size of a model; the size is not estimated here.

**Comparison with the NE2000 of 16.28.** The e1000 needs a 128 KiB memory BAR of registers plus an I/O BAR for this id, a
bit-banged EEPROM that the probe checksum-validates, a PHY, and descriptor rings in guest memory. Everything it does to the
guest's memory is DMA, so an e1000 model needs guest-memory access and the bounds and counter discipline of
`hvmkit-virtio`; the NE2000 needs none. In return one model (the `1000..10b5` ids) would serve Linux, the Hurd and, if the
owner's remark that Windows supports it holds, Windows. The choice stays the owner's (`docs/hurd-plan.md` Q8).

### 16.30 The e1000 driver in `netdde`, second pass: EEPROM bits, PHY, rings, interrupts (2026-12-21, static Ghidra reading, no run)

Continues 16.29 (same program `/hurd/netdde`, current program restored to `webauthn.dll`). All **from decompile**. Register
names are mine from the usual Intel names, **unconfirmed** without the datasheet (not served, 16.27); the numbers (offsets, bit
values) are what the code writes or tests. Functions are `FUN_...` addresses of that program, so a reader can check each.

**EEPROM bit-banging, register `0x10` (EECD).** Bits as the helpers use them: `0x1` clock, `0x2` chip select, `0x4` data in
(to the EEPROM), `0x8` data out (from it), `0x40` request, `0x80` grant. Acquire (`FUN_080884c0`, types above 4 only): set `0x40`,
wait up to 1000 x 5 us for `0x80`, else clear `0x40` and fail; then clear `0x1|0x4` and set `0x2`. Shift-out (`FUN_08088570`):
for each bit, MSB first, put it on `0x4`, raise `0x1`, lower `0x1`, each step after the delay in the adapter (50 us for the
type-5 family, from `FUN_0808c330`); shift-in (`FUN_080887a0`): 16 times raise `0x1`, sample `0x8`, lower `0x1`. Per word the
driver does two shift-outs then one 16-bit shift-in, with a chip-select pulse between words (`FUN_08088630`) and a release at the
end (`FUN_08088700`: clear `0x1|0x2|0x4`, then clear request `0x40`). The two shift-out groups are, by the sizes that
`FUN_0808c330` stores, a **3-bit opcode and a 6- or 8-bit address** (the Microwire read, `110` then the word address); the
actual argument values are hidden by the register calling convention in the decompile and are **unconfirmed**. The size is
the `0x200` bit of `0x10` (set: 256 words and 8 address bits; clear: 64 words and 6).

**PHY, register `0x20` (MDIC), for type 5 and above (`FUN_08088c10`).** Read: write `((reg & 0x1f) << 16) | 0x08200000`
(opcode read in bit 27, PHY address 1 in bits 21 to 25), then poll up to 64 x 50 us for bit 28 (ready); bit 30 set means error;
the data is the low 16 bits. The write path (opcode write) was **not read**. Types below 4 bit-bang the MDIO pins through the
control register instead; not relevant to `100e`. `e1000_open` also reads PHY register 0 and writes it back with bit 11
(`0x0800`, power down) cleared.

**Open (`FUN_08092bc0`).** In order: set up the transmit ring, the receive ring (guest memory), clear PHY power-down,
`FUN_08091160` (configure), request the interrupt (`pci_dev->irq`, offset `0x16c` of the PCI device; the PCI layer's value),
then write **`0x9d` to `0xd0` (interrupt mask set)** and `0x4` to `0xc8` (interrupt cause set) to force a link-status
interrupt. `0x9d` is `0x1 | 0x4 | 0x8 | 0x10 | 0x80`.

**Configure (`FUN_08091160`) for type 5 (`> 2`): transmit.** `0x3800` TDBAL = ring address, `0x3804` TDBAH = 0, `0x3808` TDLEN =
`descriptors << 4` (16-byte descriptors), `0x3810` TDH = 0, `0x3818` TDT = 0, `0x3820` TIDV, `0x382c` TADV (types above 4),
`0x410` TIPG = `0x00602008` (`0x00602009` for fiber), `0x400` TCTL = old value with bits `0xff0` cleared (`& 0xfffff00f`), then
`| 0x010000f8`. TCTL bit 1 (enable) is not in that constant: **where the transmitter is enabled was not read**. The descriptor
command bits the driver ORs into every transmit descriptor: `0x01000000` end of packet, `0x02000000` insert FCS, `0x08000000`
report status (`0x80000000` delay when `TIDV` is non-zero). So descriptors are the **legacy 16-byte format**.

**Configure: receive (`FUN_0808d860`, `FUN_0808d910`).** RCTL (`0x100`) gets enable `0x2` and broadcast accept `0x8000`
(`0x8006` when the promiscuous flag is set), the multicast-offset field in bits 12 and 13, long-packet enable `0x20` for an
MTU of 1501 or more, and a buffer size by the adapter's setting: 2048 bytes as the default (BSIZE bits clear), 4096 =
`0x2030000`, 8192 = `0x2020000`, 16384 = `0x2010000` (bit 25 is the extension). Then RCTL is cleared of enable, and
`0x2820` RDTR, `0x282c` RADV (types above 4), `0xc4` ITR (if set), `0x2808` RDLEN = `descriptors << 4`, `0x2804` RDBAH = 0,
`0x2800` RDBAL, `0x2810` RDH = 0, `0x2818` RDT = 0 are written, `0x5000` bit `0x200` set according to the receive-checksum
option, and RCTL is restored with enable. The driver then posts buffers by writing **RDT** (`0x2818`) through its
`alloc_rx_buffers` callbacks (`FUN_0808e750`, `FUN_0808e480`). The model must therefore read legacy 16-byte
receive descriptors from `RDBAL + 16 * RDH`, write back length and status, and honour RDT as the software tail.

**Interrupt handler (`FUN_0808df20`).** Reads **ICR `0xc0`** (the read clears it, as the driver relies on). If bit `0x40` is set
(overrun) it clears RCTL enable, zeroes the receive ring bytes and `0x2810`, restores RCTL and counts a drop. If bits `0x4 | 0x8`
are set it schedules the link watchdog. It writes `0xffffffff` to **IMC `0xd8`** and defers the work (a polling thread in this
DDE port); when the poll finishes the driver writes `0x9d` to IMS `0xd0` again. So the model's interrupt line must be
**level**: asserted while `ICR & IMS` is non-zero, cleared by the ICR read and by IMC. The 8259 pair of this project injects
vectors (`vm::extint`); whether a level source on a PIC pin works as the guest expects (the guest unmasks and EOIs the pin) is
**not known** and needs a test with the PIC model.

**Registers the minimal model must answer**, from everything above: `0x0`, `0x8`, `0x10`, `0x18`, `0x20`, `0xc0`, `0xc4`, `0xc8`,
`0xd0`, `0xd8`, `0x100`, `0x400`, `0x410`, `0x2800` to `0x2820` and `0x282c`, `0x3800` to `0x3820` and `0x382c`, `0x5000`, the
receive-address array (`RAL`/`RAH`, `0x5400` for the station address, offset **not verified**), the multicast table and the VLAN
filter table written by `set_rx_mode` and `FUN_0808e370` (**not read**), and an I/O BAR with an address/data window (the
probe records an I/O base for `100e`; whether the driver ever uses it for this type was not checked).

**Not read.** The link watchdog and link-status decode (STATUS `0x8` bits, `check_for_link`); the PHY write opcode; where TCTL
enable is set; `set_rx_mode` (promiscuous, multicast hash, receive addresses); how `xmit` fills and kicks a descriptor (the
`TDT` write) and how it reclaims one (the status write-back bit); the `FUN_08088930` PHY helper. None of these is guessed.

**Reading.** The size of an e1000 model is now bounded: the registers above, a Microwire EEPROM with a PHY behind MDIC, two
legacy-descriptor rings with the bounds and counters of 16.26 step 2, a level interrupt. It is clearly larger than the NE2000
of 16.28 (no guest-memory access there), and the driver reading is no substitute for an Intel datasheet where the register
fields are more than a code path shows. The choice is still the owner's (Q8).

### 16.31 The two card models, built and merged (2026-12-21, no partition run)

The owner asked for both cards to be implemented. Two subagents each wrote one module of a new crate, `hvmkit-nic-legacy`
(scaffold `9111d56`), in isolated worktrees on disjoint files: the NE2000 (`d200f9e`) and the e1000 (`e288ef3`), merged into
`main` as `f34eb99`. Their reports are their own words; what this session checked is the gate on a clean `git archive HEAD` copy of
`f34eb99` with its own target directory: `cargo fmt -p hvmkit-nic-legacy --check`, `cargo clippy -p hvmkit-nic-legacy
--all-targets -- -D warnings`, `cargo test -p hvmkit-nic-legacy` (13 unit, 6 + 8 + 8 + 7 + 2 for the NE2000 tests files, 22 + 29 + 2 for the
e1000 files: 97 passed, 0 failed), `cargo doc --no-deps` and `cargo +1.85 check --all-targets` all exit 0. The workspace-wide gates
were **not** run, so the other crates are not re-checked here. Neither model is wired anywhere: no `PciHost` routing of I/O BARs, no flag, no run.

**NE2000 (`ne2k`).** Read from `netdde` in this round, beyond 16.28: the 8390 initialisation `FUN_080548a0` (CR `0x21`, DCR `0x49`,
RBCR 0, RCR `0x20`, TCR 2, then the page registers, CURR, ISR `0xff`, IMR 0) and the multicast routine `FUN_08054760` (CR `0x60`, eight MAR
bytes at page-1 offsets 8 to `0xf`, hash byte `crc >> 29` and bit `(crc >> 26) & 7`). Still **unconfirmed (from memory)**: the
ISR bits other than `0x40` and `0x80`, the transmit start and the interrupt handler, the receive walk (header = status, next page, count),
the overflow behaviour (the model sets OVW and drops; the real chip halts the receiver until the driver recovers it), the multicast CRC
polynomial, the PROM layout beyond the six MAC bytes. Mutations tried by the agent: loosened transmit length cap, loosened ring-full check,
removed remote-count clamp; each made a named test fail.

**e1000 (`e1000`).** Read from `netdde` in this round, beyond 16.29 and 16.30: the watchdog `0x080936a0` (on link up it sets `TCTL |= 2`, which is where
the transmitter is enabled, then forces the RXDMT0 cause), `check_for_link` `0x0808a460` (PHY register 1 read twice, bit 2 is link, autoneg required),
speed and duplex from STATUS `0x08089090` (`0x80` 1000, `0x40` 100, `0x1` full), the PHY write `0x08088930` (`reg << 16 | data | 0x04200000`, ready
bit 28), the transmit path `0x0808f100` (legacy descriptors, `EOP|IFCS|RS` on the last, an optional context descriptor, buffers split at 4096) and
`set_rx_mode` `0x08090e20` (RCTL UPE `0x8`, MPE `0x10`, BAM `0x8000`, VFE `0x40000`; RAR at `0x5400` stride 8; MTA at `0x5200`, dword `hash >> 5`, bit
`hash & 31`). Still **unconfirmed (from memory)**: the Microwire details (opcode, dummy bit), PHY register values and ids, the STATUS and CTRL reset values,
the transmit write-back and padding, the receive descriptor layout and CRC accounting, the multicast hash, the RXDMT0 threshold, the I/O window
semantics and the subsystem ids. Not modelled: a frame that needs several receive descriptors (dropped and counted), RDTR and RADV timers, ITR,
offloads. Mutations tried by the agent: removed head/tail bound, removed address-wrap check, removed per-kick budget, ICR read that does not clear.

**What this does not show.** That a Hurd `netdde` finds, probes and drives either model is not shown: the models were written against a reading of the driver
and tested against a replay of that reading, so a test that passes proves consistency with the reading, not with the driver. The first real test is a partition
run of the installer against a wired model, which needs the wiring (I/O BAR routing in `PciHost`, a PCI bus and interrupt line the legacy path does not
give today, an opt-in flag, goldens) and the owner's word for the run. The level-interrupt question of 16.30 (a level source on an 8259 pin) is still open.

### 16.32 Plan: wiring the two cards into a legacy run (2026-12-21, a plan only: no code, no run)

The models of 16.31 are not reachable by a guest. This section lists what stands between them and a Hurd `netdde`, from reading the tree
(`vm/exits.rs`, `bus.rs`, `pci_host.rs`, `vm/config.rs`, `vm/monitor.rs`, `chipset_host.rs`, `hvmkit-chipset/src/pic.rs`, `cli.rs`).

**What a legacy run has today.** With no `PciHost` the monitor installs `EmptyPci` (`vm/monitor.rs`, `set_pci`): the configuration
ports answer an empty bus with only a host bridge at slot 0, so `pci-arbiter` and `netdde` already enumerate something, and find no NIC.
Port I/O goes through `vm/exits.rs`: a chipset claim first, then `PciHost::claims_port`, which is **only** `0xCF8..=0xCFF`, then
`PortBus::handle`. `check_multiboot` refuses `PciDevices`, `PciExtras` and a network backend with Multiboot ("the guest is given no ACPI
tables to find them"). The 8259 pair has an ELCR (`0x4D0`, `0x4D1`, level inputs; IRQ 11 is software-writable) and `ChipsetHost::sync`
already drives IRQ 4 and IRQ 14 to **line levels**, so a level device has a pattern to copy.

**Design choice.** Do not grow the virtio `PciHost`. Add a small `LegacyPci` in `hvmkit-monitor` (beside `empty_pci.rs`) that *replaces*
`EmptyPci` when a card is configured: a `PciBus` with the host bridge at slot 0 and the card at slot 1, answering the same
configuration ports. The virtio paths, `check_multiboot`'s PCI refusal and every existing golden stay as they are.

**Steps, each with tests that run without a partition.**

1. *BARs placed by the host.* A Multiboot guest gets no firmware, and `netdde`'s probe wants a non-zero I/O or memory range already in
   the card's BARs (the NE2000 probe fails with `no I/O resource at PCI BAR #0`; 16.28). So `LegacyPci` programs the BARs and the command
   register (I/O, memory, bus master) at construction, as a BIOS would: NE2000 I/O BAR in an unused port range (for example `0xC000`), e1000 BAR 0
   (128 KiB) in the existing 32-bit window (`pci_host::MEM32_BASE = 0xC000_0000`) and BAR 2 (I/O) beside it. **Inferred, not read:** that
   the Hurd's `pci-arbiter` reports what it finds in the BARs and does not assign them. The interrupt line register (offset `0x3c`) is preset
   to the chosen PC IRQ (for example 11) for the same reason. RAM must then stay below `0xC000_0000` (`ram_limit`, the existing rule for a PCI device).
   Tests: enumerate slots 0 to 31 as `pci-arbiter` would, size the BARs, check vendor/device/class and the preset BARs, the interrupt line and pin.
2. *Port routing.* `LegacyPci` claims the ports of its I/O BAR(s) **as the BAR registers say now** (a guest that rewrites a BAR moves the
   claim), in both places in `vm/exits.rs` (the single-port path and the string-port path that `answer_string_io` uses; the NE2000 driver
   moves its data with dword string transfers). Tests: a write to the BAR moves the claim; `in`/`out`/`rep ins`/`rep outs` reach the model; a port outside the BAR
   still reads as the bus reads it.
3. *Memory routing (e1000).* BAR 0 accesses reach `mmio_read`/`mmio_write` through the existing MMIO bridge, with a `GuestMemory` adapter over
   `hvmkit_sys::GuestMemory` (the `VirtioMem` pattern) so a TDT or TCTL write can read the ring. Tests: a descriptor ring in a test memory is drained
   through the bridge; a write outside the BAR is not claimed.
4. *Interrupt.* `ChipsetHost::sync` drives the card's IRQ to `irq_asserted()` (level), with the ELCR bit for that IRQ forced to level or at
   least set by the host (the guest may never write it; **not known**). Tests with the PIC model: assert, mask, EOI, deassert, re-assert; a
   masked line is not lost; the e1000 handler sequence (read ICR, write IMC, later IMS) produces one vector per event. This is the open question of 16.30.
5. *Frames.* A pump on the same cadence as the virtio pump moves frames both ways between the model and a host link: `take_tx` to the link,
   link frames to `receive`, with a per-pump budget and counters (`RunReport` lines printed only when non-zero so the default report is byte-identical).
   The link is the existing `hvmkit-netport::SwitchPort` (and `hvmkit-netpeer` for ARP, ICMP and DHCP) behind a tiny adapter trait, as virtio-net does
   through `NetBackend`. Tests: ARP request out, peer reply in, through the model, with no guest.
6. *Config and flags, all opt-in.* A `VmConfig` field (`legacy_nic: Option<LegacyNic>`, default `None`) with a `check_legacy_nic` that needs
   `legacy_pc` (so `--legacy-irq` and `--multiboot-kernel`), and one flag, `--legacy-nic <ne2000|e1000>`, a usage error otherwise. The existing
   `--net-switch`, `--net-peer` and `--net-dhcp` flags are refused with Multiboot today (a PCI/virtio option); they would be allowed only together with
   `--legacy-nic`. **Every golden in `crates/hvmkit/tests/golden/resolved_config/` changes with a new `VmConfig` field** (`resolved_config_snapshot`): regenerate them in the same
   commit and read the diff; `linux_golden.rs` and `linux_golden_cli.rs` must stay byte-identical.
7. *Gates.* The four gates and `cargo +1.85 check --workspace --all-targets` on a clean `git archive` copy, with the tree's other agents' edits out of it.
8. *One run, the owner's word first.* The 16.20 boot (512 MiB, one CPU, 300 s) with `--legacy-nic ne2000` first (the smaller surface), then `e1000`. What to look for
   is already printed by the drivers: `netdde`'s NE2000 path prints `RealTek RTL-8029 found at <io>, IRQ <n>, <mac>` (16.28), the e1000 prints
   `(PCI:33MHz:32-bit) <mac>` and `Intel(R) PRO/1000 Network Connection` (16.29); then whether `netcfg` shows its interface or DHCP dialog.

**Files touched** (so that a writer knows who else is in them): new `hvmkit-monitor/src/legacy_pci.rs` (+ `tests.rs`), `vm/exits.rs` (two arms), `vm/monitor.rs`
(`set_pci`), `chipset_host.rs` (one more level line), `vm/config.rs` (field and check), `vm/run_report.rs`/`report.rs` (non-zero counters), `hvmkit/src/cli.rs`
and `main.rs` (flag, link construction), the golden files and `docs/layout.md`. Other agents edit `cli.rs`, `main.rs`, `vm/` and the goldens; at the time of this plan the tree was clean, but
stage named files and read `git diff --cached`.

**Risks.** (a) The PIC may deliver a level line differently from what the e1000 handler assumes (16.30). (b) `netdde` may need more than a NIC
(ACPI or PCI interrupt routing tables; `pci-arbiter` is the only PCI path it uses, and the legacy path has no ACPI tables by design). (c) The
card models are consistent with a reading of the driver, not with the driver (16.31). (d) The first run may show a different stall, as the rump banner did in 16.24.

**Not decided (the owner's).** The names (`--legacy-nic`, the crate, the IRQ number), the fixed MAC, the I/O port range, whether two cards may coexist, and whether the run is
allowed.

### 16.33 Wiring steps 1 and 2 of 16.32: a PCI bus with the card, BARs placed, ports routed (2026-12-21, no partition run)

**What exists.** `hvmkit_monitor::legacy_pci::LegacyPci` (`crates/hvmkit-monitor/src/legacy_pci.rs`, tests in `legacy_pci/tests.rs`): a `PciBus` with the host bridge at slot 0
and one card at slot 3 (`CARD_SLOT`, the virtio host's first device slot). `PortBus::set_legacy_pci` installs it and removes the empty bus; the port bus asks it
first, so the configuration ports, a plain `in`/`out` and the string-I/O path (which already goes through `PortBus::handle`) all reach it with no change to `vm/exits.rs`.
Nothing constructs it yet: no `VmConfig` field, no flag, no monitor call (16.32 step 6), so every existing run is byte-identical. New dependency `hvmkit-monitor` on
`hvmkit-nic-legacy` (the models of 16.31); `layer_check.rs` lists the crate and the module as Platform and one dated module edge, `bus` to `legacy_pci`.

**What it does.** At construction it does what a BIOS would: writes the BAR (NE2000: I/O `0xC000`; e1000: BAR 0 memory `0xC000_0000` and BAR 2 I/O `0xC100`), sets
command to 7 (I/O, memory, bus master) and the interrupt line to IRQ 11, all through the bus's own configuration writes. It claims the card's ports **where the BAR is
now**, so a guest that moves a BAR moves the claim and one that clears the I/O enable bit silences the card. A BAR placed below port `0x100` or over the serial
range `0x3F8` to `0x3FF` is not claimed and is counted (`refused_claims`). `irq_asserted()` reports the model's level line; nothing reads it (step 4). The e1000's I/O window
is passed a zero-length memory, so a ring-register write through it is a counted memory fault in the model; its memory BAR is not routed (step 3).

**Tests (10, none starts a partition).** A scan of slots 0 to 31 finds the bridge (`1B36:0008`) and the card (`10ec:8029`) and nothing else; class, pin and line; BAR placement, size
probe and restore; the first steps of the driver's probe from 16.28 replayed through the port bus (id byte, reset ack, the 13-write init table, the PROM's first six bytes the MAC, read as
dwords); BAR move; I/O enable clear; the legacy-port guard; the e1000's two BARs and its I/O window against the model's own register read; the level line after a remote DMA; a seeded storm of
20,000 accesses of every width on both cards. Two mutations were tried and each made tests fail: the legacy-port guard removed (1 test), the command preset set to 0 (7 tests); both reverted.

**Gates (2026-12-21, `git archive HEAD` copy plus the named files, own target directory):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo doc --no-deps`,
`cargo +1.85 check --workspace --all-targets` exit 0; `cargo test --workspace --no-fail-fast` passed everything except `layer_check` (two tests, which needed the table entries above); after adding them
`layer_check` passes 6 of 6 and clippy on `hvmkit-monitor` is clean. The whole workspace test run was not repeated after that one change.

**Still inferred, not read.** That `pci-arbiter` and `netdde` take BARs a host has already placed (no firmware ran), that IRQ 11 is a line the guest will accept, and the I/O window semantics of the e1000.
Not done: steps 3 to 6 and 8 of 16.32.

### 16.34 Wiring steps 3 to 5 of 16.32: register BAR with guest memory, interrupt line into the 8259, frame pump (2026-12-21, no partition run)

**Step 3, the e1000's register BAR.** `LegacyPci::mmio_read` and `mmio_write` decode BAR 0 where the guest has it now (command memory enable honoured), accept widths 1, 2 and 4 only, and hand the model guest memory
(`LegacyMem`, the partition's block as the models' `GuestMemory`) so that a tail-pointer write reads its descriptors. The monitor's `mmio_load` and `mmio_store` ask it after the chipset and before the virtio PCI host; the memory-exit
early refusal ("no PCI host") now also lets a legacy card through. An address the card does not decode is still refused as before. The NE2000 has no memory BAR.

**Step 4, the interrupt line.** `Pic8259::set_level_triggered` (new, `hvmkit-chipset`) forces an input to level whatever the ELCR holds, and `ChipsetHost::with_nic_irq(irq)` / `set_nic_line(level)` drive that input from `sync_legacy`, the way the IDE line is driven.
This answers the open question of 16.30 *for the model*: a level source on an 8259 pin is delivered once per assertion and again after each EOI while it stays high, a masked line is not lost, and a line that falls before it is taken leaves no latch (`chipset_host/nic_tests.rs`, 4 tests).
Whether the Hurd's e1000 handler is content with that on a real partition is not shown. The rising edges of the line are counted (`nic_irqs`, not in the report, so no golden changes).

**Step 5, the frame pump.** `LegacyLink` (a small `Send` trait: `send`, `take`) is the other end of the card; `LegacyPci::pump` resumes the e1000's stopped transmit ring, hands up to `MAX_PUMP_FRAMES` = 64 transmitted frames to the link (a frame with no link, or one the link refuses, is dropped and counted),
then gives the card up to 64 frames the link has (refused ones are counted). The host's choice, not an observed value; both directions have counters in `LegacyPciCounters` (`tx_frames`, `tx_dropped`, `rx_frames`, `rx_dropped`, `pump_budget_hits`, `mmio_accesses`). The monitor calls the pump in `deliver_chipset`, before it reads the line,
so the pump runs on every exit and every scheduling pass the chipset already runs on. No adapter for `hvmkit-netport::SwitchPort` exists yet (it belongs with the command line, step 6).

**Tests.** 17 in `legacy_pci/tests.rs` (7 new: BAR decode and its limits, tail write to a sent frame with write-back in guest memory, a received frame in the ring with the line raised and cleared by an ICR read, refusing and absent links, the pump budget, the NE2000 through the pump after the `ei_init` sequence of 16.28), 4 in `chipset_host/nic_tests.rs`, and 2 in `vm/monitor_tests.rs`
(`legacy_nic`): a monitor with a chipset and an e1000, a guest programming both rings through the BAR, a frame out on the wire, a frame in the buffer, vector `0x2b` requested of the platform once, and no second interrupt after the EOI and the ICR read. Two mutations each made tests fail and were reverted: the level forcing removed (2 tests), the pump budget removed (1).
`layer_check.rs` gained one dated module edge, `vm` to `legacy_pci`.

**Gates (2026-12-21, `git archive HEAD` plus the changed files, own target directory):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo doc --no-deps` exit 0 and print nothing; `cargo +1.85 check --workspace --all-targets` exit 0; `cargo test --workspace --no-fail-fast`: 3000 passed, 0 failed, 106 ignored.

**Not done:** the `VmConfig` field, the check, the flag and the link to `SwitchPort` (step 6), the regenerated goldens (nothing in the resolved configuration changed yet), and the run (step 8, which needs the owner's word). **Open:** a ring write through the e1000's I/O window still has no guest memory (a counted memory fault); `pci-arbiter` taking pre-placed BARs, IRQ 11 and the unread parts of the drivers (16.28 to 16.30) are as before.

### 16.35 Step 6 built: `--legacy-nic <ne2000|e1000>` (2026-12-21)

The flag, the configuration field and the link to the in-process switch exist; **no run has used them** (step 8 needs the owner's word), so nothing here says a guest sees the card.

- **`VmConfig::legacy_nic: Option<LegacyNic>`** (`LegacyNic { kind, mac, link: Option<LegacyLinkFactory> }`, `legacy_pci.rs`; `None` by default, so no run changes). `check_legacy` refuses it without `legacy_pc` (that is `--legacy-irq` and a Multiboot kernel). `ram_limit` is `MEM32_BASE` (0xC000_0000) with a card, as for a PCI device, so the e1000's memory BAR is clear of RAM. The factory holds an `Arc` so the configuration stays `Clone`, as `NetBackendFactory` does.
- **Boot** (`vm/handle.rs`): with the field set the chipset gets `with_nic_irq(CARD_IRQ)` (IRQ 11, level) and the bus gets `LegacyPci::new(kind, mac)` with the link attached, set after the virtio PCI host so the legacy bus is consulted first.
- **Flag** `--legacy-nic <ne2000|e1000>` (`cli.rs`): needs `--multiboot-kernel` and `--legacy-irq` (usage errors otherwise), a bad value or a second occurrence is refused. **Only with it** are `--net-switch`, `--net-peer` and `--net-dhcp` accepted beside a Multiboot kernel; they then connect the card and `device_config` sets no virtio `net`. `--net` and every other refused flag stay refused. The card's MAC is the fixed `CARD_MAC` 02:00:00:00:00:01 (the host's choice, the owner's to change); with a peer the guest MAC passed to the switch is that one.
- **Link** (`netsim.rs`): `NetSim::legacy_link()` makes a `LegacyLink` over a clone of the guest's `SwitchPort`; the existing `net_pump` hook runs the switch and the peer, and the monitor's `deliver_chipset` pass drains the port into the card.
- **Tests:** 4 in `legacy_pci/tests.rs` (`config`: default unchanged, needs the legacy PC devices, RAM limit, built with a link), 5 in `cli/tests.rs` (default, both cards with fixed MAC and no virtio device, refusals, switch flags only with a card, help), 2 in `netsim.rs` (an ARP request from the card's link answered by the peer through the pump; the peer refuses its own MAC), the flag table of `device_combinations.rs`, four new cases in `resolved_config_snapshot.rs` and regenerated goldens (the diff is the `legacy_nic: None` line in every case plus the four new cases; no existing line changed), and `machine/` carries the field in its field-by-field conversion. Mutation: the `legacy_nic needs legacy_pc` check disabled made the check test fail; reverted.
- **Gates (2026-12-21, `git archive HEAD` plus the changed files, own target directory):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo doc --no-deps` and `cargo +1.85 check --workspace --all-targets` exit 0; `cargo test --workspace --no-fail-fast`: 3011 passed, 0 failed, 106 ignored (clippy's `too_many_lines` then asked for `build_sim` to be split out of `run`; after it fmt and clippy were re-run and the `hvmkit` package re-tested, the full workspace test was not repeated).

**Not done:** step 8, one partition run of the installer with `--legacy-nic ne2000` and then `e1000` (needs the owner's word). **Open** as in 16.34, plus: the MAC, the IRQ and whether two cards may coexist are the owner's.

### 16.36 First run with `--legacy-nic ne2000` (2026-12-21)

One partition run with the owner's word ("Run ne2000"), release build of 58d225f (`CARGO_TARGET_DIR` outside the tree), the argument list of the previous installer run plus `--legacy-nic ne2000 --net-switch --net-peer 10.0.2.2`, 1024 MiB, one processor, 420 s deadline, three Enters sent by the driver (`r16_run.py`, scratch). Ended at the deadline, exit 0, 214,454 exits.

- **What happened:** the installer booted as before and reached `netcfg` ("Starting netcfg v.1.202"); `ps` showed `pfinet`, `devnode -M /dev/net eth0` and `/hurd/netdde` running. The run went no further than the run without a card: no `eth0` configuration, no dialog past netcfg.
- **The switch and the peer saw nothing:** switch frames in 0 out 0, the guest port sent 0 and received 0, the peer 0 frames. So the guest never transmitted a frame through the card.
- **What the report cannot say:** it does not print the `LegacyPciCounters` (`mmio_accesses`, `tx_frames`, pump counts), so this run does not show whether `netdde` reached the card's registers at all. The port table has 256 accesses at each of `0xC000`, `0xC100` ... `0xCF00` (the card's I/O BAR is `0xC000`), which is a scan of every `0xC000`-page offset, not a pattern of the NE2000's registers, and there are 25,188 accesses at `0xCF8`, 4096 at `0xCFA` and 8,559 at `0xCFC`; I read that as configuration scanning and do not take it as evidence for or against the card. **Unconfirmed.**
- **Not shown:** whether `pci-arbiter`/`netdde` found the function, took the pre-placed BAR and IRQ 11, or what stopped it. The e1000 was not run.

**Next, no run needed:** print the `LegacyPciCounters` and the config-space accesses to the card's slot in the run report (a counter, off the default report as the other opt-in lines are), so that one more run answers the question; that run needs the owner's word.

### 16.37 The card's counters in the run report (2026-12-21)

The report now carries one `chipset: legacy nic: ...` line **only when `--legacy-nic` is given** (the default report is unchanged): configuration reads, writes (of those, to a BAR and to the command register) addressed to the card's slot, accesses to its I/O window and memory BAR, refused claims, frames out and in with their drops, pump budget hits, and whether the interrupt line is asserted at the end. `LegacyPci` tracks the guest's last write to port `0xCF8` to tell a data access to the card's slot from one to another function. Tests: 2 in `legacy_pci/tests.rs` (`card_counters`) and 1 in `monitor_tests.rs` (the line exists with a card and not without); dropping the slot check from the address test made the first fail, reverted. Gates on a `git archive HEAD` copy plus the changed files: fmt, clippy `-D warnings` exit 0; `hvmkit-monitor` tests 871 passed, 0 failed (the earlier workspace run of this change before a clippy-driven split of `Monitor::report`: 3014 passed, 0 failed, 106 ignored). One more run with the owner's word would now show whether `netdde` found and programmed the card; the line reads `config reads 0` if it never addressed the slot.

### 16.38 Second run with `--legacy-nic ne2000`, with the card's counters (2026-12-21)

One partition run with the owner's word ("Run ne2000", in chat), release build of 60e07e8, the argument list of 16.36 (1024 MiB, one processor, 420 s, `--net-switch --net-peer 10.0.2.2`), three Enters from the driver. Ended at the deadline, exit 0, 199,163 exits. The installer again reached `netcfg` with `pfinet`, `devnode` and `netdde` running and went no further.

The report line: `legacy nic: config reads 11 writes 2 (bar 0 command 2) io 256 mmio 0 refused claims 0 tx 0 (dropped 0) rx 0 (dropped 0) pump budget hits 0 irq low`. The switch and the peer again saw 0 frames.

**What it shows.** Something read the card's configuration space 11 times and wrote its command register twice, so the card **was enumerated** and its BARs and the pre-placed placement were not rewritten (0 BAR writes). Its I/O window got 256 accesses, **all at port 0xC000** (the port table has no other port in 0xC001 to 0xC01F), and each of the other pages 0xC100 to 0xCF00 got exactly 256 as well: that is the same mechanism #2 probe of every bus that the earlier run showed, not a driver using the card, and it is not evidence of one. So no register of the card beyond that probe was read or written: **no `netdde` or other driver drove the NE2000**. The line was low, no frame moved, no receive was tried.

**What it does not show** (unconfirmed): which program made the 11 reads and 2 writes (`pci-arbiter` is the likely one; not seen), whether `netdde` looked for the card and rejected it (a vendor and device it does not list, or an interrupt or resource it could not get) or never asked, and what the two command writes set. **The next question is why `netdde` did not bind**; the cheap way to see it is `netdde`'s own messages (its output is not on the serial console in these runs) or a command-register value in the counter line. The e1000 was not run.

### 16.39 The card line shows the command register (2026-12-21)

The `legacy nic:` line now starts with the card's command register as it stands at the end of the run (`command 0x0007`: I/O, memory and bus-master enabled, as the host sets it at boot), so a run shows whether the guest left the card enabled or disabled it. The existing test pins the prefix; gates on a `git archive HEAD` copy plus the two changed files: fmt and clippy `-D warnings` exit 0, `hvmkit-monitor` 871 passed, 0 failed. No run was made with it; 16.38's two command writes are still unexplained until one is.

### 16.40 Third run with `--legacy-nic ne2000`, with the command register (2026-12-21)

One partition run with the owner's word ("Run ne2000", in chat), release build of d7f872f, the arguments of 16.36 (1024 MiB, one processor, 420 s, three Enters). Deadline, exit 0, 215,021 exits, the installer at `netcfg` as before. The card line: `command 0x0007, config reads 11 writes 2 (bar 0 command 2) io 256 mmio 0 refused claims 0 tx 0 rx 0 irq low`, the switch 0 frames. **Identical counters to 16.38**, so that run is repeatable, and the command register ends as the host set it: the two guest command writes left I/O, memory and bus master enabled (the probe that wrote them restored the value, or wrote 0x0007). The card is enumerated and enabled, never driven; why `netdde` does not bind is still not shown. The e1000 was not run.

### 16.41 The e1000 run, side by side with the ne2000 (2026-12-21)

One partition run with the owner's word ("Run e1000", in chat), release build of d7f872f, the arguments of 16.40 with `--legacy-nic e1000` in place of `ne2000` (the driver script differs by that one word), 1024 MiB, one processor, 420 s, three Enters. Deadline, exit 0, 201,251 exits, the installer at `netcfg` as before.

| | ne2000 (16.38, 16.40) | e1000 (this run) |
|---|---|---|
| command register at the end | 0x0007 | 0x0007 |
| configuration reads / writes to the card's slot | 11 / 2 (2 command, 0 BAR) | 11 / 2 (2 command, 0 BAR) |
| I/O window accesses | 256 | 256 |
| memory BAR accesses | n/a | 0 |
| frames out / in, switch, peer | 0 / 0 | 0 / 0 |
| interrupt line at the end | low | low |

**Reading.** The two cards produce the same counters to the digit. The 11 reads and 2 writes are therefore not the work of a driver that found a card it knows: they are the same whichever card is there, so they look like a generic enumeration of the bus (`pci-arbiter`, unconfirmed) plus the mechanism #2 probe of 256 I/O accesses seen before. Neither card's registers were touched (the e1000's memory BAR got 0 accesses, the ne2000's I/O registers only the probe), so **`netdde` did not drive either card**. Why `netdde` does not bind is not shown by any of the four runs; it may be that it never looks (it is started by `devnode` and waits for something), that it needs an interface the host does not give, or that its PCI scan rejects both. The next evidence would come from inside the guest (the Hurd's own messages for `netdde`, which these runs do not capture), not from more counters on the host side.

### 16.42 Plan: seeing why `netdde` does not bind (2026-12-21, a plan; nothing built, nothing run)

**The gap.** Four runs (16.36, 16.38, 16.40, 16.41) show the card enumerated and enabled and never driven, with the same counters for both cards. The host counters cannot say which guest program read the configuration or what it concluded. Three kinds of evidence can, in order of cost.

**A. Static, no run (Ghidra on `/hurd/netdde` and the PCI server, as in 16.28 to 16.30; the program must be restored to `webauthn.dll` afterwards).** Questions: (1) are `10ec:8029` and `8086:100e` in the id tables the NE2000 and e1000 drivers match (16.28 and 16.29 read the drivers' bodies, not, as far as this document records, their match tables); (2) how does `netdde` enumerate: through the Hurd PCI server (`/servers/bus/pci`, `pci-arbiter`, the `libpciaccess` Hurd backend) or by its own configuration accesses, and which registers must read what for a function to be handed over (class code, header type, interrupt line and pin, BAR sizes); (3) what it does when a probe returns an error (a message to stderr, a silent skip). Output: a section like 16.28. Risk: none to the host. **Unconfirmed until read.**

**B. Host side, a bounded trace of the card's configuration accesses (small code change, off by default, then one run).** `LegacyPci` already knows when the latched `0xCF8` address selects the card (16.37). Keep the first 64 such accesses as `(read or write, register, size, value)` and count the rest in an overflow counter (saturating, a new cap named in the report as the other caps are), and print them on one `legacy nic trace:` line only with `--legacy-nic`. This shows which registers were read (vendor and device only: a scan; class code, BARs, `0x3c` interrupt line and pin: a probe by something that wanted the card's resources) and in what order, and what the two command writes were. A test pins the cap and the line; mutation: drop the cap. Gates as before. One partition run with the owner's word reads it. Cheap, and it separates "nothing asked for the card" from "something asked and walked away".

**C. Guest side, in the installer's shell in the same run as B (no code change).** The driver script already types into the serial console (`ps`, `tail -n 8 /var/log/syslog`). Add, once `netcfg` is selected: `ls -l /servers/bus/pci /dev` (is there a PCI server and what is under it), `showtrans /dev/eth0 /servers/socket/2` (what translators are set), `grep -i -e netdde -e pci -e eth /var/log/syslog` and the full syslog, and `ps` as before. Whether a manual `/hurd/netdde` under `settrans -a` shows its stderr is **unconfirmed** (the invocation the installer uses is `devnode -M /dev/net eth0 /hurd/netdde`, seen in `ps`; copying it to another node name and watching the serial console is the idea, and each command is a guess to check, not a recipe). Output is read from the screen files the driver already saves.

**Order and cost.** A (no run) and the B code change first; then one run with B and C together; each partition run needs the owner's word. If B shows no read of the card beyond vendor and device, the cause is on the Hurd side (what it hands to `netdde`, or a scan that skips a function), and A and C settle it; if B shows a full probe, the next suspect is a value the model returns (class code, header type, interrupt pin, BAR size), and 16.28 and 16.29 say which. **Not planned:** a second NIC model, a different IRQ or I/O base (the placement is the host's choice and nothing yet says it is wrong), the other installer images.

### 16.43 The card's configuration trace (plan B of 16.42 built) (2026-12-22)

With `--legacy-nic` the run report gains a second line, `chipset: legacy nic trace: r00:4=0x802910ec w04:4=0x7 ... (kept N, not kept M)`: the first `MAX_CONFIG_TRACE` = 64 configuration accesses addressed to the card's slot, oldest first (`r` or `w`, register in hex, width in bytes, value), and the number that did not fit (`LegacyPciCounters::config_trace_dropped`, saturating; the 64 is the host's choice, not an observed value). Off without a card, so the default report is unchanged. Tests: 2 in `legacy_pci/tests.rs` (`card_counters`: order and values, the cap and the drop count) and the monitor test now also expects one trace line; removing the cap made the cap test fail, reverted. Gates on a `git archive HEAD` copy (the tree after the rename to `hvmkit`) plus the changed files: fmt and clippy `-D warnings` exit 0, `hvmkit-monitor` 873 passed, 0 failed (the earlier full-workspace run of this change, before a clippy rewrite of the line builder: 3016 passed, 0 failed, 106 ignored). **No run has used it.** One partition run with the owner's word, with the guest commands of plan C, reads it; a static reading of `netdde` (plan A) was given to a subagent and is not part of this section.

### 16.44 `netdde`'s PCI path, read statically by a subagent (plan A of 16.42) (2026-12-22, static Ghidra reading, no run)

Read by a subagent in the `/hurd/netdde` program already open in Ghidra (nothing imported, the current program restored to `webauthn.dll`); its full report is outside the repository (`netdde-pci-reading.md` in the session scratchpad). **I did not re-read the functions; everything below is the subagent's report, from decompile, and `unconfirmed` where it says so.**

- **Id tables:** the ne2k-pci table (0x08248060) starts with `10ec:8029`, probe FUN_081878ba. The e1000 table (0x08245940) is all vendor `0x8086`; the subagent re-read only the first entries, `100e` rests on 16.29. Probe FUN_0817ed99, registered by FUN_0808db40 through `__pci_register_driver` (FUN_0816ab00). So both ids are matched.
- **Enumeration is through libpciaccess, not port I/O** (`pci_system_init`, the slot iterator, `pci_device_cfg_read/write_*` are imported). `ddekit_pci_init` (FUN_08176820) exits with an error if `pci_system_init` fails and otherwise keeps every device libpciaccess returns in a table; **a device the Hurd PCI server does not list is invisible to `netdde`**, and configuration reads for anything not in the table return all ones. What the Hurd backend and the PCI server do behind libpciaccess is not in this binary: **unconfirmed**.
- **What the scan reads before a probe** (`pci_scan_single_device`, FUN_0819cf80): the id dword at 0x00 (0, 0xffff and 0xffffffff are "not responding"), header type at 0x0e (type 0 required), class at 0x08 (0x0604 on type 0 dropped), subsystem ids at 0x2c/0x2e, and each BAR 0x10 to 0x24 by write-all-ones, read back, restore (a BAR that reads back 0 is absent; a model that ignores the all-ones write gives a wrong size, **unconfirmed consequence**). No read of the interrupt line 0x3c or pin 0x3d in that path; the pin and irq are used later in `pci_enable_device` (FUN_08159630 through FUN_081594e0: pin 0 is a warning and success, then an empty stub).
- **`pci_enable_device` never writes the command register.** A command write comes from `pci_set_master` (FUN_08169f80: bit 2; latency 0x0d to 0x40 if below 0x10), which the e1000 probe calls and the ne2k probe does not. What sets command bits 0 and 1 was not found (libpciaccess or the PCI server; **unconfirmed**). The ne2k probe needs BAR0 non-zero with the I/O flag (else `no I/O resource at PCI BAR #0`), requests 0x20 bytes, and its first register touch is `in(base+0)`. So **no port access to the card in a run means the probe never got that far**, as in all four runs.
- **No match is silent** (no "no device" string exists); a probe failure prints a `<3>` line and returns -ENODEV. Greppable lines in `netdde`'s stderr: `searching for dev #%d`, `reg %x io port: %pR`, `not responding`, `No interrupt pin configured`, the banners `ne2k-pci.c:v1.03` and `Intel(R) PRO/1000 Network Driver`, and `found at %#lx, IRQ %d, <mac>`. Where `ddekit_printf` output goes is **unconfirmed**.
- **Before PCI:** FUN_0804b580 gets the privileged ports and does `device_open(master, 1, "eth0")`; if that succeeds it prints "Kernel is already driving a network device, starting devnode instead of netdde" and execs `/hurd/devnode -n eth0 eth0` without looking at PCI. `eth0` is hard-coded in `netdde`; the other arguments go to libmachdev (FUN_0804b520, not read).
- **Most likely causes (inferred, unconfirmed):** (1) the PCI server did not list the card, and the 11 reads and 2 command writes of the runs are the server's, not `netdde`'s; (2) BAR0 was not seen as an I/O BAR (e.g. the all-ones size write was ignored), in which case stderr shows `no I/O resource at PCI BAR #0`; (3) a wrong id, header type or class (0x0200) from the model; (4) the module init never ran (no banner).

**What this changes for 16.42:** the trace (16.43) now has a sharper question: do the 11 reads include the size probe of the BARs (write `0xffffffff` and read back at 0x10) and the header type at 0x0e, and are there further reads after the first scan? The guest commands should look at `/servers/bus/pci` and capture `netdde`'s stderr, which no run has shown. One run with the owner's word is still needed.

### 16.45 Fourth ne2000 run: the trace and the guest commands (2026-12-22)

One partition run with the owner's word ("Run ne2000", in chat), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, three Enters), and, in the second terminal after the installer reached `netcfg`, the commands `ps`, `ls -l /servers/bus /servers/bus/pci`, `showtrans /dev/eth0 /servers/socket/2`, `grep -i -e netdde -e pci -e eth /var/log/syslog` and `tail -n 20 /var/log/syslog` (the driver is `r20_run.py` in the session scratchpad). Deadline, exit 0, 235,508 exits; the switch saw 0 frames and the card's I/O window the same 256 accesses at `0xC000` as before (no `in(base+0)` of an NE2000 probe).

**Card line:** `command 0x0007, config reads 32 writes 15 (bar 12 command 2) io 256 mmio 0 ... tx 0 rx 0 irq low`. The counters are **larger than the four earlier runs (11 reads, 2 writes)**. **Trace (47 accesses, none dropped), in order:** `r0e:1=0x0 r00:4=0x802910ec r04:1=0x7 w04:1=0x7 r04:1=0x7 w04:1=0x7 r3c:1=0xb r08:4=0x2000000`, then `r00` three times, `r08` three times and `r0e` three times, then the BAR walk `r10:4=0xc001 w10:4=0xffffffff r10:4=0xffffffe1 w10:4=0xc001 r04:4=0x7`, `r14` to `r24` each as read, write all ones, read back (0), write 0, then `r0e:1=0x0 r30:4=0x0 w30:4=0xfffff800 r30:4=0x0`.

**What the trace shows.** (1) The model answers what the probe asks: id `10ec:8029`, header type 0, class `0x020000`, interrupt line `0x0b` (11), BAR0 `0xC001` = I/O at `0xC000`, sized `0x20` bytes (`0xffffffe1` read back after the all-ones write), the other five BARs absent, no expansion ROM (`0x30` reads 0 after `0xfffff800`). Nothing in it is a value `netdde`'s checks (16.44) reject. (2) The first 11 reads and 2 command writes are exactly the earlier runs' counts; **the BAR walk, which is `pci_device_probe` of libpciaccess in the PCI server (reading the header, sizing BARs and the ROM; unconfirmed which program), appears only in this run**. The only new thing in this run is the `ls -l /servers/bus /servers/bus/pci` (the PCI server lists `/servers/bus/pci/0000`). The simplest reading, **unconfirmed**, is that the server probes a device's BARs lazily when something asks for that device, so in the earlier runs **nothing had asked for the device's BARs: `netdde` did not reach, or did not complete, its PCI scan**; here the listing may have triggered it, not `netdde`. (3) The interrupt pin (`0x3d`) was never read on its own, only the line (`r3c:1`); whether a one-byte read of `0x3c` is how the server gets the pin is unknown. Nothing in the trace is an access by a driver (no `in(0xC000+n)` beyond the scan).

**The guest output.** `ps` shows `netcfg`, `/hurd/pfinet -6 /servers/socket/26`, `/hurd/devnode -M /dev/net eth0` and `/hurd/netdde`. `/servers/bus/pci` contains `0000` (an access of the form `ls -l /servers/bus/pci/0000` was not tried). `showtrans`: `/dev/eth0` is `/hurd/devnode -M /dev/net eth0` and `/servers/socket/2` is `/hurd/pfinet -6 /servers/socket/26`. The syslog has no line from `netdde`, no `ne2k`, no driver banner and no `no I/O resource`: **`netdde`'s stderr is not in the syslog** and was not captured.

**What this changes.** The model is not what is wrong: given the full probe it answers correctly. Either `netdde` never asks the PCI server for the device (it stops before `pci_system_init` completes, waits for something, or its scan skips the card) or it asks and the answer is stored where the host cannot see it. The next evidence is `netdde` itself: its state (`/proc/<pid>` on the Hurd, `ps -o` fields; unconfirmed names), its open ports, or its stderr (started by hand with the argument list `ps` shows, or with `devnode`'s own `-M` run in the foreground; commands to be tried, not known to work). Each needs one more run and the owner's word. The e1000 was not run with the trace.

### 16.46 Plan: capturing `netdde` itself (2026-12-22, a plan; nothing built, nothing run)

**What is known.** 16.45: the card answers a full probe correctly, the PCI server lists `/servers/bus/pci/0000`, `netdde` is running, and no driver access to the card happens. 16.44: `netdde` scans PCI and probes drivers in its initcalls, **before** it starts the translator server, and a probe failure prints one line to its stderr, which is not in the syslog. So the missing evidence is `netdde`'s stderr and its state, and every command below is **a guess to try, not known to work** on this Hurd (none was run; names are from memory of GNU/Hurd and Linux tools).

**One run, one driver script, three groups of guest commands (typed in the installer's second window as before; the output is read from the raw serial stream, not the 24-line screen).**

1. **State of the running `netdde`, no side effects.** `showtrans /dev/net`, `ls -la /dev/net /dev/eth0`; whether `/proc` exists and has the process (`ls /proc`, `cat /proc/<pid>/status` for the pid `ps` shows; the pid changes per run, so the script reads it from the `ps` output); the PCI server's view of the card (`ls -l /servers/bus/pci/0000`, then down one level at a time to the card's device and function; the file names there are unknown to this document, so each `ls` is the next step), and a dump of the card's configuration as the server serves it, if a `config` file is there (`od -An -tx1`).
2. **A second `netdde` started by hand, to get its stderr.** Because the initcalls run first, `/hurd/netdde > /tmp/nd.log 2>&1 &` (no translator node), a ten-second wait and `cat /tmp/nd.log` should show the PCI scan lines of 16.44 (`searching for dev`, the BAR lines, a probe result or the driver banner) before the process fails for want of a translator to serve; it may also print what it needs next. Risks, all unconfirmed: it may hang (it is in the background, so the shell stays usable), `/tmp` may not be writable (then `> /dev/console` or the serial tty is the fallback), and if its probe succeeds it will drive the card, which is the result being looked for, not a harm (a probe that takes the I/O region from the first instance is a conflict the log will show).
3. **The card's own counters** (already in the report: the trace and the I/O count) say whether the second instance reached `in(0xC000)`; no host change is needed.

**Decision table.** The log shows `no I/O resource at PCI BAR #0` or `not responding`: the model or the PCI server's view is wrong, and the trace says which register. It shows the banner and `found at ..., IRQ 11`: `netdde` can drive the card when started by hand, so the first instance never gets to its initcalls (what blocks it is then the question: a wait in libmachdev or the PCI server). It shows nothing or the process dies silently: its `ddekit_printf` output goes elsewhere (16.44, unconfirmed), and the next step is a host-side one (a counter on the I/O window by offset, which already exists, and the interrupt line), or reading `netdde`'s `ddekit_printf` in Ghidra.

**Not planned:** the e1000 (the same enumeration, 16.41), changing the card's I/O base or IRQ, a different installer image, an `rpctrace` of `netdde` (the binary may not be on the image; untested). **Cost:** one partition run of the usual envelope with the owner's word; the script change is a longer list of typed commands, no repository change.

### 16.47 Fifth ne2000 run: the guest shell hung on `/dev/eth0`, which says `netdde` does not answer (2026-12-22)

One partition run with the owner's word ("Run ne2000", in chat), release build of 040cb03 (the tree at d554433), the arguments of 16.36, and the 16.46 commands typed in the second window (`r21_run.py`, scratchpad). Deadline, exit 0, 222,170 exits; switch 0 frames, I/O window 256 as before.

**Card line and trace:** `config reads 11 writes 2 (bar 0 command 2) io 256`, and the trace is the **first 13 accesses only** (`r0e r00 r04 w04 r04 w04 r3c r08 r00 r00 r08 r08 r00`, `kept 13`): the earlier runs' counts, and **not** the BAR walk of 16.45. So 16.45's reading that `ls -l /servers/bus/pci` triggers the walk is **not supported** (this run listed `/servers/bus/pci/0000` recursively, or tried to, and no walk followed); what started the BAR walk in 16.45 is unknown.

**Guest:** `showtrans /dev/net` printed `/hurd/symlink netdde`, i.e. `/dev/net` is a symlink to the node `netdde` (and `/dev/eth0` is, as `ps` showed, `devnode -M /dev/net eth0`). The next command, `ls -la /dev/net /dev/eth0`, **never returned**: the typed commands after it show up on the screen as input echo and nothing was ever printed for any of them, no `ls /proc`, no listing of `/servers/bus/pci/0000`, no `ps`, no `/tmp/nd.log`. The shell was blocked in that `ls` until the deadline. The one thing in it that talks to another server is the status of `/dev/eth0` (a `devnode` translator, which asks `netdde` for the device) or of `/dev/net`; **the simplest reading, unconfirmed, is that `netdde` is not answering requests, which fits its being stuck before it starts its translator server (initcalls, 16.44) and never having reached a driver probe.** It also means `/dev/eth0` must not be touched from the shell in the next run, and that every later command needs the shell to be free: the by-hand `netdde` of 16.46 never ran, so **its stderr is still unseen**.

**Next (a plan, nothing built):** repeat the run with the commands in the other order and without touching `/dev/eth0` or `/dev/net`: `ls /proc`, the `/servers/bus/pci/0000` listing, then `/hurd/netdde > /tmp/nd.log 2>&1 &`, a wait, `cat /tmp/nd.log`, with a second shell window kept for `ps` so one hung command does not cost the others. If `netdde` is stuck in its initcalls, the by-hand copy may show the same stall; the log will say where its output stops. Each run needs the owner's word.

### 16.48 Sixth ne2000 run: the capture plan of 16.46, the hand-started `netdde` prints nothing (2026-12-22)

One partition run with the owner's word ("Run ne2000", in chat; a relayed message from the parent session was not accepted as the word), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s). Commands in the installer's second window, then a third window for the readout (`r22_run.py`, scratchpad); `/dev/eth0` and `/dev/net` were not touched, per 16.47. Deadline, exit 0, 232,774 exits.

**Counters.** The card line and the trace are those of 16.47 and the earliest runs: `config reads 11 writes 2 (bar 0 command 2) io 256 mmio 0 ... tx 0 rx 0 irq low`, the trace the first 13 accesses (`kept 13, not kept 0`), the switch 0 frames. **Starting a second `netdde` added no access to the card at all**: no read, no write, no I/O.

**Guest, quoted.** `ls /proc | head` listed `1 13 15 2 3 3150 3151 3153 3155 3156` (so `/proc` is there, procfs running as pid 3150). `ls -lR /servers/bus/pci/0000` failed: `ls: invalid option -- 'R'` (BusyBox `ls`; the PCI server's tree under `0000` was not listed). `/hurd/netdde > /tmp/nd.log 2>&1 &` started; after `sleep 20` the file was empty, and `ls -l /tmp` later showed `-rw-r--r-- 1 root root 0 Dec 22 08:58 nd.log`: **0 bytes**. `ps` showed the hand-started instance as pid 87245, `/hurd/netdde`, state S (sleeping), alive after the wait, beside the installer's own `3608 /hurd/netdde` and `3607 /hurd/devnode -M /dev/net eth0`; `pfinet` and `netcfg` as before.

**Decision table of 16.46.** The last row applies: nothing in the log and the process alive. **`netdde`, started by hand, neither prints a line nor touches the card nor exits**, so the PCI scan lines and the probe messages of 16.44 are either not printed to stdout or stderr (where `ddekit_printf` writes is unconfirmed, 16.44), or the process is waiting before it gets to PCI: both instances behave the same. The model is not the reason: it answers the full probe (16.45). The stall is on the Hurd side, before or in the libpciaccess initialisation, or in the first request `netdde` makes.

**Next (plan, no run):** read in Ghidra what `netdde` does between `main` and `pci_system_init` and where `ddekit_printf` writes (to `stderr`, a Mach `device_write` to the console, or `/dev/klog`: the syslog has `klogd` and `kmsg`, so the lines may be in `/var/log/syslog` under another tag; a `grep` of the whole syslog and `dmesg`-equivalent (`cat /dev/kmsg`?) was not done in this run); and what the first requests are that could block (the privileged-port and `device_open` calls of 16.44, FUN_0804b580). One more run could read the whole syslog and `kmsg` after starting the second instance; it needs the owner's word.

### 16.49 What `netdde` does before PCI, and what it probably waits on (2026-12-22, static Ghidra reading by a subagent, no run)

Read by a subagent in the `/hurd/netdde` program already open in Ghidra, read-only on the original binary; the full report is outside the repository (`netdde-startup-reading.md` in the session scratchpad). One side effect: one `disassemble_bytes` call on the label `main` (0x0804b42d, not a Ghidra function) added instructions to the in-memory Ghidra program; it was not saved. The current program was restored to `webauthn.dll`. **I did not re-read the functions. The facts are the subagent's, from decompile; the ranking of causes is inference, unconfirmed.**

**Order of startup** (`main` calls FUN_0804b370): (1) FUN_0804b580: `get_privileged_ports`, `device_open(master, 1, "eth0")`, on success exec `devnode -n eth0 eth0`; failure falls through. (2) FUN_08159320 and FUN_08175f00: `get_privileged_ports` again (exit on failure), DDE thread, log and IRQ helper init; prints "Initialized DDELinux 2.6". (3) FUN_08159d70 and FUN_08159a60: `kernel_thread` starts `.kthread`, **the parent waits for the child to start** (mutex handshake). (4) FUN_0815a820 starts `.softirqd`, no wait. (5) FUN_081744d0 "Initializing skb subsystem". (6) FUN_08175f50 runs the **initcall table at 0x08242d30**: first `maptime_map(0,0)` (FUN_0815a8d0: looks up and maps the Mach time device, exits with "cannot map time device" on error, then starts the `ddekit_timer` thread), the DDE page cache, small inits, the "events" and "work_on_cpu" workers (FUN_0815e890, FUN_0815e650 not read), then **`calibrate_delay` (FUN_0819cb46)**, netns init, and only then `l4dde26_init_pci` (FUN_08159360, `pci_system_init` through FUN_08176820), then the driver module inits. (7) FUN_0804b520 `machdev_trivfs_init`, (8) FUN_0804b560 the `ds_server` thread and the trivfs server. **The translator server starts only after every initcall**, so a `netdde` stuck earlier answers nothing: the hang on `/dev/eth0` (16.47) is explained. No `select`, `poll`, sleep or lookup of `/servers/...` was found before PCI.

**`calibrate_delay`** busy-loops on the Mach mapped-time page (FUN_08177a30: seconds times 100 plus microseconds over 10000) waiting for the value to change. It makes no RPC and prints nothing before it spins; **if the mapped time does not advance, or advances far slower than the loop expects, it never ends**, before PCI and before the server, in both the installer's `netdde` and the hand-started one, with no output, no access to the card and the process alive.

**Where output goes.** `ddekit_printf`, `ddekit_print`, `ddekit_vprintf` and `log_init` are imports from libddekit: **which stream they write to is not visible (unconfirmed)**. Banners and the "found at" line use them; the ne2k error lines ("no I/O resource at PCI BAR #0", "busy", "Card failure (no reset ack)") go straight to `stderr` through `__fprintf_chk`. There is no `setvbuf` and no `fflush`: stdout to a file is fully buffered, stderr unbuffered. So if `ddekit_printf` writes to stdout, the empty log of 16.48 is fully explained by buffering in a process that has not finished; if it writes to stderr, even "Initialized DDELinux 2.6" was never reached and the stall is in steps 1 and 2. **Whether the hand-started copy reached "Initialized DDELinux 2.6" is the open question.**

**By hand, no bootstrap.** `machdev_trivfs_init` is step 7, after every initcall; a process that failed there would have exited, and the copy was still alive, so it is in steps 1 to 6 or serving in step 8. The absence of any new PCI access suggests it did not reach `pci_system_init` (inference).

**How the NIC is found** (confirms 16.44): libpciaccess iteration, `pci_slot_match_iterator_create` and `pci_device_next`, then Linux-style id tables: ne2k 0x08248060 (probe FUN_081878ba, first entry `10ec:8029`), e1000 0x08245940 (probe FUN_0817ed99, 36 ids all `8086`, including `100e`). **ne2k probe in order:** banner `ne2k-pci.c:v1.03`; `pci_enable_device` (silent failure); BAR0 start non-zero with the I/O flag else "no I/O resource at PCI BAR #0"; `request_region(0x20)` else "busy"; `in(base+0)` (0xff fails silently); write 0x61 to `base+0`, save `base+0xd`, write 0xff to `base+0xd`, write 0x20 to `base+0`, require the second read of `base+0xd` to be 0 (else restore and fail silently); `alloc_etherdev`; reset through `base+0x1f` and poll `base+7` bit 7 for 2 jiffies (jiffies from the mapped time again; "Card failure (no reset ack)"); 13 register writes, the PROM read, "found at %#lx, IRQ %d, %pM". Our model's BAR0 `0xC001` sized `0x20`, class, header type 0 and IRQ 11 satisfy the BAR checks (16.45); **the register checks (5 and 6) need the `0xC000` window to behave as an 8390 and are exercised only when the probe runs**; the probe never writes the command register.

**Ranked, all inference (unconfirmed):** (1) `calibrate_delay` spinning on a mapped time that does not advance (or advances too slowly); (2) the `maptime_map` lookup blocking; (3) the thread-start handshake of `kernel_thread` or the workqueue; (4) the proc or gnumach RPCs of steps 1 and 2 (unlikely).

**The cheapest experiments, none run** (each is guest-shell commands in one run with the owner's word; the host already has the card counters): (A) `/hurd/netdde > /dev/console 2>&1 &` (or in the foreground on a tty), so the last line printed names the step, in the order "Initialized DDELinux 2.6", "Initializing skb subsystem", "Initializing DDE page cache", "Calibrating delay...", "net_namespace...", then PCI lines. (B) `ps -ax` twice ten seconds apart and compare the TIME of the `netdde` process (`/proc/<pid>/stat`, field names unconfirmed): growing CPU time means a spin (rank 1). (C) `date; sleep 3; date`, `showtrans /dev/time`, `ls -l /dev/time`: if the time does not advance, rank 1 is confirmed from the guest's side. **On the host:** the mapped time is gnumach's clock, which the PIT drives (PIT ticks reach the guest in a legacy run, `ROADMAP.md` rows `dev.pit.delivery` and `hurd.pit-delivery`; whether the mapped time advances at the rate `calibrate_delay` expects was not measured); how fast the guest's clock advances against wall time in this VMM was not measured here, and the exit count (about 220,000 in 420 s, with ports `0x20` and `0x21` at tens of thousands of accesses) is the only evidence of tick rate in the reports.

### 16.50 Seventh ne2000 run: the experiments of 16.49; `netdde` is asleep with two threads and prints nothing (2026-12-22)

One partition run on the user's own word typed in this chat ("just run it, you don't need permission", after the offer of the three checks), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r23_run.py` (scratchpad): window 2: `date; sleep 3; date`, `/hurd/netdde > /dev/console 2>&1 &`, `sleep 15; echo A-done`; window 3: `ps`, a loop that prints `/proc/<pid>/stat` for every `netdde` process, `sleep 10; date`, the loop again, `showtrans /dev/time`, `ls -l /dev/time`. Deadline, exit 0, 235,408 exits. The card line and the trace are those of the early runs (`config reads 11 writes 2`, trace of 13, `io 256`, switch 0 frames): **the card was not driven and no new access to it was made by the third `netdde`.**

**C, the clock.** `date; sleep 3; date` printed `09:13:23` and `09:13:26`: the guest's wall clock advanced three seconds over a three-second sleep, and a later `sleep 10; date` gave `09:14:13`. `/dev/time` is `/hurd/storeio --no-cache time`, `crw-r--r-- 0,0`. So the time device answers and the clock runs at about the real rate (to a second): **a mapped time that does not advance, the top candidate of 16.49, is not supported by this** (not excluded: the mapped page is gnumach's, and `date` may read it through another path).

**B, the processes** (`/proc/<pid>/stat`, read twice 10 s apart, no difference between the two samples for either process; Linux-style field order assumed, **unconfirmed** for the Hurd procfs): the installer's `netdde` (pid 3608) and the hand-started one (87749) are both in state `S` (sleeping), both report **2 threads**, the same virtual size (166006784 and 166010880 bytes) and the same resident count (261 and 284 pages) in both samples, and 0 for the user and system times (fields that the Hurd procfs may not fill; unconfirmed). Neither is spinning (state `R`) and neither is growing. A process still in the initcalls of 16.49 would have more threads than two (the `.kthread`, `.softirqd`, `ddekit_timer`, the workers): **two threads in a process asleep puts both before step 3 or inside it**, which is the by-hand `netdde` and the installer's alike.

**A, the output.** With stdout and stderr both sent to `/dev/console`, **nothing appeared** in the serial stream: no "Initialized DDELinux 2.6", no "Initializing skb subsystem", no "Calibrating". If those lines are written through stdio to the console (a tty, so line-buffered), the process stalls **before step 2 prints its line**, i.e. in step 1 (`get_privileged_ports`, `device_open(master, 1, "eth0")`, 16.49) or at the start of step 2 (`get_privileged_ports`, `ddekit_init_threads`, `log_init`, `irqhelp_init`); if `ddekit_printf` does not write to either stream, the experiment says nothing about the step. **Unconfirmed which.**

**Ranking now (inference, unconfirmed).** Dropped to the bottom: `calibrate_delay` on a stuck mapped time (the clock runs; the process is asleep, not spinning; and it has too few threads to be past step 3). Raised: a blocked first RPC, of the two kinds in steps 1 and 2: (a) `get_privileged_ports` to the proc server (pid 4 is in state `R` in every `ps`), (b) `device_open(master, 1, "eth0")` to gnumach for a network device named `eth0`: gnumach's answer for a name it does not have, or a lookup that waits, is not known. (c) The thread-start wait of step 3, if the Debian binary prints its banner after that point.

**Next, cheapest (no code):** (1) `devprobe eth0` in a spare window, if the binary exists on the image (the Hurd utility that asks the master device for a device; **unconfirmed that it is installed**): if it hangs, step 1b is the stall; if it answers "no such device", it is not. (2) A tiny RPC that needs the privileged host port, run the same way (`vmstat`, `vminfo`), to test 1a. (3) Read FUN_0804b580 and FUN_08159320 in Ghidra for exactly which RPCs they make before the first print. The e1000 would behave the same (the stall is before PCI). Runs from here on the user's word typed in this chat.

### 16.51 Eighth ne2000 run: `devprobe eth0` returns at once, so `device_open` is not what blocks (2026-12-22)

One partition run on the user's word typed in this chat ("Run ne2000"), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r24_run.py` (scratchpad). Deadline, exit 0, 228,089 exits. Card line as in every run since 16.40 (`config reads 11 writes 2`, `io 256`, `mmio 0`, `tx 0 rx 0`, `irq low`), switch 0 frames: the card was not driven.

**What the guest showed.** The image has `devprobe`, `fsysopts`, `portinfo`, `vminfo` and `vmstat-hurd` (no `vmstat`: `/bin/sh: vmstat: not found`). `(devprobe eth0 > /tmp/dp.log 2>&1 &)` **finished within the 12 s wait**: it was not in `ps` afterwards and its log is 0 bytes. So gnumach's answer to a lookup of the device name `eth0` does not block. **The exit status of `devprobe` was not captured**, so whether it found a device or not is unknown (the utility is silent either way as far as this run shows; its status convention is unconfirmed); the line `/hurd/netdde`'s FUN_0804b580 takes depends on exactly that (success means exec of `devnode -n eth0 eth0`, failure falls through to the DDE start). The last command of window 3 (`ps` for `netdde` after 10 s) was lost from the screen capture, so this run adds no new reading of the `netdde` processes.

**Effect on 16.50's ranking (inference, unconfirmed).** (b), `device_open(master, 1, "eth0")` as the blocking call, is weakened: the same kind of lookup returned promptly from a shell. Left: (a) `get_privileged_ports` toward the proc server or the privileged-port handoff of a process started from a shell, (c) the thread-start wait or the workqueue start, or the output going somewhere other than the console so that the process is further along than 16.50 assumed. **The experiment that separates these is still not run:** a progress ladder needs the process's output. Next, none run: `devprobe eth0; echo status $?` (the status), `vmstat-hurd` and `vminfo` for the privileged-port path (1a), and reading FUN_0804b580, FUN_08159320 and `ddekit_init_threads` in Ghidra for the exact order of calls before the first print. Each run needs the user's word typed in this chat.

### 16.52 Ninth ne2000 run: `devprobe eth0` exits 1, `vmstat-hurd` returns, `netdde` still asleep (2026-12-22)

One partition run on the user's word typed in this chat ("Run ne2000"), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r25_run.py` (scratchpad). Deadline, exit 0, 227,151 exits. Card line and switch as in every run since 16.40 (`config reads 11 writes 2`, `io 256`, `tx 0 rx 0`, 0 frames): the card was not driven.

**Quoted.** `devprobe eth0; echo DEVPROBE-STATUS=$?` printed `DEVPROBE-STATUS=1`; the same for `eth1`: `1`. Both came back at once. `(vmstat-hurd > /tmp/vm.log 2>&1; echo status=$? >> /tmp/vm.log) &` was reported `Done` by the shell within seconds; `vminfo` was started the same way. **The contents of both logs were not seen** (the window-2 screen after `sleep 15` was lost from the capture), so their exit status is unknown; only that `vmstat-hurd` finished. Window 3: `ps | grep netdde` showed one process, `3608 /hurd/netdde`, state `S`, in both of two checks 8 s apart (the hand-started copy of earlier runs was not started this time).

**Reading (inference, unconfirmed).** `devprobe` is silent and its status 1 for both names; **that status 1 means "no such device" is from memory of the utility, unconfirmed**, but it is the only reading that fits a machine with no network device and an `eth0` that only `netdde` would provide. If so, FUN_0804b580 of 16.49 falls through to the DDE start, as assumed. `vmstat-hurd` asks the privileged host port and gnumach for statistics and **finished**, so a process in a shell can get the privileged ports and make plain gnumach RPCs; 16.50's candidate (a) is weakened too. What is left, from 16.49: the thread-start handshake of `kernel_thread` and the work queues (step 3 and the initcall that creates the "events" and "work_on_cpu" threads), `maptime_map` (the time device is a `storeio` translator that answers), or output that goes elsewhere than the console while the process is further along than 16.50 assumed. **Nothing run so far separates these.** Ideas, none run: `portinfo 3608` and `fsysopts` on it for its ports; the number of threads and their states, if procfs lists them under `/proc/3608/task` (unconfirmed that it does); and Ghidra reading of `kernel_thread` (FUN_08159a60) and FUN_0815e650 for what each waits on. Each run needs the user's word typed in this chat.

### 16.53 What `netdde`'s thread starts wait on, and what "2 threads" means (2026-12-22, static Ghidra reading by a subagent, no run)

Read by a subagent in the `/hurd/netdde` program already open in Ghidra: decompile and import listing only, no edit, nothing saved, current program restored to `webauthn.dll`; the full report with the address table is outside the repository (`netdde-threads-reading.md`, session scratchpad). **I did not re-read the functions; the facts are the subagent's, from decompile; rankings are inference, unconfirmed.**

**`kernel_thread` (FUN_08159a60, caller FUN_08159d70).** The parent waits on a plain `pthread` mutex that it locks twice itself (wrappers FUN_081762e0 init, FUN_08176350 lock, FUN_081763e0 unlock): no condition variable, semaphore or completion. The only thread-creation import is `ddekit_thread_create` (no `pthread_create`). The child, FUN_08159cb0, first runs FUN_08159c10 (`ddekit_thread_myself`, `ddekit_thread_setup_myself(".dde26_thread")`, `ddekit_sem_init`, a task-list insert) and only then unlocks the parent's mutex. The parent holds no lock the child needs, so no lock-order deadlock is visible in this binary; the child could still block in libddekit, in `malloc`, or on the task-list mutex at 0x08263a40 (not read). **Whether a different thread may unlock a default mutex on this Hurd pthread build is unconfirmed.** The thread started here is `kthreadd` (FUN_0815c0b0).

**Workqueues (FUN_0815e890, FUN_0815e650)** go through FUN_0815db10 to FUN_0815be30 (`kthread_create`): queue a request, wake `kthreadd` with a semaphore up, `wait_for_completion` (FUN_0819c2b0, FUN_0819c0d0); `kthreadd` runs `kernel_thread` again with the same mutex handshake, the new thread calls `complete()`, and `kthreadd` completes the creator's wait. Reachable only after step 3 finished and `kthreadd` runs.

**Before the first print.** Nothing in this binary uses `ddekit_sem`, locks or thread data before "Initialized DDELinux 2.6"; the relevant calls are `ddekit_init_threads`, `log_init` and `irqhelp_init` in FUN_08175f00, whose bodies are in libraries (not visible). The `kernel_thread` handshake (step 3) comes **after** that print. No libports or libmachdev thread is created before step 7; `irqhelp_init` might start one (body not visible).

**The 2 threads of 16.50.** A process blocked in the workqueue wait, `calibrate_delay`, `maptime_map` or PCI would have at least main, `kthreadd`, `softirqd` and `ddekit_timer`: **not 2**. Whether 2 means "main plus a glibc signal thread" (my belief, from memory, **unconfirmed**) or "main plus the first `.kthread` child" is not decided. If the signal thread counts, no DDE thread exists yet and the stall is in steps 1 and 2 or inside the first `ddekit_thread_create`; if it does not, the child is stuck before its unlock, or main between `kernel_thread` and `softirqd` creation.

**Ranking (inference).** Most likely: main is blocked inside steps 1 and 2, or in the first `ddekit_thread_create`, inside a library (fits 2 threads if the signal thread counts, no output, and working `devprobe` and `vmstat-hurd`). Next: the step-3 child never reaches its unlock (fits 2 only if the signal thread is not counted). Everything later is inconsistent with 2 threads. This **retires** `calibrate_delay`, `maptime_map` and PCI as the stall (16.49's ranking), since the process would have more threads.

**Cheapest experiment, not run:** read the thread count of an idle process (`sleep 300 &`, then `/proc/<pid>/stat`, same way as for `netdde`): baseline 2 means `netdde` has created no DDE thread; baseline 1 means it has one DDE child. Run `portinfo 3608` in the same window for the port counts. The value of that count's field in the Hurd procfs is itself unconfirmed (16.50). Needs the user's word typed in this chat.

### 16.54 Tenth ne2000 run: an idle `sleep` also shows 2 threads, so `netdde` has made no thread of its own (2026-12-22)

One partition run on the user's word typed in this chat ("Run ne2000"), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r26_run.py` (scratchpad). Deadline, exit 0, 225,470 exits. Card line and switch as in every run since 16.40 (`config reads 11 writes 2`, `io 256`, `tx 0 rx 0`, 0 frames): the card was not driven.

**The baseline, quoted.** `/proc/3608/stat` (`netdde`, the installer's) and `/proc/76106/stat` (`sleep 300 &`, started for the purpose) both read state `S` and, in the field that 16.50 took for the thread count (the 20th, `... 20 0 2 0 ...`), the value **2** for **both**. A plain BusyBox `sleep`, which has no thread of its own, reports 2, so in this procfs the value is 2 for a process that is only main plus whatever every Hurd process carries (the glibc signal thread; the Hurd procfs field meaning remains **unconfirmed**). **`netdde` therefore has the baseline thread count: it has created no DDE thread, no `kthreadd`, no `softirqd`, no timer thread.** 16.50's "two threads" is not evidence of progress; it is the idle count.

**Ports** (`portinfo 3608`, status 0, 18 lines, listing only numbers and right kinds): 18 port names, of which receive rights at 4, 10 (receive and send), 11 (receive and send), 12 (receive and send), 15 and 19, send rights for the rest. A **bootstrap-ish set of six receive rights** in a process that, per 16.49, creates its translator server only after every initcall: those that exist now belong to libc, libports or libmachdev set-up (or `irqhelp_init`), **not identified**; the names are not mapped to purposes here, and `portinfo` for a comparison process (`vmstat-hurd` is too short-lived; an idle `sleep` would do) was not taken, so the count has no baseline.

**Reading (inference, unconfirmed).** With 16.53 (every later step needs more than the baseline thread count): **`netdde` is stuck in steps 1 and 2 of 16.49, before or inside the first `ddekit_thread_create`**, or earlier than step 1 (the dynamic linker or libc init is a possibility that no reading here excludes). Candidates inside those steps: the `get_privileged_ports` calls (proc server; `vmstat-hurd` worked from a shell, which weakens it), `device_open(master, 1, "eth0")` (gnumach answered `devprobe` at once, weakened), and the library calls `ddekit_init_threads`, `log_init`, `irqhelp_init` (bodies not visible). **The one thing that differs between those and the working utilities is that `netdde` is a libmachdev translator started at boot by the installer's `devnode` setup; the by-hand copy of 16.48 behaved the same, which says the cause is not in how it was started.** Not run: a progress ladder needs the process's own output, which neither `/dev/console` (16.50) nor a file (16.48) has shown; a stall in step 1 or 2 also explains that.

**Cheapest next, none run:** (1) `portinfo` of an idle `sleep` for a baseline of the port list; (2) in Ghidra, read FUN_0804b580 and FUN_08175f00 to the end for every RPC and library call that can wait, and what `irqhelp_init` (libddekit) does; (3) a libddekit or libmachdev copy is not on this host (read only, nothing downloaded, and no Hurd binaries are kept outside the guest image): **whether the guest image carries `libddekit` is unknown here** and would need reading its package, which needs the user's word. Each run needs the user's word typed in this chat.

### 16.55 `netdde`'s first steps read to the end: the likely wait is in a library body, `irqhelp_init` first (2026-12-22, static Ghidra reading by a subagent, no run)

Read by a subagent in the `/hurd/netdde` program already open in Ghidra: decompile, imports, entry points, segments, memory reads, strings and xrefs only; no edit, nothing saved, current program restored to `webauthn.dll`; the full report with the address table is outside the repository (`netdde-early-reading.md`, session scratchpad). **I did not re-read the functions; facts are the subagent's, from decompile; rankings are inference, unconfirmed.** No run was made and the guest image was not examined.

**16.49's order holds for the binary itself.** `entry` (0x0804b400) calls only `__libc_start_main(0x0804b42d)`; `_DT_INIT` (0x0804975c) only `__gmon_start__`; `.init_array` has one entry (0x0804b510) with an empty body; `.ctors` (0x08242d2c) is the initcall table that FUN_08175f50 runs, nothing runs it as constructors. `main` (FUN_0804b370) parses no `argv` and calls no `getenv`; `argc` and `argv` go straight to `machdev_trivfs_init(argc, argv, 0, "netdde", 0, &DAT_08261c90)` (called once, from FUN_0804b520, after all initcalls), then FUN_0804b560 calls `machdev_trivfs_server` and the program ends in `pthread_exit`. The binary imports no `task_get_bootstrap_port`, `proc_*`, `file_name_lookup`, `fsys_*`, `io_*` or `trivfs_*`: **`netdde` does not wait for `devnode` or a parent's `fsys_startup` answer before the initcalls**; that RPC is one the child starts itself, inside `machdev_trivfs_init`.

**Before the first DDE thread, in order.** (1) FUN_0804b580: `get_privileged_ports(0, &master)` to proc, `device_open(master, 1, "eth0")` to gnumach; both answer at once from a shell (`devprobe` exits 1 at once, `vmstat-hurd` returns), an error falls through. (2) FUN_08175f00: `get_privileged_ports(&host_priv, 0)` (exits through `error(2, ...)` on failure), then `ddekit_init_threads` (libddekit, body not visible), FUN_08177410 (`malloc(0x800)` and `pthread_mutex_init`), `log_init` (libddekit, no arguments, body not visible), and FUN_081762c0, which calls **`irqhelp_init(0x081762c9)` from `libirqhelp.so.0.3`** (the argument is an address inside the binary; with the sibling imports `irqhelp_install_interrupt_handler`, `irqhelp_enable_irq` and `irqhelp_server_loop` it sets up interrupt delivery, **probably needs the privileged ports and a port or port set, may start a server thread; all unconfirmed**). (3) FUN_0815b160 (slab creation) and FUN_08166e00 (four small inits): no waits seen. (4) `ddekit_printf("Initialized DDELinux 2.6")`, the first print. (5) Only after that the `kernel_thread` mutex handshake (FUN_08159d70) starts the first DDE thread.

**What the binary cannot settle.** `DT_NEEDED` lists `libmachdevdde.so.0.3`, `libmachdev.so.0.3`, `libpciaccess.so.0`, `libshouldbeinlibc.so.0.3`, `libirqhelp.so.0.3`, `libpthread.so.0.3`, `libhurd-slab.so.0.3`, `libmachuser.so.1` and libc; their init or constructor code runs before `main` and is not visible here. A bootstrap or `fsys_startup` handshake in one of those constructors is **not excluded**, though judged unlikely. The six receive rights of 16.54 are more than a plain libc process needs, which **hints** that a library (`libirqhelp` or `libmachdev`) set up ports before the stall (a comparison `portinfo` of an idle process is still missing).

**Ranking (inference, all unconfirmed).** (1) Blocked inside `irqhelp_init`, `ddekit_init_threads` or `log_init`, library bodies not visible: a Mach IPC or lock wait with no CPU use, fitting the baseline thread count, the empty output and the six receive rights; `irqhelp_init` the best candidate. (2) A constructor in `libmachdev`, `libmachdevdde`, `libirqhelp` or `libpthread` (a bootstrap or `fsys_startup` handshake). (3) The `get_privileged_ports` calls (weakened: `vmstat-hurd` works). (4) The first `ddekit_printf` blocking on a lock or its backend. (5) `malloc` or slab creation. Ruled out: `device_open` and everything from the `kernel_thread` handshake onward.

**Cheapest next, none run** (each needs the user's word typed in this chat): (a) `portinfo <pid>` of `sleep 300 &`, a baseline for `netdde`'s six receive rights; (b) `( fsysopts /dev/eth0; echo st=$? ) &`, to see whether the node's translator answers; (c) `/hurd/netdde --help` in the background with a file log: argument parsing happens inside `machdev_trivfs_init`, after the stall, so if even `--help` hangs the stall is in library init (rank 1 or 2); the decompile predicts it hangs; (d) if this `ps` offers a wait column (unconfirmed), `ps -ax -o pid,state,wait`. A fifth, static, step: read `libirqhelp` and `libddekit` themselves, which needs the libraries' bytes from the guest image (a download or an extraction that has not been asked for or approved).

### 16.56 Eleventh ne2000 run: `fsysopts /dev/eth0` and `/hurd/netdde --help` both give no answer, and an idle `sleep` has more port lines than `netdde` (2026-12-22)

One partition run on the user's word typed in this chat ("run", in reply to my offer of the three checks of 16.55), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r27_run.py` (scratchpad), the two checks that could hang started in the background with output to files. Card line and trace as in every run since 16.40 (`command 0x0007, config reads 11 writes 2 (bar 0 command 2) io 256 mmio 0`, `tx 0 rx 0`, `irq low`; trace of 13 entries): the card was not driven.

**An overlap that broke the envelope, disclosed.** The first launch of this run failed to start (a relative path to the program; no partition), the second was reported dead by the shell but was still running, and I started a third about 30 seconds later. **Two partitions therefore ran at once for about four minutes**, against the one-at-a-time limit. I stopped the newer one by its process id before it reached the guest commands or wrote any file; the older one ran to its deadline and wrote the files read here. The cause was mine: I did not look at the process list after the shell said the first had exited. The results below are from the older run only.

**Results, quoted from the screen capture.**

- `portinfo` of the idle `sleep 300 &`: status 0, **20** lines in the log. `portinfo` of `netdde`, same run: status 0, **18** lines. The lines themselves were not displayed (only the counts), and the two commands ran at different moments, so this is a count and nothing more. The six receive rights of 16.54 are therefore **not** shown to be unusual: a process that does nothing has as many port lines as `netdde` here. **16.55's remark that the six rights hint at library set-up is weakened by this, not confirmed.**
- `( fsysopts /dev/eth0 > /tmp/fo.log 2>&1; echo st=$? >> /tmp/fo.log ) &`, read after a 20 s sleep and again about 12 s later: the log was **empty**, with no `st=` line, so the command had not returned after at least 30 s. It joins `ls -la /dev/eth0` (16.47) as a command on the node that does not come back: **the translator on `/dev/eth0` does not answer** (inference: that translator is `devnode`, which waits on `netdde`).
- `( /hurd/netdde --help > /tmp/nh.log 2>&1; echo st=$? >> /tmp/nh.log ) &`: the log was **empty** and had no `st=` line over the same time. `--help` is handled after the initcalls (16.55), so a copy that never prints it has not got past them. **This is what 16.55 predicted.** A caveat I cannot remove: a second copy of `netdde` started while the first is stuck might wait on the first (a name or a port both want), so this shows that a second copy also does not return, not by itself that the stall is in library init.

**Reading (inference, unconfirmed).** The stall is before `netdde`'s own thread creation, in a call that does not return and does not print. 16.55's ranking stands, with one change in strength: the port-count hint for a library set-up is gone, and the `--help` result is the only new support for rank 1 or 2, qualified as above. Still not separated: `irqhelp_init`, `ddekit_init_threads`, `log_init`, a library constructor, the first print.

**Cheapest next, none run** (each needs the user's word typed in this chat): (a) `ps` before and after starting the second `netdde`, to see whether that copy appears and stays (to separate "a second copy waits on the first" from "library init stalls"); (b) the static reading of `libirqhelp` and `libddekit`, which needs their bytes from the guest image (not asked for or approved).

### 16.57 Twelfth ne2000 run: a second `netdde --help` appears, stays asleep, and has the same 158m size as the first (2026-12-22)

One partition run on the user's word typed in this chat ("Run ne2000"), release build of 040cb03, the arguments of 16.36 (1024 MiB, one processor, 420 s, ne2000 only), commands from `r28_run.py` (scratchpad). No other partition was running (checked before launch; 16.56's overlap did not recur). Exit 0. Card line and trace as in every run since 16.40: `config reads 11 writes 2`, `io 256`, `tx 0 rx 0`, `irq low`; the card was not driven.

**Quoted from the screen capture.** Before: `3608 root 158m S /hurd/netdde` (the installer's). A second copy was started in the background as `/hurd/netdde --help > /tmp/nh.log`. Fifteen seconds later `ps` listed both: `3608 ... 158m S /hurd/netdde` and `83854 root 158m S /hurd/netdde --help`, and the log was empty. **The second copy exists, is asleep (state `S`) and has not exited after 15 s.** It ran no later than 15 s; the 45 s listing was lost from the capture (the command was typed but its output was not on the screen when the picture was taken), so nothing is recorded past 15 s.

**Reading (inference, unconfirmed).**

- **16.56's caveat is settled in one direction:** the second copy does not simply fail to start or exit at once because the first holds something. It is created and sleeps, as the first does. Whether it waits for the first (a name or a port both want) or stalls on its own account is **not** separated by this.
- **The size, with care.** The `ps` size column reads 158m for both, to the digit at that precision. A fresh process that stalled in the dynamic linker or in an early constructor would not usually have mapped as much as one that ran for minutes. Equal sizes therefore **hint** that the stall comes after a large allocation made early in the program's start, and not before `main`. What makes the 158m (libraries, a slab or DDE heap, the stacks) is **not known**, and I did not record the size of a comparison process such as an idle `sleep`, so this is a hint and nothing more.
- **16.55's ranking** is left as it was: inside `irqhelp_init`, `ddekit_init_threads` or `log_init` stays first, with the 158m hint mildly against a pre-`main` constructor (rank 2).

**What this does not do.** It names no function and no port. The question "what is it waiting for" is not answered by any further shell command of this kind. The next step is a different instrument: a dump of guest RAM and the registers when the run ends, so that the thread's saved state and stack can be read offline. The monitor already has the registers and the memory at that point (`Vm::stop_state_text`, a Multiboot-only sample of processor 0); the dump would be a flag, off by default, that writes both to files. Not built at the time of this entry; it needs the user's go-ahead for the code and, separately, the user's typed word for the run that uses it.

### 16.58 First guest dump: none of `netdde`'s binary is mapped in any task, and its file is in RAM (2026-12-22)

One partition run on the user's word typed in this chat ("Run ne2000"), release build of 3f47948 (the first with `--dump-guest`; nothing else was running), the arguments of 16.36 plus `--dump-guest`, 1024 MiB, one processor, 420 s. Exit 0. Card line and trace as in every run since 16.40 (`config reads 11 writes 2`, `io 256`, `tx 0 rx 0`, `irq low`): the card was not driven. The dump is 1,073,741,824 bytes of RAM and a 1 KB register file; both stay outside the repository (scratchpad). **The dump itself works end to end**; what follows is a first offline reading with scripts of my own (outside the repository), **all inference, unconfirmed**.

**Registers at the end of the run.** One processor, in the kernel: `cs` 0x08, `rip` 0xc103d7c8, `cr0` 0x8001003b, `cr3` 0x35184000, `cr4` 0x40280 (no PAE, no PSE: two-level 4 KiB paging), `rflags` 0x286. The kernel in `D:\temp\hvworker-hurd-files\gnumach` has **no symbol table** (0 symbols read), so no kernel structure can be found by name; the readings below use only the page tables and file contents.

**What the dump shows.**

- **The guest's `netdde` is the file read in Ghidra, as far as two strings tell.** The banner `ne2k-pci.c:v1.03` and `Initialized DDELinux` occur once each in RAM, at 0x35ce2743 and 0x35cb6ac1: 0x2bc82 apart and at the same offsets within a page as in `nd/netdde` (file offsets 0x187743 and 0x15bac1, also 0x2bc82 apart). So the whole file sits contiguous in RAM (a page-cache or exec-read copy), and the earlier readings (16.49 to 16.56) were of the right build **as far as this goes**; I did not compare the files byte for byte.
- **Method check.** Page directories were found by their kernel half (46 of them, `cr3` 0x35184000 among them). The same test run for `ext2fs.static` finds its binary mapped in exactly one directory (0x35184000: 185 of its pages equal the file's, at 0x08048000 onward), so the method does find a process whose binary is mapped.
- **The result for `netdde`:** **no user page in any of the 46 page directories equals a page of the `netdde` file** (518 non-empty pages hashed), and no thread of any of them has a return address into `netdde`'s text that matches the file. So none of `netdde`'s own code or data has been mapped by any task: **its task has not touched its binary**, or its page directory is not among the 46 (one I could not exclude: the finder asks that at least 20 of 60 kernel entries equal `cr3`'s).
- **Threads.** 247 candidate saved user states (the `iret` frame of a thread blocked in the kernel) were found. Many have `eip` 0x0814ce7c, which in `ext2fs.static` is the instruction after `lcall 7,0` (`mach_msg_trap`, `eax` = -25): those are `ext2fs` threads waiting in `mach_msg`. 157 more share the page offset 0x3ec in different library bases, the same stub in dynamic processes. Which of these belongs to `netdde` is **not established** (the thread-to-task link needs kernel structures that have no symbols here).

**Reading (inference, unconfirmed).** If the first reading holds, `netdde` is stuck **before its binary runs at all**: in the program loader (`ld.so`), in a library's initialisation, or in the exec itself. That is rank 2 of 16.55 (a library constructor) or earlier, and not rank 1 (a call inside `main`'s startup such as `irqhelp_init`), which needs the binary's own code to have run. **It does not yet say what it waits for**, and it conflicts with 16.57's size hint (a stalled loader would not usually have 158m mapped); the dump has the size: whichever task is `netdde` could be read for its mapped regions.

**Next, not run.** (1) Find `netdde`'s page directory by another route (the one with a large mapping count and many libraries: 0x36724000 has 14,591 user pages and 16-odd library regions but its binary pages do not match `netdde`), or by reading the exec server's state; (2) read the loader's stack in the matching task; (3) the libraries' bytes are in this dump if their pages were touched. None needs a new partition run; each is an offline read of the same files.

### 16.59 `netdde`'s task found in the dump: its main thread waits in `file_name_lookup("/servers/acpi")` inside `irqhelp_init`; 16.58's "before its binary runs" is withdrawn (2026-12-22)

No new partition run: an offline reading of the 16.58 dump (run 13), with scripts of my own outside the repository. The kernel has no symbols, so every structure layout below was **inferred from the data and is unconfirmed**; the frame-by-frame result at the end does not depend on the layouts.

**Finding the task.** The kernel holds the string `/hurd/netdde(3608)` in several places (the proc server names each task `<program>(<pid>)`). Two of them sit in thread-sized objects whose pointers lead to one object at 0xc1b8a7a8 with a thread queue (two threads) and a `vm_map`-shaped pointer (user range 0 to 0xc0000000); its neighbours form a doubly linked list of tasks whose names are the whole system (`startup`, `proc`, `auth`, `ext2fs`-era names, `devnode(3607)`, `pfinet(3606)`, `acpi(...)`, `netdde(3608)`). The `pmap` of that task points at the page directory **0x34c83000**, which was one of the 46 found in 16.58, so 16.58 did contain it and the finder had not missed it. Its address space (261 user pages) has `ld.so` at 0x1000, libc at 0x1086000, libpthread, libshouldbeinlibc, libmachuser, libhurduser, libports, libtrivfs, libfshelp, libiohelp, libihash, libz, libcrypt (identified by matching page contents against the files in the initrd, extracted with a small ext2 reader of my own, no download), and `netdde`'s own data pages at 0x8242000 to 0x8269000. **No page of its text at 0x8048000 is present.**

**The two threads** (user registers read from the saved state of each blocked thread; return addresses named by the exported symbols of the matching library file, which gives the nearest exported name only):

- *Second thread* (stack 0x1c2fe9c): `evc_wait` ← `mach_msg` ← `mach_msg_server_timeout` ← `mach_msg_server` ← libc's signal and exception thread loop. An ordinary idle libc helper thread.
- *Main thread* (stack 0x1037e30): `_hurd_intr_rpc_mach_msg` (an interruptible RPC, `mach_msg` trap) ← a libmachuser RPC stub ← `_hurd_ports_use` ← `hurd_file_name_lookup` ← `file_name_lookup(AT_FDCWD, 0, name, flags = 1, 0)` ← **code at libirqhelp + 0x10c3, inside `irqhelp_init`** (symbol `irqhelp_init` is at 0xfa0, 466 bytes) ← **netdde 0x81762d7** (the instruction after the call in FUN_081762c0 of 16.53, whose callback argument 0x81762c9 is also on the stack) ← 0x8175f3a (FUN_08175f00) ← 0x804b392 (`main`) ← 0x804b400 (`entry`). This is exactly the startup order read from the binary in 16.53. The name passed to `file_name_lookup` is a string in `libirqhelp` at file offset 0x1c3a, which is **`/servers/acpi`** (the file's own bytes; the page is not resident in the dump, so the live argument was not read).

**So:** `netdde` does run its own code and is blocked in the `dir_lookup` RPC that `irqhelp_init` makes for `/servers/acpi`, before it prints anything and before any DDE thread. 16.55's rank 1 ("blocked inside `irqhelp_init`") is **confirmed by a thread's stack**, and 16.58's reading that the binary never ran is **withdrawn**: the absence of text pages was wrong evidence (a task's page table is a cache that the kernel may empty, and these file pages are not in it; the thread plainly ran that code). The earlier finder's "no page of `netdde` mapped" says only that its pmap does not hold them now.

**What it waits for (observed, not explained).** The `acpi(...)` task is in the task list, and the page directory its `pmap` points to has **no user page at all** (an empty address space; this identification used the same loose pointer chain and is less certain than `netdde`'s). A passive translator on `/servers/acpi` that the file system starts when `netdde` looks the node up, and whose task exists but has not been given a program, is consistent with this; the request would then wait for the translator, which waits for the exec server or a file read. That is **a hypothesis**, not a finding. It also fits a Hurd question to ask the guest: is `/servers/acpi` a node whose translator is `/hurd/acpi`, and does `/hurd/acpi` exist on the installer's initrd.

**Next, none run:** (a) offline: find the `ext2fs` and exec-server threads in the same dump and read where they wait (the same method works: task list, then their saved states); (b) offline: list `acpi`'s thread state and its map entries; (c) a guest check that needs the user's word typed in this chat: `settrans -p /servers/acpi` (read only, as a background job with a timeout) and `ls /hurd/acpi`, or running the installer with `--net-switch` off and `/servers/acpi` answered, to see whether `netdde` moves on.

### 16.60 The `ext2fs` and `exec` threads in the dump are all blocked in kernel traps; nothing is running (2026-12-22)

Offline again, the same dump as 16.58 and 16.59, no partition run. Method and limits as in 16.59: structure layouts of the symbol-less kernel are **inferred**. New in this step: each thread's saved user state was found through a pointer at offset 0x28 of the thread object (a per-thread state area; the frame is the `eip, cs 0x17, eflags, esp, ss 0x1f` block inside it), which replaced the page scan of 16.58 that picked up stale frames (several threads had shown the same `eip`/`esp`; with the pointer they all differ). `ext2fs.static` and `exec.static` have no symbols (0 read), so their frames are named only by address.

- **`exec` (3 threads).** All three stand at 0x8118c5c, the instruction after the trap in one stub (`mov eax,-25`-style `lcall 7,0` is the `mach_msg` trap in the other binary; here I read only the address). Their return chains differ: two end in the same server loop (0x80647e9, 0x805df3a), one in a different path (0x80648a8, 0x8079840, 0x80616a9). Reading: **idle, waiting for messages**; none is inside an exec of `acpi`.
- **`ext2fs` (31 threads).** 29 are at 0x814ce7c (the `mach_msg` trap stub of 16.58's census); 20 of them share the caller 0x80fe4f9 (the worker loop), the rest call from other places (0x80bab39, 0x80bab99, 0x80785af, 0x806c1f9, 0x8126db1). Two differ: the first thread (0xf5193000) is at 0x80c4512, **a `mach_msg` trap inlined in `ext2fs` code**, called from 0x81babe0 and 0x807851b; one worker is at 0x814cf3c, a **different trap stub** (`eax` = -0x49; which trap that is, I have not looked up). Nothing is at a user instruction that is computing.
- **`netdde`:** main thread in the `/servers/acpi` lookup (16.59), second thread idle in `mach_msg_server`.
- **`acpi` (one thread).** The saved state read by the older page scan puts it at `_hurd_intr_rpc_mach_msg+0xc2` in libc, the same blocked-RPC wait as `netdde`'s main thread, but the new pointer method found **no frame for it** and its address space is empty in the page tables, so its stack, arguments and libraries cannot be read. **The RPC it waits on is not identified.**

**Reading (inference, unconfirmed).** The machine is **quiescent**: every thread of `netdde`, `ext2fs`, `exec` and `acpi` that I could read is waiting for a message, and none is computing. So `netdde`'s lookup is not slow; it waits for a reply that no thread is working on. The chain that fits is `netdde` → `ext2fs` (looking up `/servers/acpi`, which has a passive translator) → the `acpi` translator, which is itself waiting in an RPC. The two odd `ext2fs` threads (0x80c4512 and the 0x814cf3c one) are the nearest candidates for "the thread waiting for `acpi`", but I have not shown which port any of them waits on, and `acpi`'s own wait is unread.

**Next, none run.** (a) Offline: find the memory of `acpi`'s task by another route (its physical pages are in RAM but the page tables lost them; searching the dump for `/hurd/acpi` strings and an `acpi` stack is a guess), or read the Mach port tables (needs layouts I do not have). (b) A guest check, needing the user's word typed in this chat: `ls -l /servers/acpi /hurd/acpi` and `settrans -p /servers/acpi` (read only; background with a timeout), and `portinfo` of the `acpi` pid, to see what it holds. (c) Ask whether `/hurd/acpi` should start at all on the guest: it needs the ACPI tables the monitor does not provide (`--multiboot-smp-tables` writes them only with two CPUs), which may be why it blocks, **a hypothesis not supported by any reading yet**.

### 16.61 What `/hurd/acpi` does before it answers, and a way round it for `netdde` (2026-12-23, offline reading, no run)

No partition run. The installer's initrd (`mini-20260314/x/boot/initrd.gz`, read in place) was unpacked in memory by a small ext2 reader, and the files below were disassembled with capstone and pyelftools (scripts and extracted files in the session scratchpad, not in the tree). A statement about control flow is **from disassembly**; what a library call does inside is **unconfirmed** where it says so.

- **Where the node comes from.** The initrd has `/hurd/acpi` and no `/servers/acpi`. `/usr/lib/hurd/setup-translators` creates it at boot (`cd /servers`, `st acpi /hurd/acpi`), and `st` runs `settrans -ck`, so it is a **passive translator**: the first lookup, here `netdde`'s (16.59), starts `acpi`.
- **`acpi` answers late in its start.** In translator mode `main` calls `task_get_special_port` (the bootstrap port), `netfs_init`, `maptime_map` (a second form if the first fails), `acpi_init` (from `libacpica`) and only then `netfs_startup`, which reports to the file system. Until `maptime_map` and `acpi_init` return, the lookup stays pending.
- **`acpi_init` needs the tables first.** It calls `acpi_initialize_tables`, and on failure prints `OUCH!` and returns without doing anything else. The root pointer is found through `acpi_os_map_memory`, which is `device_open("mem")` and `device_map`. These one-processor runs give the guest **no RSDP** (`--multiboot-smp-tables` needs two processors), so the failure path is the expected one (**inference**), and a missing table alone does not explain a wait. **16.60's guess that the tables are why it blocks is therefore weakened, not excluded**: what the rest of `acpi` does with no tables was not read.
- **What `acpi` waits on is still unknown.** Candidates from the startup order are the `/dev/time` lookup of `maptime_map` and `netfs_startup` itself (**unconfirmed**; the PCI calls of `libpciaccess` come only after the tables are found).
- **`netdde` does not need `acpi` to go on.** `irqhelp_init` (`/usr/lib/libirqhelp.so.0.3`) looks up `/servers/acpi` unless the caller is `acpi` itself. If the lookup fails it prints `irqhelp: cannot grab acpi device, continuing` and returns success. Whether the later interrupt calls work without it is **unconfirmed**.

**Next, needs the owner's word (one partition run).** The run of 16.36 (ne2000, 1024 MiB, one processor, 420 s, the in-process switch), with these commands in the second window after `netcfg` starts: `showtrans /servers/acpi`, `rm /servers/acpi`, then `/hurd/netdde > /dev/console 2>&1 &`, a wait, `ps`. No `ls` of the node, since a stat would start the translator and hang the shell (16.47). `netdde`'s already hung instance stays hung; the new one is the test.

| Result | Reading |
|---|---|
| the `continuing` line, then driver lines and card `io` above 256 | the `acpi` lookup was the whole stall; the next work is the card model against a real driver, and then `acpi` itself |
| the `continuing` line, then silence and `io` 256 | a second stall after `irqhelp_init`; read its stack from a dump as in 16.59 |
| no line at all | `netdde` stops before `irqhelp_init` in this instance, or `/dev/console` shows nothing (16.50 cannot tell these apart) |

### 16.62 The `rm /servers/acpi` experiment did not run: `rm` itself never returned (2026-12-23, one partition, owner's word in chat)

One partition run on the owner's word typed in this chat ("Run it"), release build of 69b36e0 (16.61 changed only this file), the arguments of 16.36 (ne2000, 1024 MiB, one processor, 420 s, the in-process switch, no disk, three Enters, `--dump-guest`), with the commands of 16.61 in the second window at about 232 s (`r30_run.py`, scratchpad). Ended at the deadline, exit 0, 225,572 exits.

- `showtrans /servers/acpi` printed `/hurd/acpi`.
- `rm /servers/acpi; echo RM-$?` printed nothing: no `RM-` line, and the two commands typed after it show only as input echo. The shell was blocked in `rm`, so **the second `netdde` was never started** and 16.61's decision table does not apply. No `irqhelp` line appears in the serial stream.
- The card was not driven, as in the earlier runs: `config reads 11 writes 2`, trace of 13, `io 256`, `tx 0 rx 0`; switch frames 0.
- **Reading (inference, unconfirmed).** `netdde` (the string `/hurd/netdde(3608)` is in the dump) was already waiting in its lookup, and the file system holds the node while it starts the translator, so `rm`'s own lookup of it waits behind the same start. Whether `rm` would also hang with no lookup pending is not shown.
- The dump also holds `/hurd/acpi(<pid>)` strings with several different pids; whether these are several starts or stale text was not read.

**Next, needs the owner's word (one partition run).** Remove the node at the first dialog, before `netcfg` starts `netdde`; `netcfg`'s own `netdde` is then the test, and the card line answers it (`r31_run.py`, scratchpad: the same arguments; it also greps the syslog and starts a second `netdde` on the console at the end, to see the `continuing` line).

### 16.63 `rm /servers/acpi` hangs even before `netdde` exists, so `/hurd/acpi` never finishes starting (2026-12-23, one partition, owner's word in chat)

One partition run on the owner's word typed in this chat ("Run it"), the same build and arguments as 16.62, with `showtrans /servers/acpi` and `rm /servers/acpi; echo RM-$?` typed in the second window at the first installer dialog, about 32 s (`r31_run.py`, scratchpad). Three Enters, ended at the deadline, exit 0, 234,178 exits.

- `showtrans` printed `/hurd/acpi`. `rm` again printed nothing, and everything typed after it up to the end of the run shows only as input echo.
- At 32 s the installer is at its language dialog; `netcfg`, which starts `netdde`, has not run. **16.62's reading that `netdde`'s pending lookup held the node is therefore wrong as the cause.**
- The card was not driven (`config reads 11 writes 2`, `io 256`, `tx 0 rx 0`); switch frames 0.
- **Reading (inference, unconfirmed).** `rm` looks the node up in a way that starts the passive translator, and `/hurd/acpi` never answers, so **any such lookup hangs**, and `netdde`'s (16.59) is one case of it. Not excluded: something else had already started `acpi` before 32 s. `showtrans` asks about the translator without starting it, which fits its returning at once.

**Next, needs the owner's word (one partition run).** At the first dialog: `settrans /servers/acpi` (which should clear the passive translator without starting it; **unconfirmed**, from memory), `showtrans`, then `rm`; `netcfg`'s own `netdde` is then the test (`r32_run.py`, scratchpad, without `--dump-guest`). The larger question, why `acpi` does not finish on a machine with no ACPI tables, stays open; the two candidates of 16.61 are unread.

### 16.64 Why `acpi` hangs, and the first guest traffic through a legacy card: DHCP lease on the NE2000 (2026-12-23, one partition and three offline readings)

**The run.** One partition run on the owner's word typed in this chat ("Run it"), release build of 69b36e0, the arguments of 16.62 without `--dump-guest` (ne2000, 1024 MiB, one processor, 420 s, the in-process switch, no disk). At the first dialog the second window got `showtrans /servers/acpi`, `settrans /servers/acpi` (`ST-0`), `showtrans` (nothing), `rm /servers/acpi` (`RM-0`) (`r32_run.py`, scratchpad). Exit 0, 301,305 exits, five Enters.

- **The card was driven for the first time:** `io 1388` (256 in every earlier run), `config reads 63 writes 29`, `tx 14 rx 2`.
- **The guest got an address:** switch frames in 16 out 16, the peer answered `dhcp offer 1 ack 1` (12 other frames dropped as not for it).
- **The installer went past the network setup:** the name server, hostname (`debian`) and domain name dialogs appeared. No earlier run got past `netcfg`'s detection.
- Not shown: interrupts were not counted (the line ends `irq low`); no ARP or ping; no traffic beyond DHCP's; the e1000 was not tried.

**Why the lookup hung (offline readings by three subagents; the two points marked were re-checked).** `/hurd/acpi` does not block. It reports to the file system (`netfs_startup`), then builds its tree, which scans 0xE0000 to 0xFFFFF for `RSD PTR `; finding none it calls `error(1, ...)` and exits (**re-checked**: `netfs_startup` precedes `create_fs_tree` at 0x804b1f0, whose failure path is `error(1, err, "creating the ACPI filesystem tree")`). `libfshelp`'s `fshelp_fetch_root`, read in a public mirror that may differ from the installer's build, starts the translator again when it dies after startup, with no retry limit, so the caller waits for ever. Supporting this, the dumps hold many `/hurd/acpi(<pid>)` strings with rising pids, and `netdde`'s pid is 3608 when its own lookup started `acpi` (16.62's run) but 125194 after the early `rm` (16.63's run) (**re-checked**). The loop has not been watched live.

**Corrections.** 16.61's "a missing table alone does not explain a wait" is wrong: the missing RSDP explains it, through the restart. 16.63's "`/hurd/acpi` never finishes starting" should read "exits after starting and is started again". 16.59 and 16.60 call `settrans -p` a read-only query; a subagent's reading of the binary is that `-p` means `--passive` and changes the node (**not re-checked**), so do not type it.

**Next, needs the owner's word (one partition run).** Give the guest ACPI tables and type nothing: `--cpus 2 --multiboot-smp-tables` writes an RSDP, RSDT, XSDT and MADT with no FADT. Expected, **unconfirmed**: `acpi` builds its tree and stays up, and `netdde` drives the card. Risk: this gnumach has not run with two processors. If it works, the lasting fix is to offer the tables with one processor, which needs a code change.

### 16.65 With ACPI tables the installer brings up the network by itself and reaches the mirror choice (2026-12-23, one partition, owner's word in chat)

One partition run on the owner's word typed in this chat ("Run it"), release build of 69b36e0, the arguments of 16.64 with `--cpus 2 --multiboot-smp-tables` and **nothing typed in a shell**; only Enter on settled dialogs (`r34_run.py`, scratchpad). 1024 MiB, 420 s, the in-process switch, no disk. Exit 0, 309,897 exits, six Enters.

- **The card was driven with no help in the guest:** `io 1388`, `config reads 67 writes 29`, `tx 14 rx 2`; the peer answered `dhcp offer 1 ack 1`.
- **The installer got further than in any run:** name servers, hostname, domain name, then **"Choose a mirror of the Debian archive"** at the deadline.
- **The second processor did nothing:** `exits per vp: [309897, 0]`. This gnumach runs on one.
- **What this supports:** 16.64's cause. With an RSDP the lookup of `/servers/acpi` no longer blocks `netdde`. That `acpi` itself stayed running was not looked at (**inferred**).

**What stops it next (inference).** The mirror step needs a host outside the guest; the switch has only the peer (ARP, ICMP echo, DHCP), and this target has no external network. **Next, code:** `--multiboot-smp-tables` is refused with one processor, so a plain Hurd run still hangs on `netcfg`. Allowing it with `--cpus 1` (the tables list one processor) is the smallest change; no run with one-processor tables has been made.

### 16.66 `--multiboot-smp-tables` is allowed with one processor (2026-12-23, no run)

The two checks that asked for at least two processors (the command line's and `VmConfig::check_multiboot_smp`'s, with `multiboot_layout::smp_plan` behind them) now ask for at least one, so a plain Hurd run can have the ACPI tables of 16.65 listing its one processor. Off by default as before. Two cases of the resolved-configuration golden changed from a usage error to an accepted command line. Gates on a `git archive HEAD` copy plus the changed files: fmt, clippy `-D warnings` and doc exit 0; `cargo test --no-fail-fast` 3311 passed, 0 failed, 108 ignored. **No partition has run with one-processor tables**; the next run of the installer is `--cpus 1 --multiboot-smp-tables --legacy-nic ne2000`, on the owner's word.

### 16.67 One processor with ACPI tables: the installer reaches the mirror choice (2026-12-23, one partition, owner's word in chat)

One partition run on the owner's word typed in this chat ("Run it"), release build of ebfc2a5's code, the arguments of 16.65 with `--cpus 1 --multiboot-smp-tables` (`r35_run.py`, scratchpad): 1024 MiB, 420 s, the in-process switch, no disk, nothing typed in a shell. Exit 0, 314,024 exits, six Enters. `multiboot smp tables: 1 cpus at 0x000e0000`; the card `io 1388`, `tx 14 rx 2`; the peer `dhcp offer 1 ack 1`; the screens go through name servers, hostname and domain name to **"Choose a mirror of the Debian archive"**, as in 16.65. This confirms 16.66 and closes the `netcfg` stall for a one-processor Hurd guest started with `--multiboot-smp-tables`.

**Next, an owner decision.** The mirror step needs a host that serves the Debian archive, and the switch has only the peer (ARP, ICMP echo, DHCP; no DNS, no HTTP) and no outside network. A disk for the installer to write to is also not attached (the IDE model is read-only).

### 16.68 A preinstalled Hurd image boots to `login:` with a network lease (2026-12-24, one partition, owner's word in chat)

One partition run on the owner's word typed in this chat ("Run it"), release build of 62c0937's code. `debian-hurd-i386-20260314.img` (`docs/hurd-mirror-disk-plan-2026-12-23.md`), with `gnumach-1.8-486-up` (unpacked), `ext2fs.static` and `exec.static` copied out of it, the module strings of 16.11, `root=device:hd0s2 console=com0`, `--cpus 1 --mem-mib 1024 --timeout-secs 420 --legacy-irq --multiboot-smp-tables --ide-disk <image> --ide-write ram --ide-compat legacy --legacy-nic ne2000 --net-switch --net-nat`, nothing typed.

**Observed** on COM1: the in-kernel IDE driver reads the disk (`hd0: hd0s1 hd0s2`), `ext2fs` mounts the root, `/sbin/init` runs both runlevels, `/hurd/netdde` takes IRQ 11, `dhclient` is bound to 10.0.2.15 from the NAT, syslogd, cron, dbus and sshd start, and the console shows **`Debian GNU/Hurd forky/sid debian console` / `login:`**. Exit 0 at the deadline, 431,764 exits. The card: `tx 23 rx 5`, `irq low`. The NAT: `dns 8 answered 2`, no TCP or UDP flow. The disk overlay: 1,416 sectors held, 0 writes refused; the image's modification time did not change.

**Seen on the way, not investigated:** `chmod: changing permissions of '/dev/shm': Read-only file system`, three `Cleaning up temporary files... failed!`, `startpar: service(s) returned failure` for the three `*-bootclean.sh` scripts, and one `/usr/bin/console: ... Connection timed out`. The boot used neither `rumpdisk`, `pci-arbiter` nor the boot-time `acpi.static` of the image's own GRUB entry. **Not shown:** a login, any traffic beyond the NAT (DNS answers aside), how long the boot took.

### 16.69 Logged in as root: HTTP works through the NAT, `apt-get update` stalls on dropped frames (2026-12-24, one partition, owner's word in chat)

The setup of 16.68 with `--serial-stdin`, a script typing on the console (`run2.py`, scratchpad), on the owner's word typed in this chat ("Run it"). Exit 0 at the 420 s deadline, 529,591 exits.

**Observed.** `login:` after 150 s; `root` gets a shell with no password. `/etc/resolv.conf` names 10.0.2.3 (the NAT). `wget http://deb.debian.org/debian/README` returns 1197/1197 bytes: **the guest reaches the internet.** `apt-get update` starts `InRelease` (67.9 kB) from `debian-ports` and stalls at "Waiting for headers" until the deadline. `getent hosts deb.debian.org` exited 2 (not found) although `wget` resolved the same name; not investigated. The card: `rx 90 (dropped 354)`; the NAT: `frames out 444`, `tcp retransmits 13`, `timeouts 2`, 116,961 bytes to the guest. The disk overlay: 9,112 sectors, 0 refused.

**Reading** (not tested): the NAT sends TCP data faster than the guest empties the NE2000's receive ring, and the model drops what does not fit, so the transfer spends its time in retransmission. The likely repair is to leave a frame queued at the switch port while the ring has no room for it.

### 16.70 With frames held, nothing is dropped and `apt-get update` still stalls (2026-12-24, one partition, owner's word in chat)

The script of 16.69 (`run3.py`) on the release build of ed64935, on the owner's word typed in this chat ("Run it"). Exit 0 at the deadline, 511,198 exits. `apt-get update` again stopped at 11.1 kB of 67.9 kB. The card: `rx 41 (dropped 0)`. The switch: the guest's port had taken 42 frames, 385,314 bytes were still queued for it and 156 more had been refused at the full queue. So the card took 41, held one and never had room again.

**Reading** (from memory, not confirmed against the driver): the driver reads a limited number of frames for one receive interrupt and reads the rest after the next arrival, and holding frames meant no arrival, so the ring stayed full. The model now raises the receive interrupt again while a frame is held for room (`Ne2k::rx_remind`). Not yet run.

### 16.71 With the receive interrupt raised again, `apt-get update` downloads until the deadline (2026-12-24, one partition, owner's word in chat)

The script of 16.69 (`run4.py`) on the release build of 4ec1736, on the owner's word typed in this chat ("Run it"). Exit 0 at the deadline, 2,108,226 exits.

**Observed.** Both `InRelease` files arrived, then `sid/main hurd-i386 Packages` (15.7 MB) reached **12.7 MB (81%)** when the run ended, so `apt-get update` did not finish. The card: `tx 12246`, `rx 48558 (dropped 100)`; the NAT: 13,212,976 bytes to the guest, 3 connections, 0 timeouts; the switch: nothing refused, nothing left queued. The card's ports took 19,865,836 accesses (programmed I/O). The overlay: 25,368 sectors, 0 refused.

This clears the stall of 16.69 and 16.70 and supports the reading in 16.70 (the driver itself was still not read). **Open:** the transfer is slow (apt showed roughly 20 to 90 kB/s), the 100 dropped frames are not explained, and no run has seen `apt-get update` finish.

### 16.72 The download stopped because the card refused a ring the driver had set up (2026-12-24, one partition, owner's word in chat)

The script of 16.69 (`run5.py`) on the release build of d8c613e, with counters for the card and the NAT, on the owner's word typed in this chat ("Run it"). Exit 0 at the deadline.

**Observed.** `apt-get update` stopped at 188 kB of the package list and reported it could not connect. The card: `rx 241 (dropped 924)`, all 924 as `rx_bad_ring`; `rx_overflow 0`, `stops_with_unread 0`. The NAT: 13 retransmits, 6 duplicate acknowledgments, no zero-window acknowledgments.

**Cause.** gnumach's `ei_receive` writes `next_frame - 1` to BNRY with no wrap check (read in a fork's copy, `flavioc/gnumach`, `linux/src/drivers/net/8390.c`). After a frame that ends at PSTOP that is `pstart - 1`, which the model called an invalid ring, so it refused every later frame and raised no interrupt for the driver to act on. The test driver had wrapped the value itself, so the tests did not see it. The model now accepts BNRY one page under the ring. Not yet run.

**Open:** 16.71's run also counted 100 card drops and 194 retransmits; whether this was their cause is not known.

### 16.73 With the ring accepted, nothing is lost outside the guest, and the download is still slow (2026-12-24, one partition, owner's word in chat)

The script of 16.69 (`run6.py`) on the release build of dc266f1, on the owner's word typed in this chat ("Run it"). Exit 0 at the deadline.

**Observed.** `sid/main hurd-i386 Packages` reached 12.8 MB of 15.7 MB (82%) when the run ended, so `apt-get update` still did not finish. The NAT sent 47,273 frames and the card took 47,273, `dropped 0`, `rx_bad_ring 0`; the switch refused nothing. A frame waited for ring room 40,009 times. The NAT counted 8,826 duplicate acknowledgments, 374 fast resends and 205 retransmission timeouts, and no zero-window acknowledgments. No driver message was on the console.

**Reading** (not shown): the card's ring is mostly full, and the duplicate acknowledgments say the guest is missing segments that the card did take, so they are lost or refused inside the guest (the driver's hand-off or the TCP stack), or the card's model gives the driver bytes that fail a check without a message. Which it is needs a capture of what the guest reads or a look inside the guest.

### 16.74 Correction to 16.72 and 16.73: the guest's driver is netdde's, not gnumach's (2026-12-24, reading only)

16.72 named gnumach's `ei_receive`. This image runs `/hurd/netdde` (16.68), whose Linux driver was not read; the source read was gnumach's fork copy. The fix stands on the run itself: `rx_bad_ring` went from 924 (16.72) to 0 (16.73).

Three source readings for the loss of 16.73, none measured in the guest. The card model and string port I/O: no defect found (two driver-like receive loops against the model, about 540,000 frames each, byte exact). The NAT's TCP: it has no congestion window and resends the whole window after any loss. The guest: gnumach's in-kernel path drops silently when its small message pool is empty; that path is not the one in use, and netdde's is being read.

`netdde`'s path, read afterwards (salsa.debian.org `hurd-team/netdde` and `hurd` master, newer than the image; not measured): `libmachdevdde/net.c`, `deliver_msg`, sends each received frame to `pfinet` with `MACH_SEND_TIMEOUT` 0 and does nothing but leave a comment on failure, and `pfinet` sets its port's queue limit to the maximum, read as 16. The interrupt thread outranks `pfinet`, so a long burst can overflow that queue with no counter and no message. This is the likeliest loss, not a shown one. The NAT now has a congestion window, resends one segment on a loss and holds at most 8 frames in flight (`limits::FLIGHT_SEGMENTS`; with many busy connections the total can reach about 2 each). Not yet run.

### 16.75 The e1000 model inserts transmit checksums (2026-12-24, host tests only, no run)

The model skipped context descriptors and ignored the checksum options, so a driver that used offload would have sent frames with bad checksums. It now inserts them: legacy descriptors (IC, CSO, CSS) and extended data descriptors (IXSM, TXSM) with the offsets of the last context descriptor (`src/e1000/offload.rs`; sources `docs/sources.md` S14). A checksum whose offsets do not fit the packet is skipped and counted (`tx_checksum_bad_offsets`) and the packet is sent. A packet is dropped and counted when POPTS asks for a checksum before any context descriptor (`tx_checksum_no_context`) or when it asks for TCP segmentation (`tx_tso_refused`), which is not modelled.

**Checked against Intel's 8254x software developer's manual, revision 4.0 (later the same day, `primarysource` document `intel-8254x-sdm`).** Confirmed: the three descriptor layouts and their command and option bits (3.3.3, 3.3.3.1, 3.3.6, 3.3.6.1, 3.3.7, 3.3.7.1, 3.3.7.3); TUCSE and IPCSE as the last byte, zero meaning the end of the packet (3.3.6, 3.6); CSS from the first descriptor, CSO and IC from the last (3.3.3, 3.3.3.1); the checksum field being part of the sum (3.5.8); a context staying until the next one (3.3.5, 3.6). Three rules of the first version were wrong and are fixed with host tests: POPTS is read from the first data descriptor, not the last (3.3.7, 3.3.7.3); a context descriptor with TSE set loads the segmentation context and leaves the checksum context alone (3.3.6.1, 3.5.5, 3.6); an offset outside the packet skips the insertion instead of dropping the packet (3.3.3.1 for legacy, 3.3.6 and 3.6 for IPCSO). Not covered by the manual, so the model's own choice: an end offset beyond the packet or before the start, what a computed zero is stored as, and whether reset clears the context. The manual calls IPCSS outside the packet, and offload with no context set up, unpredictable.

**Consequence for a Linux guest** (read from `e1000_main.c`, not tried): the driver turns TSO on for `8086:100e` and the card cannot say otherwise, so TCP segmentation has to be turned off in the guest or large sends are dropped. What `netdde` uses is not shown; no guest has run against the e1000's transmit offload.

### 16.76 Two monitor and card checks after 16.74, and the login test written (2026-12-25, host tests only, no run)

**The network poll could be postponed.** The network hook (switch, peer, user-mode NAT) was due 50 ms after the last serviced exit, so a guest busy on port I/O (NE2000 remote DMA, ISR polling) could defer it indefinitely unless the card transmitted. It is now polled 50 ms after its own last call, and any exit that finds that interval gone runs it. A halted guest was not affected, because the monitor's wait times out and polls. Shown by a unit test only, not on a partition; a received frame can still wait up to about 50 ms.

**Frames past netdde's read limit wait.** netdde's `ei_receive` (`FUN_08054b70`, decompiled, no run) reads at most 9 frames and then acknowledges PRX and RXE even if frames remain, so the rest wait for the next arrival. A real 8390 behaves the same, since PRX marks a reception and not a non-empty ring (unconfirmed, from memory), so the model adds no interrupt for this; `rx_remind` is the one labelled exception, for a frame the host is holding back from a full ring.

**`hurd.boot.login` has its ignored test** (`crates/hypervkit/tests/hurd_login_real.rs`), compiled and not run. It gives the guest a switch with a peer at 10.0.2.2 and no NAT, unlike the manual runs.

### 16.77 `apt-get update` finishes (2026-12-25, one partition, owner's word in chat)

Release build of `bb7b588`, same command line as the run of 16.73, 420 s deadline. `apt-get update` printed `Fetched 16.0 MB in 59s (273 kB/s)` and exited 0. The run of 16.73 had 12.8 of 15.7 MB at its deadline.

| Counter | 16.73 | this run |
|---|---|---|
| frames the NAT sent and the card took | 47,273 | 11,118 |
| `tcp_duplicate_acks` | 8,826 | 0 |
| `tcp_fast_retransmits` | 374 | 0 |
| `tcp_retransmits` | 205 | 0 |
| `tcp_partial_resends` | not counted | 0 |
| `tcp_flight_capped` | not counted | 6,235 |
| frames held | 40,009 | 0 |

The card dropped nothing and refused nothing, and the NAT reported no retransmission or timeout. This fits the reading in 16.74, that netdde loses frames silently when more arrive than pfinet queues, but the loss itself was not observed. Two changes since 16.73 could matter, the NAT's congestion control with its cap of 8 frames in flight and the network poll of 16.76, and one run does not separate them. The netnat fixes on `2a458d5` and after were not in this build.

### 16.78 Closed-window and retransmit-ceiling fixes in the NAT (2026-12-25, host tests only, no run)

The NAT's maximum retransmission timeout is 60 s (RFC 6298 section 2; it was 8 s, so a silent guest was reset after 55 s). While the guest's window is closed, the NAT's bare acknowledgments and resets carry the sequence number the guest expects, not one past it, and a window that reopens with nothing in flight no longer inherits the persist timer. These changes are tested only against a fake guest; the download of 16.77 was run without them.

### 16.79 On `3369b37` the Hurd guest no longer boots: disk interrupts time out (2026-12-25, one partition, owner's word in chat)

Release build of `3369b37`, same command line and 420 s deadline as 16.77. gnumach reached the partition check and then printed `hd0: irq timeout: status=0x50` repeatedly, two `ide0: reset: success`, and `end_request: I/O error, dev 03:00, sector 0` / `unable to read partition table`. The boot went on to load the two modules, `ext2fs` printed one character of its bootstrap line, and the console then repeated `Tty c1138c00 was stuck` until the deadline. No login, no `apt-get update`, and no frame reached the card, so networking was not tested.

| Counter | 16.77 (`bb7b588`) | this run |
|---|---|---|
| exits | 1,049,973 | 126,583 |
| external interrupts injected | 59,339 | 25,383 |
| deferred | 47,457 | 24,828 |
| stops requested | 19,932 | 25,737 |

The tick rate could not be compared, because the guest did not run the same work. The symptoms (a disk interrupt that never arrives and a serial console that stops transmitting) say interrupts are being lost or starved. The suspect, from the diff and not confirmed by a run, is `b8635ab` (the 8259 is acknowledged when the vector is injected, not when it is queued), with `6cf4e91` the other change on the delivery path.

### 16.80 Cause of 16.79: the late acknowledge let the tick overtake every other line (2026-12-25, host tests only, no run)

`b8635ab` moved the 8259 acknowledge to the injection, and with it the choice by priority. The monitor reaches a running processor by cancelling it, about 60 times a second in the failed run (25,737 stops in 420 s), and the PIT ticks at 100 Hz, so IRQ 0 was requested again at nearly every chance and, being the highest priority, was chosen. IRQ 14 and IRQ 4 waited without end: `hd0: irq timeout` and `Tty was stuck`, while the clock that times them out kept running. Before `b8635ab` the vector was acknowledged at the sync after the guest's end of interrupt and queued, so it went in order of arrival.

`vm/extint/tests/gnumach.rs` scripts it (masking, end of interrupt before the work, `IF` clear in the handler, no interrupt-window exit; the handler's order is from memory, **unconfirmed**). Its three tests pass on `bb7b588` and on `6cf4e91` and take only vector 0x20 on `3369b37`. `6cf4e91` is not the cause.

The fix keeps the late acknowledge. A vector processor 0 could not take stays the next one while the PIC could still serve it (`ChipsetHost::extint_held`, `Pic8259::acknowledge_irq`), so a tick that comes later nests after it and does not replace it.

Not established: that a partition boots with the fix (no run); why no interrupt-window exit arrives, which is what makes delivery this late; and how much of the fall in injected interrupts is this, since the failed run did different work.

### 16.81 With the fix of 16.80 the guest boots and `apt-get update` finishes (2026-12-25, one partition, owner's word in chat)

Release build of a `git archive` copy of `e8f3614`, same command line, driver script and 420 s deadline as 16.77. The login prompt came at 158 s, `root` logged in, name resolution and the `wget` download worked, and `apt-get update` printed `Fetched 16.0 MB in 39s (411 kB/s)` and exited 0 (16.77: 59 s, 273 kB/s). No `irq timeout` and no `was stuck` line. One run each, so the difference in download time is not explained.

| Counter | 16.77 (`bb7b588`) | this run |
|---|---|---|
| exits | 1,049,973 | 1,059,921 |
| external interrupts injected | 59,339 | 53,888 |
| deferred | 47,457 | 44,015 |
| stops requested | 19,932 | 26,909 |
| card frames dropped, received and sent | 0, 0 | 0, 0 |
| NAT TCP retransmits, timeouts | 0, 0 | 1, 0 |

This confirms that the boot failure of 16.79 is gone. The guest's tick rate was not measured: the run logs no guest clock, and the injected count is a total over all lines. Whether the fewer injections are the merged ticks of the late acknowledge is not established.
