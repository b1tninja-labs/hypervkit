# Rung R6: the real gnumach under `hvworker`, 2026-12-20

Rung R6 of `docs/hurd-plan.md` (section 9): boot the real GNU Mach kernel with `--multiboot-kernel` and `--legacy-irq`, a serial
console, two Hurd modules and no disk. The owner approved (in chat, 2026-12-20) fetching three files from the Debian ports
directory and running partition tests one at a time. The files stay outside every repository (`D:\temp\hvworker-hurd-files`, read
in place, never copied into a tree): `gnumach` (the inflated `gnumach.gz`, 1,247,192 bytes), `ext2fs.static` (2,111,596 bytes) and
`exec.static` (1,401,076 bytes). Nothing under `D:\hurd` was read.

## Result in one paragraph

gnumach prints its banner on COM1 and runs its start-up to the point of starting the boot script. It saw the memory map
(256 MiB and 512 MiB), probed PCI, SCSI, the floppy controller and the IDE ports, read the RTC, found both modules and then
**went quiet with the clock still ticking** (no panic, no further serial text, 120 s deadline). That silence is the expected end
(no root device). Two monitor defects came out of the runs and are fixed with tests: **the entry point** (gnumach's `e_entry` is a
virtual address, `0xC1000000`, and the monitor entered there: an unhandled instruction-fetch fault on the first exit) and **the
tick rate** (the 100 Hz tick reached the guest at about 65 to 70 Hz because an interrupt-window request was never spent). The one
thing this run cannot say is what the two Hurd servers did after the kernel started them: nothing they print reaches COM1.

## Command lines

Every run used the release build of the CLI from a clean `git archive` copy of `4378ba6` (own `CARGO_TARGET_DIR` outside the
repository), the three files by absolute path, 1 vCPU, no disk, no network. Scratch outputs are under the session scratchpad, not
in a repository. The module strings and the kernel command line are **this run's reading** of the Hurd boot convention, not read
from a boot loader's configuration (the real image's `grub.cfg` was not available); each guess is marked.

    hvworker run --multiboot-kernel <gnumach>
      --multiboot-module "<ext2fs.static>=ext2fs --readonly --multiboot-command-line='${kernel-command-line}' --host-priv-port='${host-port}' --device-master-port='${device-port}' --exec-server-task='${exec-task}' -T typed '${root}' '$(task-create)' '$(task-resume)'"
      --multiboot-module "<exec.static>=exec '$(exec-task=task-create)'"
      --multiboot-cmdline "root=device:hd0s1 console=com0"
      --legacy-irq --mem-mib 256 --cpus 1 --timeout-secs 120 --verbose --follow

- `console=com0` is what puts the console on COM1. **Observed** in run 4: without it the kernel boots (the PIT keeps ticking) and
  prints **nothing** on COM1, because its console is then the VGA text screen, which `hvworker` does not model.
- `root=device:hd0s1` is a **guess** (the `device:` form and the name `hd0s1` are from memory of Hurd command lines). The kernel
  did not complain and did not need it, as no disk exists; it matters at R7.
- The module strings follow the layout of the Debian Hurd boot entry from memory (**unconfirmed**): the first word is the
  program's `argv[0]`, the `${...}` and `$(...)` words are the boot script's symbols that gnumach itself substitutes
  (`host-port`, `device-port`, `kernel-command-line`, `root`, `task-create`, `task-resume`, and `exec-task` defined by
  `$(exec-task=task-create)` on the second module). That gnumach substitutes them is **observed**: with the first spelling of the
  exec module (`exec` alone) the kernel stopped with `bootstrap script missing symbol 'exec-task'`, and with the definition added
  it accepted the script. The single quotes around each symbol are from the same memory; whether the kernel needs them was not tried.
  The static servers (`ext2fs.static`, `exec.static`) take the place of `ext2fs` and `ld.so.1 exec /hurd/exec` of a full image.

## Runs

| # | Memory | Command line differences | Timeout | End | What it showed |
|---|---|---|---|---|---|
| 1 | 256 MiB | first module spellings (no exec-task define) | 120 s | **unhandled exit after 1 exit, 394 microseconds** | memory access fault, execute, at `0xC1000000` (unmapped) |
| 2 | 256 MiB | entry fixed (below); exec module without the define | 120 s | guest reset after 12.1 s | the banner, then `bootstrap script missing symbol 'exec-task'` and a panic; the guest reset |
| 3 | 256 MiB | both modules as above | 120 s | **deadline**, 71,054 exits | banner, memory map, probes, modules, then silence with ticks |
| 4 | 256 MiB | no `console=com0` | 30 s | deadline | 0 bytes on COM1; ticks still delivered (2144 on port 0x20) |
| 5 | **512 MiB** | as 3 | 120 s | deadline, 71,713 exits | the same text with the 512 MiB map; same silence |
| 6 to 8 | 256 MiB | as 3, with a scratch trace (6, 7) and then the tick fix (8) | 15, 15, 60 s | deadline | the tick-rate investigation below |
| 9 | 256 MiB | no modules at all | 20 s | guest reset after 7.0 s | `panic ../kern/bootstrap.c:182: bootstrap_create: No bootstrap code loaded with the kernel!`, then the reset |

### Run 1: the entry point (a monitor defect, fixed)

    entry: eip 0xc1000000 esp 0x10000000 eax 0x2badb002 ebx 0x014b1000
    ended: unhandled exit memory access at 0xc1000000 ... access_type: Execute, gpa_unmapped: true ... after 1 exits

The ELF headers of `gnumach` (read with a throwaway script, file untouched): `e_entry` `0xC1000000`; first `PT_LOAD`
`p_vaddr 0xC1000000`, `p_paddr 0x01000000`, `p_filesz 0x125284`, flags R+X; second `PT_LOAD` `p_vaddr 0xC11262A0`, `p_paddr
0x011262A0`. The Multiboot header is at file offset 4100 with flags `0x7` (page-aligned modules, memory information, video mode
request) and **no** address fields (bit 16 clear), so the entry is the ELF one. The kernel is linked at `0xC1000000` for after it has
turned paging on and loaded at `0x01000000`; its first bytes are `eb 32` (a short jump over the header), which is position
independent, so a loader enters at the **physical** address. `hvworker`'s loader passed `e_entry` through "not interpreted".

Fix (`crates/hvworker-boot/src/elf.rs`): `Loaded::entry` is `e_entry` shifted by `p_paddr - p_vaddr` of the `PT_LOAD` whose
virtual range holds it, and unchanged when none does (every identity-mapped kernel, including the test stubs, is unaffected). That a
boot loader does this is **unconfirmed** against the Multiboot text, which this session has still not read (`hurd.sources.multiboot`);
it is the only reading under which this kernel starts, and the loader notes say so. Tests:
`crates/hvworker-boot/tests/elf_entry_translation.rs` (4). Mutation check: with the translation bypassed, two of the four fail
(the translated cases); the identity and out-of-range cases still pass, as they should.

### Runs 2 and 3: what gnumach printed (the console, 62 lines in 1,700 bytes)

Quoted lines of the kernel's own output, shortened (run 3, 256 MiB; the 512 MiB run differs in the sizes only):

    GNU Mach 1.8+git20260224-up-486
    biosmem: physical memory map:
    biosmem: 000000000000000000:00000000000009f000, available
    biosmem: 00000000000009f000:000000000000100000, reserved
    biosmem: 000000000000100000:000000000010000000, available
    vm_page: DMA: pages: 4080 (15M), free: 0 (0M)
    vm_page: DIRECTMAP: pages: 61440 (240M), free: 58264 (227M)
    pcibios_init: Using configuration type 1
    Probing PCI hardware.
    floppy0: no floppy controllers found
    probing scsi 0/16: advansys ... (fifteen more drivers' names, redrawn with ESC [ K)
    scsi : 0 hosts.
    com 2 out of range
    RTC time is 2026-12-20 23:43:27
    module 0: ext2fs --readonly --multiboot-command-line='${kernel-command-line}' ...
    module 1: exec '$(exec-task=task-create)'
    2 multiboot modules

At 512 MiB the last `biosmem` line reads `...100000:000000000020000000, available` and `DIRECTMAP: pages: 126976 (496M)`.
After `2 multiboot modules` there is no further byte on COM1 for the rest of the 120 s.

What this verifies, by observation: Multiboot entry with the magic `0x2BADB002` and the information block; the command line parsed
(`console=com0` acted on, `root=` seen: the `${root}` symbol was substituted without a "missing symbol" stop); the memory map from
flags bit 6 (both sizes) and the `reserved` 0x9F000 to 0x100000 gap; **the RTC** (`RTC time is 2026-12-20 ...` matches the host
date: the CMOS model answers); the **PCI configuration mechanism 1** probe (the `0xCF8/0xCFC` ports, about 25,000 accesses, and
`0xCFA`/`0xCFE` 4,096 and 248 times, which `hvworker` answered without an unhandled exit); the SCSI and IDE probes (ports `0x16E`,
`0x176`, `0x1EE`, `0x1F6` twelve accesses each, `0xC000..0xCF00` 256 each: the kernel read PCI I/O BARs' space, no device answered);
the floppy probe (`0x3F2`, `0x3F4`); **the legacy 8259 and 8254**: the PIC was initialised (ICW writes on `0x20/0x21/0xA0/0xA1`),
the PIT's channel 0 was loaded with `0x2E9C` = 11932 in mode 3 (a scratch trace of the load, not in the tree), which is 100 Hz, and
the guest took the tick interrupts for the whole run; **the serial console** (COM1 transmit by polling `0x3FD`, `1,643` bytes
out for `1,643` status reads).

What the log does not carry: any line from the two servers. `ext2fs.static` with no disk would fail to open its root and, as a
bootstrap task, has no console of its own until the Hurd proc server runs, so silence is what that case predicts (from memory,
**unconfirmed**); equally `exec.static` and the kernel could be waiting on each other. **Not distinguished.** The kernel did
start the boot script (it printed the module lines, which come from the script's creation) and the run reports nothing
unusual afterwards: no unhandled exit, no `#GP`, no unanswered MSR (`msr answered 0`, no CPUID leaf reported as refused), no
hypercall (`0 of 0`), no change in the I/O port set after the last module line.

### Run 3 timing: the tick rate (a monitor defect, fixed)

Before the fix the run delivered `injected 8,210` ticks in 120 s (68 Hz) at 256 MiB and `injected 8,427` (70 Hz) at 512 MiB,
against a programmed 100 Hz. A scratch trace (not in the tree) in a 15 s run reported **1,484 PIT edges, 0 coalesced, 896 PIC
deliveries**: the PIT produced the 100 Hz, the monitor polled every edge, and a third of them found the 8259's request bit already
set and were merged, as a real chip merges two edges before the first is taken.

Cause (`crates/hvworker-vm/src/vm/extint.rs`, `chipset_host.rs`): the first time processor 0 could not take a vector (interrupt flag
clear), `deliver_extint` asked for an interrupt-window exit and set `window_armed`. No such exit has ever been observed
(`docs/multiboot-cli-real-run-2026-12-20.md`, `window exits 0` in every run), so the flag was **never cleared**, and with it set
the cancel that parks the processor is rate-limited to one per 10 ms (`EXTINT_ARMED_RECHECK`). A 10 ms tick edge that arrived a little
early waited for the next recheck; the rate was the beat of the two, about 65 to 70 Hz. The earlier hand-written kernels never
armed the window while halted, which is why `docs/pit-rate-2026-12-20.md` measured 99 Hz.

Fix: `ChipsetHost::extint_injected` clears `window_armed`; a vector still waiting asks again in `deliver_extint`, so a guest that
really has its interrupt flag clear keeps the 10 ms throttle. Test:
`vm::extint::tests::an_injection_spends_the_window_request_so_the_next_vector_is_not_throttled` (a window is armed with IF clear, the
guest sets IF, the injection happens, the request is spent, and after the EOI the next vector's cancel is issued twice with no
clock advance). Mutation check: removing the clearing line fails that test. After the fix, run 8 (60 s) delivered `injected 5,696`
= **95 Hz**, with `deferred 39` (the guest did hold its interrupt flag clear on 39 occasions). The remaining 5 percent is
**not explained** (the host's wait granularity and the deferred ticks are the leads, neither measured).

### Run 9: no modules

With `--multiboot-cmdline` and no module the kernel prints its start-up and then
`panic ../kern/bootstrap.c:182: bootstrap_create: No bootstrap code loaded with the kernel!`, and **the guest resets** about 7 s
after the panic message (run end `guest reset after 47,815 exits, 6.96s`, `reset requests 1`). So the monitor serves a kernel
panic's console message, the delay and the 8042 reset command. The reset path is `hvworker`'s `--legacy-irq` reset handling, not
tested further.

## What is now verified, and what is not

Verified on a real partition (all observed, 2026-12-20, the runs above):

- the real gnumach (Debian ports build, `GNU Mach 1.8+git20260224-up-486`) enters at its physical entry with the Multiboot magic
  and prints its banner and its start-up log on COM1 with `console=com0`;
- the memory map at 256 MiB and 512 MiB, the module list and the command line it was given;
- the kernel's PCI mechanism 1 scan, the SCSI, floppy and IDE probes, the RTC and the 8042 reset all get answers the kernel accepts;
- the 8259/8254 clock: 100 Hz programmed by the guest, delivered at about 95 Hz after the fix (70 Hz before it);
- the kernel's own panic path and reset;
- the boot script's symbols (`kernel-command-line`, `host-port`, `device-port`, `root`, `task-create`, `task-resume`,
  `exec-task`) are substituted by gnumach.

Not verified:

- **anything the servers do.** Whether `ext2fs.static` and `exec.static` started, ran to their failure to find a root or sit
  waiting, is not visible; no bytes of theirs reach COM1. To see them the run would need either a root device (R7) or a
  kernel option that makes the Mach console available to the servers; no such option was tried and none is known to this session.
- the 95 Hz versus 100 Hz difference (above); the interrupt-window exit (still never observed); an interrupt shadow;
- the IDE interrupt (IRQ 14), the I/O APIC and HPET (the kernel did not use them: `ioapic 0 hpet 0` in the report, 0 chipset
  deliveries) and more than one processor (not requested);
- that `root=device:hd0s1`, the module strings and `console=com0` are what the Debian Hurd image's boot entry uses.

## Gaps

| # | Gap | Owning file | State |
|---|---|---|---|
| G1 | Entry point was `e_entry` unchanged | `crates/hvworker-boot/src/elf.rs` | fixed, 4 tests |
| G2 | PIT tick at 65 to 70 Hz (window flag never cleared) | `crates/hvworker-vm/src/chipset_host.rs` | fixed, 1 test; 95 Hz left unexplained |
| G3 | The Multiboot entry convention for a kernel linked above its load address is unconfirmed (loader translation is the only reading under which this kernel starts) | `crates/hvworker-boot/src/loader.rs`, `elf.rs` | open: read the Multiboot text when `hurd.sources.multiboot` is available |
| G4 | Servers' output is invisible | boot convention, not the monitor | open, needs R7 or a known kernel option |
| G5 | `com 2 out of range` and the 513 reads of `0x3FF` (COM1's scratch register: a probe) | none (guest behaviour) | noted; no monitor defect shown |
| G6 | The VGA console (the kernel's default) is not modelled: without `console=com0` nothing is visible | `crates/hvworker-chipset` (VGA is a stub: `vga 0`) | by design for now |

## Next step

R7 (the disk) needs the owner's answers (not attempted). Before it, the cheapest step that shows the servers is to give the guest
a disk: with an IDE image the kernel's `hd0` appears and `ext2fs.static` either opens it (then Hurd prints through the proc server and
the console) or fails with a message the kernel path may forward. If the servers stay silent even then, the next lever is to record
guest memory at the end of a run (the kernel's message buffer) through the monitor, which is a new feature and not built.

## Gates

On a clean `git archive` copy of `4378ba6` plus the five source and test files named above, with a `CARGO_TARGET_DIR` outside the
repository: `cargo fmt --check` exit 0 (after formatting the new test file); `cargo clippy --workspace --all-targets -- -D warnings`
clean; `cargo test --workspace --no-fail-fast` 191 `test result` lines, 2752 passed, 0 failed, 102 ignored; `RUSTDOCFLAGS="-D warnings"
cargo doc --no-deps --workspace` clean; `cargo +1.85 check --workspace --all-targets` clean.
