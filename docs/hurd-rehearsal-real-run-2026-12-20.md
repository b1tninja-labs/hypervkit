# The Hurd rehearsal on a real partition, 2026-12-20

The owner approved running the ignored partition tests (chat, 2026-12-20). Kernel and design: `docs/hurd-rehearsal-2026-12-20.md`.

## What ran

- Tree: a clean `git archive` copy of HEAD `778fcb2` (which carries `VmConfig::legacy_pc`) plus the new files
  `crates/hvworker/tests/hurd_rehearsal_real.rs`, `crates/hvworker/tests/stub_asm_gnumach/mod.rs` and one line in
  `scripts/run-guest-tests.ps1`; its own `CARGO_TARGET_DIR`. Earlier runs on `76797ae` gave the same values.
- Command: `powershell -File scripts/run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter hurd_rehearsal_`. Log directory of the
  final run: `D:\temp\hvworker-guest-logs-20261220-150914`. All seven ignored tests passed.
- Envelope: 64 MiB, one vCPU (two in one test), at most 20 s per guest (3 s for the mutations), no disk, no network, no existing VM.
  Each run lasted 0.2 to 0.4 s of guest time (about 2,400 exits, mostly COM1 characters); the test wall time was 0.5 to 0.8 s.

## Steps: all 23 passed with `--legacy-irq`, one CPU

Measured values (hex as printed):

| Item | Value |
|---|---|
| Multiboot | flags 0x24D; `mem_lower` 0x27C (636 KiB); `mem_upper` 0xFC00 (63 MiB); command line and both module strings as given; map: 0..0x9F000 type 1, 0x9F000..0x100000 type 2, 0x100000 length 0x3F00000 type 1 (available total 0x3F9F000); loader `hvworker` |
| Modules | module 0 at 0x102000 (24 bytes), module 1 at 0x103000 (18 bytes); info block at 0x104000 |
| CPUID | vendor words 0x68747541 0x69746E65 0x444D4163; leaf 1 EBX 0x800 (APIC id 0), EDX 0x078BFBFF (host passes through) |
| CMOS | 0x15/16 0x280 (640 KiB); 0x17/18 and 0x30/31 0xFC00; 0x34/35 0x300 (48 MiB in 64 KiB units); RTC register B 0x02 (24 hour, BCD), date and time of the host |
| 8042 | status 0x14; self-test 0x55 with the output buffer full; input buffer empty after each command; 0xD0 read-back 0x03 after enabling; port 0x92 0x02; no aliasing 1 MiB apart |
| 8259 | IMR 0xFFFF; IRR 0; ISR 0 |
| PIT ch 0 | status 0xB4 (OUT high, both bytes, mode 2); the latched count moved between two reads (0x2DD0 then 0x2D0C) |
| Port 0x61, PIT ch 2 | refresh bit differed on the first re-read; the one-shot's OUT went high after about 240 reads |
| GDT, IDT, paging | CS 8, DS 0x10; the gate's handler at 0xC0100FA1-style addresses; EIP 0xC0100BA2, ESP 0xC0090000, CR0 0x80010011; the alias read back both ways |
| Ticks | 11 interrupts through vector 0x20, EOI count as the kernel sent |
| PCI | 0xCF8 reads back 0x80000000; bus 0: one function, device 0, `1B36:0008`, class 06 00 00 00 (host bridge); `pcicount` 1; slot 31 reads 0xFFFFFFFF |
| IDE, no disk | 0x1F7, 0x177, 0x3F6 all 0xFF |
| COM1 | LSR 0x60; IIR 0x01; DLL 0x0C and DLM 0 read back; LCR 3; SCR 0x5A; MSR 0 |
| MP and RSDP scan | none without `--multiboot-smp-tables` |
| Exit | `guest powered off`, `END fails=00000000` |

## Two CPUs with `--multiboot-smp-tables`

`--cpus 2 --multiboot-smp-tables`: the boot processor completed every step and powered off after 2,608 exits in 228 ms;
`exits per vp: [2608, 0]` (processor 1 produced no exit); `multiboot smp tables: 2 cpus at 0x000e0000`; the kernel's scans found
the MP floating pointer at 0xF0000 and the RSDP at 0xE0000.

## Mutations (each must fail the checker)

| Mutation | Result |
|---|---|
| ICW2 0x30 | the CPU delivered vector 0x30 to a gate-less IDT: `EXC vec=0000000D`, error code 0x183 (IDT index 0x30, external), powered off; `pit_ticks` has no report; caught in 0.5 s |
| Mask 0xFF | no tick, `ended: deadline` after 3.0 s; caught |
| No EOI | the first tick only, `ended: deadline`; caught |
| Control word 0x74 (channel 1) | `STEP pit_status FAIL` (status 0xB6, the default mode 3 of channel 0); the writes of the count went to channel 0's data port and the ticks still came; caught by `pit_status` only |

## Gap list

Where the monitor serves something differently from a PC (the PC values are **from memory, unconfirmed**), without a fix:

1. **PIT ticks to a halted guest arrive at about 65 Hz, not 100 Hz.** Step: `pit_ticks` (passes: it counts 11). Measured by counting
   interrupts between two successive changes of the RTC seconds register: 100, 100, 100 while the guest runs (busy loop of port
   reads), and 66, 69, 70, then 66, 66, 66, then 66, 64, 65 while it is halted in `hlt` (three runs each of two invocations). The tick
   spacing in the guest TSC is 63.6 to 71.4 million cycles at about 4.2 to 4.3 GHz (about 15 to 17 ms) against 10 ms. A PC gives 100
   per second either way; a gnumach whose `hz` is 100 and which idles in `hlt` would see its clock run about 35 % slow. Suggested
   fix: the wait for the PIT deadline in the monitor wakes about every 15.6 ms (the Windows timer period) and the later edges are
   reported once and counted as coalesced; give the wait a 1 ms resolution (a high-resolution waitable timer or a raised timer
   period) and/or inject the coalesced edges. Owning files: `crates/hvworker-vm/src/vm/run_loop.rs` (the `recv_timeout(wait)` at
   about line 143; **unconfirmed** as the cause), `crates/hvworker-vm/src/vm/schedule.rs` (`wait_for_due`),
   `crates/hvworker-chipset/src/pit.rs` (`poll`, `coalesced`). The test `hurd_rehearsal_tick_rate_against_the_rtc_seconds` pins
   the halted rate to 50 to 85 and the running rate to 97 to 103; change the first bound when this is fixed.
2. **`mem_lower` is 636 KiB, the CMOS says 640 KiB** (a 4 KiB difference: the map ends the first region at 0x9F000). A PC differs
   by about 1 KiB (an EBDA page of its own; unconfirmed). Benign for gnumach, which uses the Multiboot map, but a kernel that
   cross-checks the two would see 4 KiB. Owning files: `crates/hvworker-vm/src/vm/multiboot_boot.rs` (the layout) or
   `crates/hvworker-chipset/src/cmos_map.rs`. The kernel's check accepts 0 to 4 KiB; the test pins both values.
3. **PCI shows one function only** (`1B36:0008` host bridge, class 0x060000): no ISA bridge, IDE or NIC function. A real PC has at
   least the ISA bridge (class 0x0601) and an IDE function (0x0101) when its disk is on PCI; gnumach's ISA drivers do not need them,
   but a PCI-based IDE or NIC probe finds nothing. Owning file: `crates/hvworker-vm/src/pci_host.rs`. Not a bug for the plan so far.

Nothing else differed: the 8042 (input buffer clear after every command, output buffer full after 0xAA and 0xD0), A20 (no
aliasing, flag readable through the 8042 and port 0x92), both 8259s (masks, IRR, ISR), the PIT read-back status, the latched
count, port 0x61, the channel 2 one-shot, the RTC, the empty-slot PCI read, the COM1 registers and the vector 0x20 delivery
(including the CPU's own #GP for a vector with no gate) behaved as the kernel expects.

## Gates (clean `git archive` copy of 778fcb2 plus the new files)

`cargo fmt --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
2683 passed, 0 failed (this run was made before a last comment edit in the test file; the final file was rechecked with fmt,
clippy, `cargo test -p hvworker --test hurd_rehearsal_real` and the seven partition tests); `RUSTDOCFLAGS="-D warnings" cargo doc
--no-deps --workspace` clean; `cargo +1.85 check --workspace --all-targets` clean.
