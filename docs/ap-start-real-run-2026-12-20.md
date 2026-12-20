# A guest-started application processor through the monitor, measured 2026-12-20

`docs/smp-startup-2026-12-20.md` predicted that, with xApic emulation, the monitor as it stands needs no change for a guest
that starts its own application processors, and that what was missing was evidence. This note is the evidence, from the
library path (`hvworker_vm::Vm::boot_multiboot_with_config` then `Vm::run`), not the sys-level test.

## What was run

`crates/hvworker/tests/ap_start_real.rs` (eight `#[ignore]` tests, the stub assembler of `tests/stub_asm/mod.rs`). Each test boots a
hand-assembled Multiboot kernel on a partition of 64 MiB with 1, 2 or 4 processors, `VmConfig::default()` otherwise (no
`legacy_irq`, no disk, no network). The boot processor (flat 32-bit, paging off):

1. zeroes two dwords (done counter 0x9004, ticket 0x9008) and copies a real-mode trampoline to 0x8000;
2. per target processor, writes the memory-mapped local APIC ICR (0xFEE00310 high, 0xFEE00300 low): INIT (0x4500), a delay loop, SIPI
   vector 8 (0x4608), a delay loop, SIPI again, a delay loop (`Target::Each`, destination APIC id 1 to cpus-1); or the same three
   writes once with the shorthand "all excluding self" (`Target::AllButSelf`, `0xC0000 | ...`);
3. waits, bounded (2^30 iterations), for the done counter to reach cpus-1, prints `AP OK` (or `AP TIMEOUT`), `done=`, `tickets=`
   and `END` to COM1 and writes `SLP_EN | S5` to port 0x608.

The trampoline (16-bit, entered at 0800:0000 with the register image of `smp-startup` section 3): `mov ax,1; lock xadd [0x9008], ax`
(a ticket), `add al,0x10; out 0x80, al` (the id), `lock inc word [0x9004]`, then `cli; hlt` loop (`Park::Halt`), `jmp $`
(`Park::Spin`), or twenty writes of `x` to COM1 before the increment and a halt (`Park::Serial`). The port write comes before the
increment so that the boot processor cannot power off before the monitor has handled it.

Run: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter ap_start` on a clean `git archive HEAD` (316ca80)
copy plus the new test file and the one-line script change, own `CARGO_TARGET_DIR`, via bash `tar` (PowerShell's pipe corrupts the
archive). Logs of the run quoted below: `D:\temp\hvworker-guest-logs-20261220-131058`. An earlier run of the six first tests
(`D:\temp\hvworker-guest-logs-20261220-130610`) gave the same values. The run script printed no host warning (no change in the
host process sets).

## Measured, verbatim (stderr of each test; the library report)

```
ap_start_two_cpus_second_processor_runs_and_halts
cpus 2, ending: guest powered off, 0.02 s
serial: "S\nAP OK\ndone=00000001\ntickets=00000001\nEND\n"
exits per vp: [44, 1]
port counts: {128: 1, 1016: 43, 1544: 1}
cancels: 1

ap_start_four_cpus_each_processor_runs_and_halts
cpus 4, ending: guest powered off, 0.10 s
serial: "S\nAP OK\ndone=00000003\ntickets=00000003\nEND\n"
exits per vp: [44, 1, 1, 1]
port counts: {128: 3, 1016: 43, 1544: 1}
cancels: 1

ap_start_two_cpus_power_off_while_the_second_processor_spins
cpus 2, ending: guest powered off, 0.01 s
serial: "S\nAP OK\ndone=00000001\ntickets=00000001\nEND\n"
exits per vp: [44, 1]
port counts: {128: 1, 1016: 43, 1544: 1}
cancels: 1

ap_start_four_cpus_power_off_while_the_processors_spin
cpus 4, ending: guest powered off, 0.02 s
serial: "S\nAP OK\ndone=00000003\ntickets=00000003\nEND\n"
exits per vp: [44, 1, 1, 1]
port counts: {128: 3, 1016: 43, 1544: 1}
cancels: 1

ap_start_four_cpus_with_the_all_but_self_shorthand
cpus 4, ending: guest powered off, 0.03 s
serial: "S\nAP OK\ndone=00000003\ntickets=00000003\nEND\n"
exits per vp: [44, 1, 1, 1]
port counts: {128: 3, 1016: 43, 1544: 1}
cancels: 1

ap_start_one_cpu_is_unchanged_and_never_starts_anything
cpus 1, ending: guest powered off, 0.01 s
serial: "S\nAP OK\ndone=00000000\ntickets=00000000\nEND\n"
exits per vp: [44]
port counts: {1016: 43, 1544: 1}
cancels: 1

ap_start_second_processor_writes_com1_from_its_own_thread
cpus 2, ending: guest powered off, 0.01 s
serial: "S\nxxxxxxxxxxxxxxxxxxxxAP OK\ndone=00000001\ntickets=00000001\nEND\n"
exits per vp: [44, 21]
port counts: {128: 1, 1016: 63, 1544: 1}
cancels: 1

ap_start_deadline_ends_the_run_when_the_second_processor_was_never_started
cpus 2, ending: deadline, 2.01 s
serial: "S\n"
exits per vp: [2, 0]
port counts: {1016: 2}
cancels: 1
```

All eight passed. Process wall times of the test executables, including the partition's creation: 0.2 s (first, cold) and 0.2 to 2.2 s
(the deadline test, whose own limit is 2 s). Port 1016 is 0x3F8 (COM1), 1544 is 0x608, 128 is 0x80.

## What this shows

- **The monitor needs no change for a guest-started application processor.** The second, third and fourth processors each ran on their own
  thread under the library's `run_vps`, produced their port-write exits, were answered by the monitor, and are counted per processor in
  `exits per vp`. Each halted processor (`hlt` under the emulated APIC) produced no exit, as in `smp-startup` attempt 2.
- Exits from processor 1 interleave with the boot processor's through the monitor's single request channel: twenty COM1 writes by
  the second processor all reached the serial buffer (`x` x 20) and are in `exits per vp` (20 + 1).
- **Cancel path:** the boot processor powering off while the others are halted or in a tight `jmp $` loop ends the run
  (`guest powered off`, `cancels: 1`), 0.01 to 0.1 s. A processor that was never started (the deadline test: its `run_once` blocks in the
  hypervisor) is cancelled at the deadline and the run ends `deadline` after 2.01 s with `exits per vp: [2, 0]`.
- The destination shorthand "all excluding self" also started all three application processors with one INIT and two SIPIs.
- With `--cpus 1` nothing changed: `exits per vp: [44]`, no port 0x80, same ending.
- The ICR-trap bit (`EXITS |= 1 << 6`, reason 0x1006) was **not** tried. It is a constant in `vm.rs` and not a configuration, so trying
  it means a product change, which is not cheap and, per `smp-startup` section 5, not needed. Not measured.

## What was checked in the code and left unchanged

- `vm/run_loop.rs` `run_vps`: one thread per processor; `finish` cancels every processor once; a stop answers every later exit with
  `Reply::Stop`. Matches the measurements; unchanged.
- `vm/exits.rs` `handle_exit` counts the exit against `vp` (`vp_exits`); the report prints the vector. Unchanged.
- `vm/extint.rs`: the 8259 is wired to processor 0 only (`deliver_extint` cancels and writes registers of processor 0). That is the
  hardware model and stays. An application processor is not given PIC vectors; local-APIC interrupts to it are the hypervisor's.
- `registers set on processor 0: N` (`multiboot_boot.rs`) counts the Multiboot entry registers, which are written to processor 0 only;
  the application processors get no register write, so the line is accurate and was not changed.

## Mutation checks (the new test is sensitive to the behaviour it claims)

Made in the clean copy only, reverted after each.

1. `run_loop.rs`: the processor threads and the cancel loop restricted to `0..1.min(cpus)` (processor 1 never has a thread).
   `ap_start_two_cpus_second_processor_runs_and_halts` did not pass: the boot processor never saw the done counter and the test had
   not finished when it was killed after 60 s.
2. `exits.rs`: the per-processor exit counter always indexes processor 0 (`usize::try_from(0u32.min(vp))`). The same test failed with
   `vp 1 produced no exit: [45, 0]`.

## Not verified

- Interrupt delivery to an application processor (a fixed IPI or a local-APIC timer; the boot processor's APIC was never enabled
  here), INIT-only, a SIPI without INIT, x2APIC mode, APIC ids other than the processor index, more than four processors.
- That a real kernel (gnumach) finds its application processors: no MP table or MADT is built on the Multiboot path
  (`smp-startup` section 4, unchanged).
- The delay lengths (0x400000 and 0x100000 loop iterations) are the stub's choice, not the architecture's 10 ms and 200 us.
