# Guest reset through the legacy PC devices: real-partition run, 2026-12-20

What was measured on this host (one partition at a time through `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter guest_reset`,
64 MiB, one processor, a hand-assembled Multiboot kernel from `crates/hvworker/tests/stub_asm`, no disk, no network, no existing VM). Source tree: a
`git archive` of `38ccf54` plus the files named in the change, not a commit; the binary is the `hvworker` built from that tree.

## What changed

With `--legacy-irq` the small PC devices are attached (`ChipsetHost::with_legacy_pc`). A guest write that they record as a reset request, the 8042
command `0xFE` on port 0x64 or bit 0 of system control port A (0x92), now ends the run at the exit that wrote it with `Ending::GuestReset`
(`vm/exits.rs`, next to the power-off test). Before, the request was only counted and the guest ran on
(`docs/legacy-devices-real-run-2026-12-20.md`, the `alive` row, which is superseded). The monitor does not restart the guest. Without
`--legacy-irq`, with no legacy PC devices, and on the Linux path nothing is recorded, so nothing changes.

The ending prints as `guest reset` (the `ended:` line) and the program prints `guest reset` on stdout, as it prints `guest powered off`. The process
exit code is 0, like a power-off (`cli::exit_code`).

## Measured

| Case | Guest wrote | Ending | Exit code | stdout after the write | `legacy pc` line |
|---|---|---|---|---|---|
| `--legacy-irq`, 8042 | `0xFE` to 0x64 | `guest reset` after 14 exits (2.33 ms) | 0 | nothing: `after` never printed | `kbc 1 port92 0 ... reset requests 1` |
| `--legacy-irq`, port 0x92 | `0x03` to 0x92 | `guest reset` after 14 exits (1.15 ms) | 0 | nothing | `kbc 0 port92 1 ... reset requests 1` |
| `--legacy-irq`, port 0x92 A20 only | `0x02` to 0x92 | `guest powered off` after 21 exits (3.15 ms) | 0 | `after` printed | `port92 1 ... reset requests 0` |
| no `--legacy-irq`, 8042 | `0xFE` to 0x64 | `guest powered off` after 21 exits (3.26 ms) | 0 | `after` printed | none |

The two reset runs saw exactly 14 exits (13 on COM1 for `LD OK\nbefore\n` and the one write); `pm1a power-off write seen false`. The four tests each ran in 0.3 to
0.4 s, and the three `legacy_devices` tests still pass in the same run (1.3 s, 1.1 s, 0.7 s) after the `0xFE` write was moved out of their kernel into
`crates/hvworker/tests/guest_reset_real.rs`.

## Not covered

A reset is not performed: the guest is not restarted, memory and devices are not cleared, and the processors are not reset. A kernel that expects the
machine to reboot ends the run. A triple fault is a different path and is unchanged.
