# IDE interrupt (IRQ 14) on a real partition, 2026-12-20

Test: `crates/hvworker/tests/ide_irq_real.rs`, run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter ide_irq`
from a `git archive` copy of HEAD `778fcb2` plus the new files (`D:\temp\claude\s\783438191693\scratchpad\ide14\tree2`), own
target directory. 64 MiB, one processor, `--legacy-irq --ide-disk <4-sector temp image>`. No existing VM, no image of anyone
else's, no network. Result: `ok` in 0.6 s (the guest itself ended after 98.9 ms and 395 exits in the first run on HEAD
`76797ae`; 0.9 s and 0.6 s for the script on two later runs). Gap table: `docs/ide-irq-gap-2026-12-20.md`.

## What the guest did

It programmed the 8259 pair (bases 0x20 and 0x28, only the cascade and IRQ 14 unmasked), installed IDT gates 0x2E (handler) and
0x27, 0x2F (spurious counters), then: A) nIEN set, IDENTIFY, polled the alternate status, idled with `sti`; B) nIEN clear,
IDENTIFY, `sti; hlt`; C) READ SECTORS LBA 1 (PIO), `sti; hlt`; D) idled with interrupts on; E) masked the slave, READ SECTORS
LBA 2, idled, unmasked, `sti; hlt`. The handler reads 0x1F7 (the acknowledge), stores the status, reads both in-service
registers through OCW3, counts and sends the slave then the master EOI. Data is read with `rep insw` after the wake.

## Measured values (COM1 transcript)

| Key | Value | Meaning |
|---|---|---|
| `a_irqs` | 0 | nIEN set: no interrupt in about 67 million iterations with `IF` set |
| `a_idw60` | 4 | IDENTIFY words 60 and 61: 4 sectors |
| `b_irqs` | 1 | IDENTIFY completion delivered after nIEN cleared |
| `b_stat` | 0x58 | status the handler read: DRDY, DSC, DRQ; BSY clear |
| `b_isrs`, `b_isrm` | 0x40, 0x04 | slave ISR bit 6 (IRQ 14) and master ISR bit 2 (cascade) while in the handler |
| `c_irqs`, `c_stat` | 2, 0x58 | READ SECTORS interrupt |
| `c_sec`, `c_sig` | `HVWORKER-SEC1`, 0x1312 | sector 1 read over 0x1F0 |
| `d_irqs`, `d_spur` | 2, 0 | no further and no spurious interrupt |
| `d_stat` | 0x50 | idle, after the data was read |
| `m_irqs` | 2 | slave masked: held |
| `u_irqs`, `u_stat` | 3, 0x58 | delivered on unmask |
| `u_sec`, `u_sig` | `HVWORKER-SEC2`, 0x1D1C | sector 2 |

Host report: `chipset legacy extint: injected 3 deferred 1 window exits 0 stops requested 3 dropped 0 failures 0 max queued 1`;
port counts `1f0: 1024` (four 256-word blocks), `1f7: 8`, `3f6: 3`, `a0: 10`, `20: 10`.

## Mutation checks (on the gate copy, reverted)

| Mutant | Killed by |
|---|---|
| `irq_pending` ignores nIEN (`ata.rs`) | unit: `nien_set_before_the_command_...`, `a_status_read_under_nien_...`; real: `a_irqs=1` |
| a read of 0x1F7 no longer clears `intrq` | 5 of the 11 unit tests; real: the guest never saw a second edge and the run went to its 20 s deadline |

## Not covered

gnumach's own driver, IRQ 15 and the secondary channel, a WRITE SECTORS interrupt in a guest, more than one processor, a
level-triggered IDE line, and the interrupt with the guest in 64-bit mode.
