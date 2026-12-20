# The IDE interrupt (IRQ 14): what existed and what was missing, 2026-12-20

Written before any code of this change, from HEAD `76797ae` read in place. Scope: an IDE command completion raising IRQ 14
through the 8259 pair under `--legacy-irq`, honouring the guest's nIEN bit and the PIC masks, acknowledged by a status read.
The claims about ATA and 8259 behaviour are the model's own and unconfirmed (no ATA or 8259 specification was read for this
note); `docs/ata-libata-crosscheck-2026-12-20.md` is the earlier cross-check.

## What exists

| Piece | Where | State |
|---|---|---|
| Interrupt-pending output of the ATA model | `hvworker-virtio/src/ata.rs`: `intrq` latch, `irq_pending()` = `intrq && nIEN clear` | present; `intrq` is set per command completion and per data block, cleared by a read of 0x1F7 (not by 0x3F6) |
| nIEN | `CTL_NIEN` (0x02) in the device control register, written at 0x3F6 | present: it masks the output, the latch survives |
| Port routing | `hvworker-vm/src/chipset_host.rs`: ports 0x1F0 to 0x1F7 and 0x3F6 claimed only with a disk (`claims`, line 391); the data port takes 1, 2 and 4 bytes | present |
| Line to PIC | `ChipsetHost::sync_legacy`: `irq_pending()` drives `pic.raise_irq(14)` or `lower_irq(14)`; `ide_irqs` counts rising edges | present |
| Slave routing in the PIC | `hvworker-chipset/src/pic.rs`: slave on master input 2, `sync_cascade`, `intr_vector` resolves the slave's vector, ICW2 bases programmable | present |
| Delivery to the vCPU | `vm/extint.rs` (ExtINT as a pending interruption, interrupt window, halt wake) | present, shown with PIT ticks (`docs/multiboot-cli-real-run-2026-12-20.md`) |
| Unit test of the path | `chipset_host/tests.rs`: `an_ide_sector_written_and_read_back_...raises_irq14_as_vector_0x2e`, `an_ide_interrupt_is_one_edge_until_...nien_silences_it` | present |

## Gaps (what no test or run covered)

| # | Gap | Closed by |
|---|---|---|
| G1 | nIEN set before the command, then cleared: the latched interrupt appears; status read under nIEN acknowledges | `crates/hvworker-vm/tests/ide_irq.rs` |
| G2 | Slave mask bit 6 and master cascade mask bit 2 holding IRQ 14, delivery on unmask, other slave bits not leaking | same |
| G3 | The alternate status register (0x3F6 read) does not acknowledge; 0x1F7 does | same |
| G4 | In-service blocking across the cascade: a slave-only EOI is not enough | same |
| G5 | One interrupt per sector of a multi-sector READ, each after the previous block is drained | same |
| G6 | A command before the PIC is programmed: lost, and no spurious vector appears after ICW1 | same |
| G7 | The slave base the guest programmed decides the vector (0x70 gives 0x76) | same |
| G8 | The IDE vector through the monitor's ExtINT route against a scripted hypervisor | `vm/extint/tests.rs` (two tests) |
| G9 | A real guest taking IRQ 14: IDT gate 0x2E, `hlt`, handler reads status, EOIs both chips, sector read over 0x1F0 | `crates/hvworker/tests/ide_irq_real.rs` (ignored), `docs/ide-irq-real-run-2026-12-20.md` |
| G10 | A real guest with nIEN set and with the slave masked sees no interrupt, and the masked one arrives on unmask | same |

## Not a gap, and not built

- The model never answers an acknowledge with the 8259's spurious vector (input 7 of the chip): `Pic8259::acknowledge`
  returns `None` when nothing is pending (documented in `pic.rs`). A guest therefore never sees vector 0x27 or 0x2F from this
  model. A latched edge that the device acknowledged before the PIC served it is still delivered (the 8259 keeps an edge
  request when the line falls), so a handler can run and find the device idle; the tests pin that.
- The secondary channel (IRQ 15, ports 0x170, 0x376) and a PCI IDE function with bus-master DMA do not exist.
- The cascade on a level (ELCR) IDE line is not exercised; the line is edge triggered as set by reset.
