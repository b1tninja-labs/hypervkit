# hypervkit-nic-legacy

Pure models of two legacy Ethernet cards, so that the guests which already carry drivers for them (the GNU Hurd installer's
`netdde`, Linux, and perhaps Windows) have a network card to find. No `unsafe`, no I/O, no partitions. Register facts come
from a decompiler reading of the drivers, not from a datasheet; see `docs/targets/legacy.md` sections 16.26 to 16.30.

## What is here (2026-12-21, f34eb99)

- `ne2k`: `Ne2k` is an NE2000-compatible PCI card (RTL-8029, `10ec:8029`): `pci_function`, `io_read` and `io_write` on an I/O BAR of 0x20 bytes,
  the 8390 core with remote DMA through the data port, the 16 KiB buffer (pages `0x40` to `0x80`), a receive ring, a level `irq_asserted`,
  `receive` and `take_tx` for the host side, and saturating `Counters`.
- `e1000`: `E1000` is an Intel 82540EM-style card (`8086:100e`): `pci_function` (BAR 0 128 KiB memory, BAR 2 I/O window), `mmio_read` and
  `mmio_write` (a TDT or TCTL write drains the transmit ring through `GuestMemory`), `io_read` and `io_write`, a Microwire EEPROM and a PHY behind
  MDIC, legacy 16-byte descriptor rings, `receive`, `take_tx`, `poll_tx`, a level `irq_asserted` (`ICR & IMS`), `set_link` and saturating `Counters`.
- Neither is wired to a monitor, a `PciHost` or a command-line flag, and no guest has run against either.

## Sources and what is unconfirmed

Every fact is from a decompiler reading of the `netdde` binary of the GNU Hurd installer (`docs/targets/legacy.md` 16.28 to 16.31). The doc comments
cite the `netdde` address where a fact was read and say `unconfirmed (from memory)` where it was not (the 8390 interrupt handler and receive walk,
the multicast hash, PHY register values, the transmit write-back, the I/O window of the e1000). There is no datasheet in the catalogue.
