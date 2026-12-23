# hypervkit-pci

A pure model of a PCI function bus a guest enumerates through configuration mechanism #1 (ports `0xCF8`/`0xCFC`) or
ECAM: `ConfigAddress`, `PciBus` (32 single-function slots), `Function` (type 0 header, BAR sizing, capability list,
MSI-X) and BAR decoding through a `BarHandler`. No `unsafe`, no I/O, no partitions.

## Sources

The `primarysource` catalogue (checked with `primarysource_collections`, 2026-12-19) has no PCI Local Bus
Specification, no PCIe Base Specification and no `linuxdoc` collection. What was used:

| Tag in doc comments | Source | How it was read |
|---|---|---|
| `virtio:virtio-1.4§4.1.4`, `§4.1.2` | OASIS VIRTIO 1.4 cs01, PCI discovery and `struct virtio_pci_cap` | `virtio_search` and `virtio_read`, verbatim text |
| `pci_regs.h` | Linux `include/uapi/linux/pci_regs.h` (master) | `WebFetch` of `https://github.com/torvalds/linux/blob/master/include/uapi/linux/pci_regs.h`, read only, nothing saved. `WebFetch` answers through a small summarising model, so the quoted `#define` lines are what that model reported, not bytes I checked. `raw.githubusercontent.com` was refused and `git.kernel.org` returned 403. |
| `unconfirmed` | The author's knowledge of the PCI Local Bus Specification | Not read in this session |

## Confirmed from a source

- Header offsets 0x00 to 0x3f, command bits IO/MEMORY/MASTER/INTX_DISABLE, status bit 4 (capability list), header
  type bit 7 (multifunction), BAR flag bits (space, 32/64-bit type, prefetch), the BAR address masks (`~0xf` memory,
  `~0x3` I/O), capability byte 0 id and byte 1 next, `PCI_CAP_ID_VNDR` 0x09, `PCI_CAP_ID_MSIX` 0x11 (`pci_regs.h`).
- MSI-X capability: message control at +2 (`QSIZE` 0x07FF, `MASKALL` 0x4000, `ENABLE` 0x8000), table dword at +4
  and PBA dword at +8 (BIR in bits 2:0, offset in the rest), capability size 12, table entry size 16 with address
  low, address high, data and vector control at 0, 4, 8, 0xc, vector control mask bit 0 (`pci_regs.h`).
- virtio vendor capability: `cap_vndr`, `cap_next`, `cap_len`, `cfg_type`, `bar`, `id`, two padding bytes, `offset`,
  `length` little endian; `cfg_type` values; BAR index 0 to 5 at 0x10; vendor id 0x1AF4, device ids 0x1040 + type
  (`virtio:virtio-1.4§4.1.4`, `§4.1.2`).

## Unconfirmed (no primary source read)

- Mechanism #1 itself: CONFIG_ADDRESS at 0xCF8 and CONFIG_DATA at 0xCFC..0xCFF, the dword layout (bit 31 enable,
  23:16 bus, 15:11 device, 10:8 function, 7:2 register, 1:0 zero), reserved bits 30:24 being ignored, byte-lane
  access of the data window, and that the address latch reads back as written. The 0xCF8 prototype in
  `hypervkit-whv/tests/linux.rs` shows Linux using those ports, which is evidence of the ports, not of the layout.
- ECAM layout (bus 27:20, device 19:15, function 14:12, register 11:0) and the 4096-byte per-function space.
- An absent function reading all-ones, and disabled-enable-bit reads returning all-ones.
- Extended space (offset 0x100 up) reading zero for a present function.
- The MSI-X table size field being encoded N-1 (the model and tests use that; `QSIZE` only names the mask).
- MSI-X table reset state (vector masked, address and data zero) and vector control bits 31:16 (steering tag) being
  ignored; the PBA being read-only to the guest; the pending-bit behaviour (set when a masked vector fires, delivered
  on unmask) and the rule that a disabled MSI-X function raises no pending bit.
- BAR rules beyond the masks: sizes being powers of two, minimum 16 bytes memory and 4 bytes I/O (inferred from the
  masks), a 64-bit BAR consuming the next slot with the upper dword at the following register, unimplemented BARs
  reading zero, and a BAR programmed to 0 decoding at address 0 when enabled.
- Command bits other than IO, MEMORY, MASTER and INTX_DISABLE are treated as read-only zero; status write-1-to-clear
  bits are not modelled (status is read-only). Both are simplifications, not the hardware rules.
- Capability area starting at 0x40 and capabilities being dword aligned (Linux masks the pointers with `~3`; that is
  from memory of the kernel, not read here).
- Interrupt pin encoding (0 none, 1 INTA#).
- The BIST, CIS, expansion ROM, min grant and max latency registers are fixed at zero.
