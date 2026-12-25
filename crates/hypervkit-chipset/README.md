# hypervkit-chipset

Pure models of the legacy chipset devices a UEFI or Windows guest probes (`docs/windows-guest-plan.md`, stage 1): an I/O APIC
(`ioapic`), an HPET (`hpet`), an MC146818 RTC with CMOS RAM (`rtc`) and a dual 8259 PIC (`pic`). No `unsafe`, no I/O, no threads,
no dependencies, no other workspace crate. Time enters through the `Clock` (monotonic nanoseconds) and `TimeSource` (wall
seconds) traits; interrupts leave as small values (`ioapic::Delivery`, `hpet::Fire`) that the caller converts, for example to
`hypervkit_whv::interrupt::InterruptControl`. Nothing here has run in a guest.

## Sources

| Used for | Source | How it was read |
|---|---|---|
| I/O APIC MADT structure (type 1, length 12, ID, address, GSI base) | `uefi:acpi-6.6§5.2.12.3`, Table 5.24 | `uefi_read`, verbatim |
| Interrupt Source Override (type 2, MPS INTI polarity/trigger flags) | `uefi:acpi-6.6§5.2.12.5`, Tables 5.25, 5.26 | `uefi_read`, verbatim |
| `PCAT_COMPAT`: dual 8259 present, vectors masked when APIC mode starts | `uefi:acpi-6.6§5.2.12`, Table 5.20 | `uefi_read`, verbatim |
| `HPET` is a reserved table signature defined by "IA-PC High Precision Event Timer Table" | `uefi:acpi-6.6§5.2.6`, Table 5.6 | `uefi_read`, verbatim; the table's own layout is not in ACPI |

## Unconfirmed (no primary source read)

`primarysource_collections` and `info_search`/`uefi_search` (2026-12-19) show no Intel 82093AA datasheet, no IA-PC HPET
specification, no Motorola MC146818 datasheet and no Intel 8259A datasheet. **Every register offset, bit position, reset value
and behavioural rule in the four models is from the author's memory.** What would confirm them:

| Fact | Would be confirmed by |
|---|---|
| I/O APIC: `IOREGSEL` 0x00, `IOWIN` 0x10, EOI register 0x40; registers ID (bits 27:24, 4 bits), VER (version 0x11 or 0x20, max entry in 23:16), ARB; entry bit layout (delivery status 12, polarity 13, remote IRR 14, trigger 15, mask 16, destination 63:56); reset = masked; remote IRR set on level delivery and cleared by EOI or by switching to edge; a masked edge stays latched until unmask | Intel 82093AA datasheet (and the ICH/PCH I/O APIC chapter for the EOI register and the 8-bit ID) |
| HPET: register offsets (0x00, 0x10, 0x20, 0xF0, timers at 0x100 + 0x20n), capability bit layout, period limit 100 ns, config bits (enable, legacy), timer config bits (level 1, enable 2, periodic 3, caps 4/5/15, value-set 6, 32-bit 8, route 13:9, FSB enable 14, route cap 63:32), value-set double write for periodic, legacy routing to IRQ 0/8, status write-one-to-clear for level only, counter writable only while halted, comparator reset value | IA-PC HPET Specification 1.0a |
| RTC: register map 0x00-0x0D, bit layouts of A/B/C/D, 244 us UIP window, rate-select table, century at 0x32, SET clearing UIE, 12-hour PM bit, alarm "don't care" = top two bits set, reset values 0x26/0x02 | Motorola MC146818 datasheet; the ACPI FADT `CENTURY` field for 0x32 (`uefi:acpi-6.6§5.2.9`, not read for this crate) |
| PIC: ICW/OCW decoding, port numbers, ELCR ports 0x4D0/0x4D1 and their writable bits, priority rotation, spurious vector = input 7, cascade on input 2 | Intel 8259A datasheet; the PC/AT or ICH documentation for the ELCR |

Since 2026-12-25 the IA-PC HPET specification is in the catalogue (`hpet-1.0a`). Read there, and only these: a periodic
timer's comparator write is its period (§2.3.9.2.2), and a level timer with its interrupt disabled sets status without
asserting the line (§2.3.8). The rest of the HPET row above has not been checked against it.

## Model choices that are not hardware claims

HPET comparators fire on reach-or-pass rather than exact equality; a late periodic timer fires once per `advance_to`;
an HPET comparator arms only when a write completes it (high dword in 64-bit mode, low dword in 32-bit mode), a comparator far ahead of the counter waits instead of firing, and a block has at most 24 timers (the 1 KiB window);
the I/O APIC latches an edge only for edge-triggered entries;
the RTC derives the weekday and drops invalid writes; the RTC alarm scan covers at most one day of seconds per
synchronisation; the PIC omits poll mode and special mask mode. Each is stated in the module documentation.
