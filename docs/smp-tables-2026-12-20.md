# SMP processor-discovery tables (2026-12-20)

`crates/hvworker-boot/src/smp_tables.rs` builds, as pure bytes, the two things a Multiboot kernel may scan the BIOS area for
to find its application processors: an Intel MultiProcessor Specification (MP) floating pointer with its configuration
table, and a minimal ACPI set. `smp_tables::build` returns `Vec<(gpa, bytes)>`; the Multiboot boot mode places it behind the opt-in
`--multiboot-smp-tables` (`VmConfig::multiboot_smp_tables`; `docs/multiboot-smp-tables-real-run-2026-12-20.md`). The Linux boot
path does not use it. Background: `docs/smp-startup-2026-12-20.md` (the gnumach/Hurd blocker: the Multiboot path builds
neither), `docs/hurd-plan.md`.

## Source status

| Part | Status | Basis |
|---|---|---|
| ACPI RSDP, MADT, Processor Local APIC, I/O APIC, Interrupt Source Override, search ranges | **confirmed** | ACPI 6.6 §5.2.5.1, §5.2.5.3 (Table 5.3), §5.2.12 (Tables 5.19, 5.20), §5.2.12.2 (5.22, 5.23), §5.2.12.3 (5.24), §5.2.12.5 (5.25, 5.26), read with `uefi_read` 2026-12-20 |
| ACPI description header, XSDT/RSDT | cited by `crate::acpi` (ACPI 6.6 §5.2.6, §5.2.8, read 2026-12-17/19); not re-read here | |
| MP floating pointer, configuration table, entry types 0 to 4 | **unconfirmed (from memory)** | The MP specification is not in any served `primarysource` collection (`primarysource_collections`, 2026-12-20). Only the INTI flag encoding is cross-checked indirectly (ACPI Table 5.26 says it is identical to MPS 1.4 Table 4-10) |
| What gnumach actually reads | **unknown** | Not read from source; see the last section |

## MP floating pointer (16 bytes), unconfirmed (from memory)

| Offset | Size | Field | Value written |
|---|---|---|---|
| 0 | 4 | signature | `_MP_` |
| 4 | 4 | physical address of the configuration table | `MpAt::mpc` |
| 8 | 1 | length in 16-byte units | 1 |
| 9 | 1 | specification revision | 4 (v1.4) |
| 10 | 1 | checksum, the 16 bytes sum to 0 | computed |
| 11 | 1 | feature byte 1 (0: a configuration table follows, no default configuration) | 0 |
| 12 | 1 | feature byte 2 (bit 7: IMCR present) | 0 (virtual-wire mode; no IMCR claimed) |
| 13 | 3 | reserved | 0 |

Search ranges (unconfirmed, from memory): the first KiB of the EBDA, the last KiB of base memory, 0xF0000 to 0xFFFFF. The
builder accepts the floating pointer in 0xF0000 to 0xFFFFF (BIOS layout) or in the first 1024 bytes of a caller-given EBDA.
It does not offer the last-KiB-of-base-memory window.

## MP configuration table, unconfirmed (from memory)

Header, 44 bytes: 0 `PCMP`; 4 u16 base table length (header plus entries); 6 revision 4; 7 checksum (whole base table sums to
0); 8 OEM id `HVWORKER`; 16 product id `HVWORKER-SMP`; 28 u32 OEM table pointer 0; 32 u16 OEM table size 0; 34 u16 entry count;
36 u32 local APIC address; 40 u16 extended table length 0; 42 extended checksum 0; 43 reserved. Entries follow in this order:

| Type | Size | Entry | Fields written |
|---|---|---|---|
| 0 | 20 | processor, one per vCPU | local APIC id, version 0x14, flags (bit 0 enabled, bit 1 BSP: only the first), CPU signature (default 0x600), feature flags (default 0x201), 8 reserved |
| 1 | 8 | bus | id 0, `ISA   ` |
| 2 | 8 | I/O APIC | id, version 0x11, flags enabled, address |
| 3 | 8 | I/O interrupt, INT | type 0, flags (INTI), bus 0, source IRQ, I/O APIC id, input |
| 3 | 8 | I/O interrupt, ExtINT | type 3, bus 0, IRQ 0, input 0 (emitted only when no IRQ is routed to input 0) |
| 4 | 8 | local interrupt | ExtINT to LINT0 and NMI to LINT1, local APIC id 0xFF (all) |

IRQ routing: each ISA IRQ 0 to 15 goes to the input of the same number unless an `IsaOverride` says otherwise; the default
override is the usual PC convention, IRQ 0 on input 2. An IRQ whose input an earlier IRQ already took is **dropped**, which with
the default removes IRQ 2 (the cascade), as BIOS tables do. INTI flags: polarity bits 1:0, trigger bits 3:2, 0 meaning "conforms
to the bus".

## ACPI set, confirmed

- RSDP revision 2, 36 bytes: signature `RSD PTR `, checksum at 8 over bytes 0 to 19, OEM id, revision 2 at 15, `RsdtAddress` (0
  when no RSDT is built), length 36 at 20, `XsdtAddress` at 24, extended checksum at 32 over all 36 bytes. 16-byte aligned,
  inside 0xE0000 to 0xFFFFF or the first KiB of an EBDA.
- RSDT (optional, `SmpParams::include_rsdt`, default on): header plus one 32-bit pointer to the MADT. The XSDT is the 64-bit
  twin. The RSDT is an addition beyond the task text, because a small kernel parser may read only the 32-bit root table
  (unconfirmed for gnumach; it costs 40 bytes).
- MADT revision 7: 36-byte header, local APIC address at 36, flags at 40 (`PCAT_COMPAT` set: a dual 8259 exists), then per vCPU
  a type-0 structure (length 8, UID = index, APIC id, flags 1 = enabled), one type-1 I/O APIC structure (length 12, GSI base 0),
  and one type-2 override (length 10, bus 0) per `IsaOverride`.
- **FADT and DSDT are not built.** Processor discovery reads the MADT through the RSDP root table. A kernel that wants ACPI power
  management, a namespace or a VMBus device needs `crate::acpi`'s full set instead; whether gnumach needs a FADT is unknown.

## Caps and refusals

At most 255 vCPUs and APIC ids 0 to 254 (255 is the broadcast id); APIC bases non-zero, 4 KiB aligned and in different pages;
at most 16 overrides, IRQ below 16, input below 256, reserved INTI encodings refused; every structure 16-byte aligned (stricter
than needed), wholly inside the area, no two overlapping (exact adjacency is allowed); the floating pointer and the RSDP inside
their scan ranges; RSDT address present exactly when `include_rsdt`; EBDA areas 16-byte aligned, within 0x80000 to 0xA0000.
The default I/O APIC id is the first id past the processors, saturating at 254, and uniqueness is not enforced.

## What a kernel reads (all unconfirmed for gnumach)

From memory: a Mach-style x86 kernel scans for either `_MP_` (16-byte steps in the ranges above) and walks the `PCMP` entries for
processor ids and the BSP flag, or scans for `RSD PTR ` and follows RSDT/XSDT to the `APIC` table and counts type-0 structures
with the enabled flag. The local APIC address (MP at 36, MADT at 36) and the I/O APIC address and id are the other inputs. Which
of the two gnumach uses, and whether it needs the RSDT, was **not read from any source here**; shipping both is the cheap hedge,
and the first real guest settles it.

## Tests

`crates/hvworker-boot/src/smp_tables/tests.rs`: lengths, signatures and checksums for every N = 1 to 255 (exhaustively), offset
tables for N = 2, overrides and flags, refusal cases, an EBDA layout, and a seeded fuzz of 20,000 parameter and layout sets
checked against an independent oracle. Two mutations were applied, seen to fail and reverted: the overlap test made inclusive
(9 tests fail), and the BSP flag set on every processor (2 tests fail).
