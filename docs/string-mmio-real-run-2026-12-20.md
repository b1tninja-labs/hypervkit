# String instructions against emulated MMIO on a real partition, 2026-12-20

The owner approved (in chat, 2026-12-20) running the ignored partition tests without asking and widening the envelope as needed.
This records a run of the string-MMIO path (`crates/hvworker-vm/src/vm/mmio_string.rs`: `movs` and `stos`, with and without `rep`,
between guest RAM and a device window the monitor emulates) against WHP; no earlier real-partition record of it exists in `docs/`. Its module contract marked three points "whether WHP accepts that is unconfirmed" or "from memory"; the table at the end
says which of them this run settled.

## What ran

- Tree: a clean `git archive HEAD` copy (`0ce67e9`) with the new files overlaid (`crates/hvworker/tests/string_mmio_real.rs`,
  `crates/hvworker/tests/stub_asm/mod.rs`, `scripts/run-guest-tests.ps1`), a `CARGO_TARGET_DIR` outside the repository.
- Command: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter string_mmio -TimeoutSeconds 60`
  (the script's lock; one partition at a time). Final run: all 15 tests **passed**, each in 0.1 s to 0.6 s. Log directory of that run:
  `D:\temp\hvworker-guest-logs-20261220-120112` (the three tests named below that were tightened afterwards were re-run with the
  same result).
- Envelope: 64 MiB, one vCPU, 10 s run deadline, no disk, no network, no PCI device, no VMBus service; `VmConfig::chipset` on
  (I/O APIC at 0xFEC00000, HPET at 0xFED00000), `legacy_irq` off. No existing VM, nothing under `D:\hurd`, no image of anyone
  else's was touched.
- Guests: Multiboot-1 kernels assembled byte by byte in the test (`stub_asm/mod.rs`, a local copy of the assembler of
  `common/mod.rs`, which was not edited). Each builds its own GDT at 0x70000 (null, a 16-bit code segment, flat 32-bit code and data,
  and two data segments with base 0xFEC00000), reloads CS and the data selectors, runs one string instruction, saves ECX, ESI, EDI and
  EFLAGS through the flat FS segment, then prints them and some RAM dwords to COM1 and ends with the sleep-control write
  (`Ending::GuestPoweredOff`). The `real_mode_*` tests copy a 16-bit blob to 0x8000, clear `CR0.PE` with data segment caches already
  loaded (so ES or DS keep a base or a 4 GiB limit: "unreal" mode), run the instruction in real mode and set `PE` again to print.
- The I/O APIC model decodes 0x100 bytes (`IOREGSEL` at 0, `IOWIN` at 0x10); offsets 4 to 0xC and above 0x10 read as ones and ignore
  writes. The HPET decodes 0x400 bytes, 8-byte registers; word 0 reads `0x8086A201` and word 1 `0x05F5E100`.

## Exact results

`ending` is `guest powered off` and `mmio_refusals` is empty unless stated. Registers are what the guest saved after the instruction.

| Test | Instruction | Registers after | `mmio string elements` | Device / RAM after |
|---|---|---|---|---|
| `pm32_rep_stosd_8_to_the_ioapic` | `rep stosd`, EAX=1, ECX=8, EDI=0xFEC00000 | ECX=0, EDI=0xFEC00020 | 8 | plain read of IOREGSEL = 1 |
| `pm32_rep_movsd_8_from_the_ioapic` | `rep movsd`, ESI=0xFEC00000, EDI=0x200000, ECX=8, IOREGSEL=1 first | ECX=0, ESI=0xFEC00020, EDI=0x200020 | 8 | RAM dwords 0..7: `00000001 FFFFFFFF FFFFFFFF FFFFFFFF 00170020 FFFFFFFF FFFFFFFF FFFFFFFF` (IOREGSEL, three unmapped, IOWIN = version register, three unmapped) |
| `pm32_rep_stosb_16_to_the_ioapic` | `rep stosb`, AL=3, ECX=16 | ECX=0, EDI=0xFEC00010 | 16 | IOREGSEL = 3 |
| `pm32_rep_movsb_4_from_ram_to_the_ioapic` | `rep movsb`, ESI=0x200000 (dword 2), EDI=0xFEC00000, ECX=4 | ECX=0, ESI=0x200004, EDI=0xFEC00004 | 4 | IOREGSEL = 2 |
| `pm32_std_rep_stosd_5_walks_down` | `std; rep stosd`, EDI=0xFEC00010, ECX=5, EAX=0x01000000 | ECX=0, EDI=0xFEBFFFFC, EFLAGS=0x446 (DF set) | 5 | IOREGSEL = 0 (the element at +0 wrote it) |
| `pm32_rep_movs_from_the_hpet_equals_plain_reads` | `rep movsd` x4 and `rep movsb` x16 from 0xFED00000 | ESI=0xFED00010, EDI=0x200310 | 20 | dwords from `movsd` and from `movsb` equal the four plain `mov` reads: `8086A201 05F5E100 00000000 00000000` |
| `pm32_rep_stosb_4096_to_the_ioapic_page_completes_exactly` | `rep stosb`, ECX=4096, EDI=0xFEC00000 | ECX=0, EDI=0xFEC01000 | 4096 | completes; RIP advanced (the guest ran on); IOREGSEL = 3 |
| `pm32_es_base_at_the_ioapic_is_added_to_edi` | ES.base=0xFEC00000, EDI=0, `rep stosd` x4 | ECX=0, EDI=0x10 | 4 | IOREGSEL = 1 |
| `pm32_ds_base_at_the_ioapic_is_added_to_esi` | DS.base=0xFEC00000, ESI=0, `rep movsd` x8 to 0x200000 | ECX=0, ESI=0x20, EDI=0x200020 | 8 | same eight dwords as the `movsd` row |
| `real_mode_32bit_addressing_rep_stosd_8` | real mode, `67 66 F3 AB`, EDI=0xFEC00000 | ECX=0, EDI=0xFEC00020 | 8 | IOREGSEL = 1 |
| `real_mode_16bit_addressing_with_es_base` | real mode, ES.base=0xFEC00000, DI=0, `66 F3 AB` x8 | ECX=0, EDI=0x20 | 8 | IOREGSEL = 1 |
| `real_mode_16bit_addressing_rep_movsd_from_the_ioapic` | real mode, DS.base=0xFEC00000, SI=0, DI=0x9000, x8 | ECX=0, ESI=0x20, EDI=0x9020 | 8 | same eight dwords at 0x9000 |

### The 4097-element run (the cap)

`pm32_rep_stosb_4097_hits_the_element_cap_and_the_next_exit_is_refused`: `rep stosb`, AL=3, ECX=4097, EDI=0xFEC00000.

- Serial text: `S\n` only (the instruction never completed). `mmio_string_elements` = **4096**. `mmio_refusals` = `{}`.
- Ending: `Unhandled("memory access at 0xfec01000 with no PCI host: ExitContext { reason: 1, rip: 100131, ... gpa: fec01000,
  access_type: Write, gpa_unmapped: true, instruction_bytes: [f3, aa, ...]")`, so the second exit is for **the same instruction
  (the `f3 aa` bytes, RIP 0x100131 both times) at the address one past the 4096 elements**.
- Reading: WHP accepted the write-back of the registers with RIP left alone, re-executed the instruction, and the re-executed
  instruction started where the first exit stopped (EDI had been committed as 0xFEC01000; ECX was not observed directly, it would be 1).
  The continuation could not be taken any further: every device window is at most 4 KiB, so 4097 elements always leave the window,
  and the exit at 0xFEC01000 is claimed by no device. That exit is answered before the string path is entered (the generic
  "memory access ... with no PCI host" end), which is why `mmio_refusals` stays empty and the refusal is not counted as
  `string mmio: no device`.

### The stop (1030 dwords)

`pm32_rep_stosd_1030_stops_at_the_end_of_the_page_after_1024_elements`: `rep stosd`, EAX=1, ECX=1030, EDI=0xFEC00000.
`mmio_string_elements` = **1024** (the I/O APIC page holds 1024 dwords), serial `S\n`, `mmio_refusals` = `{}`, ending `Unhandled`
with the same shape: `gpa: fec01000`, `instruction_bytes: [f3, ab, ...]`, `rip: 100131`. The result is the same as at the cap: partial
completion with RIP unchanged was accepted and the next exit is the same instruction at the first address that is not the window.

### Paging on

`pm32_with_paging_on_the_string_exit_is_refused`: 4 MiB pages (CR4.PSE, CR3 at 0x71000, identity for 0 and for 0xFEC00000), CR0.PG
set, then `rep stosd` x8 to 0xFEC00000. Serial `S\n`, `mmio_string_elements` 0, `mmio_refusals` = `{"string mmio: paging on": 1}`,
ending `Unhandled("string instruction [f3, ab, ...] at 0x100161 not emulated (PagingOn), access at 0xfec00000: ...")`. The exit
context carried `gva: 0, gva_valid: false` here as in every other run, so the exit does not give a guest-virtual address to check
an identity mapping against, as the module contract says.

## Answers to the open points of the module contract

| Point | Result |
|---|---|
| WHP accepts RCX/RSI/RDI written with RIP unchanged (partial completion) | **Yes, at the 4096-element cap and at a stop.** No `HRESULT` failure; the instruction was re-executed from the committed registers. |
| WHP accepts the completed case (registers and RIP advanced) | **Yes**, in all twelve completing runs, including exactly 4096 elements. |
| Real-mode and unreal-mode instructions reach the string path | **Yes**: 32-bit addressing at a 4 GiB limit, and 16-bit addressing with a segment base on either side. |
| Segment bases (ES for the destination, DS for the source) are added | **Yes** in protected mode and in real mode. A first attempt built the descriptors with a wrong base byte (0xFE000000); the exit then reported `gpa: fe000000`, i.e. the monitor and WHP agreed on the base the descriptor really had. That was a mistake in the stub, fixed. |
| `F2`/`F3` both repeat RCX times (from memory) | Only `F3` was run. |
| Device `read` semantics for sizes 1, 2, 4 | Matched plain accesses: the HPET byte-wise and dword-wise string reads equal the dword `mov` reads. |

## What stays unverified

- **A continuation that completes.** Not reachable with these devices (see the cap section). A device window larger than the cap
  (a PCI BAR, which a Multiboot guest cannot reach without ACPI tables) or a window one page wide with a second claimed page
  after it would be needed.
- 64-bit mode (always refused with paging on, by design), `F2`, `cmps`/`lods`/`scas`/`ins`/`outs` against MMIO (not handled), qword
  elements, `movs` with the device on both sides, a RAM side outside guest memory, more than one vCPU.
- The two I/O APIC register facts used above (version `0x00170020`, IOWIN at +0x10) are the model's own, not read from a datasheet.
- The IOREGSEL values printed are reads of the model after the writes; they show the writes reached the device and in which order
  (the down-walk's last element, at +0, wins), nothing about real hardware.

## Gates (clean `git archive` copy of 0ce67e9 plus the new files)

`cargo fmt --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
2369 passed, 0 failed (the ignored partition tests stay ignored; one new non-ignored test starts the binary and gets a usage error);
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` clean; `cargo +1.85 check --workspace --all-targets` clean.
