# MMIO instruction decode audit, 2026-12-20

Scope: how a memory-access exit of a guest that touches memory-mapped device registers (IOAPIC, LAPIC, HPET, AHCI, NVMe
windows, virtio-mmio, chipset windows) is turned into an access, at `cab3d04`. Read: `crates/hvworker-sys/src/mmio.rs` and
`mmio/tests.rs`, the exit parser in `crates/hvworker-sys/src/run.rs` (`MemoryAccess`, `parse_memory_access`) and the
memory arm of `crates/hvworker-vm/src/vm/exits.rs` (`memory_exit`, `mmio_load`, `mmio_store`). Nothing was run against a
guest. No partition was started.

**Source status.** No Intel SDM tool was in this session's tool list (a search for `sdm` and `intel` found none; `rfc_*`
does not carry the SDM). Every encoding fact below and in the new decoder is **from memory, unconfirmed**. The sections the
earlier work named as the places to confirm are `sdm§vol2.2.1.5` (16-bit and 32-bit `ModRM`/`SIB` tables),
`sdm§vol2.2.1.3` (prefixes, `REX`) and `sdm§vol3.30.2.5` (instruction bytes of an EPT-violation exit); none was read here.
The exit layout (`InstructionByteCount`, `InstructionBytes[16]`, `AccessInfo`, `Gpa`, `Gva`, `Cs`, `ExecutionState`) is read
from `WinHvPlatformDefs.h` (10.0.26100.0, on disk) and recorded in `run.rs`.

## What the platform hands over

`WHV_MEMORY_ACCESS_CONTEXT` has no decoded operand: only up to 16 instruction bytes, the access type, `GpaUnmapped`,
`GvaValid`, `Gpa` and `Gva`. `CS` (with its `Long` bit 13 and `Default` bit 14 in the attributes) and `ExecutionState`
(`Cr0Pe` bit 2, `EferLma` bit 4) come from the context ahead of it. So the monitor must decode every MMIO access itself, and
the code size must come from those words. There is no field that says "decoded by WHP".

## What exists

`mmio::decode` / `mmio::decode_in(mode, bytes, regs)` (`mmio.rs`, 390 lines, 558 lines of tests):

| Aspect | Current behaviour |
|---|---|
| Opcodes | `88 89 8A 8B`, `C6 /0`, `C7 /0`, `0F B6`, `0F B7`; in `Protected32` also `A0-A3` |
| Operand sizes | 1, 2, 4, 8 (`0x66` -> 2, `REX.W` -> 8; `REX.W` wins over `0x66`) |
| Prefixes | `0x66`; segment overrides skipped (not reported); one `REX` in `Long64`; `0x67` only in `Protected32` (16-bit addressing) |
| Addressing | `ModRM`, `SIB`, `disp8`, `disp32`, RIP-relative (length only); 16-bit addressing with `0x67` in `Protected32` |
| Register destinations | `AH`-`BH` refused as a load destination (`HighByteDestination`), handled as a store source |
| Refused | `movsx` (`0F BE/BF`), `movsxd` (`63`), `lock`, `rep`, `rep movs`, `0x67` in 64-bit mode, `VEX`, SSE/AVX, ALU read-modify-write, register-direct `ModRM` |
| Bound | The input is at most 16 bytes; there is no 15-byte limit |

## Findings

1. **The monitor decodes every access as 64-bit code.** `exits.rs::memory_exit` calls `mmio::decode(bytes, &file)`, which is
   `decode_in(DecodeMode::Long64, ..)`. `decode_in` with `Protected32` exists and is tested, but nothing in `hvworker-vm`
   calls it and nothing derives a mode from `access.cs` / `execution_state`. For a 32-bit guest (gnumach/Hurd, Windows boot
   code) this means: `A0-A3` (`mov eax, [moffs]`, which gcc and MSVC emit for fixed device addresses) are refused as
   unsupported; `0x67` is refused; and a byte `0x40-0x4F` is taken for `REX`, so a 32-bit `inc`/`dec` that happens to
   precede an access is mis-framed. The common `89 /r`, `8B /r`, `C7` and `0F B6/B7` forms survive because they are
   mode-independent in their length for 32-bit addressing.
2. **No 16-bit code at all.** `Real16` refuses everything, and "16-bit code segment in protected mode" is explicitly not
   modelled. A guest's firmware or boot sector touching the LAPIC/HPET from real mode, or a 16-bit `CS.D=0` segment, cannot be
   served. (`0x66`/`0x67` in 16-bit code widen, not narrow, operands and addresses.)
3. **`movsx` / `movsxd` are not handled** (`0F BE`, `0F BF`, `63` with `REX.W`). Compilers emit `movsx` for signed `char` /
   `short` register reads and Linux emits `movslq` in 64-bit code.
4. **`0x67` is refused in 64-bit mode**, although a 32-bit address in long mode has the same `ModRM` length as a 64-bit one.
5. **The next instruction pointer is not wrapped.** `exit.rip + op.length` (`exits.rs`) is a plain add: in 32-bit code the
   result should wrap at 4 GiB and in 16-bit code at 64 KiB. Only matters at a segment edge, but it is a wrong answer.
6. **High-byte destinations (`mov ah, [m]`) are refused**, though they are a plain merge into bits 8-15.
7. **No 15-byte bound.** The decoder accepts up to the 16 bytes an exit carries, so a 16-byte "instruction" (fifteen
   prefixes plus an opcode) decodes where hardware would #UD. Cosmetic for real guests.
8. **Segment overrides are dropped**, not reported. Harmless to the access (the exit carries the guest-physical address) but
   it loses information for a log line or a later alignment/limit check.
9. **No string MMIO.** `rep movs`, `rep stos`, `rep ins/outs` against a device window are refused as `Unsupported`, and the
   refusal ends the run (`memory_exit` returns `Err`). Serving them needs `RCX`, `RSI`/`RDI`, `DF`, the segment bases and a
   translation per element, none of which is in the exit; `string_io` does this for port I/O only. This is the gap most
   likely to stop a real guest: Windows uses `rep movs`/`rep stos` on mapped device memory, and a driver may use it on a BAR.
    **Update 2026-12-20 (5cfee29): item 9 is done for 16- and 32-bit code with paging off; 64-bit code is still refused.** `hvworker-vm/src/vm/mmio_string.rs` emulates `movs` (A4, A5) and `stos` (AA, AB), byte to qword, with `rep` (F2 and F3 both repeat `RCX` times and neither reads `ZF`; unconfirmed, the SDM was not available), `0x66`, `REX.W`, `0x67` and a segment override, where exactly one side is a device window and the other is guest RAM, one element at a time. The memory arm of `exits.rs` calls it only for an exit the bridge refused as a string operation. An address is `segment base + offset` used as a guest-physical address, which holds only with `CR0.PG` clear, so a paging-on exit is refused (`PagingOn`) and a 64-bit exit is never served (long mode has paging on): the bridge's `string operation` refusal stands for it. At most 4096 elements per exit; the first element's device address is cross-checked against the exit's GPA; `cmps`, `lods`, `scas`, `ins` and `outs` keep the refusal. `RunReport` counts the elements and every refusal by reason. No real guest has produced these bytes. Tests: `mmio_string/tests.rs` (16) and six tests in `exits/tests.rs`, named in `ROADMAP.md` row `mmio.string`; passed 2026-12-20 on a `git archive` copy of 39bc014.

10. **No cross-check of direction.** `memory_exit` does not compare the decoded direction with `access.access_type`
    (a read exit decoded as a store is served as a store).
11. **An access that crosses a window boundary** (an unaligned 4-byte access straddling two device pages) is passed to
    `mmio_load`/`mmio_store` whole; nothing splits it. Not an instruction-decode problem, recorded for the wiring task.

Unaffected and correct as far as the tests go: operand size 1/2/4/8 with `0x66` and `REX.W`; `REX.R` for the register field;
`SIB` with no base (`mod 0`, base 5 -> `disp32`); RIP-relative length; zero extension of a 32-bit destination; merging of 8-
and 16-bit destinations; sign extension of an `imm32` to 64 bits for `C7` with `REX.W`.

## What was added

- `crates/hvworker-sys/src/mmio_decode.rs` (`pub mod mmio_decode;` in `lib.rs`): `MmioInsn::decode(bytes, CodeMode)` with
  `CodeMode::{Bits16, Bits32, Bits64}`. It returns direction, access size, register size, `Extend::{None, Zero, Sign}`,
  the register (`Gpr { id, high_byte }`), the immediate, the effective address size (2, 4, 8), whether the address is a
  `moffs` or RIP-relative, the last segment override and the length. It covers `88/89/8A/8B`, `C6/C7 /0`, `A0-A3`, `0F B6/B7/BE/BF` and
  `63` with `REX.W`, with `0x66`, `0x67` (every mode), segment overrides and `REX`; 16-bit addressing (no `SIB`) and 32-bit
  addressing in 16-bit code. It is bounded at 15 bytes, has no `unsafe` and reads no memory. Everything else is a
  `Refusal` that names the reason: `Truncated`, `TooLong`, `Lock`, `RepPrefix`, `StringOperation(op)`, `Opcode(op)`,
  `TwoByteOpcode(op)`, `ThreeByteOpcode(op)`, `SegmentRegisterMove(op)`, `RegisterOperand`, `OpcodeExtension`,
  `RexNotAdjacent`, `MovsxdWithoutRexW`. `store_value` and `load_result` apply the register-width rules (32-bit destination
  clears bits 32-63, 8/16-bit merge, high byte merges into bits 8-15, `movsx` sign-extends).
- `crates/hvworker-vm/src/vm/mmio_bridge.rs` (`mod mmio_bridge;` in `vm.rs`, `#[allow(dead_code)]` until wired): `code_mode`
  (from `CS.Long`, `CS.Default`, `Cr0Pe`, `EferLma`), `check`, `decode`, and `emulate(access, rip, regs, device)` that runs
  the decoder, checks the direction against the exit, calls a fake-able `MmioDevice` and returns the register write and the
  wrapped next `Rip`. It replaces nothing: `exits.rs` is untouched and still decodes with `mmio::decode`. Because WHP never
  hands over a decoded access, the bridge's gate is "the exit is a read or write with 1 to 16 instruction bytes".

## Still not covered

String MMIO (finding 9), `xchg`/`cmpxchg`/`lock`, read-modify-write ALU forms against a device (`or [mem], imm`, `test`),
SSE/AVX moves (`movups`, `movdqa`, `movnti`), `mov` with a segment register, `VEX`/`EVEX`, `0F 38`/`0F 3A` (each is its own
refusal), and `movzx`/`movsx` forms that reach a register-direct operand (they never exit). Virtual-8086 mode is treated as
16-bit code (`CS.D` clear); `EFLAGS.VM` is not in the exit context.

## Wiring recommendation (not done)

In the memory arm: call `mmio_bridge::emulate` for any exit where `mmio::decode` refuses, or replace the call once the
bridge has run on a real 32-bit guest; apply `Completion::register` and `next_rip` through `set_registers`; keep `Err`
(ends the run) for a `Refused` value so a refusal stays loud. Add a `RunReport` counter before any retry or skip policy.

**Update 2026-12-20 (60b6a15): the recommendation above is now done, with differences.** The memory arm of `exits.rs` calls `mmio_bridge::emulate` for every memory-access exit, in every code size (`code_mode` reads `CS`, `CR0.PE` and `EFER.LMA`), applies `Completion::register` and `next_rip` through `set_registers`, and keeps a refusal as `Err`, which ends the run, as recommended. Differences:

- **No fallback to `hvworker_sys::mmio::decode`.** The recommendation said to call the bridge "for any exit where `mmio::decode` refuses", or to replace the call once the bridge had run on a real 32-bit guest. It was replaced outright, because a differential showed a fallback could never serve anything: every `0x00-0xff` first and second byte with fifteen third bytes and each prefix length, plus two million seeded strings, all decoded as 64-bit code, found no input that the old decoder serves and the new one refuses, except an instruction of more than 15 bytes (`Refusal::TooLong`), which no processor produces. Where both serve, they agree on direction, size, register, value and length. The old decoder is no longer called from the monitor. It was **not** replaced "once the bridge has run on a real 32-bit guest": no real guest has run it.
- **The counter came with the wiring, not before a retry policy.** `RunReport::mmio_refusals` (a map from a fixed reason name to a count, printed as `mmio refusals: ...` only when non-empty) counts every refusal by reason, including the bridge's own (`no instruction bytes`, `instruction byte count out of range`, `not a read or write`, `direction mismatch`, `no device for load`, `no device for store`, `instruction pointer overflow`). There is no retry or skip policy; a refusal ends the run.
- **The next instruction pointer.** In 64-bit code a sum past 2^64 is refused (`RipOverflow`; this is finding F3 of `docs/security-review-2026-12-20.md`, fixed in the same commit), in 32- and 16-bit code it wraps at the code size.

The differential test is `vm::exits::tests::the_old_decoder_serves_nothing_the_bridge_refuses` in `crates/hvworker-vm/src/vm/exits/tests.rs`, which repeats the differential on a bounded sample; it passed 2026-12-20 on a `git archive` copy of 60b6a15, with the 11 other tests of that file (the 64-bit byte-for-byte test, the 32-bit and real-mode tests, the wrap and overflow tests, the refusal counters). Every encoding fact is still from memory and unconfirmed, and no guest has produced a memory exit through the new path.

## Tests

`mmio_decode/tests.rs`: 14 tests: a golden table of 90+ hand-assembled encodings across the three modes, every golden row
truncated at every shorter length (must be `Truncated`) and with trailing bytes, prefix subsets and orders, high-byte
registers, mode-dependent meaning, a 60+ row refusal table, the 15-byte limit, `store_value` and `load_result` tables, a
seeded 20,000-string fuzz run over three modes (self-consistency, no panic) and an exhaustive 2- and 3-byte sweep.
`mmio_bridge/tests.rs`: 11 tests with a fake register file and device. Mutation checks (three, each failed the suite and was
reverted): `mod 0 rm 6` of 16-bit addressing changed from `disp16` to no displacement (two golden tests fail); the high-byte
rule ignoring `REX` (three tests fail); sign extension disabled (`load_results_follow_the_register_width_rules` fails).
