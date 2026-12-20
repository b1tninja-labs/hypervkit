# ATA model cross-check against Linux libata and legacy IDE probing (2026-12-20)

Scope: `crates/hvworker-virtio/src/ata.rs` (HEAD cab3d04) against how a Linux `drivers/ata` driver (libata core, the
SFF layer, `ata_piix`, `pata_legacy`) and a 2.x-era legacy IDE driver (also the Linux glue in gnumach) probe and
drive a primary channel at 0x1F0 to 0x1F7 and 0x3F6. The tests are `crates/hvworker-virtio/tests/ata_libata_probe.rs`
(35 tests, 2026-12-20). `ata.rs` was not changed.

## 1. What could and could not be read

**The Linux source needed for this cross-check is not available.** The reference tree `D:\reference\linuxsrc`
(`pins.json`, `repos/torvalds__linux/ffc253263a13.../`, checked 2026-12-20) pins 16 files at that commit: `drm_edid`, the
Hyper-V DRM, HID and framebuffer drivers, `atkbd.c`, `i8042.c`, `hyperv-keyboard.c`, `efifb.c`, `simplefb.c`
and four headers. **No file under `drivers/ata`, `drivers/ide` or `include/linux/ata.h` is in it**, and the bare
git store beside it holds 14 blobs and no `drivers/ata` tree entry that resolves to a blob. `D:\reference\kerneldocs`
has no libata page, `D:\reference\t10` and `D:\reference\ahci` are empty, and `primarysource` serves no ATA
collection (`docs/hurd-plan.md` section 0). Per the task, the cross-check against `libata-core.c`, `libata-sff.c`
and the others **stopped there**: no `file:function` is cited below because none was read.

What the tests encode is therefore the author's memory of what a libata-style driver does, labelled
**unconfirmed (libata source not read; ATA specification not in the catalogue)** throughout. The `libata expects`
column states a recollection, not a finding, and a "match" means the model does what that recollection says, not
that either is right. Nothing here may be cited as a source for a register fact.

## 2. Behaviour table

Legend: **match** (model equals the recollection), **mismatch** (they differ; severity in section 3), **unc**
(unconfirmed: the recollection is too weak to call). Every row is unconfirmed in its libata column.

| # | Behaviour | hvworker (`ata.rs`) | libata, from memory | Verdict | Test |
|---|---|---|---|---|---|
| 1 | Device check: write 0x55 and 0xAA to count and LBA low, read back | stored and returned for device 0 | present if both read back | match | `device_check_writes_and_reads_back_...` |
| 2 | Device 1 absent | every register, status and alt status read 0; commands dropped | zero registers read as no device | match (unc) | `device_check_finds_nothing_on_device_1` |
| 3 | Writes with device 1 selected | **go into device 0's task file** (only reads are gated) | a write to an absent device changes nothing | mismatch | `deviation_task_file_writes_aimed_at_device_1_land_in_device_0` |
| 4 | SRST sequence | `SRST` set: status 0x80 only; released: at once 0x50 and signature | set 5 us or more, release, wait 2 ms, poll until BSY clears | match (no time) | `soft_reset_sequence_...` |
| 5 | Signature after reset | count 1, LBA low 1, mid 0, high 0, error 0x01, drive 0xA0 | the same for ATA; mid/high 0x14 0xEB mark ATAPI | match | `soft_reset_sequence_...`, `identify_packet_aborts_...` |
| 6 | Interrupt on reset release | none | none relied on | unc | `soft_reset_with_interrupts_enabled_...` |
| 7 | Reset clears multiple mode and geometry, abandons a transfer | yes | yes | match (unc) | `soft_reset_abandons_...` |
| 8 | 0x1F1 write is features, read is error | separate | separate | match | `the_features_port_and_the_error_port_...` |
| 9 | Drive register read | `written \| 0xA0` | obsolete bits 7 and 5 set | match (unc) | `the_drive_register_always_reads_...` |
| 10 | IDENTIFY word 0 | 0x0040, bit 15 clear | bit 15 clear means ATA | match | `identify_word_zero_and_strings_...` |
| 11 | IDENTIFY strings | byte-swapped, blank padded; serial, firmware "0.1", model | swapped back and trimmed | match | same |
| 12 | Words 49 (LBA, no DMA), 47 (0x8010), 59, 60-61, 80, 83, 86, 100-103 | set as listed in `ata.rs` | LBA bit, multiple count, 48-bit feature bits 83/86, major version from word 80 | match (unc) | `identify_capability_words_...`, `identify_of_a_large_disk_...` |
| 13 | Words 54-58 valid by word 53 bit 0 | follow `INITIALIZE DEVICE PARAMETERS` | used when valid | match (unc) | `old_style_probe_sequence_...` |
| 14 | Word 255 signature 0xA5 and checksum | **absent** (word 255 is 0) | checked only if the low byte is 0xA5 | mismatch (low) | `deviation_identify_has_no_integrity_word` |
| 15 | Words 51, 63, 64-70, 88, 93 (PIO and DMA timing, UDMA, cable) | zero; word 53 bit 1 clear | a driver falls back to defaults when these are invalid | unc | `deviation_identify_reports_no_pio_mode_...` |
| 16 | Words 82, 84, 85, 87, 83 bits 12-13 (write cache, FLUSH CACHE) | zero | a driver sends FLUSH CACHE only if advertised | match, and it keeps 0xE7 away | same |
| 17 | IDENTIFY handshake | interrupt, then 256 words; no interrupt after | the same | match (unc) | `identify_raises_one_interrupt_...`, `identify_through_dword_...` |
| 18 | IDENTIFY PACKET on an ATA disk | aborts, status 0x51, error 0x04, signature intact | aborts | match (unc) | `identify_packet_aborts_...` |
| 19 | Status right after a command | final value, **BSY never seen** | waits 400 ns, then polls BSY | mismatch (low, no clock) | `deviation_busy_is_never_visible_...` |
| 20 | Polled read with `nIEN` | DRQ at once; line masked, event latched | polls alt status | match | `polled_read_sees_drq_at_once_...` |
| 21 | Interrupt per sector, status read acknowledges, alt status does not, none after last sector | as stated | same | match (unc) | `interrupt_driven_read_of_three_sectors_...` |
| 22 | Next-sector interrupt timing | raised when the last word of the previous sector is read | after the device re-arms | unc (differs in time only) | `deviation_the_next_sector_interrupt_...` |
| 23 | Interrupt latched under `nIEN` | asserted when `nIEN` clears | unspecified in memory | unc | `an_interrupt_latched_under_nien_...` |
| 24 | Write: no interrupt for the first request, one after each sector | as stated | same | match (unc) | `polled_write_of_two_sectors_...` |
| 25 | IDNF and ABRT register values | status 0x51, error 0x10 or 0x04, interrupt, `DRQ` clear; cleared by the next command | the same, driver reads error when ERR set | match (unc) | `read_past_the_end_...`, `a_48_bit_command_with_chs_...` |
| 26 | Command during DRQ | ignored, counted | undefined | unc | `a_command_written_while_data_is_pending_...` |
| 27 | LBA28 layout (drive bits 3..0 = LBA 27..24) | yes | yes | match | `lba28_uses_the_low_nibble_...` |
| 28 | LBA48 layout, high bytes written first, `HOB` read back | previous-value shadow per register | libata writes HOB bytes first, sets `HOB` in device control to read them | match (unc) | `lba48_written_high_bytes_first_...` |
| 29 | SET FEATURES | any subcommand completes with an interrupt, no `ERR` | a bad subcommand should abort | mismatch (low) | `set_features_with_any_subcommand_...` |
| 30 | Commands a probe may send: RECALIBRATE 0x10, EXECUTE DEVICE DIAGNOSTIC 0x90, FLUSH CACHE 0xE7 and 0xEA, READ NATIVE MAX 0xF8, READ VERIFY 0x40, SEEK 0x70, IDLE IMMEDIATE 0xE1, CHECK POWER MODE 0xE5, NOP 0x00, STANDBY IMMEDIATE 0xE0, READ DMA 0xC8 | all abort, status 0x51, error 0x04 | RECALIBRATE, DIAGNOSTIC and (on a cache) FLUSH are mandatory or common; DEVICE RESET 0x08 aborts on an ATA disk | mismatch (high for 0x10, 0x90, 0xE7; medium for the rest) | `deviation_commands_a_probe_may_send_...`, `deviation_execute_device_diagnostic_...` |
| 31 | Legacy probe order: select, status, task-file check, `nIEN`, INIT PARAMS, SET MULTIPLE, IDENTIFY | all accepted | the order a 2.x IDE driver uses | match (unc) | `old_style_probe_sequence_...` |

## 3. Mismatches

All are against a recollection, not a read source (section 1).

**High**
- **Row 30, RECALIBRATE (0x10), EXECUTE DEVICE DIAGNOSTIC (0x90), FLUSH CACHE (0xE7).** A 2.x IDE driver, and by
  recollection the Mach Linux glue, sends RECALIBRATE after `INITIALIZE DEVICE PARAMETERS` and treats an error as
  a reason to retry and reset; a driver that finds word 83 bit 12 or the cache flag flushes on shutdown. The model
  advertises no flush support (row 16), which protects a libata-style driver, but not an older one. `docs/hurd-plan.md`
  section 6.1 already lists `FLUSH CACHE`, `READ NATIVE MAX` and `RECALIBRATE` as needed; they are not built.
  Whether the Debian gnumach sends any of them is unconfirmed.

**Medium**
- **Row 30, the remaining commands** (READ NATIVE MAX, READ VERIFY, SEEK, IDLE IMMEDIATE, CHECK POWER MODE, NOP,
  STANDBY IMMEDIATE): aborting is correct only if the device does not claim them; the model's IDENTIFY claims none
  of the optional sets, so a libata-style driver will not send them. An old driver may.
- **Row 3, writes to device 1 land in device 0.** `ata.rs` documents device 0's state as kept while device 1 is
  selected; the code gates reads and commands but not task-file writes. A driver that probes device 1 with
  0x55/0xAA (a libata device check) leaves 0x55/0xAA in device 0's count and LBA low until the next write. It
  also damages the signature a driver reads *after* probing the second device if it forgets to reset.

**Low**
- Row 14: no word 255 checksum (a verifier that skips an absent signature accepts it).
- Row 19: BSY is never visible after a command (no clock); fine for a driver that waits and polls.
- Row 29: SET FEATURES accepts every subcommand, including ones a real disk aborts.
- Rows 15 and 22: words 51, 64-70, 88, 93 are zero, and the next-sector interrupt time; both are unconfirmed
  rather than known wrong.

## 4. Deviation tests (current behaviour, not approval)

`deviation_task_file_writes_aimed_at_device_1_land_in_device_0`, `deviation_identify_has_no_integrity_word`,
`deviation_identify_reports_no_pio_mode_or_dma_words_and_no_optional_feature_sets`,
`deviation_commands_a_probe_may_send_abort_with_status_51_and_error_04`,
`deviation_execute_device_diagnostic_does_not_report_its_result`, `deviation_busy_is_never_visible_after_a_command`,
`deviation_the_next_sector_interrupt_is_raised_before_the_driver_reads_status`. A change that fixes one fails its
test; the fix then deletes or inverts it in the same commit.

## 5. Mutation checks (scratch copy, 2026-12-20)

Run in a `git archive` copy outside the repository; `ata.rs` restored after each.
1. Status read no longer clears the pending interrupt: 4 tests fail (`interrupt_driven_read_...`,
   `identify_raises_one_interrupt_...`, `the_status_read_acknowledges_even_with_nien_set`,
   `an_interrupt_latched_under_nien_...`).
2. Reset signature mid/high changed from 0x00 0x00 to 0x14 0xEB (reads as ATAPI): 4 tests fail
   (`soft_reset_sequence_...`, `soft_reset_abandons_...`, `identify_packet_aborts_...`,
   `deviation_task_file_writes_...`).

## 6. Not confirmed, and what would confirm it

Everything in the libata column. To confirm: the owner places `drivers/ata/libata-core.c`, `libata-sff.c`,
`ata_piix.c`, `pata_legacy.c` and `include/linux/ata.h` at a recorded commit (and for the Mach driver the gnumach
`linux/dev/drivers/block/ide.c`) in `D:\reference\linuxsrc` or another read-only reference, or an ATA/ATAPI
specification is imported; this note's table is then re-run with a `file:function` per row. A real driver run
(`docs/hurd-plan.md` R4 and R7) is the only check of the model as a whole.

**Update 2026-12-20 (96f7def, 5cfee29): what landed against section 3.** An opt-in `AtaCompat::Legacy` (flag `--ide-compat legacy`, default `strict`) completes RECALIBRATE 0x10, SEEK 0x70, IDLE 0xE3, IDLE IMMEDIATE 0xE1, STANDBY 0xE2, STANDBY IMMEDIATE 0xE0, READ VERIFY 0x40 and 0x41 (range check only), FLUSH CACHE 0xE7 (the backend is flushed), CHECK POWER MODE 0xE5 (count 0xFF) and EXECUTE DEVICE DIAGNOSTIC 0x90 (reset signature, error 0x01) as success with no data and an interrupt; NOP 0x00 still aborts and the EXT forms 0x42 and 0xEA are not answered. In **both** modes task-file writes aimed at device 1 are dropped (only the drive/head and device control registers pass), and `IDENTIFY` word 255 carries the signature 0xA5 and a checksum so the 512 bytes sum to zero. So the high mismatch (row 30), the medium device-1 write mismatch (row 3) and the low word-255 mismatch (row 14) are addressed; the deviation tests `deviation_task_file_writes_aimed_at_device_1_land_in_device_0` and `deviation_identify_has_no_integrity_word` were inverted in the same commit (now `task_file_writes_aimed_at_device_1_do_not_reach_device_0` and `identify_carries_the_integrity_word_a_driver_verifies`), and `deviation_execute_device_diagnostic_does_not_report_its_result` still describes the Strict default. READ NATIVE MAX is still not answered. Every command code and answer is still **unconfirmed (from memory)**: the Linux and gnumach sources named in section 6 were not available, and no real driver has probed the disk. Tests: `ata_compat.rs` (12) and the changed tests of `ata_libata_probe.rs`, plus `fuzz_ata.rs` over both modes; passed 2026-12-20 on a `git archive` copy of 39bc014.
