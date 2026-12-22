# The `genirq: Flags mismatch irq 4` message with three virtio-pci devices

Research note, 2026-12-19. Nothing was run for it: the evidence is the guest serial logs already captured, the code in this
repository and the embedded configuration recorded in `docs/virtio-transport-plan.md`. Tags: `[log]` seen in a captured guest
log, `[repo]` read in this repository, `[cfg]` the WSL kernel's embedded `.config` (6.6.87.2, as recorded in
`docs/virtio-transport-plan.md`; re-read for this note only through that document's `kcfg.txt` scratch copy), `[mem]` Linux kernel
behaviour from memory: **unconfirmed**, because `primarysource` has no Linux documentation and the WSL kernel sources are not
available. Every claim about what the kernel does is `[mem]` unless it carries another tag.

## 1. What was observed

All five logs (scratch directory of this session: `nb1.log`, `nb2.log`, `net1.log`, `bal1.log`, `two1.log`) show exactly one
line, and `con1.log` (console only) shows none `[log]`:

| log | devices | line |
|---|---|---|
| `nb2.log`, `nb1.log` | console, net, balloon | `Flags mismatch irq 4. 00000080 (ttyS0) vs. 00000000 (virtio2-stats)` |
| `two1.log` (2 CPUs) | console, net, balloon | `... (ttyS0) vs. ... (virtio2-stats)` |
| `net1.log` | console, net | `... (ttyS0) vs. ... (virtio1-config)` |
| `bal1.log` | console, balloon | `... (ttyS0) vs. ... (virtio1-stats)` |

Facts around it `[log]`:

- `ACPI: No IOAPIC entries present`; `ACPI: Using PIC for interrupt routing`; `ACPI: setting ELCR to 0001 (from ffff)` (the
  guest read 0x4D0/0x4D1 and got all ones: `PortBus` answers no such port, `[repo]` `docs/virtio-transport-plan.md` section 1);
  `APIC: Switch to symmetric I/O mode setup`; `Hyper-V: Using enlightened APIC (xapic mode)`.
- `NR_IRQS: 524544, nr_irqs: 16, preallocated irqs: 0` with one CPU, `nr_irqs: 32` with two (`two1.log`).
- `PCI: Using ACPI for IRQ routing`; for every virtio function `can't derive routing for PCI INT A` and `PCI INT A: no GSI`
  (there is no `_PRT`; `interrupt_pin(1)` is advertised in `hvmkit-virtio/src/pci.rs`, `[repo]`).
- `serial8250: ttyS0 at I/O 0x3f8 (irq = 4, base_baud = 115200) is a 16450`; `Serial: 8250/16550 driver, 8 ports, IRQ sharing
  enabled`. `0x00000080` is `IRQF_SHARED`: the existing owner of irq 4 is `ttyS0`, the **loser** is the virtio vector.
- The message comes after `clk: Disabling unused clocks` and before `Freeing unused kernel image`, so inside kernel init,
  after the initcalls and before `/init` runs.
- The `pci: virtio ... reached DRIVER_OK` order of `nb2.log` is balloon, console, net, and of `net1.log` console, net. The
  device that probes first takes the lowest numbers.
- Every test still passed: console text arrived, the net device moved 67 frames each way (`net1.log`, 134 MSI), the balloon
  inflated 2048 pages (`bal1.log`), the IC messages worked.

## 2. Why the MSI vector got Linux irq 4

The number in the message is a Linux **virtual irq** (a software index), not an x86 vector and not an I/O port interrupt line.
The MSI messages the host sees carry vectors 0x20 to 0x26 `[log]`; they are unrelated to the number 4.

Derivation from the logs (this part is observation plus arithmetic, `[log]`): the three devices have 1 + queues table entries
each (`table_size = n + 1`, `[repo]` `hvmkit-virtio/src/pci.rs`), balloon 4 (config, inflate, deflate, stats), console 3,
net 3 or 4. Balloon probed first in `nb2.log`; if its vectors were numbered 1, 2, 3, 4 in order the stats vector is exactly
irq 4, which is what the message says. In `net1.log` console takes 1, 2, 3 and the net config vector is 4; in `bal1.log`
console takes 1, 2, 3 and balloon's first vector would be 4, yet the message names `stats` (the fourth: it depends on whether
console had three or fewer). In every log the fourth number handed out is irq 4. So: **dynamic irq numbers are being
handed out starting at 1.**

Mechanism, all `[mem]` and unconfirmed:

1. x86 gives dynamic (MSI) irq numbers a lower bound through `arch_dynirq_lower_bound()` in `io_apic.c`: before the I/O APIC
   code has run it returns `gsi_top`, afterwards `ioapic_dynirq_base`, which is the first number above the last GSI. With **no
   I/O APIC** `gsi_top` stays 0 (or the legacy 16 only if the legacy 8259 domain claims it), so the allocator
   (`irq_domain_alloc_descs`, which starts its search at hint 0 bumped to 1) hands out 1, 2, 3, ... , the same numbers the ISA
   devices use (1 keyboard, 3 and 4 serial, 8 RTC, 12 mouse).
2. With an I/O APIC declared, `gsi_top` is its pin count (24 for a usual part), so MSI numbers start at 24 and the clash cannot
   occur. This is also why real PCs, and every VM that has an I/O APIC, never see it.
3. Nothing marks irqs 0-15 as taken. `preallocated irqs: 0` `[log]` suggests that no legacy irq descriptors were created
   (a `null_legacy_pic`, or the legacy domain skipped). Why is **unconfirmed**; the Hyper-V platform code (`CONFIG_HYPERV=y`
   `[cfg]`) is a candidate, and so is the way `nr_irqs` came out as 16 per CPU (formula not confirmed).
4. The PIC itself is irrelevant to the clash: the guest never talks to an 8259 (`PortBus` has no 0x20/0xA0 ports; the kernel
   still prints `Using PIC for interrupt routing` because ACPI found no I/O APIC).
5. `CONFIG_PCI_HYPERV=y`, `HYPERV_IOMMU=y`, `IRQ_REMAP=y`, `X86_IO_APIC=y`, `PCI_MSI=y` `[cfg]`; `X86_MPPARSE` is not set `[cfg]`.
   `CONFIG_SERIAL_8250_NR_UARTS=32` `[cfg]`. Which of these changes the MSI domain choice in this guest is unconfirmed
   (`docs/virtio-transport-plan.md` U10); the logs show MSI-X works.

Why `ttyS0` wins: its `request_irq(4, ... IRQF_SHARED)` runs when the tty is first opened (`console_on_rootfs`, just before
`/init`) `[mem]`, and in these logs the virtio vector request is the later one. The inverse order is possible (see section 3).

## 3. Harmless, or can it break the serial console?

**The uart model never interrupts** `[repo]` `hvmkit-monitor/src/devices.rs`: `Uart16550` collects transmitted bytes, "nothing is
ever received, no interrupt is ever raised"; IIR reads 0x01 (none pending), LSR reads 0x60 (transmitter empty), IER and MCR
are plain stored bytes. And there is no I/O APIC and no 8259 model to carry a line anyway, so even a UART that wanted to
interrupt has no path to a vCPU. So IRQ 4 is never asserted, whoever owns the number.

Consequences:

- **Kernel messages are unaffected.** `earlycon=uart8250,io,0x3f8` and the `console=ttyS0` console write by polling the LSR
  `[mem]`; that is why the whole boot log arrives through a UART that cannot interrupt `[log]`.
- **The failed request hurts the virtio device, not the UART.** `request_irq` for the virtio vector failed with `-EBUSY`. The
  virtio-pci core then falls back (per-queue vectors, then one shared queue vector, then INTx) `[mem]`; INTx has no GSI here
  (`no GSI` `[log]`), so only the MSI fallbacks can work, and all tests did work, so one of them did. The exact fallback taken
  is not logged (the `pci: msi` lines show only two distinct vectors for `bal1.log` and `con1.log`, which is weak evidence of
  the shared mode). Cost: fewer vectors, a little more work per interrupt, nothing functional.
- **The port number the UART claims is only a label.** Interrupt-driven transmit on `/dev/ttyS0` from user space would depend on
  THRE interrupts that never come; the 8250 driver has a test at startup and a polling fallback for a port with no working
  interrupt (`UART_BUG_THRE`, the backup timer) `[mem]`. **Not exercised here**: the test `/init` writes only to
  `/dev/hvc0` (`hvmkit-monitor/src/initrd.rs`, `[repo]`). A guest that writes to `/dev/ttyS0` or `/dev/console` after boot is
  untested.
- **Real risk, order dependent.** If a virtio vector is allocated number 4 and requested **before** `ttyS0` is opened, the later
  `ttyS0` startup (`request_irq` with `IRQF_SHARED` against a non-shared owner) fails, and opening `/dev/ttyS0` or
  `/dev/console` returns an error in user space `[mem]` (kernel `printk` stays up: it does not open the tty). That did not
  happen in 5 of 5 logs, but the order is a race between initcall order and `console_on_rootfs`, not a guarantee.
  More devices or queues make it worse: any virtio vector that reaches irq 8 (RTC, `rtc_cmos` registered `[log]`, though it
  reported `only 24-hr supported` and has no irq resource) or 1/12 (i8042, absent `[log]`) hits the same kind of clash.

Verdict: harmless for the present tests, not safe as a design, and it will worsen with the number of vectors.

## 4. Candidate fixes, ranked by cost

1. **Accept and document (zero cost).** Add this note to `docs/linux-guest-plan.md`'s known-messages list. Safe as long as the
   init uses `/dev/hvc0` only. Keep `loglevel=8` and treat the line as expected.
2. **Move the console off ttyS0 once the virtio console works (one cmdline change).** Add `console=hvc0` after
   `console=ttyS0` (the last `console=` becomes `/dev/console`), keep `earlycon=uart8250,io,0x3f8,115200` so early messages
   remain, and disable the 8250 ports with `8250.nr_uarts=0` (module parameter of the built-in driver, spelled
   `8250.nr_uarts=0` on the cmdline; `CONFIG_SERIAL_8250_NR_UARTS=32` `[cfg]`). Then nothing claims irq 4. Costs: after the
   bootconsole is dropped the log goes only to `hvc0`, so messages before the virtio console binds (about 1 s `[log]`)
   exist only if `keep_bootcon` is added (`earlycon=... keep_bootcon` keeps the polled UART output; the message
   `printk: bootconsole [uart8250] disabled` `[log]` is the thing it prevents). The host must then read the console from the
   virtio-console output (`console: ... output` `[log]`), and a boot that fails before the PCI bus is up would lose its
   panic text unless `keep_bootcon` is on. Whether `8250.nr_uarts=0` prevents the earlycon from keeping working
   is unconfirmed (earlycon is a separate path, `[mem]`).
3. **Reserve the legacy numbers on the cmdline: none known.** `irqaffinity=` sets the default CPU mask, not numbers;
   `irqpoll`/`irqfixup` change spurious-irq handling; `noirqdebug` silences the check. `pci=nomsi` is not acceptable (it
   would leave the devices with no interrupt route at all: no GSI, no I/O APIC). No `[mem]` or `[cfg]` evidence of a
   parameter that raises the dynamic irq lower bound without an I/O APIC.
4. **Add an I/O APIC with a MADT entry (medium cost, whole-guest effect).** MADT type 1, length 12, GSI base 0, address
   0xFEC00000 (`docs/virtio-transport-plan.md` section 3, ACPI 6.6 §5.2.12.3), plus an emulated I/O APIC register file
   and its memory-access exits, which `Vm::run_loop` does not handle yet (any memory-access exit ends the run as
   `Unhandled`, `[repo]`). Effect: `gsi_top` becomes the pin count and MSI numbers start above it `[mem]`; legacy irq 4
   becomes GSI 4 (it still needs a line to the UART if the UART should ever interrupt). Risk U3 of the transport plan applies:
   the kernel then runs its I/O-APIC timer check, which could fail without a PIT tick on the timer pin; `no_timer_check`
   `[img]` is the known cure and must be added to the cmdline with it. This is a change of the whole interrupt model for a
   cosmetic message; do it only if option A of the transport plan is chosen for other reasons.
5. **Give ttyS0 no IRQ at all.** The 8250 driver polls a port whose `irq` is 0, but the default irq for COM1 is compiled in
   and there is no cmdline switch for it that was confirmed (`8250.share_irqs=0` changes sharing, not the number `[mem]`).
   After boot `setserial /dev/ttyS0 irq 0` (the `TIOCSSERIAL` ioctl) does it; needs a tool in the initramfs. Not worth it.

Recommended: option 1 now, option 2 when the project's console of record becomes `hvc0`.

## 5. Test plan (one partition run, 60 s)

Baseline cmdline `earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000
loglevel=8 rdinit=/init` (`DEFAULT_CMDLINE`, `hvmkit/src/cli.rs`, `[repo]`). Use the three-device case of `nb2.log`.

Run A (option 2, console moved):

    earlycon=uart8250,io,0x3f8,115200 keep_bootcon console=ttyS0 console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init

Expect: no `genirq: Flags mismatch`; no `serial8250: ttyS0 at I/O` line; `pci: virtio console reached DRIVER_OK`;
`console: ... output "hello from the guest over virtio-console"`; net and balloon counters as in `nb2.log`. If the `genirq` line
remains, it names a different owner and the number tells which ISA device is next.

Run B (diagnosis, no behaviour change): the same baseline cmdline, plus an `/init` that prints `/proc/interrupts` (and
`cat /proc/irq/4/spurious` is not needed) to `/dev/hvc0` before exiting. Expect the table to show irq 4 owned by `ttyS0`
with count 0, and the virtio vectors (some on shared mode) with non-zero counts; it also shows the irq numbers actually
allocated, which confirms or refutes section 2. This needs an initrd change and is the only run that tests the
numbering mechanism.

Run C (the `ttyS0` user-space write, one extra line in the same initrd): `echo ttyS0-test > /dev/ttyS0` then read the
`serial output` part of the log. Expect the text if the polling fallback works; absence means interrupt-driven transmit
stalls and the serial port must not be a user-space console.

Pass criteria for A: all three DRIVER_OK lines present, console text present, no mismatch line, the partition exits 0 within
60 s. Compare the test result to `nb2.log`.

## 6. Unconfirmed items (all of section 2's mechanism and section 3's driver behaviour)

- U-a: `arch_dynirq_lower_bound()` uses `gsi_top` / `ioapic_dynirq_base`, and dynamic allocation starts at 1 with no I/O APIC.
  Test: Run B.
- U-b: the legacy irq descriptors are not preallocated in this guest (`preallocated irqs: 0`), and why (null legacy PIC, the
  Hyper-V platform code, `nr_legacy_irqs`). Test: Run B plus `/sys/kernel/irq`.
- U-c: the exact virtio-pci fallback after the failed `request_irq` (per-queue, shared, INTx) and whether vectors were lost.
  Test: Run B's `/proc/interrupts` and the `pci: msi` lines.
- U-d: ttyS0 `request_irq` happens at tty open in `console_on_rootfs`, and the reverse order makes `ttyS0` open fail.
- U-e: the 8250 polling fallback (`UART_BUG_THRE`, backup timer) for user-space writes. Test: Run C.
- U-f: `8250.nr_uarts=0` does not remove `earlycon`'s polled output, and `keep_bootcon` behaves as described.
- U-g: whether `CONFIG_PCI_HYPERV`, `HYPERV_IOMMU` or `IRQ_REMAP` alters the MSI domain used here.
- U-h: that adding an I/O APIC moves the MSI numbers above its GSIs and needs `no_timer_check` (U3 of the transport plan).

## 7. Run A, observed (2026-12-19)

Test `console_of_record_is_hvc0_without_irq_clash` (`crates/hvmkit-monitor/tests/linux.rs`), 1 vCPU, 256 MiB, console + net +
balloon, no disk, run once alone (log in the scratchpad, `c2.log`; an earlier run `c1.log` failed only on a test assertion
that was wrong, see below). Command line, exactly as section 5's run A:
`earlycon=uart8250,io,0x3f8,115200 keep_bootcon console=ttyS0 console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr
tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init`.

Observed `[log]`:

- **No `genirq: Flags mismatch` line.** No `serial8250: ttyS0 at I/O ...` and no `Serial: 8250/16550 driver` line either (the
  only `ttyS0` text in the log is the command line). So the 8250 driver registered no port and nothing claimed irq 4.
- All three devices reached DRIVER_OK (`pci: virtio balloon reached DRIVER_OK`, `console`, `net`), `msi_dropped` 0.
- `earlycon: uart8250 at I/O port 0x3f8`, `printk: bootconsole [uart8250] enabled`, then
  `printk: debug: skip boot console de-registration.` (that is `keep_bootcon`), and the polled early console kept writing: the
  UART log contains `printk: console [hvc0] enabled` (1.555 s) and everything after it up to `Run /init as init process`. So
  **earlycon output survives** `8250.nr_uarts=0` (U-f: confirmed for this kernel, 6.6.87.2).
- `printk: console [hvc0] enabled` appears as the virtio console binds; the kernel then replays its log into `hvc0`, starting
  at the line after the one that enabled it (`Linux agpgart interface v0.103`, 1.56 s). The host's console text therefore
  starts with that replay and the init's `hello from the guest over virtio-console` comes after `TERM=linux`, not first. A test
  that expects the message first (`pci_console_binds_and_carries_data`'s `starts_with`) holds only with `console=ttyS0` alone.
  Kernel messages before 1.56 s exist only on the UART, as the note predicted.
- The run ended at the 60 s deadline: the sleeper-style init does not exit and no shutdown is requested.

Not examined: `/proc/interrupts` (run B), a user-space write to `ttyS0` (run C: there is no `ttyS0` now), the numbers the
virtio vectors received (U-a to U-c).

## 8. I/O APIC, RTC and HPET attached to the monitor (observed 2026-12-19)

`VmConfig::chipset` (opt-in, default off) attaches the `hvmkit-chipset` I/O APIC (0xFEC00000, 24 pins), HPET (0xFED00000) and CMOS RTC (ports 0x70 and 0x71) to the monitor, and declares the I/O APIC in the MADT (ACPI 6.6 section 5.2.12.3, Table 5.24, read through `uefi_read`) plus a `PNP0B00` RTC device in the DSDT (ACPI 6.6 sections 9.14.1 and 6.4.2.1, read through `uefi_read`) with IRQ 8. No interrupt source override is declared: ACPI 6.6 section 5.2.12.5 says ISA interrupts are identity mapped to the I/O APIC. No HPET table is built, because its layout is not in primarysource (ACPI 6.6 section 5.2.6 only reserves the signature); the HPET page is decoded but a guest cannot discover it. Run: WSL2 kernel 6.6.87.2, 1 vCPU, 256 MiB, console, net and balloon on, command line as the baseline plus `no_timer_check`, 40 s. Logs: `D:\temp\claude\s\783438191693\scratchpad\chip-ioapic2.log` and `chip-ioapic4.log`.

Kernel lines observed with the option on:

- `IOAPIC[0]: apic_id 1, version 32, address 0xfec00000, GSI 0-23`
- `NR_IRQS: 524544, nr_irqs: 256, preallocated irqs: 0` (it was `nr_irqs: 16` and `ACPI: No IOAPIC entries present` without the option)
- `ACPI: Using IOAPIC for interrupt routing`
- `rtc_cmos 00:00: registered as rtc0`, `rtc_cmos 00:00: setting system clock to 2026-12-19T18:34:39 UTC (1797705279)`, `rtc_cmos 00:00: alarms up to one day, 114 bytes nvram`
- `virtio-pci 0000:00:03.0: PCI INT A: no GSI` (still: no `_PRT` is declared, so INTx routing, run B/C of section 5, was not attempted; the virtio devices use MSI)
- No `Flags mismatch` or `genirq` line with console, net and balloon all on, and all three reach DRIVER_OK. So the irq 4 clash did not return once an I/O APIC was declared (the clash was seen only without one).

Counters at the end of the run: I/O APIC accesses 116, RTC accesses 148, HPET accesses 0, refused 0, deliveries 0, request failures 0. The only unmasked redirection entry is pin 8, raw `0x010000000000082a` (vector 0x2a, logical destination mode, destination 1).

Dead ends, recorded so they are not repeated:

- Without the `PNP0B00` device the first run printed `platform rtc_cmos: registered platform RTC device (no PNP device found)` and then `rtc_cmos: probe of rtc_cmos failed with error -22`. Declaring the device fixed it. The cause of -22 is unconfirmed (suspected: IRQ 8 had no descriptor).
- To provoke a real pin 8 delivery a tiny `/init` was tried that writes status register B (UIE) from user space. `iopl(3)` and then `ioperm(0x70, 2, 1)` followed by `out` both ended in `general protection fault` in the guest at the first `out`, and a third version using `/dev/port` showed no write reaching the RTC (the RTC access count was unchanged at 148, so most likely the kernel has no `/dev/port`; not confirmed). That helper was removed. Hence a delivery of an I/O APIC interrupt into a running guest is NOT proven by this run; it is covered only by unit tests against the fake platform (the request reaches `request_interrupt` with the expected vector and destination).
- Level-triggered pins and the APIC EOI exit (`WHvRunVpExitReasonX64ApicEoi`, value 9 in `WinHvPlatformDefs.h`) are handled but unobserved: no pin was routed as level in any run.

Regression with the option off: `the_host_kernel_boots_and_answers_the_integration_components` ok (60 s deadline, `chip-reg-ic.log`) and `shutdown_request_powers_the_guest_off` ok (guest powered off after 6.1 s, `chip-reg-shutdown.log`).
