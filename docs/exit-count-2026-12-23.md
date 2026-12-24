# Where a Linux boot's exits go (2026-12-23)

Measured after the refactor (`c158d1f`, which added the counts by kind and by memory address that `--verbose` prints).
Made by the session that runs the refactor plan, on the owner's word for these boots.

## How it was run

`hypervkit run --kernel wsl --initrd builtin-net-probe --cpus 1 --mem-mib 256 --timeout-secs 60 --verbose`, release build:
the host's WSL kernel (6.6.87.2, read in place), one partition at a time, no disk, no network device. The initrd finds no
interface, says so and powers off, after a fixed wait of about 2.5 s. Five runs of each variant in one sitting, taken in
turn; all 25 ended with "guest powered off", and no process was left. "Elapsed" is the monitor's own figure. Other virtual
machines of the host were running and were not touched.

## The default boot (ttyS0): about 40,940 exits

| Kind | Exits |
|---|---:|
| I/O port | 40,923 |
| hypercall | 10 |
| MSR | 8 |
| memory, APIC EOI, interrupt window, halt | 0 |

| Ports | Accesses |
|---|---:|
| `0x3FD` (COM1 line status) | about 20,000 |
| `0x3F8` (COM1 data) | about 19,800 |
| rest of COM1 | about 700 |
| `0xCF8`-`0xCFF` (PCI configuration) | 308 |
| everything else (PIC, PIT, CMOS, other UART probes, ACPI) | about 100 |

**99 % of the exits are the serial console: one to ask whether the transmitter is empty and one to send, per byte.**
The boot makes no memory-mapped exit at all.

## Console choices

| Variant | Exits (median) | Elapsed, s | `/init` runs at, s | On the serial port | On the virtio console |
|---|---:|---:|---:|---|---|
| default | 40,941 | 3.50 | 0.71 | everything | (none) |
| `--console --console-of-record hvc0` | 43,554 | 3.55 | 0.74 | everything | from about 0.5 s |
| earlycon on `ttyS0`, then `console=hvc0` only (by `--cmdline`) | 35,886 | 3.44 | 0.65 | the start of the log | from about 0.5 s |
| `console=hvc0` only | 1,418 | 2.93 | 0.22 | nothing | from about 0.17 s |
| default with `--serial-stdin` (receiving COM1) | 40,618 | 5.57 | 1.58 | everything | (none) |

- **The existing `hvc0` preset saves nothing**: it keeps `keep_bootcon console=ttyS0`, so every message still goes to the
  serial port, and adds the virtio console's set-up on top.
- **Without the serial port the exits fall 29-fold**, `/init` starts about 0.5 s sooner and the run ends 0.57 s sooner
  (of 3.50 s, about 2.5 s of it the initrd's wait).
- **Most of that fall is output that is no longer written at all.** The virtio console received 3,771 bytes, in 269
  notifications (about 14 bytes an exit, against about half a byte an exit on the serial port); the default serial log is
  about 20,000 bytes. What the kernel logged before the console registered, the version line and memory map among them,
  appears nowhere, and a guest that dies before then says nothing. To read an early failure, use the default.
- A receiving COM1 is a 16550A to the kernel (the default, transmit-only one is a 16450), but the line-status reads did
  not fall (19,302 against 19,788 data accesses), and the boot was 2 s slower. Why the kernel does not fill the FIFO was
  not looked into.

## What was done

`--console-of-record hvc0-only` (needs `--console`): the `console=hvc0` only command line. Opt-in; the default command
line, the `hvc0` preset and the goldens are unchanged. Measured with the build that has it, five runs each in turn:
default 40,941 exits and 3.50 s; `hvc0-only` 1,416 exits and 2.93 s.

## What is left in the 1,416

| Source | Exits |
|---|---:|
| PCI configuration ports | 932 |
| virtio console notify (`0x4000003004`), one per write | 269 |
| virtio console set-up (other addresses in its BAR) | 110 |
| other ports | about 110 |
| hypercalls and MSRs | 18 |

Nothing here is per byte, and none of it is worth batching at this size.

## Options not built

- **The early log without its cost.** It needs the messages before the virtio console to reach the host some other way:
  an early console on a device that takes many bytes per exit (a new device and a guest that has a driver for it at that
  point), or finding why the kernel does not use the UART FIFO, which would cut the serial line-status reads for the part
  of the log written after the port is identified.
- **A disk or network workload** would have a different count. This boot has neither.
- **APIC emulation and doorbells** would not change this boot: it makes no APIC memory exit.
