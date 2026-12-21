# Attaching to the guest's console: typing into a serial terminal (2026-12-20)

Goal (owner request): interact with the Linux or Hurd terminals from the host terminal. This note says what existed, what was
missing, the options, what was built (option A) and what was observed. Claims about Windows console behaviour and about what a
guest does with input are marked **unconfirmed** where nothing here observed them.

## 0. What existed

- `--follow` streams the guest's serial output (and the virtio console's) to stdout while it runs, with every byte that is not
  printable ASCII, `\n`, `\r` or `\t` replaced by `.` (`hvworker_vm::follow::sanitise`).
- The legacy COM1 of `--legacy-irq` (`hvworker_chipset::uart::Uart16550Rx`) already had a receiver: a host queue of 4096 bytes
  behind the holding register or 16-byte FIFO, `push_input`/`push_input_slice`, a dropped-byte counter, and an interrupt line
  to IRQ 4. `ChipsetHost::push_com1_input` pushed into it, but **nothing outside the tests called it**: the only input it got was
  the `VmConfig::com1_input` preload, which no CLI flag sets.
- `--stdin-console` pushes stdin **lines** to the **virtio console** only.
- A Linux guest's COM1 is the bus's `devices::Uart16550`, which transmits and **never receives**. The legacy UART is attached
  only with `legacy_irq`, and `--legacy-irq` needs `--multiboot-kernel`. So a Linux guest has no serial input at all.

## 1. The gap

No route from the host's keyboard to a guest's COM1 while it runs, and no way to put the host terminal in the mode a serial
terminal needs.

## 2. Options

### A. `--serial-stdin`: host stdin to COM1 receive (built)

Stdin bytes go to the legacy COM1 receiver. A pipe is passed through; a console is put in raw mode (option B). Needs
`--legacy-irq` (refused otherwise, with the Linux alternative named); implies `--follow` (the output is the other half of the
terminal); refused with `--stdin-console` (both would consume stdin).

- **Line mode first, raw second.** A pipe or file needs no mode: its bytes flow, and at end of file reading stops **and the
  guest goes on**. A console without raw mode would line-buffer and echo locally (double echo), so a console is always raw.
- **Escape.** `Ctrl-]` (0x1D) then `.` ends the run (`ended: stopped by the host`, exit 0; the guest is not told). `Ctrl-]
  Ctrl-]` sends one 0x1D. `Ctrl-]` before any other byte sends both. A piped stream is filtered the same way, so binary data
  containing 0x1D must double it. There is no "detach and leave it running": one process owns one guest (option C).
- **Line endings.** Nothing is translated. A terminal's Enter arrives as `\r` in raw mode (**unconfirmed** on a real window);
  the guest's line discipline maps it if it wants to. A pipe's `\n` or `\r\n` arrives as is.
- **Echo** is the guest's job. A guest that does not echo shows nothing as you type.
- **Window size.** A serial line has none. A guest shell assumes its default; `stty rows N cols M` inside the guest is the fix.
- **Display limit.** The follow filter still applies to what the guest sends back: ESC, backspace and every other control byte
  show as `.`. Full-screen programs and visible line editing therefore do not work yet. Passing some of them through would let
  guest output drive the host terminal, so it is left as an owner question (section 5).
- **Break and SysRq** are not built: the UART model has no line-break condition to raise.
- **Backpressure.** The producer holds back while more than 2048 bytes are waiting for the guest, for at most 250 ms per
  256-byte piece, then sends anyway. What does not fit the UART's queue is dropped and counted, and the report prints
  `serial input: N bytes dropped` only when the count is not zero.
- **Early typing.** A guest that turns its FIFO on clears what the receiver already held, as a real 16550 does: bytes typed
  before the guest is ready can be lost.
- **Delivery.** Each push wakes the monitor, which moves the bytes into the UART and runs the chipset's sync; IRQ 4 goes to the
  8259 and from there to processor 0 as an external interrupt. The I/O APIC pins are not involved.

Code: `crates/hvworker/src/serial_attach.rs` (escape filter and pump, no console or partition needed to test),
`SerialInput` in `crates/hvworker-vm/src/vm/controls.rs`, `Ending::HostStopped`, the flag in `cli.rs` and the wiring in
`main.rs`.

### B. Raw terminal mode (built, part of A)

`crates/hvworker-sys/src/console_mode.rs`: clears processed, line, echo, window and mouse input and sets virtual terminal
input, keeping every other bit (`raw_input_mode`, a pure function). Output mode is not touched: the output is filtered text with
no escape sequences, so there is nothing to enable. The guard restores the saved mode on drop (including an unwinding panic),
through `restore_now` when reading ends or fails, and from a console control handler on Ctrl-Break, window close, logoff and
shutdown. A process killed from outside (Task Manager, `Stop-Process`) runs none of these and can leave the console raw.
Ctrl-C is a byte (0x03) for the guest in raw mode; `Ctrl-] .` is the way out.

**Unconfirmed:** the four Win32 calls have not been run against a real conhost or Windows Terminal window (the tests use a fake
console and a pipe). Also unconfirmed: that Windows' standard library returns a read of nothing for Ctrl-Z on a console (the
pump turns such a read into 0x1A), and how arrow and function keys arrive under virtual terminal input.

### C. Attach to an already running worker (design only, not built)

A worker would listen on a named pipe (or a local socket); a small client (`hvworker attach <name>`) would connect, put its own
terminal in raw mode (B), send its input and receive the follow stream. Detach then really means detach.

- Access: the current user only (a pipe security descriptor naming that SID, `PIPE_REJECT_REMOTE_CLIENTS`). This needs Win32
  calls, so it is `unsafe` in `hvworker-sys`; the control-plane note already asks where that code goes and which transport
  (`docs/control-plane-design.md`, owner questions O6 and O7) and whether a worker may outlive its client (O4).
- One writer at a time; a bounded scrollback ring for a late client (control-plane section 9.3).
- **Unconfirmed:** everything about the pipe's security descriptor; nothing was tried.

### D. The VGA screen

Not modelled. The R6 run without `console=com0` printed nothing on COM1 (`docs/hurd-r6-gnumach-boot-2026-12-20.md`), so
serial is the route for a Multiboot guest.

### E. The virtio console for Linux

A Linux guest with `--console --console-of-record hvc0` can be typed into with `--stdin-console`, which is line-based and
leaves the host's own line editing and echo on. The next step would be to let the same raw mode and escape filter feed
`ConsoleInput` (a second sink for the pump), perhaps as `--serial-stdin` meaning "the console of record". Not built: it
changes what a Linux run's flags mean, and a shell on `hvc0` also needs an initramfs that starts one.

## 3. Hurd

- The kernel's console on COM1 needs `console=com0` on the command line (R6).
- R6 saw the kernel's text and then silence after the two boot servers started: nothing they print reaches COM1.
- An interactive Hurd needs a root disk (R7, owner-gated) and a terminal on COM1 opened by the system (a getty on the serial
  device). **Unconfirmed**: that such a configuration exists in the Debian Hurd image and what its device is called.

## 4. Observed on the real partition (2026-12-20)

`crates/hvworker/tests/serial_stdin_real.rs` (ignored; `run-guest-tests.ps1 -Filter serial_stdin`), a hand-assembled kernel
whose IRQ 4 handler echoes what it reads, stdin a pipe, all three passed: 6043 bytes (including a 40-byte burst past the
16-byte FIFO, a doubled escape and a 6000-byte bulk) came back in order with none dropped; `Ctrl-] .` ended a run whose guest
was waiting in `hlt`; end of file left the guest running to its deadline.

**gnumach** (the Debian Hurd kernel and its two static modules, R6 command line plus `--serial-stdin`, 256 MiB, 30 s): at 12 s
of the run the host sent `\r`, `help\r`, Ctrl-C, Ctrl-D and `abc\r`, two seconds apart. The kernel had printed its 1,643 bytes
by 7.7 s and printed **nothing more**. COM1's data port was accessed 1,644 times in the whole run, against 1,643 bytes printed,
so there is **no sign that the kernel read any of the input** (the one extra access was not identified). This says nothing about
a Hurd with a root disk: a serial driver may well take input only once something opens the device (**unconfirmed**). No kernel
debugger was tried; whether this build has one that reads COM1 is **unconfirmed**.

## 5. Open owner questions

1. Option C (attach to a running worker): wanted, and if so which transport and where the `unsafe` goes (O4, O6, O7)?
2. May a few control bytes (backspace, or a cursor-movement subset) pass the follow filter in an interactive run? Today: none.
3. Should Linux get serial input (a receiver on the bus's UART, which changes what the guest sees), or is `hvc0` (option E)
   enough?
4. A manual check in a real Windows Terminal and a real conhost window (the raw mode, Ctrl-Z, arrow keys, the restore after
   Ctrl-Break and window close) has not been done.

## 6. Linux: typing into ttyS0 (2026-12-20, owner request)

`--serial-stdin` now works without `--multiboot-kernel` too. It answers question 3 of section 5 and replaces, for a run with
the flag, the statement of sections 0 and 2.A that a Linux guest has no serial input and that the flag needs `--legacy-irq`.
Without the flag a Linux run is what it was: the Linux goldens and the resolved-configuration goldens are unchanged.

### 6.1 What Linux did with ttyS0 before (measured)

WSL2 kernel 6.6.87.2, one processor, 256 MiB, the probe `/init` of `hvworker_vm::initrd_tty`:

| guest was given | 8250 driver said | opening `/dev/ttyS0` | writing to it from user space |
|---|---|---|---|
| nothing new (`ACPI: Using PIC for interrupt routing`, no 8259 answers) | `ttyS0 ... (irq = 4 ...) is a 16450` | succeeded | `-EIO` |
| an I/O APIC only (`VmConfig::chipset`) | the same | succeeded | `-EIO` |
| an I/O APIC and the receiving 16550 | `(irq = 4 ...) is a 16550A` | succeeded | no interrupt ever reached pin 4, no line was read |
| the same and a `PNP0501` device in the DSDT | `00:00: ttyS0 at I/O 0x3f8 (irq = 24 ...) is a 16550A` | succeeded | worked, both directions |

The kernel's own console on ttyS0 is polled and works in every row. So the guest learns its interrupts from ACPI (the MADT
names the I/O APIC), there is no 8259 for it, and the ISA IRQ 4 of the driver's built-in table leads nowhere: only a device
in the DSDT maps it. That the `-EIO` is the tty layer's answer to a port whose start-up failed for want of the interrupt is
**unconfirmed (from memory)**; the table is what was seen. No polling fallback carried user-space data.

### 6.2 What the flag does

`Vm::boot_linux_with_serial_input`: the MADT gets the I/O APIC, the DSDT `Device(COM1)` (`PNP0501`, ports 0x3F8 to 0x3FF,
IRQ 4), and ports 0x3F8 to 0x3FF belong to `Uart16550Rx`, whose interrupt line drives I/O APIC input 4. The RTC is **not**
attached (ports 0x70 and 0x71 stay the stub that reads zero), so the guest is not handed the host's time. `no_timer_check`
was not needed. Unlike a run without the flag, the guest sees an I/O APIC, so its interrupt numbering differs. The CLI
refuses the flag with `--console-of-record hvc0`, whose command line removes the 8250 ports. A `--cmdline` or `--initrd` of
your own is taken as it is.

### 6.3 The command

The guest needs a program that reads ttyS0. `builtin-serial-echo` is a small one (no shell): it echoes each line back as
`hvw-tty: got <line>`; `exit` prints `/proc/interrupts` and `/proc/tty/driver/serial` and powers off. From the repository:

    cargo run --release -p hvworker -- run --kernel wsl --initrd builtin-serial-echo --serial-stdin --timeout-secs 3600

Wait for `hvw-tty: ready`, type, press Enter. `Ctrl-]` then `.` ends the run. Your own initramfs with a shell on
`/dev/console` or `/dev/ttyS0` works the same way (`--initrd <file>`); no such initramfs was tried (**unconfirmed**).

Type after the program says it is ready. The driver's start-up clears the receive FIFO and reads it once, so bytes that
arrive earlier (a pipe that is written at once) can lose some of their beginning, as on a real 16550.

### 6.4 Observed on the real partition

`serial_stdin_lines_reach_a_linux_guest_through_ttys0` in `crates/hvworker/tests/serial_stdin_real.rs` (ignored): the built
binary with stdin a pipe. Two lines (one of 120 characters) were echoed by the guest's tty and answered by the program,
`/proc/interrupts` showed `IR-IO-APIC 4-edge ttyS0`, `/proc/tty/driver/serial` showed a `16550A`, nothing was dropped and
the guest powered itself off. The raw mode on a real console window is still untried (section 5, question 4).

## 7. A usable terminal: the controls an interactive run passes (2026-12-21, owner request)

This answers question 2 of section 5 and replaces the **Display limit** of section 2.A for a run with `--serial-stdin`. Every
other path (`--follow` without the flag, the report printed after a run, the virtio console's `hvc0:` lines, `[hvworker: ...]`
notes) filters as before.

`--terminal-control <auto|on|off>` (needs `--serial-stdin`). `auto`, the default, is on when standard output is a console that
accepts virtual terminal processing and there are no `--timestamps`. `on` also covers an output that is not a console (a
terminal reached through a pipe); it is refused with `--timestamps`. `off` is the old view.

**Passed** (`hvworker_vm::follow::terminal::TerminalFilter`): BS, TAB, LF, CR, printable ASCII; well-formed UTF-8 except C1
controls and invisible formatting and direction characters; CSI cursor movement, erase (not `3J`), insert, delete, scroll,
scroll region, SGR without 10 to 19, save and restore cursor; the modes `4`, `?1`, `?7`, `?25`, `?47`, `?1047`, `?1049`;
`ESC 7`, `ESC 8`, `ESC D`, `ESC E`, `ESC M`.

**Consumed and dropped:** OSC (window title, clipboard), DCS, APC, PM, SOS and `ESC k`; device status and attribute requests
and every other sequence that makes a terminal answer, ENQ included; window operations; character-set and font switches
(`ESC ( 0`, SO, SI); reset (`ESC c`); mouse, focus and paste modes; BEL and the other control bytes. A byte that is not UTF-8
becomes `.`. No sequence is copied from the guest: an allowed one is written again from its parsed numbers. A sequence may be
split across any number of writes; a string is given up after 4096 bytes, a CSI after 64.

**Putting it back.** At the end of the run the sink undoes what the guest left set (alternate screen, colour, hidden cursor,
scroll region, modes), and `VtConsole` (`hvworker-sys`) restores the console's output mode. On a panic or a console control
event it writes a fixed reset sequence first. A process killed from outside does neither, as in section 2.B.

**Limits.** Line drawing made with a character-set switch shows as the letters behind it (`q`, `x`, `l`, `k`). Keypad modes are
dropped. A serial line has no window size: a full-screen program assumes its own (80 columns by 24 or 25 lines is usual), so
make the window at least that large. A program that asks the terminal where the cursor is gets no answer.

**Unconfirmed:** nothing of this has been seen on a real console window. To check by hand: conhost and Windows Terminal;
backspace and arrow keys in a shell; the Hurd installer's dialogs; how a bare LF moves the cursor; the screen after
`Ctrl-] .`, after Ctrl-Break, and the shell prompt afterwards.
