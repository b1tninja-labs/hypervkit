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
