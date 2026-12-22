# Why the Linux guest never reads the KVP negotiation request (investigation, 2026-12-19)

Question: the WSL2 guest opens the data-exchange channel (class `a9a0f4e7-5a45-4d96-b827-8a841e8c03e6`, relid 4) and the host
writes its negotiation request, but the guest's read index stays 0 and `hv_utils: KVP IC version` is never printed, while
shutdown, heartbeat and time sync on the same kernel answer (`docs/vmbus-observed.md`, "Shutdown and KVP integration
components on a real Linux guest"). This note records what the kernel image and the specification catalogue say about the
cause, what is still open, and the experiments that would settle it. No guest was run for it, no kernel source was read,
nothing was copied or written to disk from the kernel image, and nothing in the repository's code changed.

Every statement is tagged:

- **confirmed**: read directly from the bytes of the kernel image, or observed in an earlier run recorded in
  `docs/vmbus-observed.md`.
- **inferred**: follows from a confirmed fact plus a reading of what the decoded code is for; the name given to a variable or
  function is mine.
- **unconfirmed**: not shown by anything read here.

## 1. What was inspected and how

Image: `C:\Program Files\WSL\tools\kernel` (15,876,096 bytes, SHA-256 beginning `7fe3edb5b5dd2435`, the Linux 6.6.87.2 kernel
of the earlier sections). It is a bzImage with an MZ header. A script in the session scratchpad
(`D:\temp\claude\s\783438191693\scratchpad`, outside the repository) read the file read-only into memory, found the
gzip stream that starts at file offset 17100, expanded it in memory (62,006,104 bytes, a statically linked x86-64 ELF
`vmlinux` with four `PT_LOAD` segments, text at `0xffffffff81000000`) and worked on the buffer. The embedded configuration
(`IKCFG_ST`) was expanded the same way. The rest is disassembly of the in-memory bytes with the Capstone library. No copy of
the kernel, the ELF, the configuration or the string list was written anywhere but the scratchpad, and none of it is in this
repository.

Addresses below are virtual addresses in that image. Because the image is not randomised at rest, they are stable for this
exact file and meaningless for any other kernel build.

### 1.1 Configuration (confirmed)

| Option | Value | Bearing |
|---|---|---|
| `CONFIG_HYPERV_UTILS` | `y` | `hv_utils` (shutdown, timesync, heartbeat, KVP, VSS, fcopy) is built in, not a module |
| `CONFIG_HYPERV` / `CONFIG_HYPERV_TIMER` / `CONFIG_PCI_HYPERV` / `CONFIG_HYPERV_NET` / `CONFIG_HYPERV_STORAGE` / `CONFIG_HYPERV_BALLOON` | `y` | the rest of the guest side is built in |
| `CONFIG_UIO_HV_GENERIC` | `m` | a generic userspace VMBus driver exists only as a module; the initramfs has no modules |
| `CONFIG_CONNECTOR`, `CONFIG_PROC_EVENTS` | `y` | the kernel connector (netlink) exists |
| `CONFIG_DEVTMPFS` | `y` | `/dev` can be a devtmpfs |
| `CONFIG_DEVTMPFS_MOUNT` | `y` | applies to the real root only; an initramfs `/init` still has to mount devtmpfs itself (inferred: the harness's test archive creates `/dev/kmsg` as a cpio node, which is why nothing has needed a mount so far) |
| `CONFIG_PROC_FS` | `y` | `/proc` can be mounted |
| `CONFIG_PTP_1588_CLOCK` | `y` | irrelevant, listed because time sync prints a PTP line |

### 1.2 Strings (confirmed that they exist; the semantics are in section 2)

The KVP half of the driver is present in full. Format strings, all in the `hv_utils` prefix:

    KVP: IP injection functionality not available
    KVP: Upgrade the KVP daemon
    KVP: incompatible daemon
    KVP: KVP version: %d, Daemon version: %d
    KVP: userspace daemon ver. %d connected
    KVP: userspace daemon registered
    KVP: failed to communicate to the daemon: %d
    KVP request received. Could not read into recv buf
    KVP request received. Packet length too small: %d
    KVP IC version %d.%d
    KVP request received. Invalid msg type: %d

Symbol-like strings (the build carries type and function names as text): `hv_kvp_onchannelcallback`, `kvp_register_done`,
`kvp_handle_handshake`, `kvp_send_key`, `kvp_on_msg`, `kvp_on_reset`, `kvp_host_handshake_func`, `kvp_timeout_func`,
`hv_kvp_init`, `hv_kvp_init_transport`, `hv_kvp_deinit`, `hv_kvp_pre_suspend`, `hv_kvp_pre_resume`, the structure names
`hv_kvp_msg`, `hv_kvp_hdr`, `hv_kvp_register`, `hv_kvp_exchg_msg_value`, the operation names `KVP_OP_GET`, `KVP_OP_SET`,
`KVP_OP_DELETE`, `KVP_OP_ENUMERATE`, `KVP_OP_GET_IP_INFO`, `KVP_OP_SET_IP_INFO`, `KVP_OP_COUNT`, and the device node name
**`vmbus/hv_kvp`**. The source path string `drivers/hv/hv_kvp.c` is present. The same shape exists for VSS (`vmbus/hv_vss`)
and fcopy (`vmbus/hv_fcopy`). Shutdown, time sync and heartbeat have callbacks but no transport and no device node name.

Not present as strings: the text `/dev/vmbus/hv_kvp` with a leading `/dev/` (the name is the part after the devtmpfs root),
`/proc/` entries for the driver, any module parameter of the KVP driver (the only `hv_utils.*` parameter is
`hv_utils.timesync_implicit`), and any message of the form "daemon not registered" or "waiting for the daemon". There is no
log line at all for the state the guest is in during the observed run, which is why the console was silent.

### 1.3 What strings can and cannot show

Can show: that the driver is compiled in; that it has a userspace transport named `vmbus/hv_kvp`; what messages it can print
and therefore which absences in a console log are meaningful (`KVP IC version` absent means the callback did not reach its
negotiation branch); which structures and operations exist.

Cannot show: the order of operations; which condition gates the read of the ring; what the daemon must write; what the
default state is; whether a timeout recovers. Strings contain no control flow. That needed the disassembly in section 2.

## 2. What the code does (decoded from the image)

Locations, all in the `.text` segment of the image:

| Address | Role (the name is inferred from its use unless stated) |
|---|---|
| `0xffffffff81d787a0` | `hv_kvp_onchannelcallback` (the string appears in its error paths: confirmed) |
| `0xffffffff81d77d50` | `kvp_on_msg`, the handler for a message written by the userspace side |
| `0xffffffff81d78ae0` | `hv_kvp_init`: calls the transport initialiser with the name `vmbus/hv_kvp`, connector index 9, value 1, `kvp_on_msg` and `kvp_on_reset` |
| `0xffffffff81d78280` | work function of the 55 s delayed work at `0xffffffff834c9560` (`kvp_host_handshake_func`) |
| `0xffffffff81d78350` | work function of the 30 s delayed work at `0xffffffff834c95c0` (`kvp_timeout_func`) |
| `0xffffffff81d782d0` | `kvp_register_done` |
| `0xffffffff83c552c0` | the driver state word (name inferred; values below) |
| `0xffffffff83c552a0` | a second word that records whether the host handshake wait has begun |

### 2.1 The channel callback does not read the ring in the initial state (confirmed from the disassembly)

The first action of the callback is to load the state word and branch:

- state greater than 1: return without reading;
- state equal to 1: read one packet (`vmbus_recvpacket`-style call with a 0x4000-byte buffer), then dispatch on the IC
  message type (type 0, negotiate, goes to the code that prints `KVP IC version %d.%d` and answers; type 2 is a KVP request;
  anything else prints `Invalid msg type`);
- **state 0 or less: return without touching the ring.** On this path the callback tests the second word. If it is zero it
  sets it to 1 and queues the 55 s delayed work (`0x35b6` jiffies at HZ 250 equals 13,750, that is 55 s) and returns; if it
  is non-zero it returns at once. Neither branch reads, copies or acknowledges a packet.

That is exactly the observation: read index 0, no `KVP IC version`, write index advanced by the host. The channel callback is
being invoked (otherwise the second word would never matter) and declines to consume the ring. The *invocation* itself is
**inferred**, not seen: the guest side of the ring is not observable from outside except through the read index, and the
host's event flag was raised exactly as for the channels that do answer.

Inference on the name: the initial value is written by `hv_kvp_init` (`0xffffffff81d78a9d`, `mov dword [state], 0`), so
state 0 is "device initialised, nobody registered yet", and 1 is "ready". **Inferred.**

### 2.2 What moves the state from 0 to 1 (confirmed from the disassembly, semantics inferred)

Stores of the value 1 to the state word are in these places and no others in the driver's text:

1. `kvp_register_done` (`0xffffffff81d782d0`): cancels the 55 s work, sets state 1 and, if the channel pointer is set,
   schedules the channel callback again (an atomic bit set on the channel followed by a call that raises the callback).
2. The timeout work (`0xffffffff81d78350`), which first fails the message in flight and **then** sets state 1 and
   reschedules the callback. It is queued only after a request has been passed to the daemon, so it is not reachable from
   the idle state.
3. `kvp_on_msg` on its tail (`0xffffffff81d77e65`) after a daemon reply was handled.
4. The resume path (`0xffffffff81d78b94`) and one more small helper at `0xffffffff81d78c79`.

The 55 s work function itself (`0xffffffff81d78280`) does **not** store a state: it only sets the channel's pending bit and
re-raises the callback. With the state still 0 the second word is non-zero, so the callback returns again. **The 55 s timer
therefore does not unlock the channel**; it only re-polls it. (Confirmed that it stores nothing; the conclusion that the
negotiation stays unread after 55 s follows from that and is inferred until a 60 s run shows it.)

So the only route out of state 0 for an unattended guest is a **userspace registration**, via `kvp_on_msg`.

### 2.3 The registration protocol the driver expects (decoded constants, inferred meaning)

`kvp_on_msg(buf, len)`:

- returns an error at once if `len` is below `0x1d08` (7,432) bytes. The message the daemon writes must be at least that
  long (the size of the driver's `hv_kvp_msg`, **inferred**). Short writes are refused, whatever they contain.
- while the state is 0 or less: reads the first byte of the message. Value `0x64` (decimal 100) is accepted as the current
  registration operation; value `4` is accepted too but prints two messages (the strings `KVP: IP injection functionality not
  available` and `KVP: Upgrade the KVP daemon` are the two passed to the printer on that branch, **inferred** by position);
  any other value prints `KVP: incompatible daemon` and `KVP: KVP version: %d, Daemon version: %d` and returns `-EINVAL`
  (`0xffffffea`).
- on 100 or 4: stores the daemon's operation value, allocates a `0x1d08`-byte reply, writes the byte 0 of it and the three
  characters `3.1` plus a NUL at offset 4 (`0x312e33`; the driver's own protocol version string, **inferred**), and sends it
  to the daemon through the transport with `kvp_register_done` as the completion. When the daemon has taken that message, the
  completion runs and the state becomes 1 (section 2.2). It prints `KVP: userspace daemon registered` (once) and the
  version line.

After registration the driver answers the host's *negotiation* by itself (the callback's negotiate branch); it needs no
help from the daemon for that. Requests that need the daemon (get, set, delete, enumerate) are written to the daemon, and
the timeout work answers the host with status `0x80004005` (the constant is in the timeout function and in `kvp_on_msg`'s
error path) if the daemon does not reply in 30 s (`0x1d4c` jiffies at HZ 250, **inferred** from the constant).

### 2.4 The transport (partly confirmed)

`hv_kvp_init` passes `vmbus/hv_kvp`, 9 and 1 to one transport-initialiser function (`0xffffffff81d7a790`) together with the
two callbacks. The values 9 and 1 equal the kernel connector's index and value for the KVP daemon (inferred from the
numbers). So a daemon can register either through the connector (a netlink socket; needs sockets in the helper) or through a
character device named `vmbus/hv_kvp` (inferred from the name; this is a misc device whose node appears under `/dev/vmbus/`
once devtmpfs is mounted; the string `misc_register` exists in the image, but the callee at `0xffffffff81d7a790` could not be
named from the image alone because no symbol table was read). The char device is the better route for a no-libc helper:
open, write, read.

`hv_kvp_init` runs before the channel is opened (the channel was observed open, so it succeeded; **inferred**: a failing init
would fail the probe and the guest would not have opened the channel).

### 2.5 Summary of the cause

**Cause (confirmed by the disassembly, with the semantics of the state names inferred):** the Linux `hv_kvp` driver's channel
callback refuses to consume the ring while no userspace daemon has registered. The negotiation request is therefore left
unread by design, not lost, mis-signalled or mis-formatted. The host side of this prototype is not at fault: it wrote the
packet and signalled as for the components that answer.

This explains why the offer order and the packet bytes are not suspects. It does not yet prove that a daemon of ours would
unlock it; that is experiment 1.

## 3. What the specification catalogue says

Searches in `primarysource` for the Hyper-V Data Exchange integration service and the Linux integration services pages found
**nothing usable**. Searched: `msdocs_search` for "Data Exchange integration service key-value pair", "Linux integration
services hv_kvp_daemon", "Msvm_KvpExchangeComponent", "integration services Data exchange service Hyper-V manage", "KVP daemon
Linux virtual machines Hyper-V Data Exchange"; `openspecs_search` for "Key-Value Pair exchange integration component
Hyper-V" and "VMBus integration component data exchange KVP"; `info_search` for "hv_kvp_daemon" (no sections matched);
`tianocore_search` for "Hyper-V KVP integration service" (only unrelated EDK II pages). The only relevant hit:

- `msdocs:msvm-virtualsystemmanagementservice§methods` (read via the search snippet): lists `AddKvpItems`, "Adds key-value
  pairs to a virtual machine", and notes that guest services of the active virtual system may be modified. This confirms that
  the host exposes a key-value operation in its management service. It says nothing about the guest driver, the
  negotiation, or a daemon. (`msdocs:addkvpitems-msvm-virtualsystemmanagementservice` is **not imported**; the read failed.)

Not found, so unconfirmed: any Microsoft statement that the Linux data-exchange component requires a userspace daemon, that
the host times out a guest which never negotiates, and the host-side behaviour in the interim. The Learn pages on integration
services and the Linux integration services (named in the task) are not in the imported set (`msdocs` has `hyperv-generation`
and a few `hyperv-*` pages; none covers Data Exchange). `docs/sources.md` is the place to record a page when it is fetched
with `primarysource msdocs fetch <document>`.

## 4. Open questions that remain

| Question | Status |
|---|---|
| The callback does not read while state is 0 | confirmed (disassembly) |
| State 0 is the pre-registration state | inferred (initialiser writes 0; only registration paths write 1) |
| A write of at least 7,432 bytes whose first byte is 100 registers a daemon | inferred (constants decoded; the field meaning is mine) |
| The registration reply is read from the device and has "3.1" at offset 4 | inferred |
| After registration the driver answers the negotiation without further help | inferred (the negotiate branch is in the callback; no daemon call in it) |
| 55 s timer does not unlock the channel | the work stores no state (confirmed); outcome unconfirmed until run |
| An enumerate with a silent daemon is failed with status `0x80004005` after 30 s | inferred from the timeout function; unconfirmed |
| The device node appears as `/dev/vmbus/hv_kvp` after mounting devtmpfs | inferred from the name and from `CONFIG_DEVTMPFS=y`; unconfirmed |
| What a real daemon replies to get/set/enumerate (layout and status codes) | unconfirmed; no source and no capture |
| Whether the Windows host's behaviour for a non-negotiating KVP guest differs from this host's | unconfirmed; there is no real Hyper-V host in this loop |

## 5. Experiments

All of them need one partition each and the owner's word in chat before each run (`AGENTS.md`: at most 2 vCPUs, 256 MiB,
60 s, no disk or network). The first four share one new helper.

### E1 (top): a registering daemon in the initramfs

- **Change:** in `crates/hvmkit-monitor/src/initrd.rs`, add an initramfs whose `/init` is a static, no-libc ELF generated like
  `shutdown_helper_code`, doing, in order: `mount("devtmpfs", "/dev", "devtmpfs", 0, 0)` (create `/dev` in the cpio first);
  `open("/dev/vmbus/hv_kvp", O_RDWR)`; `write(fd, buf, 0x1d08)` where `buf` is zero except `buf[0] = 100`; `read(fd, buf,
  0x1d08)`; then `read` in a loop and sleep. The buffer should be in a writable segment with a larger memory size than file
  size (`elf_with_flags` currently sets both to the same; the net sender already uses a writable segment) or on the stack.
  After each system call write one short marker line to `/dev/kmsg` (node 1:11, as in the shutdown archive; a tty write was
  observed to be lost, `docs/vmbus-observed.md`): `kvpd: mounted`, `kvpd: open <result>`, `kvpd: wrote <n>`, `kvpd: read <n>`.
  Keep the existing partition test's `kvp_probe: true` (negotiate, then one enumerate).
- **Confirms:** the console prints `hv_utils: KVP: userspace daemon registered` (and the daemon-version line), then
  `hv_utils: KVP IC version <major>.<minor>`; the host log shows the negotiation answered, `report.ic.kvp_negotiated` true and
  the channel at stage 2; the guest read index moves off 0. That would settle the cause and close the inferred rows of
  section 4 for registration and for the driver answering the negotiation alone.
- **Refutes:** the three markers print but no `KVP IC version` line appears (the registration is not the missing piece;
  then compare the callback invocation path, E3). Or `open` fails (negative errno in the marker): the node name or the
  mount is wrong (try `/proc/misc` and a `mknod`, E3) or the transport is the connector only.
- **Cost:** one helper of about 60 instructions plus a cpio archive, and one 15 s run. An hour or two with the existing
  generators. **Risk:** low; the guest has no disk, no network and is
  contained in the approved envelope. The helper cannot damage the host.

### E2: a daemon that stays silent, to see the driver's own timeout

- **Change:** E1 with `kvp_probe: true` kept and the helper doing nothing after registration (no replies to the enumerate it
  receives). Raise the deadline to 45 s. (Alternatively, have the helper `read` and print the first byte of the request it
  receives, `kvpd: request op <n>`, to show the operation code the driver forwards, **not** answering.)
- **Confirms:** a `kvpd: request` marker (the driver forwarded the request) and, after about 30 s, a reply from the guest
  with status `0x80004005` (the host-side `kvp_reply` becomes `Some(0x80004005)`); this fixes the "unconfirmed" status for
  KVP replies at `crates/hvmkit-hv/src/ic/kvp.rs` (`STATUS_OK` doc comment; the file was `ic.rs` until 2148df1).
- **Refutes:** no forwarded request, or a reply with status 0, or no reply by 45 s.
- **Cost:** E1 plus a longer deadline. **Risk:** low (45 s is inside the 60 s envelope).

### E3: observation without a daemon (`/proc`, `/sys`)

- **Change:** extend the E1 helper (or build a separate one) to mount `/proc` and `/sys`, then print through `/dev/kmsg` the
  contents of `/proc/misc` (shows whether a `hv_kvp` entry with a dynamic minor exists), the `driver` link target under
  `/sys/bus/vmbus/devices/<guid>/` for relids 3 and 4 (shows which driver bound each), and `/proc/interrupts` (vector
  counts, to show whether the callback vector fires after the host's write). It needs a directory listing and a read loop in
  assembly; keep it to reads of three fixed paths.
- **Confirms:** an `hv_kvp` entry in `/proc/misc` and a `hv_utils` binding on the KVP device without any daemon (the
  driver is alive and merely waiting); a vector count increase around the host's write (the callback was invoked).
- **Refutes:** no entry (then the transport is the connector only and E1 must use a netlink socket), or no interrupt after
  the host's write (then the signal does not reach the guest for relid 4 and the cause is on the host side).
- **Cost:** moderate, mostly assembly size. **Risk:** low, read-only.

### E4: a 60 s run without a daemon, to test the "timer does not unlock" claim

- **Change:** none besides the deadline (60 s, the envelope's ceiling) on the existing
  `kvp_channel_opens_and_the_guest_never_answers_without_a_daemon` configuration.
- **Confirms:** the read index is still 0 and no `KVP IC version` after the 55 s work would have run (section 2.2 predicts
  this). It also checks that the host does not kill the channel meanwhile.
- **Refutes:** a negotiation answer after about 55 s: then the work does unlock it by a route not found in section 2.2.
- **Cost:** one 60 s partition run, no code. **Risk:** low; lowest value, since the disassembly already says the work stores
  no state. Do it only if E1 is blocked.

### E5: order of the offers

- **Change:** offer the data-exchange class before the shutdown class (the offer table in
  `crates/hvmkit-monitor/src/services.rs`).
- **Confirms/refutes:** section 2.1 predicts no change: the gating is the driver's state, not the offer order or the relid.
  A change of outcome would mean an ordering effect that the disassembly does not show.
- **Cost:** a one-line change and one 15 s run. **Risk:** low. Low expected value; useful only as a control.

### Not recommended

- Loading the `uio_hv_generic` module (`CONFIG_UIO_HV_GENERIC=m`) to take the channel from `hv_utils`: there is no module
  tree in the initramfs, and it would test a different driver.
- Forging a daemon reply to enumerate requests before the layout is known: the layout of replies for get/set/delete/enumerate
  is unconfirmed (section 4); E2 first records the request the driver forwards.

## 6. Top experiment

**E1.** The disassembly shows exactly one reachable exit from the state in which the channel is observed to be stuck, and it
runs through a userspace write of at least 7,432 bytes whose first byte is 100 to `vmbus/hv_kvp`. One helper, one partition
run, and a console line (`KVP: userspace daemon registered`, then `KVP IC version`) that is unambiguous either way.

## 7. Method and reproducibility

The scratchpad scripts (`kern.py`, `elf.py`, `x3.py`, `disx.py`, `refs.py`) are not in the repository and are not needed to
read this note. To reproduce: read the file, find the gzip magic at offset 17100, expand with `zlib` (wbits 31), parse the
ELF program headers (virtual address `0xffffffff81000000` at file offset `0x200000`), find the string `KVP IC version`, search
the text segment for the 4-byte immediate of its address minus 12 (the printer is called with a `mov rdi, imm32` that
carries the format start including the log-level prefix and the `hv_utils: ` text), and disassemble outward from there to the
function entry `0xffffffff81d787a0`. The instructions quoted in section 2 are at the addresses given.

## 8. Outcome of E1 and E2 (run 2026-12-19, 1 vCPU, 256 MiB, no disk, no network)

Run with `kvp_daemon_initrd()` (`crates/hvmkit-monitor/src/initrd.rs`) through
`cargo test -p hvmkit-monitor --test kvp_linux -- --ignored --nocapture`, one partition at a time. Logs (outside the
repository): `D:\temp\claude\s\783438191693\scratchpad\kvp-e1-1.log` (E1, first version of the assertions),
`kvp-e1-2.log` (E1, 14 s, passes), `kvp-e1-3.log` (E2, 42 s, passes). The helper is about 0x205 bytes of hand-assembled
code (checked by disassembling it with Capstone), buffer on the stack, markers to `/dev/kmsg`.

**E1: confirmed.** Console of the passing run, in order:

    kvpd: start 0
    kvpd: mount devtmpfs -> 0
    kvpd: open /dev/vmbus/hv_kvp -> 4
    kvpd: write registration -> 7432
    kvpd: read -> 7432
    kvpd: read first byte -> 100
    hv_utils: Heartbeat IC version 3.0
    hv_utils: TimeSync IC version 4.0
    hv_utils: KVP IC version 4.0
    kvpd: read -> 7432
    kvpd: read first byte -> 3
    kvpd: exit 0

- The device node `/dev/vmbus/hv_kvp` exists once devtmpfs is mounted (fd 4): the inferred row of section 4 is confirmed.
- A write of 7,432 (`0x1d08`) bytes with byte 0 = 100 is accepted (the write returns 7,432): confirmed. The driver then
  hands a message of the same size back to the daemon with first byte 100 (the registration reply; its remaining bytes
  were not examined).
- About 90 ms after the registration the console prints `hv_utils: KVP IC version 4.0`; the host log shows
  `ic Kvp negotiation reply status 0x0 chose (3.0, 4.0)`, `report.ic.kvp_negotiated` is true, and the channel moves to
  stage 4 (request sent). This settles the cause named in section 2.5: the unread negotiation was the driver waiting for a
  daemon, and the driver answers the negotiation by itself once one registers. The host side needed no change.
- **Refuted (a wrong guess in this note):** the console line `hv_utils: KVP: userspace daemon registered` did not appear
  at `loglevel=8`, so that string is not what the registration prints (or it is a `pr_debug`). Section 2.3's mapping of
  strings to branches was inferred from their position and was wrong for that one; the test asserts the daemon's own
  markers and `KVP IC version 4.0` instead.
- After the negotiation the driver forwarded the host's enumerate request to the daemon: a second 7,432-byte read whose
  first byte is 3. That the byte is the operation code of the enumerate request (and that 3 is `KVP_OP_ENUMERATE` in this
  driver) is **unconfirmed**; only the byte and the fact of the forward were observed.

**E2: confirmed.** The helper read the forwarded request and never answered it, and ran 40 s (deadline 45 s). The host log
records `ic Kvp request answered: status 0x80004005 flags 5 payload 2580 bytes, first 16 [03, 00, ...]`, the report has
`kvp_reply == Some(0x80004005)` and the channel is at stage 5 (answered). So the guest driver itself fails an enumerate
that its daemon leaves unanswered, with the status `0x80004005`, and echoes the operation byte 3 at the start of the
payload. **Unconfirmed:** the delay (the host log carries no timestamps; the run's 40 s only bounds it above, and the
30 s of section 2.3 is still inferred from the constant), and the reply to a get, set or delete.

Still open: the layout of a real daemon's replies (section 4, last two rows) and what the driver does with a registration
whose first byte is not 100 or 4 (not run).
