# Design note: reaching hyperward's guest agents through virtio-vsock

Written 2026-12-19. A design note. Nothing here was run: no partition, no VM, no build, no download, no script that changes the
host, and no file in either repository was changed except this one. It answers one question: how would `hyperward`'s existing
guest agents and its `GuestClient` talk to a Linux guest that runs under `hvworker` over the virtio-vsock device model
(`crates/hvworker-virtio/src/vsock.rs`), with no change or the smallest change to `hyperward`.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[src: ref]` | read through `primarysource` `virtio_read` on 2026-12-19: `virtio:virtio-1.4§...` |
| `[hw: file:line]` | read in this repository (`D:\code\hvworker`) on 2026-12-19 |
| `[hyp: file:line]` | read in the hyperward worktree `D:\code\hyperward\.claude\worktrees\heuristic-haslett-c93199` (branch `claude/guest-service-ghidra-bbc101`, HEAD `a32625a`), paths relative to it |
| `[cfg]` | read in the embedded configuration (`IKCFG_ST`) of the host WSL kernel `C:\Program Files\WSL\tools\kernel` (`Linux version 6.6.87.2-microsoft-standard-WSL2`), decompressed in memory on 2026-12-19 by a script in the session scratchpad; the kernel file was only read, and no copy of it or of its configuration was written into any repository |
| `[unc]` | **unconfirmed**: from general knowledge or inference, no source read here. Numbered `U1`..`U12` in section 6 |

The Linux kernel documentation is not in the `primarysource` catalogue (the earlier note `docs/virtio-transport-plan.md` section 0
records this), so every statement about what the Linux vsock core or a Linux driver does is `[unc]` unless it is `[cfg]`.

## 1. Which transport each agent expects, and how it maps onto `VsockBackend`

### 1.1 The three pieces in hyperward

**The frame protocol** `[hyp: src/HyperWard.Guest/Protocol.cs:7-12, :79-103]`: little-endian `u32 length (of everything after it) |
u8 type | u32 channel | payload`, payload at most 1 MiB (`Frame.MaxPayload`, :79), a length under 5 or over the cap throws
`InvalidDataException` (:91-94). It is a plain reliable byte stream; `docs/research/linux-agent-protocol.md` line 7 says so and
lists the three carriers: Hyper-V socket on Windows, AF_VSOCK on Linux, a TCP loopback socket in tests. Nothing in a frame names
the carrier.

**Who speaks first** `[hyp]`: the agent. It listens; the host connects; the agent sends `Hello` (`{agent, version, os}`) as soon as
it accepts. Windows: `src/HyperWard.Agent/Session.cs:48-49`. Linux: `send_hello()` at `agent-linux/hyperward-agent.c:227-236`,
called first thing in `serve()` at :744. `GuestClient` starts its reader task in the constructor and waits for the hello
(`GuestClient.cs:76-90`), then accepts only protocol version 1 or 2 (:93-96). So a connection that opens but whose peer never
sends a hello fails with `TimeoutException` after the open timeout (:79-83).

**Host side, how a connection opens** `[hyp]`:

- `GuestClient.ConnectHyperV(vmId, timeout, serviceId)` (`GuestClient.cs:104-120`) creates an `AF_HYPERV` (34) raw socket,
  `Connect`s to `HvSocketEndPoint(vmId, serviceId ?? DefaultServiceId)` and wraps it in a `NetworkStream`. `DefaultServiceId` is
  `91546693-5ed0-457d-a6fb-eb9646751e08` (:36). The endpoint is `SOCKADDR_HV { Family, Reserved, VmId, ServiceId }`
  (`HvSocketEndPoint.cs:36-44`). The VM is named by GUID.
- **`GuestClient.FromStream(Stream, helloTimeout, writeTimeout)`** (`GuestClient.cs:122-124`) takes any connected stream. The
  tests use it. So the whole of `GuestClient` after the connect is transport-independent: this is the seam.
- The only production place that chooses the carrier is `ConnectGuest` in `src/HyperWard.Native/GuestExports.cs:115-128`: if the
  environment variable `HYPERWARD_GUEST_LOOPBACK_TCP` is set it calls `TestHooks.Require(...)` (needs `HYPERWARD_TEST_HOOKS=1`,
  `src/HyperWard.Core/TestHooks.cs:13`), connects a `TcpClient` to `127.0.0.1:<port>` and returns
  `GuestClient.FromStream(tcp.GetStream(), timeout)`; otherwise `ConnectHyperV(id, timeout)` (:127). The session table is built
  with that function (:75) and `GuestSessionTable.Open` checks `Tier.GuestExec` on the VM **before** it calls the connect function
  (`GuestSessionTable.cs:79`). That ordering holds for any carrier, including the one proposed here.

**The Windows agent** `[hyp: src/HyperWard.Agent/Program.cs:6-37, :59-78]`: modes `--hvsocket [service-guid] [wildcard]` (an
`AF_HYPERV` listener, bound to `HV_GUID_PARENT` so that only the VM's own host connects, :22-26) and `--tcp-loopback [port]`
(tests, :28-33). There is no vsock mode. It reaches a guest only through VMBus-backed Hyper-V sockets, which `hvworker` does not
provide (it offers integration-component channels on VMBus, not hvsocket service offers; `docs/vmbus-observed.md`).
**A Windows guest is out of reach of this note** (see U9).

**The Linux agent** `[hyp: agent-linux/hyperward-agent.c]` (893 lines, C): `hyperward-agent <port|any> [--allow-peer-cid N]
[--hello-version 1|2] [--stall-ms N]` (:845). It does `socket(AF_VSOCK, SOCK_STREAM)`, `bind` to `{svm_cid = VMADDR_CID_ANY,
svm_port = port}`, `listen(8)` (:857-861), prints `LISTENING <port>` (:864), then `accept4`s in a loop (:870). **It is a
listener; it never connects out.** On accept it checks the peer: `peer.svm_cid == VMADDR_CID_HOST (2)` (or one extra CID given
with `--allow-peer-cid`), else it closes the connection (:872-877). It forks per connection (:879 onward). The shipped unit runs
`hyperward-agent 5000` (`agent-linux/hyperward-agent.service:15`) and notes that port 5000 corresponds to host service id
`00001388-facb-11e6-bd58-64006a7986d3` (:13): that is the Linux `hv_sock` mapping from a port number to a service GUID; it exists
only because the same source file serves a real Hyper-V guest.

**Auth and policy hooks, as they are** `[hyp]`: the agents have no credentials and no auth beyond "the peer is the host":
Windows relies on `HV_GUID_PARENT` plus the host's Hyper-V rights (`Program.cs:11-13`), Linux on the CID check above. Policy is
entirely host side: `GuestSessionTable` requires `guest-exec` on the VM at `guest_open` (:79), `guest_start` (:121) and
`guest_write` (:210); `guest_read`, `guest_resize`, `guest_kill`, `guest_close` and `guest_hello` are not checked
(`docs/policy.md` line 70-73).

### 1.2 The mapping

The Linux agent uses the plain `AF_VSOCK` socket API. The kernel decides which transport carries it (`hv_sock` on a Hyper-V
guest, `virtio_transport` on a virtio guest), so **the agent binary and its source need no change** to run over virtio-vsock; the
port number is the whole of its address (U1: that the Linux vsock core routes a `VMADDR_CID_ANY` listener identically over the
virtio transport is general knowledge, not read).

| hyperward over Hyper-V | over hvworker virtio-vsock |
|---|---|
| VM id (GUID) in `SOCKADDR_HV` | guest CID, a `u64` fixed by `hvworker` when it builds the device: `VsockDevice::new(queue_size_max, guest_cid)` `[hw: vsock.rs:898]`; it must not be 0, 1, 2, `0xffffffff` or `u64::MAX`, and its upper 32 bits are zero `[src: virtio:virtio-1.4§5.10.4]` `[hw: vsock.rs reserved_cid, :372-385]`. Convention: 3 for the first guest (U2). The hyperward GUID has no meaning to the VMM; the adapter keeps a table "VM id string to link" (section 2) |
| service GUID (`91546693-...`, or `00001388-facb-11e6-...` for port 5000) | port number. The agent is started with `5000`; on the host the adapter calls `backend.connect(guest_cid, 5000)` `[hw: vsock.rs:434]` |
| host connects, agent listens and says hello | **identical**: the host-initiated direction. `VsockBackend::connect` queues a REQUEST from an ephemeral local port at `EPHEMERAL_BASE` (0x4000_0000) with `src_cid = HOST_CID (2)` `[hw: vsock.rs:100, :434-460, :796]`; the guest listener answers RESPONSE `[src: virtio:virtio-1.4§5.10.6.5]`; `ConnState` goes `Connecting` to `Established`; the agent's `accept4` returns, its peer check sees CID 2 and passes, and it sends the hello |
| agent accepts only the host | the peer CID the guest kernel reports is the REQUEST's `src_cid`, which is always 2 here (U3) |

**Guest-initiated** (the guest connects to host CID 2, port P) is what `VsockBackend::listen(P)` and `accept(P)` serve
`[hw: vsock.rs:408-432]`. Neither hyperward agent does this, so the first proof does not use it. It becomes relevant only if
hyperward ever gets an agent that dials out (for example a guest that boots first and calls home), and then the Linux agent's
`--allow-peer-cid` check is not involved (it guards accepted connections only). Do not build the listener side for the first proof.

Everything the agent needs from the device: a driver bound to virtio device ID 19 `[src: virtio:virtio-1.4§5.10.1]` `[hw:
vsock.rs:40]`, which gets `guest_cid` from the config space `[src: virtio:virtio-1.4§5.10.4]`; a successful RESPONSE; credit
flow control in both directions `[src: virtio:virtio-1.4§5.10.6.3]` (the `buf_alloc`/`fwd_cnt` rule the model already
implements, `vsock.rs` module comment).

## 2. The host-side adapter

### 2.1 What it must do

`GuestClient` wants a connected `Stream` to the agent. `VsockBackend` offers `connect`, `send`, `recv_up_to`, `eof`, `state`,
`shutdown`, `close` on a `ConnId`, all non-blocking, all called by whoever owns the backend, and it says in its module comment that
after every change to the backend the caller must `VirtioPciDevice::pump` so replies reach the `rx` queue `[hw: vsock.rs:1-9]`.
The adapter turns "a `ConnId` the monitor owns" into "a byte stream a different thread, or a different process, can read and
write".

### 2.2 Where it lives: a new crate `hvworker-guestlink`

- A new crate `crates/hvworker-guestlink`, std only, **no `unsafe`** (workspace lint), depending on `hvworker-virtio` for
  `VsockBackend`, `ConnId`, `ConnState` and `VsockError` and on nothing else in the workspace. Dependency direction
  `docs/layout.md`: `hvworker-vm` would depend on it, never the reverse. Adding a crate and its dependency edge is an owner
  decision (O3) and a dependency needs a reason in the commit message (`AGENTS.md`).
- It owns two things and no VM state: (a) the **trait** and the message types below, and (b) the **relay**: one std thread per
  accepted local connection, bridging a byte stream (a `TcpStream` on `127.0.0.1`, later a named pipe) to the monitor. The pure
  trait/queue logic is unit-testable with no partition, exactly like `vsock.rs` is today.
- `hvworker-vm` owns the one thing that must stay in the monitor: calling the backend. A `Kind::Vsock(VirtioPciDevice<VsockDevice>)`
  arm next to `Console`, `Net` and `Balloon` in `crates/hvworker-vm/src/pci_host.rs:122-126`, and a `PciDevices.vsock:
  Option<u64>` (guest CID) beside `console`, `net`, `balloon` (:54-70) `[hw]`. This is the same wiring the net and balloon commit
  (`c2fc2c4`) used.

### 2.3 The trait

A sketch, to show the shape; names are not decided (O4):

```rust
/// What the monitor offers a relay: the per-connection operations of VsockBackend, with owned buffers, no ConnId in the
/// relay's hands.
pub trait GuestChannel: Send {
    /// Bytes from the guest, at most `max`. Empty when none are ready; Ok(None) at end of stream.
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>>;
    /// Bytes to the guest. Returns how many were taken (0 = no credit and no outbox room now). Never blocks.
    fn write(&mut self, data: &[u8]) -> io::Result<usize>;
    /// A clean disconnect of the send direction (SHUTDOWN), the guest's RST completes it.
    fn shutdown(&mut self) -> io::Result<()>;
    fn state(&self) -> ChannelState; // Connecting, Established, Closed(reason)
}

/// Opens channels to a guest by port. One per VM in the process.
pub trait GuestLink: Send + Sync {
    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>>;
}
```

`GuestChannel` is the in-process consumer's view (a test can drive it directly, as the `vsock.rs` tests drive the backend).
Both traits are only message-passing proxies: the real `VsockBackend` is never shared. Because `hvworker_sys::GuestMemory` is not
`Send` and the crates forbid `unsafe`, the monitor is the **single owner** of the backend, and everything else talks to it
through a request channel `[hw: crates/hvworker-vm/src/vm.rs:3-10]`. The proxies follow that rule.

### 2.4 Threading model with the monitor loop

Existing facts `[hw: vm.rs]`: `Vm::run` starts one thread per VP; each loops on `run_once`, sends exits to the monitor and
waits for an answer (:3-10). Other threads hand the monitor work through `mpsc::Sender<Request>` and a `Mutex`ed side queue, and
wake it with `Request::Wake(WakeReason::Input)`: `ConsoleInput::push` (:430-435) and `BalloonControl::set_target_pages`
(:456-461) are the two examples. `service()` (:595-608) runs on a wake: it takes the pushed input, calls `pump_console`, calls
`deliver_msi` and `housekeep`. `handle_exit` also calls `pump_console` after a memory-access exit, because a register write may
have been a queue kick (:667-702).

The vsock link copies that pattern, without any new mechanism:

1. **Commands in** (relay thread to monitor): a `LinkHandle` (cloneable, like `ConsoleInput`) holds `Arc<Mutex<LinkQueue>>` plus
   the `Sender<Request>`. A relay thread pushes `Open{port, reply_tx}`, `Write{conn, bytes}`, `Shutdown{conn}`, `Close{conn}`
   and sends a wake. `Request` gains no new variant if the wake reuses `WakeReason::Input` (it counts as an input wake; a
   dedicated `WakeReason::Link` is a cosmetic improvement, O5).
2. **In the monitor**, `Monitor::pump_link()` runs in `service()` and in the memory-exit path next to `pump_console()` (the same
   two places): drain the command queue into the backend (`connect`, `send`, `shutdown`, `close`), then for each live conn
   `recv_up_to(budget)` the guest's bytes into the relay's per-connection outbound queue, then `pci.pump(&mut memory)` so the
   replies reach `rx` and `deliver_msi` injects the interrupt. This is the one place that touches the backend.
3. **Events out** (monitor to relay thread): a per-connection `std::sync::mpsc::sync_channel` (bounded) carries
   `Event::{Established, Data(Vec<u8>), Eof, Closed(CloseReason)}`. The relay thread blocks on it and on its local socket with
   two small threads per connection (reader, writer), or one thread and `set_nonblocking` polling; the first is simpler and a
   handful of connections is the design size (`MAX_CONNECTIONS` is 1024 in the model `[hw: vsock.rs:95]`; hyperward allows a few
   guest sessions per owner `[hyp: GuestSessionTable.cs]`, which is a host-side number, not read exactly here).
4. **Retry, not wake-on-credit.** When `write` returns fewer bytes than offered, or `recv_up_to` freed credit and a CREDIT_UPDATE
   was queued, the monitor needs another pass. There is already a poll mechanism in `next_due()` (:618-636:
   `last_service + OUTBOX_RETRY` while an outbox is non-empty). The link adds one clause: "any connection has bytes in a relay
   queue or `backend.has_packet()`", so a pump follows in `OUTBOX_RETRY` even with no exit and no wake. Whether that interval is
   short enough for bulk output is a measurement for later (U10).

Nothing in this touches the VP threads: a guest that is only running (not exiting) still gets serviced, because the wake
interrupts the monitor's wait, as it does for console input.

### 2.5 Backpressure and credit

The invariant to keep: **no unbounded buffer, and no loss, anywhere between the guest's socket and the consumer**, because the
Linux agent treats a stalled peer as dead.

Guest to host (agent output): the guest may send at most `buf_alloc` bytes (`DEFAULT_BUF_ALLOC` 65536 per connection, tunable
with `set_buf_alloc` `[hw: vsock.rs:91, :397]`) beyond what the host reported consumed (`fwd_cnt`) `[src:
virtio:virtio-1.4§5.10.6.3]`; sending beyond it resets the connection (`CloseReason::CreditViolation` `[hw: vsock.rs:191]`, policy
unconfirmed). `fwd_cnt` advances only when the monitor calls `recv_up_to`. So the monitor must call `recv_up_to` only up to the
room the relay has, and the relay's room is the bounded `sync_channel` plus the local socket's own buffer. A local consumer that
stops reading therefore stops `fwd_cnt`, the guest's credit runs out, and the guest agent's socket stops accepting bytes.
That is correct flow control. It has one consequence: the Linux agent queues up to `OUT_SOFT_CAP` (1 MiB), then stops reading
child output (lossless), and if its socket accepts no byte for `OUT_STALL_MS` (30 s) it closes the connection and kills the
children `[hyp: agent-linux/hyperward-agent.c:64-74, :751]`. **Therefore the relay must drain promptly to the local socket and
must never park on a slow consumer for 30 s on the monitor's behalf**: the monitor never blocks (it only moves bytes between
queues), and the stall has to be absorbed by the relay thread blocking on its own local write.

`GuestClient` is a drain, not a slow reader: its reader task reads every frame off the stream and, on overflow, **discards** (4
MiB or 16 384 events per channel, 16 MiB per connection) rather than slowing the socket `[hyp: docs/guest-flow-control-design.md
section 1; GuestClient.cs:45]`. With a healthy `GuestClient` the 30 s stall therefore never triggers; with a different consumer
(a bare `nc`) it can, and that is the agent's decision, not the VMM's. This is also why hyperward's own owner decision about
adding frame-level credit (item 17 in its `docs/plan.md`) is independent of this design: vsock credit is per connection and
under the frame layer.

Host to guest (stdin, control): `send` accepts at most `MAX_OUTBOX` (1 MiB) per connection and returns the count taken; the model
sends RW only while `peer_buf_alloc - (tx_cnt - peer_fwd_cnt)` is positive, asks with CREDIT_REQUEST otherwise
`[hw: vsock.rs module comment]`. The relay's local reader must read from its socket only as far as `write` took bytes (i.e. not
read ahead without bound): read, `write` returns n, keep the remainder, stop reading the local socket until it is drained. The
kernel's TCP window then pushes back on the host process. The agent bounds stdin too: 4 MiB per channel, then Error and kill
`[hyp: docs/guest-flow-control-design.md section 1]`, which is its policy and not changed by the VMM.

Frame atomicity: a `Frame` is up to 1 MiB + 9 bytes and the model sends at most `MAX_PAYLOAD` (64 KiB) per RW packet `[hw:
vsock.rs:89]`; the relay is a byte pipe, so it neither parses nor re-chunks frames. hyperward already copes with frames split
across reads (`linux-agent-protocol.md` line 7). The relay must **not** parse frames: it would then have to be as hostile-input
safe as `Frame.ReadAsync`, and gains nothing.

### 2.6 What the local end is

| Local carrier | hyperward change | Notes |
|---|---|---|
| **A. TCP on 127.0.0.1, ephemeral port, printed as `LISTENING <port>`** | **none for a proof.** Set `HYPERWARD_TEST_HOOKS=1` and `HYPERWARD_GUEST_LOOPBACK_TCP=<port>`; `ConnectGuest` then `FromStream`s it `[hyp: GuestExports.cs:115-124]` | Matches what the agents' own test mode prints (`Program.cs:40`, `hyperward-agent.c:864`). **Any local process can connect**: no authentication at all, which is why hyperward calls it a test hook. Acceptable for a proof on a development host, not for a feature |
| **B. A named pipe with a restrictive ACL** (`\\.\pipe\hvworker-guest-<name>`) | a small one: `ConnectGuest` gets a branch that opens a `NamedPipeClientStream` and calls `FromStream` (about ten lines, no protocol change) | `FromStream` already takes any `Stream`. Needs `unsafe`-free ACL setup from Rust, which std does not offer; that probably means `hvworker-sys`-style `unsafe` (a `hvworker-sys` job, O6) or a Windows-API crate dependency |
| **C. In-process `GuestChannel`** | none (hvworker's own tests) | what the unit tests and an `hvworker` self-test use |

Recommendation: C for the crate's tests, A for the first end-to-end proof, B as the follow-up that needs an owner decision on
what `hyperward` should accept (O1). In all three, the VM identity the adapter keys on is a name the *caller* supplies (the
process that started `hvworker`), not a GUID the guest told it: A has no VM id at all (one port, one VM; hyperward's `vmId` is
ignored by the loopback hook).

## 3. Security and policy

What hyperward says that binds this design:

- **Guest output is untrusted** `[hyp: Protocol.cs:10-11; docs/threat-model.md:37,120]`: "Guest output is untrusted data; the host
  must treat it that way", and a hostile guest may run its own listener and play the agent. The VMM's relay therefore
  **forwards bytes and never interprets them**: no frame parsing (see 2.5), no logging of payload text as if it were safe, no
  "the hello says Linux so do X". All bound checks (`Frame.MaxPayload`, version 1 or 2 only, buffer caps) stay in `GuestClient`.
- **The VMM must not assume the other end is the real agent.** The guest owns its vsock stack; whatever answers on port 5000 is
  the guest. A `Closed(Reset)` or a malformed stream is normal and not an `hvworker` fault. The model already treats a
  credit violation, an unknown opcode, a wrong CID and a reserved upper CID bit as drop-or-reset events `[hw: vsock.rs module
  comment]`. The relay must keep these as per-connection events and never let them end the run (`Ending::Failed`) or hold the
  monitor.
- **Bounded everywhere**, since the guest chooses the pace: per-connection `MAX_OUTBOX` 1 MiB and `buf_alloc` 64 KiB in the
  model, a bounded `sync_channel` in the relay, a cap on concurrent relay connections (a fraction of `MAX_CONNECTIONS`), a cap on
  queued `Open` commands. Resource exhaustion by a hostile guest must degrade to resets, never to host memory growth or a
  stuck monitor.
- **Policy tiers stay host-side and stay in hyperward.** The tiers (`read`, `operate`, `provision`, `guest-exec`, `destructive`)
  are independent grants and `guest_open` requires `guest-exec` on the VM before any connection is made `[hyp: docs/policy.md
  lines 15, 70; GuestSessionTable.cs:79]`. `hvworker` has no policy engine and must not grow one: the relay is a transport, and
  anything that can reach the local port can drive the agent, so **the local carrier is the policy boundary**. That is the real
  reason carrier A (any local process) is a test hook and carrier B (ACL on the pipe) is the feature: the pipe's access list is the
  only thing standing between "can reach the socket" and "runs commands in the guest". `docs/policy.md` says DLL mode's policy is a
  guard inside one process and not a boundary and the broker is the boundary `[hyp: AGENTS.md invariants]`; an `hvworker` link is a
  second place a caller can reach a guest without the broker, so the hyperward owner should decide whether it is allowed at all
  (O1).
- **Other people's VMs run on the development host** and `hvworker` runs its own partitions only `[hw: AGENTS.md]`: this link
  gives access to a guest the user started under `hvworker` and to no Hyper-V VM. It must not accept a hyperward VM GUID and try a
  Hyper-V socket as a fallback.
- **No secrets in the tree**: a guest image, an initramfs containing the agent, kernel modules, and the printed port are build
  products and live in the temp directory, never in the repository (`AGENTS.md` of both projects).
- **The agent runs commands as root in the guest by design** (`guest-exec`), and logs process starts and arguments to its own
  stderr `[hyp: docs/threat-model.md:122]`. In an `hvworker` guest that log goes to the serial console, which the monitor captures
  (`RunReport::serial_text`, `vm.rs:221`); do not put real secrets in a proof command line.

## 4. A minimal end-to-end proof plan

All steps are plans. Each step that starts a partition needs the owner's word in chat in that session (`AGENTS.md`), and each step
marked **[owner]** needs a decision first.

### 4.1 What the guest kernel has

Read from the embedded configuration of `C:\Program Files\WSL\tools\kernel` `[cfg]` on 2026-12-19:

| Symbol | Value | Meaning here |
|---|---|---|
| `CONFIG_VSOCKETS` | `y` | the AF_VSOCK core is built in |
| `CONFIG_VIRTIO_VSOCKETS` | **`m`** | the virtio transport is a **module**, not built in |
| `CONFIG_VIRTIO_VSOCKETS_COMMON` | **`m`** | its common half is also a module |
| `CONFIG_HYPERV_VSOCKETS` | `y` | the `hv_sock` transport is built in (see U4: a possible conflict) |
| `CONFIG_VSOCKETS_LOOPBACK`, `VSOCKETS_DIAG`, `VSOCKMON`, `VHOST_VSOCK` | `m` | modules; `VHOST_VSOCK` is the host half and irrelevant here |
| `CONFIG_VIRTIO`, `VIRTIO_PCI`, `VIRTIO_PCI_LIB`, `VIRTIO_MENU`, `VIRTIO_MMIO` | `y` | the PCI transport that carries the console today is built in |
| `CONFIG_PCI_MSI` | `y` | MSI-X is available (the console already uses it) |
| `CONFIG_MODULES`, `MODULE_UNLOAD` | `y` | modules can be loaded |
| `CONFIG_MODULE_SIG` | not set | no signature check |
| `CONFIG_MODVERSIONS` | `y` | the module must match the kernel's symbol CRCs: only modules from this exact kernel build will do |
| `CONFIG_MODULE_COMPRESS_*` | none set (`COMPRESS_NONE=y`) | `.ko` files are plain ELF, so a minimal init can pass them to `finit_module`/`init_module` without a decompressor (U5: the files on `modules.vhd` may still be stored differently) |
| `CONFIG_BLK_DEV_INITRD`, `RD_GZIP`, `RD_ZSTD`, `DEVTMPFS`, `UNIX98_PTYS`, `BINFMT_ELF` | `y` | an initramfs (gzip or zstd) with an ELF `/init` and a pty-capable guest, which the agent's pty mode needs |
| `CONFIG_VIRTIO_CONSOLE` | `y` | the proven hvc0 console path stays usable for logs |

**Conclusion: this kernel cannot do virtio-vsock without a module.** `VIRTIO_VSOCKETS` and `VIRTIO_VSOCKETS_COMMON` are `m`, and
the module files are not in the 2.7 MB `initrd.img` of that directory (not examined; U6) and live, if anywhere, on
`modules.vhd` (195 MB, the ext4 image the earlier notes name). The same finding already limits the entropy device (`HW_RANDOM_VIRTIO=m`,
`docs/virtio-transport-plan.md` section 1).

### 4.2 Choices for getting `virtio_vsock` into the guest

| | What | Cost | Verdict |
|---|---|---|---|
| **K1** | Take `virtio_vsock.ko` and `vmw_vsock_virtio_transport_common.ko` (the module names in 6.6; U7) from `modules.vhd`, read-only, **into the temp directory**, and put them in the initramfs built there. `finit_module` them in `/init` | needs read access to an ext4 image inside a VHD: mounting it (WSL `--mount --vhd`) is a system change, so **[owner]**; reading it with a user-space ext4 reader needs a tool that does not exist in the workspace as far as read here; the files must never be copied into a repository | feasible, preferred for a first proof, **[owner]** on the read method. The modules match this kernel build by construction (`MODVERSIONS`) |
| **K2** | Build a kernel with `VIRTIO_VSOCKETS=y` (and `VIRTIO_VSOCKETS_COMMON=y`) | needs the kernel source (a download, **[owner]**), a build in WSL, hours of CPU, and a kernel that is then ours to maintain | not for a first proof; the right answer if the project ever wants its own guest kernel |
| **K3** | A distribution kernel from a download | a download (source, name, size to be named, **[owner]**), and the plan at `docs/linux-guest-plan.md` already notes this as the alternative | only if K1 fails |
| **K4** | Skip vsock: carry the same frame stream over a second `virtio-console` port, with `socat` in the guest | changes the agent's transport; needs a second console port in `hvworker-virtio` (the current model has one) and a relay in the guest | a fallback; it would also not exercise the vsock device this note is about |

### 4.3 Getting the agent into an initramfs

`hvworker-vm` builds initramfs images in memory (`crates/hvworker-vm/src/initrd.rs`: `sleeper_initrd`, `hvc_writer_initrd`,
`net_sender_initrd`; a hand-assembled ELF as `/init`, no libc). That is enough for a probe that opens a vsock socket by raw
`syscall`, but the real agent is 893 lines of C using `fork`, `poll`, `posix_openpt`, `execve` and `snprintf`.

Plan (nothing run; **[owner]** where marked):

1. **Build the agent as a static x86-64 binary in WSL.** The host has a running `archlinux` WSL2 distro (`wsl -l -v`, 2026-12-19:
   `archlinux` Running, version 2). The hyperward documents say WSL2 is used for the Linux agent already: `scripts\test-linux-agent-wsl.ps1`
   builds `agent-linux/` there `[hyp: AGENTS.md]`. Static linking needs a static libc in that distro: on Arch glibc's static
   archive is in the `glibc` package, so `gcc -O2 -static -o hyperward-agent hyperward-agent.c` is plausible (U8). Run the build in a
   scratch copy in the temp directory; the hyperward tree must not get a binary. **Whether to install anything into that distro is
   [owner]**; do not install a package unasked.
2. **A small `/init`** that is not the agent: mounts `proc`, `sys`, `devtmpfs`, `devpts`; `finit_module` the two vsock modules from
   K1; starts `hyperward-agent 5000` and then waits. It can be a second tiny static C program built the same way, or a
   hand-assembled ELF like `hvc_writer_initrd`'s; writing it in C is far less error prone. It prints one line to the console
   (`HYPERWARD-AGENT-READY`) once `LISTENING 5000` is seen, which the monitor can assert on.
3. **Assemble the cpio** in memory in the monitor (as `initrd.rs` does; add a function that takes a file list) or with `cpio` in
   WSL into the temp directory, loaded by the existing boot path as the initrd. Size: kernel modules (a few hundred KB) plus a
   static binary (about 800 KB for glibc static) plus a tiny init, far below the guest's RAM.
4. **Kernel command line**: keep what boots today (`docs/linux-guest-plan.md`) and add `console=hvc0` if the log is wanted over
   virtio-console; and, if U4 is real, `initcall_blacklist=hvs_init` (a candidate, not verified) so that `hv_sock` does not claim the
   G2H transport slot before `virtio_vsock` loads.

### 4.4 The steps of the proof, in order, each with what would settle it

1. **No VM, pure Rust**: `hvworker-guestlink` unit tests with a `VsockBackend` driven by a scripted "guest" (the existing
   vsock tests already drive `guest_packet`/`next_packet` by hand `[hw: vsock.rs:629, :826]`): open to port 5000, scripted
   RESPONSE, scripted hello frame bytes arrive on the local `TcpStream`, a `Frame` of 1 MiB + 9 bytes crosses in both directions in
   64 KiB RW packets, a stalled local reader stops `fwd_cnt`, a guest that over-sends is reset and the relay reports `Closed`.
   Run: `cargo test`.
2. **No VM, with hyperward**: connect hyperward's own `GuestClient.FromStream` to the relay's local TCP port, with the relay's
   other side wired to a *Rust-implemented scripted agent* that answers `Hello` and one `Start`/`Exit` (or hyperward's loopback
   agent bytes recorded once). It proves the byte pipe is transparent to `Frame.ReadAsync` and the hello timeout path. Requires
   running `dotnet test --filter` in hyperward (no VM; host-neutral) and is within the "no host change" rules.
3. **Boot test, owner's word needed**: an `#[ignore]` partition test in `crates/hvworker-vm/tests` boots the K1 initramfs with a
   vsock device, waits for the console line `HYPERWARD-AGENT-READY`, opens a link to port 5000 and reads the hello. Success
   criterion: the first frame is `Hello` with `agent` `hyperward-agent-linux`, `version` 2 and `os` containing `Linux`
   `[hyp: hyperward-agent.c:233]`, and `RunReport` shows the vsock device reached `DRIVER_OK` (the `PciHost` log already reports
   this per device `[hw: pci_host.rs after_access]`).
4. **hyperward through the loopback hook, owner's word needed**: with `HYPERWARD_TEST_HOOKS=1` and
   `HYPERWARD_GUEST_LOOPBACK_TCP=<port>`, `GuestClient.FromStream` runs `Start(["/bin/echo","hi"])` and reads `Stdout` and `Exit`;
   then a pty start and a 5 MiB output to exercise credit. Observe the agent's `OUT_STALL_MS` path by pausing the local consumer
   (a deliberate failure test, with `--stall-ms` lowered).

Step 1 and 2 need nothing from the owner. Steps 3 and 4 start a partition and are blocked on the owner's word and on K1 and
the build choices above.

## 5. Recommendation (five lines)

1. Keep the guest side unchanged: run the existing Linux agent as `hyperward-agent 5000` over virtio-vsock (guest CID 3), host-initiated through `VsockBackend::connect(3, 5000)`; no hyperward code changes for a proof.
2. Add `hvworker-guestlink` (std only): a `GuestChannel`/`GuestLink` trait pair, a bounded per-connection relay, and a `LinkHandle` that wakes the monitor exactly as `ConsoleInput` does; the monitor stays the sole owner of the backend and pumps it beside `pump_console`.
3. Expose the relay as `127.0.0.1:<ephemeral>` and let hyperward's existing `HYPERWARD_GUEST_LOOPBACK_TCP` test hook reach it through `GuestClient.FromStream`; treat a named pipe with an ACL as the production carrier and ask the hyperward owner before any change there.
4. The WSL kernel has `VSOCKETS=y` but `VIRTIO_VSOCKETS=m`, so the proof needs the two `.ko` files from `modules.vhd` (read-only, temp directory, owner decides how) and a statically built agent plus a tiny init in WSL; do the first two proof steps (no VM) before asking for a partition run.
5. The relay forwards bytes and never parses frames; guest output stays untrusted, policy stays in hyperward's `guest-exec` check, and the local carrier's access control is the boundary.

## 6. Unconfirmed items and open owner decisions

### Unconfirmed

| # | Claim | Why unconfirmed | What settles it |
|---|---|---|---|
| U1 | A Linux `AF_VSOCK` listener bound to `VMADDR_CID_ANY` and a port serves host-initiated connections over the virtio transport exactly as over `hv_sock` | Linux docs not in the catalogue | the boot proof, step 3 |
| U2 | Guest CID 3 is conventional for the first guest | general knowledge; the spec only says 0, 1, 2 and the two top values are reserved `[src: virtio:virtio-1.4§5.10.4]` | irrelevant to correctness; any non-reserved value works |
| U3 | The peer CID `accept4` reports on the guest is the REQUEST's `src_cid` (2), so the agent's peer check passes | kernel behaviour, not read | boot proof: the agent logs `accepted peer cid 2` |
| U4 | `CONFIG_HYPERV_VSOCKETS=y` and `virtio_vsock` can both be a guest's transport. The Linux vsock core keeps one guest-to-host transport; if `hv_sock` registers first (it is built in, and `hvworker` offers VMBus), loading `virtio_vsock` may fail | kernel behaviour, not read | the boot proof; candidate mitigation `initcall_blacklist=hvs_init` is itself unverified (U11) |
| U5 | The vsock `.ko` files on `modules.vhd` are uncompressed and loadable with plain `finit_module` | `[cfg]` says the build compresses none, but the layout of `modules.vhd` was not opened | reading the image |
| U6 | The module files are absent from the WSL `initrd.img` | not examined | listing the cpio read-only |
| U7 | The module names in 6.6 are `virtio_vsock.ko` and `vmw_vsock_virtio_transport_common.ko` (the `_COMMON` symbol suggests a second file) | general knowledge | `modules.dep` on the image |
| U8 | A static glibc link of the agent works in the `archlinux` distro without installing anything | the distro's package set was not inspected | try it, in the temp directory, with the owner's word on installs |
| U9 | A Windows guest cannot use this path: it needs a vsock driver (the virtio-win project has one) and a Windows agent mode that listens on it; the existing Windows agent has neither | general knowledge | out of scope for this note; no source read |
| U10 | The poll interval (`OUTBOX_RETRY`) is short enough for bulk transfer; CREDIT_UPDATE timing (half of `buf_alloc`) gives acceptable throughput at a 64 KiB window | not measured | a throughput test; a larger `buf_alloc` is a one-line change |
| U11 | `initcall_blacklist=` can suppress a built-in `module_init` function by name | general knowledge | the boot proof |
| U12 | hyperward's `guest_open` passes the `vmId` to `ConnectGuest` and the loopback hook ignores it; a per-VM mapping for several `hvworker` guests needs a design | read only the code path at `GuestExports.cs:115-127`, not its callers' tests | reading `GuestExports` tests or asking the hyperward owner |

### Open owner decisions

| # | Decision | Who |
|---|---|---|
| O1 | Whether `hyperward` may ever reach an `hvworker` guest at all, and with which carrier: test hook only, or a supported `ConnectGuest` branch (named pipe, ACL) | hyperward owner; the policy angle is section 3 |
| O2 | Whether and how the proof may use the host's `modules.vhd` (read-only mount, a user-space reader, or neither) | owner |
| O3 | A new crate `hvworker-guestlink` and its one dependency edge on `hvworker-virtio` | owner (`docs/layout.md`, `AGENTS.md` dependency rule) |
| O4 | The trait names and whether `GuestChannel` is the public surface or an implementation detail | owner |
| O5 | A dedicated `WakeReason::Link` versus reusing `Input` | owner of `hvworker-vm` |
| O6 | Named-pipe ACLs from Rust: a dependency, or `unsafe` in `hvworker-sys` (the only crate allowed to have it) | owner |
| O7 | Installing packages in the `archlinux` WSL distro, or any download (kernel source, a distribution kernel, a static BusyBox) | owner; **no network access or download is assumed anywhere in this plan** |
| O8 | Starting any partition for steps 3 and 4 (`AGENTS.md`, `PLAN.md` D3) | owner, in chat, per session |
| O9 | Whether `hvworker` should ever carry a Windows guest through virtio-vsock | owner; depends on U9 |
