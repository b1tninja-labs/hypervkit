//! The one operation table of P1 (clients and the broker): `OPS`, the source of truth for what the broker answers,
//! as `OpCatalog.All` is for hyperward (`hvworker/docs/hypervkit-design.md` section 5.3).
//!
//! `OPS` holds the **first** set only: the operations hypervkit answers, whether they work yet or not. An operation
//! that parity classifies as later or never is not in the table, so the broker cannot reach it ([`crate::parity`]
//! keeps them as data and the parity test keeps the two in step). Every `status` is `written`: nothing has been run
//! on a real partition, and `verified` is earned only by a recorded real-host run (the hyperward rule, kept).
//!
//! Argument names are this crate's: hyperward's wire casing (`Name`, `MemoryMb`, ...) was reported by another
//! session and not re-read here, so compatibility of member names is **unconfirmed** (design question Q3).

use crate::schema::{Arg, Kind, opt, req};

/// A grant: what a caller's policy entry must contain. The first five are hyperward's tiers; `Launch` and `Console`
/// are the grants of section 8 of the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Inventory and state.
    Read,
    /// Graceful power actions.
    Operate,
    /// Starting a VM, outside the five tiers (decision O1).
    Launch,
    /// Definition edits.
    Provision,
    /// Viewing console output (decision O10).
    Console,
    /// Running things in a guest, or typing into it.
    GuestExec,
    /// Discarding state by force (decision O3).
    Destructive,
}

impl Grant {
    /// The name in the table and in policy files.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Operate => "operate",
            Self::Launch => "launch",
            Self::Provision => "provision",
            Self::Console => "console",
            Self::GuestExec => "guest-exec",
            Self::Destructive => "destructive",
        }
    }
}

/// How far an operation has been shown to work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Checked on a real host. No row has this status yet.
    Verified,
    /// Implemented or specified, not run on a real host.
    Written,
    /// The broker refuses it with `NOT_IMPLEMENTED`.
    NotImplemented,
}

impl Status {
    /// The stable text.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Written => "written",
            Self::NotImplemented => "not_implemented",
        }
    }
}

/// Where an operation comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A hyperward operation (its name is in the 53 of `OpCatalog`).
    Hyperward,
    /// Added by hypervkit, no hyperward analogue.
    Hypervkit,
}

/// One operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpInfo {
    /// The `op` name in a request.
    pub op: &'static str,
    /// The grant the broker requires, or `None` when it checks none (it may still need a session the caller owns).
    pub grant: Option<Grant>,
    /// Whether the request carries a `vm`.
    pub names_vm: bool,
    /// How far it has been shown to work.
    pub status: Status,
    /// Features of a written operation that are refused with `NOT_IMPLEMENTED`.
    pub unimplemented: &'static [&'static str],
    /// Whether the request may carry `expect_state`.
    pub expect_state: bool,
    /// Whether the operation answers once and then pushes events on the same connection.
    pub streams: bool,
    /// The members after `op`, `id`, `vm` and `expect_state`.
    pub args: &'static [Arg],
    /// Where it comes from.
    pub origin: Origin,
}

/// The `vm` member of a request: a VM id minted by the supervisor, or a name (bounded, not interpreted here).
pub const VM_ARG: Arg = req("vm", Kind::Str { max: 64 });
/// The optional `expect_state` member: the state the VM must be in. hyperward's five states; `Saved` is accepted by
/// the schema and refused by the broker with `INVALID_ARGUMENT`, because there is no snapshot.
pub const EXPECT_STATE_ARG: Arg = opt(
    "expect_state",
    Kind::Enum(&["Running", "Off", "Saved", "Paused", "Transitioning"]),
);
/// The optional request `id`, echoed in the reply (a deliberate deviation from hyperward's main pipe, section 5.3).
pub const ID_ARG: Arg = opt(
    "id",
    Kind::Uint {
        min: 0,
        max: u64::MAX,
    },
);
/// The `op` member.
pub const OP_ARG: Arg = req("op", Kind::Str { max: 64 });

/// The grant `vm_power` with `action` `start` needs besides `operate` (decision O1).
pub const VM_POWER_START_GRANT: Grant = Grant::Launch;

const SESSION: Arg = req("session", Kind::Str { max: 64 });
const CHANNEL: Arg = req(
    "channel",
    Kind::Uint {
        min: 0,
        max: u32::MAX as u64,
    },
);
const TIMEOUT_MS: Kind = Kind::Uint {
    min: 0,
    max: 600_000,
};
const DIM: Kind = Kind::Uint { min: 1, max: 1000 };
const PATH: Kind = Kind::Str { max: 1024 };

const fn op(
    op: &'static str,
    grant: Option<Grant>,
    names_vm: bool,
    origin: Origin,
    args: &'static [Arg],
) -> OpInfo {
    OpInfo {
        op,
        grant,
        names_vm,
        status: Status::Written,
        unimplemented: &[],
        expect_state: false,
        streams: false,
        args,
        origin,
    }
}

const fn with_expect(mut o: OpInfo) -> OpInfo {
    o.expect_state = true;
    o
}

const fn with_unimplemented(mut o: OpInfo, features: &'static [&'static str]) -> OpInfo {
    o.unimplemented = features;
    o
}

const H: Origin = Origin::Hyperward;
const K: Origin = Origin::Hypervkit;
const R: Option<Grant> = Some(Grant::Read);

/// The operation table. Order: hyperward's catalogue order for the operations it shares, then the new ones.
pub const OPS: &[OpInfo] = &[
    // The broker's own.
    op("whoami", None, false, H, &[]),
    op("capabilities", None, false, H, &[]),
    op(
        "audit_tail",
        R,
        false,
        H,
        &[opt("count", Kind::Uint { min: 1, max: 1000 })],
    ),
    op("list_vms", R, false, H, &[]),
    with_unimplemented(
        with_expect(op(
            "vm_power",
            Some(Grant::Operate),
            true,
            H,
            &[req(
                "action",
                Kind::Enum(&[
                    "start", "shutdown", "turn_off", "save", "pause", "resume", "reset",
                ]),
            )],
        )),
        &["turn_off", "save", "pause", "resume", "reset"],
    ),
    OpInfo {
        streams: true,
        ..op("subscribe", R, false, H, &[])
    },
    op("get_vm_settings", R, true, H, &[]),
    op(
        "create_vm",
        Some(Grant::Provision),
        false,
        H,
        &[
            req("name", Kind::Str { max: 64 }),
            opt("kernel", PATH),
            opt("initrd", PATH),
            opt("cmdline_append", Kind::Str { max: 1024 }),
            opt("cpus", Kind::Uint { min: 1, max: 64 }),
            opt(
                "mem_mib",
                Kind::Uint {
                    min: 16,
                    max: 1 << 20,
                },
            ),
        ],
    ),
    with_expect(op(
        "modify_vm",
        Some(Grant::Provision),
        true,
        H,
        &[
            opt("name", Kind::Str { max: 64 }),
            opt("kernel", PATH),
            opt("initrd", PATH),
            opt("cmdline_append", Kind::Str { max: 1024 }),
            opt("cpus", Kind::Uint { min: 1, max: 64 }),
            opt(
                "mem_mib",
                Kind::Uint {
                    min: 16,
                    max: 1 << 20,
                },
            ),
        ],
    )),
    op("list_vm_disks", R, true, H, &[]),
    with_expect(op(
        "attach_vm_disk",
        Some(Grant::Provision),
        true,
        H,
        &[req("path", PATH), opt("read_only", Kind::Bool)],
    )),
    with_expect(op(
        "detach_vm_disk",
        Some(Grant::Provision),
        true,
        H,
        &[req("path", PATH)],
    )),
    // `name` is the confirmation: the exact current name (ordinal comparison).
    with_expect(op(
        "delete_vm",
        Some(Grant::Destructive),
        true,
        H,
        &[req("name", Kind::Str { max: 64 })],
    )),
    // Guest sessions. They wait for the Rust agent (stage H9).
    op(
        "guest_open",
        Some(Grant::GuestExec),
        true,
        H,
        &[opt("timeout_ms", TIMEOUT_MS)],
    ),
    op("guest_hello", None, false, H, &[SESSION]),
    op(
        "guest_start",
        Some(Grant::GuestExec),
        false,
        H,
        &[
            SESSION,
            req(
                "argv",
                Kind::StrList {
                    max_items: 64,
                    max_each: 4096,
                },
            ),
            opt("cwd", PATH),
            opt("pty", Kind::Object(&[req("cols", DIM), req("rows", DIM)])),
        ],
    ),
    op(
        "guest_read",
        None,
        false,
        H,
        &[SESSION, CHANNEL, opt("timeout_ms", TIMEOUT_MS)],
    ),
    op(
        "guest_write",
        Some(Grant::GuestExec),
        false,
        H,
        &[
            SESSION,
            CHANNEL,
            req("data", Kind::Base64 { max: 32 * 1024 }),
        ],
    ),
    op(
        "guest_resize",
        None,
        false,
        H,
        &[SESSION, req("cols", DIM), req("rows", DIM)],
    ),
    op("guest_kill", None, false, H, &[SESSION]),
    op("guest_close", None, false, H, &[SESSION]),
    // New in hypervkit.
    with_expect(op("vm_kill", Some(Grant::Destructive), true, K, &[])),
    op(
        "console_attach",
        Some(Grant::Console),
        true,
        K,
        &[
            opt("replay", Kind::Bool),
            opt(
                "max_replay_bytes",
                Kind::Uint {
                    min: 0,
                    max: 1 << 20,
                },
            ),
        ],
    ),
    op("console_detach", Some(Grant::Console), true, K, &[]),
    op(
        "console_write",
        Some(Grant::GuestExec),
        true,
        K,
        &[req("data", Kind::Base64 { max: 32 * 1024 })],
    ),
    op("vm_stats", R, true, K, &[]),
    op("worker_list", R, false, K, &[]),
    op(
        "definition_validate",
        R,
        false,
        K,
        &[req("definition", Kind::Any)],
    ),
];

/// The entry for an operation name (ordinal), if the table has one.
#[must_use]
pub fn find(name: &str) -> Option<&'static OpInfo> {
    OPS.iter().find(|o| o.op == name)
}
