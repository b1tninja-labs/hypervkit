//! The parity table of `hypervkit-design.md` section 2: each of hyperward's 53 operations classified as **first**
//! (answered by the first replacement), **later** (meaningful, blocked or not needed first) or **never** (no
//! meaning without Hyper-V, or no mechanism in hvmkit). The classification is the design's proposal, accepted by the
//! owner with the defaults of H0, not hyperward's.
//!
//! The golden list of the 53 names is not kept here: it is a copy of `OpCatalog.All` in `tests/parity.rs`, with its
//! date, and [`check`] compares this table against any such list. A hyperward operation added without a
//! classification therefore fails the parity test.

use crate::ops::{self, OpInfo, Origin};

/// What the first replacement does with a hyperward operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Answered by the first replacement: the name is in [`ops::OPS`].
    First,
    /// Meaningful later, blocked on something that does not exist yet.
    Later,
    /// No meaning without Hyper-V, or no mechanism in hvmkit; revisit only on a stated trigger.
    Never,
}

/// One row of the parity table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parity {
    /// The hyperward operation name.
    pub op: &'static str,
    /// Its classification.
    pub class: Class,
    /// Why, or what it waits for (section 2 of the design).
    pub note: &'static str,
}

const fn row(op: &'static str, class: Class, note: &'static str) -> Parity {
    Parity { op, class, note }
}

use Class::{First, Later, Never};

/// The 53 rows, in the order of `OpCatalog.All`.
pub const PARITY: &[Parity] = &[
    row("whoami", First, "the broker's own"),
    row(
        "capabilities",
        First,
        "the broker's own; returns OPS with backend hvmkit",
    ),
    row("audit_tail", First, "the broker's own"),
    row("list_vms", First, "stored definitions with live state"),
    row(
        "vm_power",
        First,
        "start and shutdown; turn_off is vm_kill; pause, resume, save, reset refused NOT_IMPLEMENTED",
    ),
    row("list_checkpoints", Never, "no snapshot or save in hvmkit"),
    row("create_checkpoint", Never, "no snapshot or save in hvmkit"),
    row("apply_checkpoint", Never, "no snapshot or save in hvmkit"),
    row("delete_checkpoint", Never, "no snapshot or save in hvmkit"),
    row("subscribe", First, "state, ending and counter events"),
    row("get_vm_settings", First, "the stored definition"),
    row(
        "get_thumbnail",
        Later,
        "needs a display channel from the worker",
    ),
    row(
        "get_guest_info",
        Later,
        "live KVP query or the agent's own report",
    ),
    row(
        "copy_file_to_guest",
        Later,
        "replaced by agent file operations; the IC service is not offered",
    ),
    row(
        "get_screen_size",
        Later,
        "needs a display channel from the worker",
    ),
    row(
        "type_text",
        Later,
        "needs a keyboard device with a recorded run",
    ),
    row(
        "press_keys",
        Later,
        "needs a keyboard device with a recorded run",
    ),
    row(
        "press_ctrl_alt_del",
        Later,
        "needs a keyboard device with a recorded run",
    ),
    row(
        "type_scancodes",
        Later,
        "needs a keyboard device with a recorded run",
    ),
    row(
        "move_mouse",
        Later,
        "needs a pointer device with a recorded run",
    ),
    row(
        "click_mouse",
        Later,
        "needs a pointer device with a recorded run",
    ),
    row(
        "scroll_mouse",
        Later,
        "needs a pointer device with a recorded run",
    ),
    row("create_vm", First, "writes a definition; starts nothing"),
    row("modify_vm", First, "edits a definition, only in state Off"),
    row(
        "get_host_settings",
        Never,
        "Hyper-V host settings (WMI); a hypervkit settings operation would be a new row",
    ),
    row(
        "set_host_settings",
        Never,
        "Hyper-V host settings (WMI); a hypervkit settings operation would be a new row",
    ),
    row("create_vhd", Later, "needs a write policy for images"),
    row("list_vm_disks", First, "disks named by the definition"),
    row(
        "attach_vm_disk",
        First,
        "a definition edit, only in state Off",
    ),
    row(
        "detach_vm_disk",
        First,
        "a definition edit, only in state Off",
    ),
    row("list_vm_dvd_drives", Later, "needs an ATAPI model"),
    row("add_vm_dvd_drive", Later, "needs an ATAPI model"),
    row("insert_vm_dvd", Later, "needs an ATAPI model"),
    row("eject_vm_dvd", Later, "needs an ATAPI model"),
    row("remove_vm_dvd_drive", Later, "needs an ATAPI model"),
    row(
        "list_vswitches",
        Later,
        "needs a design of cross-worker networking",
    ),
    row(
        "create_vswitch",
        Later,
        "needs a design of cross-worker networking",
    ),
    row(
        "delete_vswitch",
        Later,
        "needs a design of cross-worker networking",
    ),
    row("list_vm_nics", Later, "follows the switch"),
    row("add_vm_nic", Later, "follows the switch"),
    row("connect_vm_nic", Later, "follows the switch"),
    row("remove_vm_nic", Later, "follows the switch"),
    row(
        "export_vm",
        Later,
        "a definition bundle, which has no designed mechanism",
    ),
    row(
        "import_vm",
        Later,
        "a definition bundle, which has no designed mechanism",
    ),
    row(
        "delete_vm",
        First,
        "deletes the definition, never a disk file; name is the confirmation",
    ),
    row("guest_open", First, "blocked on stage H9 (the Rust agent)"),
    row("guest_hello", First, "blocked on stage H9 (the Rust agent)"),
    row("guest_start", First, "blocked on stage H9 (the Rust agent)"),
    row("guest_read", First, "blocked on stage H9 (the Rust agent)"),
    row("guest_write", First, "blocked on stage H9 (the Rust agent)"),
    row(
        "guest_resize",
        First,
        "blocked on stage H9 (the Rust agent)",
    ),
    row("guest_kill", First, "blocked on stage H9 (the Rust agent)"),
    row("guest_close", First, "blocked on stage H9 (the Rust agent)"),
];

/// A way the parity table and a list of hyperward's operations disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The list has an operation the table does not classify.
    Unclassified(String),
    /// The table classifies an operation the list does not have.
    Stale(String),
    /// The table classifies an operation more than once.
    Duplicate(String),
    /// The list names an operation more than once.
    DuplicateInList(String),
    /// A `first` operation is missing from [`ops::OPS`] (or is there under another origin).
    FirstNotInOps(String),
    /// A `later` or `never` operation is in [`ops::OPS`].
    NotFirstButInOps(String),
    /// An operation of [`ops::OPS`] with origin hyperward is not in the table as `first`.
    OpsHyperwardNotFirst(String),
    /// An operation of [`ops::OPS`] with origin hypervkit has a name the list uses.
    NewOpShadowsHyperward(String),
    /// An operation name occurs twice in [`ops::OPS`].
    DuplicateInOps(String),
}

/// Compare the parity table and [`ops::OPS`] with `golden`, a list of hyperward's operation names. Returns every
/// disagreement, in a fixed order; an empty list means each name of `golden` appears exactly once in the table as
/// first, later or never, and the operation table agrees with the `first` rows.
#[must_use]
pub fn check(golden: &[&str]) -> Vec<Problem> {
    check_tables(golden, PARITY, ops::OPS)
}

/// [`check`] against a given parity table and operation table (for tests that need a table with a fault in it).
#[must_use]
pub fn check_tables(golden: &[&str], parity: &[Parity], ops_table: &[OpInfo]) -> Vec<Problem> {
    let find = |name: &str| ops_table.iter().find(|o| o.op == name);
    let mut problems = Vec::new();
    for (i, name) in golden.iter().enumerate() {
        if golden[..i].contains(name) {
            problems.push(Problem::DuplicateInList((*name).to_owned()));
        }
    }
    for name in golden {
        if !parity.iter().any(|p| p.op == *name) {
            problems.push(Problem::Unclassified((*name).to_owned()));
        }
    }
    for (i, p) in parity.iter().enumerate() {
        if parity[..i].iter().any(|q| q.op == p.op) {
            problems.push(Problem::Duplicate(p.op.to_owned()));
        }
        if !golden.contains(&p.op) {
            problems.push(Problem::Stale(p.op.to_owned()));
        }
        let entry = find(p.op);
        match (p.class, entry) {
            (First, Some(e)) if e.origin == Origin::Hyperward => {}
            (First, _) => problems.push(Problem::FirstNotInOps(p.op.to_owned())),
            (Later | Never, Some(_)) => problems.push(Problem::NotFirstButInOps(p.op.to_owned())),
            (Later | Never, None) => {}
        }
    }
    for (i, o) in ops_table.iter().enumerate() {
        if ops_table[..i].iter().any(|q| q.op == o.op) {
            problems.push(Problem::DuplicateInOps(o.op.to_owned()));
        }
        let class = parity.iter().find(|p| p.op == o.op).map(|p| p.class);
        match (o.origin, class) {
            (Origin::Hyperward, Some(First)) | (Origin::Hypervkit, None) => {}
            (Origin::Hyperward, _) => problems.push(Problem::OpsHyperwardNotFirst(o.op.to_owned())),
            (Origin::Hypervkit, Some(_)) => {
                problems.push(Problem::NewOpShadowsHyperward(o.op.to_owned()));
            }
        }
    }
    problems
}

/// How many rows have this class.
#[must_use]
pub fn count(class: Class) -> usize {
    PARITY.iter().filter(|p| p.class == class).count()
}
