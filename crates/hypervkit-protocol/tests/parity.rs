//! The parity test: every hyperward operation appears exactly once in the parity table, as first, later or never,
//! and the operation table agrees with the `first` rows.
//!
//! `GOLDEN` is a copy of `OpCatalog.All` from `D:\code\hyperward\src\HyperWard.Core\OpCatalog.cs` (in catalogue
//! order, with the tier and `NamesVm` of each entry). It was copied on 2026-12-21 from the file as committed in
//! `ddaaefccd68c937c596ca370d522732c108b9725` (2026-12-14, the last commit that touched it; `git status` of that
//! file was clean). It has 53 entries. Update it, with its date, only from a newer reading of that file.

use hypervkit_protocol::ops::{self, Grant};
use hypervkit_protocol::parity::{Class, PARITY, Parity, Problem, check, check_tables, count};

/// (op, tier name or an empty string for none, `names_vm`)
const GOLDEN: [(&str, &str, bool); 53] = [
    ("whoami", "", false),
    ("capabilities", "", false),
    ("audit_tail", "read", false),
    ("list_vms", "read", false),
    ("vm_power", "operate", true),
    ("list_checkpoints", "read", true),
    ("create_checkpoint", "operate", true),
    ("apply_checkpoint", "operate", true),
    ("delete_checkpoint", "destructive", true),
    ("subscribe", "read", false),
    ("get_vm_settings", "read", true),
    ("get_thumbnail", "read", true),
    ("get_guest_info", "read", true),
    ("copy_file_to_guest", "guest-exec", true),
    ("get_screen_size", "read", true),
    ("type_text", "guest-exec", true),
    ("press_keys", "guest-exec", true),
    ("press_ctrl_alt_del", "guest-exec", true),
    ("type_scancodes", "guest-exec", true),
    ("move_mouse", "guest-exec", true),
    ("click_mouse", "guest-exec", true),
    ("scroll_mouse", "guest-exec", true),
    ("create_vm", "provision", false),
    ("modify_vm", "provision", true),
    ("get_host_settings", "read", false),
    ("set_host_settings", "provision", false),
    ("create_vhd", "provision", false),
    ("list_vm_disks", "read", true),
    ("attach_vm_disk", "provision", true),
    ("detach_vm_disk", "provision", true),
    ("list_vm_dvd_drives", "read", true),
    ("add_vm_dvd_drive", "provision", true),
    ("insert_vm_dvd", "provision", true),
    ("eject_vm_dvd", "provision", true),
    ("remove_vm_dvd_drive", "provision", true),
    ("list_vswitches", "read", false),
    ("create_vswitch", "provision", false),
    ("delete_vswitch", "destructive", false),
    ("list_vm_nics", "read", true),
    ("add_vm_nic", "provision", true),
    ("connect_vm_nic", "provision", true),
    ("remove_vm_nic", "provision", true),
    ("export_vm", "provision", true),
    ("import_vm", "provision", false),
    ("delete_vm", "destructive", true),
    ("guest_open", "guest-exec", true),
    ("guest_hello", "", false),
    ("guest_start", "guest-exec", false),
    ("guest_read", "", false),
    ("guest_write", "guest-exec", false),
    ("guest_resize", "", false),
    ("guest_kill", "", false),
    ("guest_close", "", false),
];

fn names() -> Vec<&'static str> {
    GOLDEN.iter().map(|g| g.0).collect()
}

#[test]
fn the_golden_list_has_53_distinct_operations() {
    assert_eq!(GOLDEN.len(), 53);
    let mut n = names();
    n.sort_unstable();
    n.dedup();
    assert_eq!(n.len(), 53);
}

#[test]
fn every_hyperward_operation_is_classified_exactly_once() {
    assert_eq!(check(&names()), vec![]);
    assert_eq!(PARITY.len(), 53);
    for name in names() {
        assert_eq!(PARITY.iter().filter(|p| p.op == name).count(), 1, "{name}");
    }
    // The design's counts: 21 first, 26 later, 6 never.
    assert_eq!(count(Class::First), 21);
    assert_eq!(count(Class::Later), 26);
    assert_eq!(count(Class::Never), 6);
}

#[test]
fn the_table_has_exactly_the_first_operations_and_the_new_ones() {
    for (name, _, _) in GOLDEN {
        let class = PARITY.iter().find(|p| p.op == name).unwrap().class;
        assert_eq!(ops::find(name).is_some(), class == Class::First, "{name}");
    }
    assert_eq!(ops::OPS.len(), 21 + 7);
    for new in [
        "vm_kill",
        "console_attach",
        "console_detach",
        "console_write",
        "vm_stats",
        "worker_list",
        "definition_validate",
    ] {
        assert!(ops::find(new).is_some(), "{new}");
        assert!(!names().contains(&new), "{new}");
    }
}

#[test]
fn a_first_operation_keeps_hyperwards_tier_and_vm_naming() {
    let tier = |g: Option<Grant>| g.map_or("", Grant::name);
    for (name, golden_tier, names_vm) in GOLDEN {
        if let Some(o) = ops::find(name) {
            assert_eq!(tier(o.grant), golden_tier, "tier of {name}");
            assert_eq!(o.names_vm, names_vm, "names_vm of {name}");
        }
    }
}

#[test]
fn an_operation_added_to_hyperward_without_a_classification_fails() {
    let mut golden = names();
    golden.push("pause_vm_for_real");
    assert_eq!(
        check(&golden),
        vec![Problem::Unclassified("pause_vm_for_real".to_owned())]
    );
    // Two at once, and the order is the list's.
    golden.push("another_new_op");
    assert_eq!(
        check(&golden),
        vec![
            Problem::Unclassified("pause_vm_for_real".to_owned()),
            Problem::Unclassified("another_new_op".to_owned()),
        ]
    );
}

#[test]
fn an_operation_removed_from_hyperward_or_listed_twice_fails() {
    let mut golden = names();
    let gone = golden.remove(7);
    assert_eq!(check(&golden), vec![Problem::Stale(gone.to_owned())]);
    let mut twice = names();
    twice.push("whoami");
    assert_eq!(
        check(&twice),
        vec![Problem::DuplicateInList("whoami".to_owned())]
    );
}

#[test]
fn the_golden_has_the_same_names_in_the_same_order_as_the_parity_table() {
    let table: Vec<_> = PARITY.iter().map(|p| p.op).collect();
    assert_eq!(table, names());
}

fn with_class(op: &str, class: Class) -> Vec<Parity> {
    PARITY
        .iter()
        .map(|p| {
            if p.op == op {
                Parity { class, ..*p }
            } else {
                *p
            }
        })
        .collect()
}

#[test]
fn a_table_with_a_fault_is_reported_fault_by_fault() {
    let golden = names();
    // A second row for an operation.
    let mut twice = PARITY.to_vec();
    twice.push(PARITY[3]);
    assert_eq!(
        check_tables(&golden, &twice, ops::OPS),
        vec![Problem::Duplicate("list_vms".to_owned())]
    );
    // A first operation reclassified: it is in OPS but no longer first.
    assert_eq!(
        check_tables(&golden, &with_class("list_vms", Class::Later), ops::OPS),
        vec![
            Problem::NotFirstButInOps("list_vms".to_owned()),
            Problem::OpsHyperwardNotFirst("list_vms".to_owned()),
        ]
    );
    // A later operation promoted to first without a row in OPS.
    assert_eq!(
        check_tables(
            &golden,
            &with_class("get_thumbnail", Class::First),
            ops::OPS
        ),
        vec![Problem::FirstNotInOps("get_thumbnail".to_owned())]
    );
    // A row of OPS taken away, or added under a hyperward name.
    let without: Vec<_> = ops::OPS
        .iter()
        .copied()
        .filter(|o| o.op != "whoami")
        .collect();
    assert_eq!(
        check_tables(&golden, PARITY, &without),
        vec![Problem::FirstNotInOps("whoami".to_owned())]
    );
    let mut shadow = ops::OPS.to_vec();
    shadow.push(ops::OpInfo {
        origin: ops::Origin::Hypervkit,
        ..*ops::find("type_text").unwrap_or(&ops::OPS[0])
    });
    shadow.last_mut().unwrap().op = "type_text";
    assert_eq!(
        check_tables(&golden, PARITY, &shadow),
        vec![
            Problem::NotFirstButInOps("type_text".to_owned()),
            Problem::NewOpShadowsHyperward("type_text".to_owned()),
        ]
    );
    // An operation twice in OPS.
    let mut doubled = ops::OPS.to_vec();
    doubled.push(ops::OPS[0]);
    assert_eq!(
        check_tables(&golden, PARITY, &doubled),
        vec![Problem::DuplicateInOps("whoami".to_owned())]
    );
}
