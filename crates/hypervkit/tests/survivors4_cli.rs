//! Tests that kill the CLI survivors of `docs/mutation-audit-round4-2026-12-20.md` (rows 28 and 29). Public API only.
#![allow(clippy::missing_panics_doc)]

use hypervkit::cli::{self, Command};

fn refusal(args: &[&str]) -> String {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    cli::parse(&all).expect_err("should be refused").0
}

fn accepted(args: &[&str]) -> bool {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    matches!(cli::parse(&all), Ok(Command::Run(_)))
}

// cli.rs:1091 `first + size - 1` -> `- 2` in the "inside the DHCP pool" message: the last address of the pool.
#[test]
fn the_net_peer_in_pool_error_names_the_last_pool_address() {
    let e = refusal(&[
        "--kernel",
        "k",
        "--net-switch",
        "--net-peer",
        "10.0.0.105",
        "--net-dhcp",
        "100:10",
    ]);
    assert!(e.contains("inside the DHCP pool .100 to .109:"), "{e}");
}

// cli.rs:1116 `div_ceil(MAX_SNAPSHOT_FILES - 1)` -> `- 2` in the `--fb-every-secs` refusal text: 600 s at most 7 files.
#[test]
fn fb_every_secs_error_suggests_the_interval_that_is_accepted() {
    let base = [
        "--kernel",
        "k",
        "--framebuffer",
        "640x480",
        "--fb-snapshot",
        "a.ppm",
        "--timeout-secs",
        "600",
        "--fb-every-secs",
    ];
    let mut one = base.to_vec();
    one.push("1");
    let e = refusal(&one);
    assert!(e.contains("at most 7 (use at least 86 seconds)"), "{e}");
    let mut suggested = base.to_vec();
    suggested.push("86");
    assert!(accepted(&suggested));
}
