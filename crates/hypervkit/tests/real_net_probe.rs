//! A real guest talking to the in-process peer (`docs/ethernet-nic-plan.md`, "First real exchange"). Ignored: it starts a
//! hypervisor partition. Run it with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter net_probe`.

use std::process::Command;

use hypervkit_monitor::initrd_net::{
    NET_PROBE_ARP_REPLY, NET_PROBE_DHCP_OFFER, NET_PROBE_DONE, NET_PROBE_ECHO_REPLY,
    NET_PROBE_START,
};

#[test]
#[ignore = "boots the host's WSL2 kernel with the virtio-net device on the in-process switch in a hypervisor partition (256 MiB, 1 vCPU, 45 s at most); run on purpose"]
fn the_real_guest_gets_an_arp_reply_a_dhcp_offer_and_an_echo_reply_from_the_peer() {
    let output = Command::new(env!("CARGO_BIN_EXE_hypervkit"))
        .args([
            "run",
            "--kernel",
            "wsl",
            "--initrd",
            "builtin-net-probe",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--follow",
            "--mem-mib",
            "256",
            "--cpus",
            "1",
            "--timeout-secs",
            "45",
            "--shutdown-after",
            "30",
            "--verbose",
        ])
        .output()
        .expect("start hvmkit");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let seen = |prefix: &str| stdout.lines().any(|l| l.contains(prefix));
    assert!(seen(NET_PROBE_START), "init never ran:\n{stdout}\n{stderr}");
    // The addresses of the exchange: the peer's MAC, the first address of its pool.
    assert!(
        seen(&format!("{NET_PROBE_ARP_REPLY}020000000002")),
        "no ARP reply from the peer:\n{stdout}\n{stderr}"
    );
    assert!(
        seen(&format!("{NET_PROBE_DHCP_OFFER}0a00020f")),
        "no DHCP offer of 10.0.2.15:\n{stdout}\n{stderr}"
    );
    assert!(
        seen(NET_PROBE_ECHO_REPLY),
        "no echo reply:\n{stdout}\n{stderr}"
    );
    assert!(
        seen(NET_PROBE_DONE),
        "init did not finish:\n{stdout}\n{stderr}"
    );
    // The host side agrees: one reply of each kind. The frame total is not asserted: the guest kernel may send a frame of
    // its own once the link is up (runs showed a fourth frame that the peer dropped as not for it).
    assert!(
        stderr.contains("(arp 1, echo 1, dhcp offer 1 ack 0 nak 0)"),
        "peer counters:\n{stderr}"
    );
    assert!(
        output.status.success(),
        "exit {:?}:\n{stderr}",
        output.status
    );
}
