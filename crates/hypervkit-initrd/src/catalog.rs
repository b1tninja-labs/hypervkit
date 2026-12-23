//! The built-in archives by name, for a tool that writes one out or prints what to expect on the console.

use crate::net::{
    NET_PROBE_ARP_REPLY, NET_PROBE_DHCP_OFFER, NET_PROBE_DONE, NET_PROBE_ECHO_REPLY,
    NET_PROBE_NO_ARP, NET_PROBE_NO_DHCP, NET_PROBE_NO_ECHO, NET_PROBE_NO_INTERFACE,
    NET_PROBE_START, net_probe_initrd,
};
use crate::tty::{GOT, OPEN_FAILED, OPENED, READY, serial_echo_initrd};
use crate::{
    KVP_MARKER_PREFIX, POWEROFF_MARKER, REBOOT_MARKER, SHUTDOWN_MARKER, hvc_writer_initrd,
    kvp_daemon_initrd, net_sender_initrd, shutdown_responder_initrd, sleeper_initrd,
};

/// The message of the `hvc-writer` archive of [`BUILT_INS`].
pub const HVC_MESSAGE: &str = "hello from hvmkit\n";

/// One built-in archive.
#[derive(Debug)]
pub struct BuiltIn {
    /// The name a tool takes.
    pub name: &'static str,
    /// What its `/init` does.
    pub summary: &'static str,
    /// Builds the archive (newc cpio).
    pub build: fn() -> Vec<u8>,
    /// The text its programs may write, in whole or as the start of a line. Which of them appear depends on the run.
    pub markers: &'static [&'static str],
}

fn hvc_writer() -> Vec<u8> {
    hvc_writer_initrd(HVC_MESSAGE.as_bytes())
}

/// Every built-in archive.
pub const BUILT_INS: &[BuiltIn] = &[
    BuiltIn {
        name: "sleeper",
        summary: "sleeps for ever",
        build: sleeper_initrd,
        markers: &[],
    },
    BuiltIn {
        name: "hvc-writer",
        summary: "writes one message to /dev/hvc0, then sleeps",
        build: hvc_writer,
        markers: &[HVC_MESSAGE],
    },
    BuiltIn {
        name: "net-sender",
        summary: "sends one raw Ethernet frame a second on eth0; writes nothing to the console",
        build: net_sender_initrd,
        markers: &[],
    },
    BuiltIn {
        name: "shutdown-responder",
        summary: "sleeps; /sbin/poweroff, shutdown and reboot log a line and call reboot(2)",
        build: shutdown_responder_initrd,
        markers: &[POWEROFF_MARKER, SHUTDOWN_MARKER, REBOOT_MARKER],
    },
    BuiltIn {
        name: "kvp-daemon",
        summary: "registers with the hv_kvp driver, logs what it reads, then powers off",
        build: kvp_daemon_initrd,
        markers: &[KVP_MARKER_PREFIX, POWEROFF_MARKER],
    },
    BuiltIn {
        name: "net-probe",
        summary: "ARP, DHCP and ICMP echo against a peer at 10.0.2.2, then powers off",
        build: net_probe_initrd,
        markers: &[
            NET_PROBE_START,
            NET_PROBE_ARP_REPLY,
            NET_PROBE_NO_ARP,
            NET_PROBE_DHCP_OFFER,
            NET_PROBE_NO_DHCP,
            NET_PROBE_ECHO_REPLY,
            NET_PROBE_NO_ECHO,
            NET_PROBE_NO_INTERFACE,
            NET_PROBE_DONE,
        ],
    },
    BuiltIn {
        name: "serial-echo",
        summary: "echoes each line typed into ttyS0; `exit` powers off",
        build: serial_echo_initrd,
        markers: &[READY, GOT, OPEN_FAILED, OPENED],
    },
];
