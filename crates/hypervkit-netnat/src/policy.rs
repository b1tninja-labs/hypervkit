//! Which destinations the guest may reach.

use std::net::Ipv4Addr;

/// Why a destination is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 0.0.0.0/8 (RFC 6890 section 2.2.2).
    ThisHost,
    /// 127.0.0.0/8, the host's loopback (RFC 6890 section 2.2.2).
    Loopback,
    /// 169.254.0.0/16 (RFC 6890 section 2.2.2).
    LinkLocal,
    /// 224.0.0.0/4.
    Multicast,
    /// 240.0.0.0/4, the limited broadcast address included.
    Reserved,
    /// An address the host itself holds.
    HostAddress,
    /// The guest's own subnet (the NAT's addresses and the other guests).
    GuestSubnet,
    /// Protocol assignment, benchmarking and documentation blocks.
    Special,
    /// 10/8, 172.16/12, 192.168/16 (RFC 1918 section 3) or 100.64/10 (RFC 6598 section 7), while not allowed.
    Private,
}

/// The destination policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Allow private and shared address space (the local network). Off by default.
    pub allow_private: bool,
    test_loopback: bool,
}

impl Policy {
    /// The default: public destinations only.
    #[must_use]
    pub fn public_only() -> Self {
        Self::default()
    }

    /// Public destinations and private address space. The host's own addresses stay refused.
    #[must_use]
    pub fn with_private() -> Self {
        Self {
            allow_private: true,
            test_loopback: false,
        }
    }

    /// **For tests only**: 127.0.0.1 is the one destination allowed; everything else is refused, so a test cannot
    /// reach the network by mistake. It opens the host's loopback services to whoever sends the frames: never use it
    /// for a guest.
    #[must_use]
    pub fn loopback_only_for_tests() -> Self {
        Self {
            allow_private: false,
            test_loopback: true,
        }
    }

    /// Judges `ip`. `host_address` says whether the host holds it (the socket layer knows).
    ///
    /// # Errors
    /// The reason it is refused.
    pub fn check(&self, ip: Ipv4Addr, host_address: bool) -> Result<(), Refusal> {
        if self.test_loopback {
            return if ip == Ipv4Addr::LOCALHOST {
                Ok(())
            } else {
                Err(Refusal::Special)
            };
        }
        let [a, b, c, _] = ip.octets();
        let refusal = if a == 0 {
            Refusal::ThisHost
        } else if a == 127 {
            Refusal::Loopback
        } else if a == 169 && b == 254 {
            Refusal::LinkLocal
        } else if (224..240).contains(&a) {
            Refusal::Multicast
        } else if a >= 240 {
            Refusal::Reserved
        } else if [a, b, c] == [10, 0, 2] {
            Refusal::GuestSubnet
        } else if host_address {
            Refusal::HostAddress
        } else if [a, b, c] == [192, 0, 0]
            || [a, b, c] == [192, 0, 2]
            || [a, b, c] == [198, 51, 100]
            || [a, b, c] == [203, 0, 113]
            || (a == 198 && (b == 18 || b == 19))
        {
            Refusal::Special
        } else if !self.allow_private
            && (a == 10
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..128).contains(&b)))
        {
            Refusal::Private
        } else {
            return Ok(());
        };
        Err(refusal)
    }
}
