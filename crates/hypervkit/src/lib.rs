//! hypervkit: the command-line front end of the virtual machine monitor.
//!
//! The library holds the pure part (argument parsing and validation, in [`cli`]); `main.rs` is the thin shell that
//! touches the platform.

pub mod cli;
pub mod netsim;
pub mod serial_attach;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "hypervkit");
    }
}
