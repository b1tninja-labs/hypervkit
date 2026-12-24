# hypervkit-viewer

An optional Win32 window that shows the P6 PPM written by `hypervkit run --fb-snapshot`. It exists because the owner approved a
viewer that uses `unsafe` outside the default build (`docs/graphics-plan.md`, question 4, option H1).

## Why it is outside the workspace

The workspace forbids `unsafe` (`Cargo.toml`, `[workspace.lints.rust]`). This crate needs it for the Win32 calls, so the root
`Cargo.toml` lists it in `exclude` and the crate has its own `[workspace]` table and its own `Cargo.lock`. `cargo build`, `test`,
`clippy` and `doc`, with or without `--workspace`, run from the repository root never see it, and `scripts\gate.ps1` and CI are
unaffected. No third-party dependency: the user32, gdi32 and kernel32 declarations are written by hand in `src/win32.rs`, the only
file with `unsafe` (each block has a SAFETY comment). `src/ppm.rs`, which parses the file, has none.

## Build and run

    cargo build --manifest-path crates/hypervkit-viewer/Cargo.toml
    cargo test  --manifest-path crates/hypervkit-viewer/Cargo.toml

Gates, from `crates\hypervkit-viewer`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`,
`cargo +1.85 check --all-targets`. Set `CARGO_TARGET_DIR` outside the repository if you do not want a `target` directory here.

    hypervkit-viewer <file.ppm> [--watch <ms>] [--exit-after-ms <ms>]
    hypervkit-viewer --self-test

* The window is titled with the file name and scales the picture to fit, keeping its aspect ratio. Esc or the close button ends it.
* `--watch <ms>` polls the file every `ms` (at least 100; less is refused) and repaints when its length or modification time
  changes. A file that fails to parse (for example one still being written) keeps the last good picture and shows the reason in
  the title.
* `--exit-after-ms <ms>` closes the window by itself.
* `--self-test` opens a window, paints a generated gradient, closes after 500 ms (or `--exit-after-ms`), prints
  `viewer: window created and painted` and exits 0. It needs a desktop session, not a user.
* Exit codes: 0 normal, 2 usage error or an unreadable first picture, 3 the window could not be made or was never painted.

## What it accepts

The file is the guest's output and untrusted. Everything is checked before a pixel buffer is allocated: at most 16 MiB, at most
1920 x 1200, a header of at most 256 bytes (comments allowed) with numbers of at most 7 digits, and a payload of exactly
`width * height * 3` bytes. `maxval` 1 to 255 is accepted and scaled to 0..=255; 0 and anything above 255 (16-bit samples) are
refused. Nothing panics on a malformed file (`ppm::tests::random_headers_never_panic` is a deterministic fuzz). The viewer reads
the file the snapshot already wrote; it does not touch a partition, guest memory or the control pipe. Screen content is guest
output and can show anything, including text meant to look like a host prompt.
