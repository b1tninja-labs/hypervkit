//! Win32 calls that need no Hypervisor Platform: the console's modes, below, and the final path of an open file
//! ([`final_path_of_file`], [`link_points_to_network`]).
//!
//! # The console
//!
//! The host terminal's raw input mode, held for as long as a guard lives (`--serial-stdin`, `docs/console-attach-2026-12-20.md`).
//!
//! A Windows console in its default mode gives a program whole lines (`ENABLE_LINE_INPUT`), shows each key itself
//! (`ENABLE_ECHO_INPUT`) and turns Ctrl-C into a signal (`ENABLE_PROCESSED_INPUT`). A serial terminal wants none of that: the
//! guest echoes, the guest's line discipline edits, and Ctrl-C is a byte (0x03) for the guest. [`raw_input_mode`] computes the
//! mode that gives that, and [`RawConsole::enter`] applies it to the standard input handle and returns a guard.
//!
//! **The mode is never left behind.** Three routes restore it, all to the value read before the change:
//!
//! 1. the guard's `Drop` (a normal end, an early return, and an unwinding panic: the workspace builds with `panic = "unwind"`);
//! 2. [`restore_now`], which the caller uses before it leaves the process some other way (`std::process::exit` runs no
//!    destructor);
//! 3. a console control handler (Ctrl-Break, closing the window, logoff, shutdown) that restores and then lets the system's
//!    default handling end the process. Ctrl-C itself is a key in raw mode and reaches the guest.
//!
//! The restore is idempotent: whichever route runs first does the work, the others see it done.
//!
//! [`VtConsole`] is the output half, for a terminal that is to act on the guest's cursor and colour sequences: it turns on
//! virtual terminal processing on the standard output and restores the mode the same ways. On the abnormal routes (a panic,
//! a console control event) it writes the caller's reset sequence first; on a normal end the caller has already put the
//! screen right.
//!
//! The logic is generic over [`ModeSource`] so that the tests drive it with a fake console. What no test here has seen is a
//! real console: the Win32 calls (`GetStdHandle`, `GetConsoleMode`, `SetConsoleMode`, `SetConsoleCtrlHandler`) are declared
//! from their documented signatures and are **unconfirmed on a real conhost or Windows Terminal window**.

mod final_path;
pub use final_path::{final_path_of_file, link_points_to_network, reparse_data_names_network_path};

/// `ENABLE_PROCESSED_INPUT`: Ctrl-C is a signal and not a character.
pub const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
/// `ENABLE_LINE_INPUT`: a read returns after Enter, with line editing by the system.
pub const ENABLE_LINE_INPUT: u32 = 0x0002;
/// `ENABLE_ECHO_INPUT`: the system writes what it reads. Only valid together with line input.
pub const ENABLE_ECHO_INPUT: u32 = 0x0004;
/// `ENABLE_WINDOW_INPUT`: window-size events are put in the input stream.
pub const ENABLE_WINDOW_INPUT: u32 = 0x0008;
/// `ENABLE_MOUSE_INPUT`: mouse events are put in the input stream.
pub const ENABLE_MOUSE_INPUT: u32 = 0x0010;
/// `ENABLE_VIRTUAL_TERMINAL_INPUT`: keys that have no character (arrows, function keys) arrive as VT sequences, so a guest
/// shell sees what a serial terminal would send.
pub const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

/// The input mode of a console for raw serial use: processed input, line input, echo, window and mouse events off, virtual
/// terminal input on. Every other bit (quick edit, extended flags, insert mode) is kept as it was, so only what the guest
/// needs is changed.
#[must_use]
pub const fn raw_input_mode(old: u32) -> u32 {
    (old & !(ENABLE_PROCESSED_INPUT
        | ENABLE_LINE_INPUT
        | ENABLE_ECHO_INPUT
        | ENABLE_WINDOW_INPUT
        | ENABLE_MOUSE_INPUT))
        | ENABLE_VIRTUAL_TERMINAL_INPUT
}

/// `ENABLE_PROCESSED_OUTPUT`: backspace, tab, CR and LF act, and virtual terminal processing needs it.
pub const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
/// `ENABLE_VIRTUAL_TERMINAL_PROCESSING`: VT sequences written to the console act.
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

/// The output mode of a console that acts on VT sequences; every other bit is kept.
#[must_use]
pub const fn vt_output_mode(old: u32) -> u32 {
    old | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
}

/// Why a console could not be put in the wanted mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawModeError {
    /// The standard input is not a console (a pipe, a file or no handle). Not a failure: the caller reads bytes as they come.
    NotAConsole,
    /// The mode could not be changed (`SetConsoleMode` failed); nothing was changed.
    SetFailed,
}

impl core::fmt::Display for RawModeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAConsole => f.write_str("the standard handle is not a console"),
            Self::SetFailed => f.write_str("the console refused the mode"),
        }
    }
}

impl std::error::Error for RawModeError {}

/// Reads and writes the input mode word of one console.
pub trait ModeSource {
    /// The current mode, or `None` when the handle is not a console.
    fn get(&mut self) -> Option<u32>;
    /// Sets the mode; whether the console accepted it.
    fn set(&mut self, mode: u32) -> bool;
}

/// A console in raw mode until dropped (or [`RawMode::restore`]d), generic over where the mode word lives.
#[derive(Debug)]
pub struct RawMode<S: ModeSource> {
    source: S,
    saved: u32,
    restored: bool,
}

impl<S: ModeSource> RawMode<S> {
    /// Reads the mode, applies [`raw_input_mode`] and keeps the old value for the restore.
    ///
    /// # Errors
    ///
    /// [`RawModeError::NotAConsole`] when the mode cannot be read; [`RawModeError::SetFailed`] when it cannot be written (the
    /// mode is then as it was).
    pub fn enter(source: S) -> Result<Self, RawModeError> {
        Self::enter_with(source, raw_input_mode)
    }

    /// [`RawMode::enter`] with the new mode computed by `mode`.
    ///
    /// # Errors
    ///
    /// As [`RawMode::enter`].
    pub fn enter_with(mut source: S, mode: fn(u32) -> u32) -> Result<Self, RawModeError> {
        let saved = source.get().ok_or(RawModeError::NotAConsole)?;
        if !source.set(mode(saved)) {
            return Err(RawModeError::SetFailed);
        }
        Ok(Self {
            source,
            saved,
            restored: false,
        })
    }

    /// The mode the console had before [`RawMode::enter`].
    #[must_use]
    pub fn saved(&self) -> u32 {
        self.saved
    }

    /// Puts the saved mode back. Does nothing the second time. Returns whether the console accepted the write.
    pub fn restore(&mut self) -> bool {
        if self.restored {
            return true;
        }
        self.restored = true;
        self.source.set(self.saved)
    }
}

impl<S: ModeSource> Drop for RawMode<S> {
    fn drop(&mut self) {
        self.restore();
    }
}

/// The real standard input.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdinConsole;

impl ModeSource for StdinConsole {
    fn get(&mut self) -> Option<u32> {
        imp::get()
    }

    fn set(&mut self, mode: u32) -> bool {
        imp::set(mode)
    }
}

/// The real standard output.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdoutConsole;

impl ModeSource for StdoutConsole {
    fn get(&mut self) -> Option<u32> {
        imp::get_output()
    }

    fn set(&mut self, mode: u32) -> bool {
        imp::set_output(mode)
    }
}

/// The standard output with virtual terminal processing on, until dropped.
#[derive(Debug)]
pub struct VtConsole {
    inner: RawMode<StdoutConsole>,
    reset: &'static [u8],
}

impl VtConsole {
    /// Turns virtual terminal processing on. `reset` is written to the standard output before the mode is restored when
    /// the guard is dropped by a panic, or the process is ended from the console.
    ///
    /// # Errors
    ///
    /// [`RawModeError::NotAConsole`] when the output is not a console, [`RawModeError::SetFailed`] when the console refuses
    /// the mode.
    pub fn enter(reset: &'static [u8]) -> Result<Self, RawModeError> {
        let inner = RawMode::enter_with(StdoutConsole, vt_output_mode)?;
        imp::arm_output(inner.saved(), reset);
        Ok(Self { inner, reset })
    }
}

impl Drop for VtConsole {
    fn drop(&mut self) {
        imp::disarm_output();
        if std::thread::panicking() {
            imp::write_reset(self.reset);
        }
        self.inner.restore();
    }
}

/// Whether the standard input is a console (its mode can be read). Off Windows: false.
#[must_use]
pub fn stdin_is_console() -> bool {
    imp::get().is_some()
}

/// The standard input in raw mode until dropped. Also registers a control handler that restores the saved mode when the
/// process is ended by Ctrl-Break, a closed window, logoff or shutdown.
#[derive(Debug)]
pub struct RawConsole {
    inner: RawMode<StdinConsole>,
}

impl RawConsole {
    /// Puts the standard input in raw mode.
    ///
    /// # Errors
    ///
    /// [`RawModeError::NotAConsole`] when it is not a console, [`RawModeError::SetFailed`] when the console refuses.
    pub fn enter() -> Result<Self, RawModeError> {
        let inner = RawMode::enter(StdinConsole)?;
        imp::arm(inner.saved());
        Ok(Self { inner })
    }

    /// The mode the console had before.
    #[must_use]
    pub fn saved(&self) -> u32 {
        self.inner.saved()
    }
}

impl Drop for RawConsole {
    fn drop(&mut self) {
        imp::disarm();
        self.inner.restore();
    }
}

/// Restores the standard input's saved mode if a [`RawConsole`] is armed, at most once. For a caller about to end the process
/// without running destructors; a no-op when no guard is armed.
pub fn restore_now() {
    imp::restore_armed();
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io::Write;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// `STD_INPUT_HANDLE`, `(DWORD)-10`.
    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    /// `STD_OUTPUT_HANDLE`, `(DWORD)-11`.
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    /// As [`ARMED`], for the output mode.
    static ARMED_OUTPUT: AtomicU64 = AtomicU64::new(0);
    /// What to write before the output mode is restored.
    static RESET: OnceLock<&[u8]> = OnceLock::new();
    /// Bit 32 set: a guard is armed; the low 32 bits are the mode to restore.
    static ARMED: AtomicU64 = AtomicU64::new(0);
    const ARMED_BIT: u64 = 1 << 32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// `HANDLE GetStdHandle(DWORD)`; `INVALID_HANDLE_VALUE` (-1) or null on failure.
        fn GetStdHandle(which: u32) -> isize;
        /// `BOOL GetConsoleMode(HANDLE, LPDWORD)`; fails for a handle that is not a console.
        fn GetConsoleMode(handle: isize, mode: *mut u32) -> i32;
        /// `BOOL SetConsoleMode(HANDLE, DWORD)`.
        fn SetConsoleMode(handle: isize, mode: u32) -> i32;
        /// `BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE, BOOL add)`.
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    fn handle(which: u32) -> Option<isize> {
        // SAFETY: takes a constant and returns a handle value; touches no memory of ours.
        let h = unsafe { GetStdHandle(which) };
        (h != 0 && h != -1).then_some(h)
    }

    fn mode_of(which: u32) -> Option<u32> {
        let h = handle(which)?;
        let mut mode = 0u32;
        // SAFETY: `mode` is a live, writable u32 for the duration of the call; `h` is a handle value the call validates.
        let ok = unsafe { GetConsoleMode(h, &raw mut mode) };
        (ok != 0).then_some(mode)
    }

    fn set_mode_of(which: u32, mode: u32) -> bool {
        let Some(h) = handle(which) else { return false };
        // SAFETY: plain integers; the system rejects a handle that is not a console.
        unsafe { SetConsoleMode(h, mode) != 0 }
    }

    pub(super) fn get() -> Option<u32> {
        mode_of(STD_INPUT_HANDLE)
    }

    pub(super) fn set(mode: u32) -> bool {
        set_mode_of(STD_INPUT_HANDLE, mode)
    }

    pub(super) fn get_output() -> Option<u32> {
        mode_of(STD_OUTPUT_HANDLE)
    }

    pub(super) fn set_output(mode: u32) -> bool {
        set_mode_of(STD_OUTPUT_HANDLE, mode)
    }

    pub(super) fn write_reset(reset: &[u8]) {
        let mut out = std::io::stdout();
        let _ = out.write_all(reset);
        let _ = out.flush();
    }

    /// Runs on a thread the system creates. Restores and returns FALSE so the default handling (ending the process) goes on.
    unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
        restore_armed_output();
        restore_armed();
        0
    }

    pub(super) fn arm(saved: u32) {
        ARMED.store(ARMED_BIT | u64::from(saved), Ordering::SeqCst);
        add_handler();
    }

    pub(super) fn arm_output(saved: u32, reset: &'static [u8]) {
        let _ = RESET.set(reset);
        ARMED_OUTPUT.store(ARMED_BIT | u64::from(saved), Ordering::SeqCst);
        add_handler();
    }

    /// One registration per armed guard: each disarm removes one.
    fn add_handler() {
        // SAFETY: registers a function with the signature the system expects; it lives for the whole process.
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }

    pub(super) fn disarm_output() {
        ARMED_OUTPUT.store(0, Ordering::SeqCst);
        disarm();
    }

    pub(super) fn disarm() {
        // SAFETY: removes the routine added by `arm` (a repeat or an unmatched removal just fails).
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 0);
        }
    }

    pub(super) fn restore_armed() {
        let was = ARMED.swap(0, Ordering::SeqCst);
        if was & ARMED_BIT != 0 {
            // `was` is `ARMED_BIT | mode`: the low 32 bits are the mode, so the cast keeps exactly them.
            set(u32::try_from(was & 0xFFFF_FFFF).unwrap_or(0));
        }
    }

    fn restore_armed_output() {
        let was = ARMED_OUTPUT.swap(0, Ordering::SeqCst);
        if was & ARMED_BIT != 0 {
            if let Some(reset) = RESET.get() {
                write_reset(reset);
            }
            set_output(u32::try_from(was & 0xFFFF_FFFF).unwrap_or(0));
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn get() -> Option<u32> {
        None
    }

    pub(super) fn set(_: u32) -> bool {
        false
    }

    pub(super) fn get_output() -> Option<u32> {
        None
    }

    pub(super) fn set_output(_: u32) -> bool {
        false
    }

    pub(super) fn write_reset(_: &[u8]) {}

    pub(super) fn arm(_: u32) {}

    pub(super) fn arm_output(_: u32, _: &'static [u8]) {}

    pub(super) fn disarm_output() {}

    pub(super) fn disarm() {}

    pub(super) fn restore_armed() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    /// A console whose mode word is shared, with a log of every write and an optional refusal.
    #[derive(Clone, Debug)]
    struct Fake {
        mode: Rc<RefCell<Option<u32>>>,
        writes: Rc<RefCell<Vec<u32>>>,
        refuse_set: bool,
    }

    impl Fake {
        fn console(mode: u32) -> Self {
            Self {
                mode: Rc::new(RefCell::new(Some(mode))),
                writes: Rc::default(),
                refuse_set: false,
            }
        }
    }

    impl ModeSource for Fake {
        fn get(&mut self) -> Option<u32> {
            *self.mode.borrow()
        }

        fn set(&mut self, mode: u32) -> bool {
            if self.refuse_set {
                return false;
            }
            self.writes.borrow_mut().push(mode);
            *self.mode.borrow_mut() = Some(mode);
            true
        }
    }

    /// The usual cooked mode plus quick edit and extended flags.
    const COOKED: u32 =
        ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | 0x40 | 0x80 | 0x20;

    #[test]
    fn the_raw_mode_clears_line_echo_processing_window_and_mouse_and_sets_vt_input() {
        let raw = raw_input_mode(COOKED | ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT);
        for bit in [
            ENABLE_PROCESSED_INPUT,
            ENABLE_LINE_INPUT,
            ENABLE_ECHO_INPUT,
            ENABLE_WINDOW_INPUT,
            ENABLE_MOUSE_INPUT,
        ] {
            assert_eq!(raw & bit, 0, "{bit:#x} must be off");
        }
        assert_eq!(
            raw & ENABLE_VIRTUAL_TERMINAL_INPUT,
            ENABLE_VIRTUAL_TERMINAL_INPUT
        );
    }

    #[test]
    fn the_raw_mode_keeps_every_other_bit() {
        assert_eq!(
            raw_input_mode(COOKED) & (0x40 | 0x80 | 0x20),
            0x40 | 0x80 | 0x20
        );
    }

    #[test]
    fn the_raw_mode_is_idempotent() {
        assert_eq!(
            raw_input_mode(raw_input_mode(COOKED)),
            raw_input_mode(COOKED)
        );
    }

    #[test]
    fn entering_applies_the_raw_mode_and_dropping_restores_the_original() {
        let fake = Fake::console(COOKED);
        {
            let guard = RawMode::enter(fake.clone()).unwrap();
            assert_eq!(guard.saved(), COOKED);
            assert_eq!(*fake.mode.borrow(), Some(raw_input_mode(COOKED)));
        }
        assert_eq!(*fake.mode.borrow(), Some(COOKED));
        assert_eq!(*fake.writes.borrow(), vec![raw_input_mode(COOKED), COOKED]);
    }

    #[test]
    fn a_panic_while_the_guard_lives_still_restores_the_mode() {
        let fake = Fake::console(COOKED);
        let probe = fake.clone();
        let result = catch_unwind(AssertUnwindSafe(move || {
            let _guard = RawMode::enter(fake).unwrap();
            panic!("the run died");
        }));
        assert!(result.is_err());
        assert_eq!(
            *probe.mode.borrow(),
            Some(COOKED),
            "the terminal must not stay raw"
        );
    }

    #[test]
    fn an_explicit_restore_is_done_once_and_the_drop_adds_nothing() {
        let fake = Fake::console(COOKED);
        let mut guard = RawMode::enter(fake.clone()).unwrap();
        assert!(guard.restore());
        assert!(guard.restore());
        drop(guard);
        assert_eq!(fake.writes.borrow().len(), 2, "one raw write, one restore");
    }

    #[test]
    fn something_that_is_not_a_console_is_reported_and_nothing_is_written() {
        let fake = Fake::console(0);
        *fake.mode.borrow_mut() = None;
        let writes = fake.writes.clone();
        assert_eq!(RawMode::enter(fake).unwrap_err(), RawModeError::NotAConsole);
        assert!(writes.borrow().is_empty());
    }

    #[test]
    fn a_console_that_refuses_the_mode_is_an_error_and_is_left_alone() {
        let mut fake = Fake::console(COOKED);
        fake.refuse_set = true;
        let probe = fake.clone();
        assert_eq!(RawMode::enter(fake).unwrap_err(), RawModeError::SetFailed);
        assert_eq!(*probe.mode.borrow(), Some(COOKED));
    }

    #[test]
    fn the_output_mode_adds_vt_processing_and_is_restored() {
        let fake = Fake::console(0x0002);
        {
            let _guard = RawMode::enter_with(fake.clone(), vt_output_mode).unwrap();
            assert_eq!(*fake.mode.borrow(), Some(0x0007));
        }
        assert_eq!(*fake.mode.borrow(), Some(0x0002));
    }

    #[test]
    fn restoring_with_nothing_armed_does_nothing() {
        restore_now();
        restore_now();
    }

    #[test]
    fn this_test_process_has_no_console_input_unless_one_is_attached() {
        // Either answer is valid; the call must not fail or change anything.
        let before = stdin_is_console();
        assert_eq!(before, stdin_is_console());
    }
}
