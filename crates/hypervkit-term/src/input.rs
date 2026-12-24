//! The escape filter of a serial console's input. `Ctrl-]` (0x1D) is the escape: `Ctrl-]` then `.` ends the session,
//! `Ctrl-]` `Ctrl-]` sends one 0x1D, and `Ctrl-]` before any other byte sends both (the prefix is eaten only when it
//! makes a command). Nothing else is translated.

/// The escape byte, `Ctrl-]`.
pub const ESCAPE: u8 = 0x1D;
/// After [`ESCAPE`]: end the run.
pub const QUIT: u8 = b'.';
/// The escape sequence's state: whether the last byte was an [`ESCAPE`] not yet acted on.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EscapeFilter {
    escaped: bool,
}

impl EscapeFilter {
    /// Appends to `out` what `input` sends to the guest. Returns true when the quit sequence was seen: `out` then holds what
    /// came before it, and the rest of `input` is discarded.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
        for &byte in input {
            if std::mem::take(&mut self.escaped) {
                match byte {
                    QUIT => return true,
                    ESCAPE => out.push(ESCAPE),
                    other => out.extend_from_slice(&[ESCAPE, other]),
                }
            } else if byte == ESCAPE {
                self.escaped = true;
            } else {
                out.push(byte);
            }
        }
        false
    }

    /// At the end of the input: a lone escape still held is sent.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.escaped) {
            out.push(ESCAPE);
        }
    }
}

#[cfg(test)]
mod tests;
