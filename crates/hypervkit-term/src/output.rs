//! The filter for an interactive terminal (`--serial-stdin` onto a real console): a small, bounded state machine that lets a
//! guest move the cursor, erase and colour, and nothing that could talk back to the host (`docs/console-attach-2026-12-20.md`
//! section 7).
//!
//! The guest is untrusted, so this is an allowlist, and no escape sequence is copied from the guest: each one that is allowed
//! is parsed and written again from the parsed numbers. Passed:
//!
//! - BS, TAB, LF, CR and printable ASCII; well-formed UTF-8 text, except C1 controls and the invisible formatting and
//!   direction characters;
//! - CSI cursor movement, erase (one parameter only, and not `3J`, the scrollback), insert, delete, scroll, scroll
//!   region, SGR (without the font selections 10 to 19), save and restore cursor;
//! - the modes `4` (insert), `?1` (cursor keys), `?7` (wrap), `?25` (cursor shown), `?47`, `?1047`, `?1049` (alternate screen);
//! - `ESC 7`, `ESC 8`, `ESC D`, `ESC E`, `ESC M`.
//!
//! Everything else is consumed and dropped: OSC, DCS, APC, PM, SOS (and `ESC k`), status and attribute requests, window
//! operations, character-set switches (`ESC ( 0`, SO, SI), reset (`ESC c`), ENQ, BEL and every other control byte. Bytes that
//! are not UTF-8 become `.`. A sequence may be split across any number of calls; what is held is a few numbers and at most
//! four bytes, and every unfinished sequence is given up after a fixed length.

const ESC: u8 = 0x1B;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1A;
const BEL: u8 = 0x07;

/// The most parameters of a CSI sequence; one with more is dropped.
const MAX_PARAMS: usize = 16;
/// The largest parameter value written; larger ones are clamped to it.
const MAX_PARAM: u16 = 9999;
/// The most bytes of a CSI or `ESC`-intermediate sequence before it is given up.
const MAX_SEQUENCE: u16 = 64;
/// The most bytes of a string sequence (OSC, DCS, ...) swallowed before it is given up.
pub const MAX_STRING: u16 = 4096;

/// What an abnormal end writes to the console to undo what a guest may have left set, when what it left is not known.
pub const TERMINAL_RESET: &[u8] =
    b"\x1b[?1049l\x1b[0m\x1b[4l\x1b[?1l\x1b[?7h\x1b[?25h\x1b7\x1b[r\x1b8";

#[derive(Debug, Clone, Copy)]
struct Csi {
    params: [Option<u16>; MAX_PARAMS],
    /// Index of the parameter being read.
    at: usize,
    private: bool,
    /// Something in it is not allowed: consume it to its final byte and drop it.
    bad: bool,
    len: u16,
}

#[derive(Debug, Clone, Copy, Default)]
enum State {
    #[default]
    Ground,
    Utf8 {
        bytes: [u8; 4],
        have: u8,
        need: u8,
    },
    Escape,
    Intermediate(u16),
    Csi(Csi),
    Text {
        len: u16,
        /// OSC and `ESC k` also end at BEL.
        bel_ends: bool,
    },
    /// An `ESC` inside a string: `\` ends the string, anything else is a new sequence.
    TextEscape,
}

/// The state machine and what the guest has left set, so that [`TerminalFilter::reset`] undoes only that.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // one independent terminal mode each, undone one by one
pub struct TerminalFilter {
    state: State,
    alternate: bool,
    region: bool,
    insert: bool,
    cursor_keys: bool,
    no_wrap: bool,
    hidden: bool,
    coloured: bool,
    moved: bool,
    /// Whether any cursor save was made while coloured, or with wrap off: a restore can bring either back.
    saved_colour: bool,
    saved_no_wrap: bool,
}

impl TerminalFilter {
    /// Appends to `out` what the terminal may be given for `bytes`.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        for &byte in bytes {
            self.byte(byte, out);
        }
    }

    /// Appends what puts the terminal back and forgets any unfinished sequence.
    pub fn reset(&mut self, out: &mut Vec<u8>) {
        if self.alternate {
            out.extend_from_slice(b"\x1b[?1049l");
            // That restores the saved cursor, and what was saved with it.
            self.restore();
        }
        if self.coloured {
            out.extend_from_slice(b"\x1b[0m");
        }
        if self.insert {
            out.extend_from_slice(b"\x1b[4l");
        }
        if self.cursor_keys {
            out.extend_from_slice(b"\x1b[?1l");
        }
        if self.no_wrap {
            out.extend_from_slice(b"\x1b[?7h");
        }
        if self.hidden {
            out.extend_from_slice(b"\x1b[?25h");
        }
        if self.region {
            out.extend_from_slice(b"\x1b7\x1b[r\x1b8");
        }
        // After a full-screen program the cursor may be anywhere: what the host prints next belongs at the bottom.
        if self.moved && !self.alternate {
            out.extend_from_slice(b"\x1b[999;1H");
        }
        *self = Self::default();
    }

    /// Appends what ends the guest's colours, for a line that is not the guest's serial text.
    pub fn plain(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.coloured) {
            out.extend_from_slice(b"\x1b[0m");
        }
    }

    fn save(&mut self) {
        self.saved_colour |= self.coloured;
        self.saved_no_wrap |= self.no_wrap;
    }

    fn restore(&mut self) {
        self.coloured |= self.saved_colour;
        self.no_wrap |= self.saved_no_wrap;
    }

    fn byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        match self.state {
            State::Ground => self.ground(byte, out),
            State::Utf8 { bytes, have, need } => self.utf8(byte, bytes, have, need, out),
            State::Text { len, bel_ends } => {
                self.state = match byte {
                    CAN | SUB => State::Ground,
                    BEL if bel_ends => State::Ground,
                    ESC => State::TextEscape,
                    _ if len >= MAX_STRING => State::Ground,
                    _ => State::Text {
                        len: len + 1,
                        bel_ends,
                    },
                };
            }
            State::TextEscape => {
                if byte == b'\\' {
                    self.state = State::Ground;
                } else {
                    self.state = State::Escape;
                    self.byte(byte, out);
                }
            }
            // Inside a sequence a terminal still acts on the line controls; CAN and SUB cancel and ESC starts again.
            _ if byte < 0x20 => match byte {
                0x08..=0x0A | 0x0D => out.push(byte),
                CAN | SUB => self.state = State::Ground,
                ESC => self.state = State::Escape,
                _ => {}
            },
            _ if byte >= 0x7F => {
                self.state = State::Ground;
                self.ground(byte, out);
            }
            State::Escape => self.escape(byte, out),
            State::Intermediate(len) => {
                self.state = if byte < 0x30 && len < MAX_SEQUENCE {
                    State::Intermediate(len + 1)
                } else {
                    State::Ground
                };
            }
            State::Csi(csi) => self.csi(byte, csi, out),
        }
    }

    fn ground(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            0x08..=0x0A | 0x0D | 0x20..=0x7E => out.push(byte),
            ESC => self.state = State::Escape,
            0x00..=0x1F | 0x7F => {}
            0xC2..=0xF4 => {
                let need = match byte {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    _ => 4,
                };
                self.state = State::Utf8 {
                    bytes: [byte, 0, 0, 0],
                    have: 1,
                    need,
                };
            }
            _ => out.push(b'.'),
        }
    }

    fn utf8(&mut self, byte: u8, mut bytes: [u8; 4], have: u8, need: u8, out: &mut Vec<u8>) {
        if !(0x80..=0xBF).contains(&byte) {
            out.push(b'.');
            self.state = State::Ground;
            self.ground(byte, out);
            return;
        }
        bytes[usize::from(have)] = byte;
        if have + 1 < need {
            self.state = State::Utf8 {
                bytes,
                have: have + 1,
                need,
            };
            return;
        }
        self.state = State::Ground;
        // `from_utf8` refuses overlong forms, surrogates and values past U+10FFFF.
        let text = &bytes[..usize::from(need)];
        match std::str::from_utf8(text)
            .ok()
            .and_then(|s| s.chars().next())
        {
            Some(c) if printable(c) => out.extend_from_slice(text),
            _ => out.push(b'.'),
        }
    }

    fn escape(&mut self, byte: u8, out: &mut Vec<u8>) {
        self.state = match byte {
            b'[' => State::Csi(Csi {
                params: [None; MAX_PARAMS],
                at: 0,
                private: false,
                bad: false,
                len: 0,
            }),
            b']' | b'k' => State::Text {
                len: 0,
                bel_ends: true,
            },
            b'P' | b'X' | b'^' | b'_' => State::Text {
                len: 0,
                bel_ends: false,
            },
            0x20..=0x2F => State::Intermediate(0),
            b'7' | b'8' | b'D' | b'E' | b'M' => {
                self.moved = true;
                match byte {
                    b'7' => self.save(),
                    b'8' => self.restore(),
                    _ => {}
                }
                out.extend_from_slice(&[ESC, byte]);
                State::Ground
            }
            _ => State::Ground,
        };
    }

    /// `byte` is in `0x20..=0x7E`.
    fn csi(&mut self, byte: u8, mut csi: Csi, out: &mut Vec<u8>) {
        if byte >= 0x40 {
            self.state = State::Ground;
            if !csi.bad {
                self.finish_csi(byte, &csi, out);
            }
            return;
        }
        match byte {
            b'0'..=b'9' if csi.at < MAX_PARAMS => {
                let old = u32::from(csi.params[csi.at].unwrap_or(0));
                let new = (old * 10 + u32::from(byte - b'0')).min(u32::from(MAX_PARAM));
                csi.params[csi.at] = u16::try_from(new).ok();
            }
            b';' if csi.at + 1 < MAX_PARAMS => csi.at += 1,
            b'?' if csi.len == 0 => csi.private = true,
            _ => csi.bad = true,
        }
        csi.len += 1;
        self.state = if csi.len > MAX_SEQUENCE {
            State::Ground
        } else {
            State::Csi(csi)
        };
    }

    fn finish_csi(&mut self, last: u8, csi: &Csi, out: &mut Vec<u8>) {
        let params = &csi.params[..=csi.at];
        let first = params[0].unwrap_or(0);
        if csi.private {
            if matches!(last, b'h' | b'l') {
                self.private_modes(last == b'h', params, out);
            }
            return;
        }
        match last {
            b'A'..=b'H' | b'f' | b'd' | b'`' | b'S' | b'T' => self.moved = true,
            // One parameter only: a terminal that applies every one of a list would take a `3` from a later place.
            b'J' | b'K' if params.len() == 1 && first <= 2 => {}
            b'@' | b'P' | b'X' | b'L' | b'M' => {}
            b's' | b'u' if params == [None] => {
                self.moved = true;
                if last == b's' {
                    self.save();
                } else {
                    self.restore();
                }
            }
            b'r' if params.len() <= 2 => {
                self.region = params.iter().any(Option::is_some);
                self.moved = true;
            }
            b'm' => {
                self.sgr(params, out);
                return;
            }
            b'h' | b'l' if params == [Some(4)] => self.insert = last == b'h',
            _ => return,
        }
        sequence(out, false, params, last);
    }

    fn private_modes(&mut self, set: bool, params: &[Option<u16>], out: &mut Vec<u8>) {
        for &param in params {
            match param {
                Some(1) => self.cursor_keys = set,
                Some(7) => self.no_wrap = !set,
                Some(25) => self.hidden = !set,
                Some(47 | 1047) => self.alternate = set,
                // 1049 also saves the cursor on the way in and restores it on the way out.
                Some(1049) => {
                    self.alternate = set;
                    if set {
                        self.save();
                    } else {
                        self.restore();
                    }
                }
                _ => continue,
            }
            sequence(out, true, &[param], if set { b'h' } else { b'l' });
        }
    }

    /// SGR without the font selections (10 to 19), which some terminals use to switch character sets. The numbers after
    /// 38, 48 and 58 are colours, not selections.
    fn sgr(&mut self, params: &[Option<u16>], out: &mut Vec<u8>) {
        let mut kept = [None; MAX_PARAMS];
        let mut n = 0;
        let mut at = 0;
        while at < params.len() {
            let take = match params[at] {
                Some(38 | 48 | 58) => match params.get(at + 1) {
                    Some(Some(5)) => 3,
                    Some(Some(2)) => 5,
                    _ => break,
                },
                Some(10..=19) => {
                    at += 1;
                    continue;
                }
                _ => 1,
            };
            let Some(group) = params.get(at..at + take) else {
                break;
            };
            kept[n..n + take].copy_from_slice(group);
            n += take;
            at += take;
        }
        if n > 0 {
            self.coloured = !matches!(kept[..n], [None | Some(0)]);
            sequence(out, false, &kept[..n], b'm');
        }
    }
}

fn sequence(out: &mut Vec<u8>, private: bool, params: &[Option<u16>], last: u8) {
    out.extend_from_slice(b"\x1b[");
    if private {
        out.push(b'?');
    }
    for (i, param) in params.iter().enumerate() {
        if i > 0 {
            out.push(b';');
        }
        if let Some(value) = param {
            out.extend_from_slice(value.to_string().as_bytes());
        }
    }
    out.push(last);
}

/// Whether a non-ASCII character is text a terminal only draws.
fn printable(c: char) -> bool {
    !(c.is_control()
        || matches!(
            u32::from(c),
            0x00AD
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0xE0000..=0xE0FFF
        ))
}

#[cfg(test)]
mod tests;
