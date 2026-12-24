//! What stands between a serial console and a person's terminal, both ways: [`output`] lets a guest's text move the
//! cursor and colour and nothing that talks back; [`input`] takes the escape sequence out of what is typed.

#![allow(clippy::doc_markdown)] // sequence and key names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod input;
pub mod output;
