//! Shared inline selection with a line-based fallback.
#[cfg(unix)]
use std::io::IsTerminal as _;
use std::io::Write;
#[cfg(any(unix, test))]
use std::io::{self, BufRead};

use super::{Dialog, PromptInput};
#[cfg(any(unix, test))]
use super::{cancelled, io_error};
#[cfg(unix)]
use super::{menu_input, presentation};
use crate::args::CliError;

const INLINE_MENU_HINT: &str = "Press a shortcut to select, or use Up/Down and Enter.";
const APPROVAL_HINT: &str =
    "Highlight an action with a shortcut or Up/Down. Press Enter to approve.";

pub(super) fn choose(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    title: &str,
    choices: &[(u8, impl AsRef<str>)],
    default: usize,
) -> Result<u8, CliError> {
    choose_menu(dialog, title, choices, default, None)
}

pub(super) fn choose_with_approval(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    title: &str,
    choices: &[(u8, impl AsRef<str>)],
    default: usize,
    approval: u8,
) -> Result<u8, CliError> {
    choose_menu(dialog, title, choices, default, Some(approval))
}

fn choose_menu(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    title: &str,
    choices: &[(u8, impl AsRef<str>)],
    default: usize,
    approval: Option<u8>,
) -> Result<u8, CliError> {
    let keys: Vec<_> = choices.iter().map(|(key, _)| *key).collect();
    let arrows = dialog.terminal_input && supports_arrows(choices);
    let hint = if arrows {
        if approval.is_some() {
            APPROVAL_HINT
        } else {
            INLINE_MENU_HINT
        }
    } else {
        "Type a shortcut, then Enter. Enter alone selects the marked action."
    };
    let menu = message(title, choices, default, hint);
    if !arrows {
        loop {
            let answer = dialog
                .menu_answer(&menu, keys.contains(&b'q'))?
                .to_ascii_lowercase();
            match answer.as_bytes() {
                [] => return Ok(keys[default]),
                [key] if keys.contains(key) => return Ok(*key),
                b"yes" if keys.contains(&b'y') => return Ok(b'y'),
                b"no" if keys.contains(&b'y') && keys.contains(&b'n') => return Ok(b'n'),
                _ => dialog.say("Choose a listed shortcut, then press Enter.")?,
            }
        }
    }
    #[cfg(unix)]
    {
        menu_input::discard_pending().map_err(|_| io_error())?;
        presentation::prompt(&mut dialog.output, dialog.color, &menu).map_err(|_| io_error())?;
        dialog.output.flush().map_err(|_| io_error())?;
        let mut mode = menu_input::Mode::enter().map_err(|_| io_error())?;
        let mut selected = default;
        let result = loop {
            let event = dialog.input.with_reader(|reader| {
                read_event(reader, &keys, |timed| mode.timed_continuation(timed))
            });
            match event {
                Ok(Event::Up) => selected = (selected + choices.len() - 1) % choices.len(),
                Ok(Event::Down) => selected = (selected + 1) % choices.len(),
                Ok(Event::Enter) => break Ok(keys[selected]),
                Ok(Event::Shortcut(index)) if approval == Some(keys[index]) => {
                    selected = index;
                }
                Ok(Event::Shortcut(index)) => {
                    if index != selected
                        && redraw(&mut dialog.output, choices, index, dialog.color, hint).is_err()
                    {
                        break Err(io_error());
                    }
                    break Ok(keys[index]);
                }
                Ok(Event::Ignored) => continue,
                Err(error) => break Err(error),
            }
            if redraw(&mut dialog.output, choices, selected, dialog.color, hint).is_err() {
                break Err(io_error());
            }
        };
        let discarded = menu_input::discard_pending();
        mode.restore().map_err(|_| io_error())?;
        discarded.map_err(|_| io_error())?;
        writeln!(dialog.output).map_err(|_| io_error())?;
        result
    }
    #[cfg(not(unix))]
    unreachable!("arrow navigation is enabled only on supported Unix terminals")
}

fn supports_arrows(choices: &[(u8, impl AsRef<str>)]) -> bool {
    inline_columns(choices.len() + 5).is_some_and(|columns| {
        choices
            .iter()
            .all(|(_, label)| label.as_ref().len() + 8 < columns)
    })
}

pub(super) fn inline_columns(required_rows: usize) -> Option<usize> {
    // Native Windows and limited terminals keep their line-based prompts.
    #[cfg(unix)]
    {
        if io::stdin().is_terminal()
            && io::stdout().is_terminal()
            && presentation::enabled(true, false, std::env::var("TERM").ok().as_deref())
        {
            let size = rustix::termios::tcgetwinsize(io::stdout()).ok()?;
            let columns = usize::from(size.ws_col);
            if columns >= 70 && usize::from(size.ws_row) >= required_rows {
                return Some(columns);
            }
        }
    }
    let _ = required_rows;
    None
}

fn row(key: u8, label: &str, selected: bool) -> String {
    format!(
        "{} [{}] {label}",
        if selected { ">" } else { " " },
        char::from(key)
    )
}

fn message(title: &str, choices: &[(u8, impl AsRef<str>)], selected: usize, hint: &str) -> String {
    let mut text = title.to_owned();
    for (index, (key, label)) in choices.iter().enumerate() {
        text.push('\n');
        text.push_str(&row(*key, label.as_ref(), index == selected));
    }
    text.push('\n');
    text.push_str(hint);
    text
}

#[cfg(unix)]
fn redraw(
    out: &mut impl Write,
    choices: &[(u8, impl AsRef<str>)],
    selected: usize,
    color: bool,
    hint: &str,
) -> io::Result<()> {
    // This bounded region contains compiled menu labels only. Raw mode needs explicit CRLF.
    write!(out, "\x1b[{}A\r", choices.len() + 1)?;
    for (index, (key, label)) in choices.iter().enumerate() {
        write!(out, "\x1b[2K  ")?;
        presentation::styled(
            out,
            color && index == selected,
            presentation::Tone::Prompt,
            &row(*key, label.as_ref(), index == selected),
        )?;
        write!(out, "\r\n")?;
    }
    write!(out, "\x1b[2K  {hint}\r\n\x1b[2K> ")?;
    out.flush()
}

#[cfg(any(unix, test))]
#[derive(Debug, Eq, PartialEq)]
enum Event {
    Up,
    Down,
    Enter,
    Shortcut(usize),
    Ignored,
}

#[cfg(any(unix, test))]
pub(super) enum Key {
    Up,
    Down,
    Left,
    Right,
    Enter,
    Byte(u8),
}

#[cfg(any(unix, test))]
fn read_event(
    input: &mut dyn BufRead,
    keys: &[u8],
    timed: impl FnMut(bool) -> io::Result<()>,
) -> Result<Event, CliError> {
    let (key, queued) = read_key(input, timed)?;
    let event = match key {
        Key::Up => Ok(Event::Up),
        Key::Down => Ok(Event::Down),
        Key::Left | Key::Right => Err(cancelled()),
        Key::Enter => Ok(Event::Enter),
        Key::Byte(key) => {
            let key = key.to_ascii_lowercase();
            match keys.iter().position(|candidate| *candidate == key) {
                Some(index) => Ok(Event::Shortcut(index)),
                None if key == b'q' => Err(cancelled()),
                None => Ok(Event::Ignored),
            }
        }
    };
    if matches!(event, Ok(Event::Enter | Event::Shortcut(_)) | Err(_)) {
        input.consume(queued);
    }
    event
}

#[cfg(any(unix, test))]
pub(super) fn read_key(
    input: &mut dyn BufRead,
    mut timed: impl FnMut(bool) -> io::Result<()>,
) -> Result<(Key, usize), CliError> {
    let mut queued = 0;
    let mut next = |input: &mut dyn BufRead| -> Result<u8, CliError> {
        let bytes = input.fill_buf().map_err(|_| io_error())?;
        let byte = bytes.first().copied().ok_or_else(cancelled)?;
        queued = bytes.len() - 1;
        input.consume(1);
        Ok(byte)
    };
    let result = (|| {
        match next(input)? {
            27 => {
                // At most two continuation reads, each with the native 100ms timer.
                timed(true).map_err(|_| io_error())?;
                let decoded = (|| {
                    let prefix = next(input)?;
                    if !matches!(prefix, b'[' | b'O') {
                        return Err(cancelled());
                    }
                    match next(input)? {
                        b'A' => Ok(Key::Up),
                        b'B' => Ok(Key::Down),
                        b'C' => Ok(Key::Right),
                        b'D' => Ok(Key::Left),
                        _ => Err(cancelled()),
                    }
                })();
                timed(false).map_err(|_| io_error())?;
                decoded
            }
            b'\r' | b'\n' => Ok(Key::Enter),
            3 | 4 => Err(cancelled()),
            byte => Ok(Key::Byte(byte)),
        }
    })();
    if result.is_err() {
        input.consume(queued);
    }
    result.map(|key| (key, queued))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fragmented(Vec<u8>);
    impl io::Read for Fragmented {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            unreachable!()
        }
    }
    impl BufRead for Fragmented {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&self.0[..self.0.len().min(1)])
        }
        fn consume(&mut self, n: usize) {
            self.0.drain(..n);
        }
    }

    #[test]
    fn fragmented_arrows_are_navigation_not_escape_or_approval() {
        for (sequence, event) in [
            (b"\x1b[A", Event::Up),
            (b"\x1b[B", Event::Down),
            (b"\x1bOA", Event::Up),
        ] {
            let mut toggles = Vec::new();
            assert_eq!(
                read_event(&mut Fragmented(sequence.to_vec()), b"1i", |timed| {
                    toggles.push(timed);
                    Ok(())
                })
                .unwrap(),
                event
            );
            assert_eq!(toggles, [true, false]);
        }
    }

    #[test]
    fn cancellation_and_unknown_sequences_cannot_select_or_leak_later_answers() {
        for bytes in [
            b"\x1b[15~ay".as_slice(),
            b"\x03ay",
            b"\x04ay",
            b"qay",
            b"\x1b",
            b"\x1b[",
            b"",
        ] {
            let mut input = io::Cursor::new(bytes);
            assert_eq!(
                read_event(&mut input, b"1", |_| Ok(())).unwrap_err().code,
                "setup.cancelled"
            );
            assert!(input.fill_buf().unwrap().is_empty());
        }
        for bytes in [b"\ny\n".as_slice(), b"\ry\n"] {
            let mut input = io::Cursor::new(bytes);
            read_event(&mut input, b"1", |_| Ok(())).unwrap();
            assert!(input.fill_buf().unwrap().is_empty());
        }
    }

    #[test]
    fn displayed_shortcuts_select_and_discard_buffered_input() {
        for (bytes, index) in [(b"1\ny\n".as_slice(), 0), (b"Iy\r", 1), (b"q\ry\n", 2)] {
            let mut input = io::Cursor::new(bytes);
            assert_eq!(
                read_event(&mut input, b"1iq", |_| Ok(())).unwrap(),
                Event::Shortcut(index)
            );
            assert!(input.fill_buf().unwrap().is_empty());
        }
    }

    #[test]
    fn failed_continuation_restores_blocking_mode_before_returning() {
        let mut toggles = Vec::new();
        assert!(
            read_event(&mut io::Cursor::new(b"\x1b["), b"1", |timed| {
                toggles.push(timed);
                Ok(())
            })
            .is_err()
        );
        assert_eq!(toggles, [true, false]);
    }
}
