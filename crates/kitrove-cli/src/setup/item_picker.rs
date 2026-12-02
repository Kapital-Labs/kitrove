//! Bounded catalog navigation. A selection still goes through the regular preview.
use std::{collections::BTreeSet, io::Write};

use super::{Dialog, PromptInput, navigation};
use crate::args::CliError;

pub(super) const TITLE: &str = "Which saved items would you like to add?";

/// Returns a normal selection expression or command for the apply prompt.
pub(super) fn pick(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    rows: &[(usize, String)],
    marked: &mut BTreeSet<usize>,
) -> Result<Option<String>, CliError> {
    if rows.is_empty() || !dialog.terminal_input {
        return Ok(None);
    }
    let Some(columns) = navigation::inline_columns(rows.len() + 7) else {
        return Ok(None);
    };
    #[cfg(unix)]
    return terminal::pick(dialog, rows, marked, columns).map(Some);
    #[cfg(not(unix))]
    {
        let _ = (marked, columns);
        Ok(None)
    }
}

#[cfg(unix)]
mod terminal {
    use super::*;
    use crate::setup::{cancelled, io_error, menu_input, presentation};

    const HINT: &str = "Up/Down move   Space marks   Enter previews   Left/Right page";
    const HELP: &str = "Type numbers or a command. help shows options. q quits.";

    pub(super) fn pick(
        dialog: &mut Dialog<impl PromptInput, impl Write>,
        rows: &[(usize, String)],
        marked: &mut BTreeSet<usize>,
        columns: usize,
    ) -> Result<String, CliError> {
        use navigation::Key;

        let mut focused = None;
        let mut typed = String::new();
        let initial = rows_text(rows, focused, marked, columns);
        let message = format!("{TITLE}\n{initial}\n{HINT}\n{HELP}");
        menu_input::discard_pending().map_err(|_| io_error())?;
        presentation::prompt(&mut dialog.output, dialog.color, &message).map_err(|_| io_error())?;
        dialog.output.flush().map_err(|_| io_error())?;
        let mut mode = menu_input::Mode::enter().map_err(|_| io_error())?;
        let result = dialog.input.with_reader(|reader| {
            loop {
                let (key, queued) =
                    navigation::read_key(reader, |timed| mode.timed_continuation(timed))?;
                let redraw_rows = match key {
                    Key::Enter => {
                        reader.consume(queued);
                        return Ok(if !typed.is_empty() {
                            typed.trim().to_owned()
                        } else if marked.is_empty() {
                            focused
                                .map_or_else(String::new, |index: usize| rows[index].0.to_string())
                        } else {
                            marked
                                .iter()
                                .map(usize::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        });
                    }
                    Key::Up if typed.is_empty() => {
                        focused = Some(
                            focused.map_or(rows.len() - 1, |i| (i + rows.len() - 1) % rows.len()),
                        );
                        true
                    }
                    Key::Down if typed.is_empty() => {
                        focused = Some(focused.map_or(0, |i| (i + 1) % rows.len()));
                        true
                    }
                    Key::Left | Key::Byte(b'[') if typed.is_empty() => {
                        reader.consume(queued);
                        return Ok("back".to_owned());
                    }
                    Key::Right | Key::Byte(b']') if typed.is_empty() => {
                        reader.consume(queued);
                        return Ok("next".to_owned());
                    }
                    Key::Byte(b'q') if typed.is_empty() => {
                        reader.consume(queued);
                        return Err(cancelled());
                    }
                    Key::Byte(b' ') if typed.is_empty() => {
                        let Some(index) = focused else { continue };
                        let number = rows[index].0;
                        if !marked.remove(&number) {
                            marked.insert(number);
                        }
                        true
                    }
                    Key::Byte(8 | 127) => {
                        typed.pop();
                        false
                    }
                    Key::Byte(byte @ b' '..=b'~') => {
                        if typed.len() == 8192 {
                            reader.consume(queued);
                            return Err(CliError::new(
                                "setup.input_limit",
                                "input line is too long; completed steps are retained",
                            ));
                        }
                        typed.push(char::from(byte));
                        false
                    }
                    _ => continue,
                };
                redraw(
                    &mut dialog.output,
                    rows,
                    focused,
                    marked,
                    columns,
                    &typed,
                    redraw_rows,
                )
                .map_err(|_| io_error())?;
            }
        });
        let discarded = menu_input::discard_pending();
        mode.restore().map_err(|_| io_error())?;
        discarded.map_err(|_| io_error())?;
        writeln!(dialog.output).map_err(|_| io_error())?;
        result
    }

    fn rows_text(
        rows: &[(usize, String)],
        focused: Option<usize>,
        marked: &BTreeSet<usize>,
        columns: usize,
    ) -> String {
        let mut lines = Vec::with_capacity(rows.len() + 1);
        for (index, (number, label)) in rows.iter().enumerate() {
            let cursor = if focused == Some(index) { '>' } else { ' ' };
            let check = if marked.contains(number) { 'x' } else { ' ' };
            // Catalog labels are escaped ASCII with fixed separators. Use one-column
            // separators when redrawing so the cursor cannot be displaced by wrapping.
            let full = format!("{cursor} [{check}] {number}. {}", label.replace('·', "|"));
            let line = if full.len() + 2 < columns {
                full
            } else {
                let clipped: String = full.chars().take(columns - 6).collect();
                format!("{clipped}...")
            };
            lines.push(line);
        }
        lines.push(format!(
            "{} marked. Enter with no highlight or marks goes back.",
            marked.len()
        ));
        lines.join("\n")
    }

    fn redraw(
        out: &mut impl Write,
        rows: &[(usize, String)],
        focused: Option<usize>,
        marked: &BTreeSet<usize>,
        columns: usize,
        typed: &str,
        redraw_rows: bool,
    ) -> std::io::Result<()> {
        if redraw_rows {
            write!(out, "\x1b[{}A\r", rows.len() + 3)?;
            for line in rows_text(rows, focused, marked, columns).lines() {
                write!(out, "\x1b[2K  {line}\r\n")?;
            }
            write!(out, "\x1b[2K  {HINT}\r\n\x1b[2K  {HELP}\r\n")?;
        }
        let visible = &typed[typed.len().saturating_sub(columns - 6)..];
        write!(out, "\r\x1b[2K> {visible}")?;
        out.flush()
    }
}
