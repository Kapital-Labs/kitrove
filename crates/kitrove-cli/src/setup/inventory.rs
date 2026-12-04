//! Read-only inventory navigation with an explicit handoff to guided collection.
use std::io;

use kitrove_core::{PolicyRegistry, ScanClassification, ScanEntry, ScanReport};

use super::{
    Dialog, PromptInput, cancelled, collection, default_collection, initialization, navigation,
    skill_duplicates,
};
use crate::args::{CliError, ScanArgs};
use crate::scan::{report_needs_attention, resolve_required_environment_root, scan_report};
use crate::scan_display::{
    diagnostics, folder_issue, folder_issue_summary, optional_folder_issue, selectable,
    write_entry, write_folder_issue, write_review_entry,
};

const PAGE_SIZE: usize = 12;

pub(crate) fn browse_scan(
    initial: &ScanReport,
    selection: &ScanArgs,
    registry: &PolicyRegistry,
) -> Result<u8, CliError> {
    let mut dialog = Dialog::terminal();
    browse_scan_with(&mut dialog, initial, selection, registry)
}

fn browse_scan_with(
    dialog: &mut Dialog<impl PromptInput, impl io::Write>,
    initial: &ScanReport,
    selection: &ScanArgs,
    registry: &PolicyRegistry,
) -> Result<u8, CliError> {
    let mut refreshed = None;
    let mut cleaned = false;
    loop {
        let report = refreshed.as_ref().unwrap_or(initial);
        let duplicates = skill_duplicates::groups(report);
        let status = if report_needs_attention(report) { 3 } else { 0 };
        let action = match browse(dialog, report, &duplicates) {
            Ok(action) => action,
            Err(error) if error.code == cancelled().code => Action::Finish,
            Err(_) => return Err(terminal_error()),
        };
        match action {
            Action::Retry => {
                dialog.hint("Scanning again with the same folders and filters...")?;
                refreshed = Some(scan_report(selection.clone(), registry)?);
            }
            Action::Finish => {
                if !cleaned {
                    dialog
                        .say("No files changed.")
                        .map_err(|_| terminal_error())?;
                }
                return Ok(status);
            }
            Action::CleanDuplicate(index) => {
                match skill_duplicates::clean(dialog, &duplicates[index], selection, registry) {
                    Ok(true) => {
                        cleaned = true;
                        dialog.success("Removed the managed duplicate. The shared copy and the saved skill remain.")?;
                        refreshed = Some(scan_report(selection.clone(), registry)?);
                    }
                    Ok(false) => {}
                    Err(error)
                        if matches!(error.code, "scan.duplicate_changed" | "remove.plan_stale") =>
                    {
                        dialog.warning(&format!("{error} [{}]", error.code))?;
                        refreshed = Some(scan_report(selection.clone(), registry)?);
                    }
                    Err(error) if error.code == "remove.duplicate_pack_owned" => {
                        dialog.hint(&error.to_string())?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Action::Collect => {
                dialog.hint("Add copies to your Kitrove collection. Your tool files stay in place; apply and sync are separate.")?;
                match collect_scanned(dialog, report, selection, registry) {
                    Ok(()) => dialog.hint("Collection step finished. Tool installation and sync require separate approvals.")?,
                    Err(error) => {
                        dialog.hint("Previously confirmed steps are retained. No later step ran.")?;
                        if error.code != cancelled().code { return Err(error); }
                    }
                }
                return Ok(status);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Action {
    Finish,
    Retry,
    Collect,
    CleanDuplicate(usize),
}

fn collect_scanned(
    dialog: &mut Dialog<impl PromptInput, impl io::Write>,
    report: &ScanReport,
    selection: &ScanArgs,
    registry: &PolicyRegistry,
) -> Result<(), CliError> {
    let suggestion = match resolve_required_environment_root(selection.environment.as_deref()) {
        Ok(root) => root,
        Err(error) if error.code == "cli.environment_missing" => default_collection()?,
        Err(error) => return Err(error),
    };
    let Some((root, _)) = initialization::select_with_suggestion(dialog, registry, suggestion)?
    else {
        return Ok(());
    };
    let adopted = collection::collect_report(dialog, &root, registry, report, selection)?;
    if adopted.is_empty() {
        return Ok(());
    }
    super::application::offer(dialog, &root, &adopted)
}

fn terminal_error() -> CliError {
    CliError::new(
        "scan.terminal_failed",
        "the scan menu could not safely read input or write output; try scan --verbose",
    )
}

fn browse(
    dialog: &mut Dialog<impl PromptInput, impl io::Write>,
    report: &ScanReport,
    duplicates: &[skill_duplicates::DuplicateGroup<'_>],
) -> Result<Action, CliError> {
    let mut available = Vec::new();
    let mut review = Vec::new();
    let mut managed = Vec::new();
    let mut issues = Vec::new();
    for entry in &report.entries {
        if folder_issue(entry) {
            issues.push(entry);
        } else if selectable(entry) {
            available.push(entry);
        } else if entry.classification == ScanClassification::ManagedUnchanged
            && entry.shadowed_by.is_none()
        {
            managed.push(entry);
        } else {
            review.push(entry);
        }
    }
    let can_collect = !available.is_empty();
    let optional_only = issues.iter().all(|entry| optional_folder_issue(entry));
    let issue_heading = if optional_only {
        "Skipped folders"
    } else {
        "Scan issues"
    };
    let issue_action = if optional_only {
        "View skipped folders"
    } else {
        "View scan issues"
    };
    let collect_action = (b'a', "Add skills to collection".to_owned());
    let groups = [
        (b'1', "Ready to preview", available),
        (b'2', "Skills needing review", review),
        (b'3', "Managed, unchanged", managed),
    ];
    dialog.heading("Kitrove inventory")?;
    let count = report.entries.len() - issues.len();
    let noun = if count == 1 { "skill" } else { "skills" };
    dialog.say(&format!("{count} {noun} listed"))?;
    if !issues.is_empty() {
        let summary = folder_issue_summary(issues.len(), optional_only);
        if optional_only {
            dialog.hint(&summary)?;
        } else {
            dialog.warning(&summary)?;
        }
        if count == 0 {
            dialog.hint(&format!(
                "No skills were listed. {issue_action} for details."
            ))?;
        }
    }
    dialog.hint("Browsing makes no changes. Adding skills requires a preview and confirmation.")?;

    let mut choices = Vec::new();
    for (key, label, entries) in &groups {
        if !entries.is_empty() {
            choices.push((*key, format!("{label} ({})", entries.len())));
        }
    }
    if can_collect {
        choices.push(collect_action.clone());
    }
    if !duplicates.is_empty() {
        choices.push((
            b'c',
            format!("Review duplicate skills ({})", duplicates.len()),
        ));
    }
    if !issues.is_empty() {
        choices.push((b'i', format!("{issue_action} ({})", issues.len())));
    }
    choices.extend([
        (b'r', "Scan again".to_owned()),
        (b'd', "View diagnostics".to_owned()),
        (b'q', "Quit".to_owned()),
    ]);
    let default = if count == 0 && issues.is_empty() {
        choices.len() - 1
    } else {
        0
    };
    loop {
        match navigation::choose(dialog, "Next action", &choices, default)? {
            b'q' => return Ok(Action::Finish),
            b'a' => return Ok(Action::Collect),
            b'r' => return Ok(Action::Retry),
            b'c' => {
                if let Some(index) = skill_duplicates::review(dialog, duplicates)? {
                    return Ok(Action::CleanDuplicate(index));
                }
            }
            b'i' => {
                dialog.heading(issue_heading)?;
                for entry in &issues {
                    let mut text = String::new();
                    write_folder_issue(&mut text, entry);
                    dialog.say(text.trim_end())?;
                }
                dialog.hint("Keep any --root or --project-root options when checking details.")?;
                dialog.hint("For another location, use --root TOOL:SCOPE:/absolute/path/to/skills. Kitrove will not change permissions or follow links.")?;
                let mut next = vec![(b'b', "Back".to_owned())];
                if can_collect {
                    next.push(collect_action.clone());
                }
                next.extend([(b'r', "Scan again".to_owned()), (b'q', "Quit".to_owned())]);
                match navigation::choose(dialog, "After checking the folder", &next, 0)? {
                    b'a' => return Ok(Action::Collect),
                    b'r' => return Ok(Action::Retry),
                    b'q' => return Ok(Action::Finish),
                    _ => {}
                }
            }
            b'd' => {
                dialog.heading("Scan diagnostics")?;
                dialog.say(diagnostics(report).trim_end())?;
                dialog.hint(
                    "For the full report, run kitrove scan --verbose or kitrove scan --json.",
                )?;
            }
            choice => {
                if let Some((key, label, entries)) =
                    groups.iter().find(|(key, _, _)| choice == *key)
                    && browse_group(dialog, label, entries, *key == b'2', *key == b'1')?
                {
                    return Ok(Action::Collect);
                }
            }
        }
    }
}

fn browse_group(
    dialog: &mut Dialog<impl PromptInput, impl io::Write>,
    label: &str,
    entries: &[&ScanEntry],
    review: bool,
    can_collect: bool,
) -> Result<bool, CliError> {
    let mut start = 0;
    let mut details = false;
    loop {
        let end = (start + PAGE_SIZE).min(entries.len());
        dialog.heading(&format!(
            "{label} · {}–{end} of {}",
            start + 1,
            entries.len()
        ))?;
        let mut rows = String::new();
        for entry in &entries[start..end] {
            if review {
                write_review_entry(&mut rows, entry, details);
            } else {
                write_entry(&mut rows, entry, false);
            }
        }
        dialog.say(rows.trim_end())?;
        if can_collect {
            dialog.hint("These sources can be previewed. Existing collection names and blockers are checked next.")?;
        } else if review {
            dialog.hint("Go back to collect ready skills or scan again.")?;
        }
        let mut choices = vec![(b'b', "Back".to_owned())];
        if end < entries.len() {
            choices.push((b'n', "Next page".to_owned()));
        }
        if start > 0 {
            choices.push((b'p', "Previous page".to_owned()));
        }
        if can_collect {
            choices.push((b'a', "Add skills to collection".to_owned()));
        }
        if review {
            let label = if details {
                "Hide details"
            } else {
                "Show details"
            };
            choices.push((b'd', label.to_owned()));
        }
        choices.push((b'q', "Quit".to_owned()));
        match navigation::choose(dialog, "Browse skills", &choices, 0)? {
            b'd' => details = !details,
            b'n' => start = end,
            b'p' => start -= PAGE_SIZE,
            b'a' => return Ok(true),
            b'q' => return Err(cancelled()),
            _ => return Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kitrove_adapter_api::ScopeSelection;
    use kitrove_model::HarnessId;

    #[test]
    #[ignore = "invoked by isolated parent fixtures"]
    fn duplicate_scan_child() {
        std::env::set_current_dir(std::env::var_os("HOME").unwrap()).unwrap();
        let mut selection = ScanArgs {
            harnesses: [HarnessId::Pi].into_iter().collect(),
            scope: ScopeSelection::All,
            project_root: None,
            roots: Vec::new(),
            environment: None,
            json: false,
            verbose: false,
        };
        crate::scan::select_default_scan_collection(&mut selection);
        let selected = selection.environment.as_ref().unwrap();
        let expected = std::env::current_dir().unwrap().join("Kitrove");
        assert_eq!(
            std::fs::canonicalize(selected).unwrap(),
            std::fs::canonicalize(expected).unwrap()
        );
        let registry = crate::tier_one_registry();
        let report = scan_report(selection.clone(), &registry).unwrap();
        let mut dialog = Dialog {
            input: io::Cursor::new(std::env::var("KITROVE_TEST_SETUP_INPUT").unwrap()),
            output: Vec::new(),
            color: false,
            terminal_input: false,
        };
        let result = browse_scan_with(&mut dialog, &report, &selection, &registry);
        println!("{}", String::from_utf8(dialog.output).unwrap());
        result.unwrap();
    }
}
