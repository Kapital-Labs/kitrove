//! Read-only comparison against the last receipt for one selected skill.
use std::path::Path;

use kitrove_agent_skills::{CapturedSkillSource, assess_portable_tree_risk};
use kitrove_core::{ReceiptInspection, RenderedSkill, capture_skill_destination};
use kitrove_model::{
    AssetKind, DeploymentReceipt, NormalizedDestination, PortablePath, ReceiptTarget,
};

use super::*;

pub(super) fn compare<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    root: &Path,
    id: &AssetId,
    args: &MaterializeArgs,
    number: Option<usize>,
    show_diff: bool,
) -> Result<(), CliError> {
    let manifest = load_manifest(root)?;
    let Some(asset) = manifest
        .assets
        .get(id)
        .filter(|asset| asset.kind == AssetKind::Skill)
    else {
        return dialog.say(
            "Compare is available for individual skills. Select this item to preview its plan.",
        );
    };
    let limits = CaptureLimits::default();
    let object = kitrove_core::load_portable_skill_object(&manifest, id, root, limits)
        .map_err(|error| CliError::new(error.code(), error.message()))?;
    let anchor =
        crate::scan::resolve_materialization_anchor(args.scope, args.project_root.as_deref())?;
    let receipts = crate::scan::inspect_local_receipts();
    let diff_allowed = show_diff && assess_portable_tree_risk(object.tree()).is_ok();
    let mut can_suggest_apply = false;
    let mut has_difference = false;

    dialog.heading(&format!("What changed? {} (read-only)", safe(id.as_str())))?;
    for target in &args.targets {
        let policy = crate::adapters::target_policy(target, args.scope)?;
        let rendered = kitrove_core::render_portable_skill(&object, &policy)
            .map_err(|error| CliError::new(error.code(), error.message()))?;
        let destination =
            kitrove_core::resolve_target_destination(&anchor, &policy, rendered.package_name())
                .map_err(|error| CliError::new(error.code(), error.message()))?;
        dialog.say(&format!(
            "  {}: {}",
            target.as_str(),
            safe(destination.as_str())
        ))?;
        let Ok(copy) = capture_skill_destination(Path::new(destination.as_str()), limits) else {
            dialog.warning("Existing bundle contents could not be verified. The destination is unsafe, unreadable or unsupported.")?;
            continue;
        };
        let receipt = selected_receipt(receipts.as_ref(), id, target, args.scope, &destination);
        let Some(copy) = copy else {
            dialog.say(match receipt {
                Ok(Some(_)) => "The previously placed tool copy is missing.",
                Ok(None) => "No existing copy at this destination.",
                Err(()) => "No copy was found. The last Kitrove placement could not be verified.",
            })?;
            can_suggest_apply |= receipt.is_ok();
            continue;
        };
        match receipt {
            Ok(Some(receipt)) => {
                let saved_changed = asset.content_hash != receipt.source_hash;
                let tool_changed = copy.exact_source_hash != receipt.rendered_hash;
                dialog.say(match (saved_changed, tool_changed) {
                    (false, false) => "Neither copy changed since Kitrove placed this skill.",
                    (true, false) => "The saved skill changed. The tool copy is unchanged since placement.",
                    (false, true) => "The tool copy changed. The saved skill is unchanged since placement.",
                    (true, true) => "Both the saved skill and the tool copy changed since placement.",
                })?;
                can_suggest_apply |= saved_changed && !tool_changed;
                if tool_changed {
                    dialog.hint(if saved_changed {
                        "Review both versions and decide which changes to keep before updating either copy."
                    } else {
                        "Review the tool edit before collecting it as an update. Run kitrove adopt --help for the exact-prior update command."
                    })?;
                }
            }
            Ok(None) => {
                dialog.say("Existing copy is unmanaged. Kitrove has no previous placement to compare.")?;
                dialog.hint("Matching contents do not grant Kitrove ownership. Keep this copy or choose another destination.")?;
            }
            Err(()) => dialog.hint("Kitrove could not verify the last placement. Review the contents without assuming who placed this copy.")?,
        }
        if &copy.exact_source_hash == rendered.rendered_hash() {
            dialog.say("Exact bundle contents match.")?;
        } else {
            has_difference = true;
            dialog.say("Different bundle contents.")?;
            if diff_allowed {
                show_bundle_diff(dialog, &copy, &rendered)?;
            }
        }
    }
    if has_difference {
        if let Some(number) = number.filter(|_| !show_diff) {
            dialog.hint(&format!(
                "Type diff {number} to show changed skill text in this terminal."
            ))?;
        } else if !diff_allowed {
            dialog.hint("Skill text could not be shown because the saved bundle did not pass the content safety check.")?;
        }
    }
    if let Some(number) = number
        && can_suggest_apply
        && matches!(
            super::application_readiness::inspect(root, &manifest, id, args),
            super::application_readiness::Readiness::Ready { .. }
        )
    {
        dialog.hint(&format!(
            "Select {number} to preview placing the saved skill in the selected tools."
        ))?;
    }
    Ok(())
}

// Require one exact skill receipt and no unresolved claims for the selected target.
pub(crate) fn selected_receipt<'a>(
    inspection: Option<&'a ReceiptInspection>,
    id: &AssetId,
    target: &HarnessId,
    scope: HarnessScope,
    destination: &NormalizedDestination,
) -> Result<Option<&'a DeploymentReceipt>, ()> {
    let inspection = inspection.ok_or(())?;
    if inspection.invalid.iter().any(|invalid| {
        crate::scan::invalid_scope_matches(&invalid.scope, target, scope, destination)
    }) {
        return Err(());
    }
    let mut claims = inspection
        .valid
        .iter()
        .map(|entry| &entry.receipt)
        .filter(|receipt| receipt.destination == *destination);
    let Some(receipt) = claims.next() else {
        return Ok(None);
    };
    if claims.next().is_some()
        || receipt.asset_id != *id
        || receipt.harness != *target
        || receipt.scope != scope
        || receipt.target != ReceiptTarget::WholeTarget
        || !receipt.shared_with.is_empty()
    {
        return Err(());
    }
    Ok(Some(receipt))
}

fn show_bundle_diff<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    copy: &CapturedSkillSource,
    saved: &RenderedSkill,
) -> Result<(), CliError> {
    let before_path =
        PortablePath::parse(&copy.original_document_name).expect("captured document path");
    let after_path = PortablePath::parse(saved.document_name()).expect("rendered document path");
    let before = &copy.exact.files;
    let after = &saved.tree().files;
    let changed_supporting_files = before
        .iter()
        .filter(|(path, file)| **path != before_path && after.get(*path) != Some(*file))
        .count()
        + after
            .keys()
            .filter(|path| **path != after_path && !before.contains_key(*path))
            .count();
    if changed_supporting_files > 0 {
        dialog.say(&format!(
            "Supporting files added, removed or changed: {changed_supporting_files}."
        ))?;
    }
    if copy.layout != saved.layout() || before_path != after_path {
        dialog.say("The skill bundle layout differs.")?;
    }
    let left = &before[&before_path];
    let right = &after[&after_path];
    if left.mode != right.mode {
        dialog.say("The skill document's recorded file mode differs.")?;
    }
    if left.bytes != right.bytes {
        show_document_diff(dialog, &left.bytes, &right.bytes)?;
    }
    Ok(())
}

fn show_document_diff<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    before: &[u8],
    after: &[u8],
) -> Result<(), CliError> {
    const MAX_DOCUMENT_BYTES: usize = 8192;
    const MAX_ROWS_PER_SIDE: usize = 10;
    const MAX_ROW_WIDTH: usize = 100;
    if before.len() > MAX_DOCUMENT_BYTES || after.len() > MAX_DOCUMENT_BYTES {
        return dialog.hint(
            "A skill document is too large for a terminal diff. Review it in a local editor.",
        );
    }
    let (Ok(before), Ok(after)) = (std::str::from_utf8(before), std::str::from_utf8(after)) else {
        return dialog.hint("The skill document is not UTF-8 text. Review it in a local editor.");
    };
    let before: Vec<_> = before.split_inclusive('\n').collect();
    let after: Vec<_> = after.split_inclusive('\n').collect();
    let prefix = before
        .iter()
        .zip(&after)
        .take_while(|(left, right)| left == right)
        .count();
    let suffix = before[prefix..]
        .iter()
        .rev()
        .zip(after[prefix..].iter().rev())
        .take_while(|(left, right)| left == right)
        .count();
    dialog.say(
        "Skill document excerpt between the first and last change (- tool copy, + saved skill)",
    )?;
    for (marker, lines) in [
        ('-', &before[prefix..before.len() - suffix]),
        ('+', &after[prefix..after.len() - suffix]),
    ] {
        for line in lines.iter().take(MAX_ROWS_PER_SIDE) {
            let mut escaped = safe(line.strip_suffix('\n').unwrap_or(line));
            if escaped.len() > MAX_ROW_WIDTH {
                escaped.truncate(MAX_ROW_WIDTH);
                escaped.push('…');
            }
            dialog.detail(&format!("{marker} {escaped}"))?;
            if !line.ends_with('\n') {
                dialog.detail("  (no final newline)")?;
            }
        }
        if lines.len() > MAX_ROWS_PER_SIDE {
            dialog.detail(&format!(
                "  {} more lines in this excerpt",
                lines.len() - MAX_ROWS_PER_SIDE
            ))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_escapes_terminal_controls_and_bounds_lines() {
        let mut dialog = Dialog {
            input: std::io::Cursor::new([]),
            output: Vec::new(),
            color: false,
            terminal_input: false,
        };
        let before = format!(
            "same start\n\u{1b}[2J{}\n{}same end\n",
            "x".repeat(300),
            "line\n".repeat(20)
        );
        show_document_diff(
            &mut dialog,
            before.as_bytes(),
            b"same start\nunshared\nsame end\n",
        )
        .unwrap();
        let text = String::from_utf8(dialog.output).unwrap();
        assert!(!text.contains('\u{1b}') && !text.contains(&"x".repeat(300)));
        assert!(text.contains("\\u{1b}[2J"));
        assert!(text.contains("11 more lines"));
        assert!(text.contains("+ unshared"));
        assert!(!text.contains("same start") && !text.contains("same end"));
    }
}
