//! Review distinct skill sources that the same tool may discover under one name.
use std::collections::BTreeMap;
use std::io::Write;

use kitrove_adapter_api::RootTier;
use kitrove_core::{ObservedCandidate, PolicyRegistry, ScanClassification, ScanEntry, ScanReport};
use kitrove_model::{AssetId, ContentHash, HarnessId, HarnessScope};

use super::{Dialog, PromptInput, navigation, safe};
use crate::args::{ApprovalMode, CliError, RemoveArgs, ScanArgs};
use crate::removal::{preview_exact_skill_removal, run_remove};
use crate::scan::{resolve_required_environment_root, scan_report};

const PAGE_SIZE: usize = 9;

pub(super) fn dashboard_groups(report: &ScanReport) -> serde_json::Value {
    let rows: Vec<_> = groups(report)
        .into_iter()
        .map(|group| {
            let copies: Vec<_> = group
                .copies
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "scope": entry.scope.as_str(),
                        "root": entry.logical_root.as_ref().map(|root| root.as_str()),
                        "relative_path": entry.source_relative_path.as_deref().map(safe),
                        "destination": entry.normalized_destination.as_deref().map(safe),
                        "unchanged_managed": unchanged_managed(entry),
                    })
                })
                .collect();
            serde_json::json!({
                "name": safe(group.name),
                "tool": group.copies[0].harness.as_str(),
                "identical": group.identical(),
                "copies": copies,
                "cleanup": group.removal().and_then(duplicate_cleanup),
            })
        })
        .collect();
    serde_json::json!(rows)
}

fn duplicate_cleanup((remove, keep): (&ScanEntry, &ScanEntry)) -> Option<serde_json::Value> {
    let evidence = serde_json::json!({
        "remove": remove.observation_id.as_ref()?.as_str(),
        "keep": keep.observation_id.as_ref()?.as_str(),
        "receipt": remove.receipt_id.as_ref()?.as_str(),
        "hash": remove.exact_source_hash.as_ref()?.as_str(),
        "remove_path": remove.normalized_destination.as_ref()?,
        "keep_path": keep.normalized_destination.as_ref(),
    });
    Some(serde_json::json!({
        "id": remove.asset_id.as_ref()?.as_str(),
        "evidence": ContentHash::digest(evidence.to_string().as_bytes()).as_str(),
    }))
}

pub(crate) fn dashboard_duplicate_removal<'a>(
    report: &'a ScanReport,
    id: &AssetId,
    tool: &HarnessId,
    evidence: &ContentHash,
) -> Result<(&'a ScanEntry, String), CliError> {
    groups(report)
        .iter()
        .filter_map(DuplicateGroup::removal)
        .find_map(|(remove, keep)| {
            (remove.asset_id.as_ref() == Some(id)
                && &remove.harness == tool
                && duplicate_cleanup((remove, keep))?["evidence"].as_str()
                    == Some(evidence.as_str()))
            .then(|| (remove, location(keep)))
        })
        .ok_or_else(stale)
}

pub(super) struct DuplicateGroup<'a> {
    name: &'a str,
    copies: Vec<&'a ScanEntry>,
}

pub(super) fn groups(report: &ScanReport) -> Vec<DuplicateGroup<'_>> {
    let observations: BTreeMap<_, _> = report
        .observations()
        .iter()
        .filter_map(|observation| match observation {
            ObservedCandidate::Accepted(candidate) => Some((candidate.observation_id(), candidate)),
            ObservedCandidate::Failed(_) => None,
        })
        .collect();
    let mut by_tool_and_name = BTreeMap::<_, Vec<&ScanEntry>>::new();
    for entry in &report.entries {
        let Some((name, candidate)) = entry.native_id.as_deref().zip(
            entry
                .observation_id
                .as_ref()
                .and_then(|id| observations.get(id)),
        ) else {
            continue;
        };
        let copies = by_tool_and_name.entry((&entry.harness, name)).or_default();
        if !copies.iter().any(|other| {
            entry.observation_id == other.observation_id
                || other
                    .observation_id
                    .as_ref()
                    .and_then(|id| observations.get(id))
                    .is_some_and(|other| candidate.shares_captured_path(other))
        }) {
            copies.push(entry);
        }
    }
    by_tool_and_name
        .into_iter()
        .filter_map(|((_, name), copies)| {
            (copies.len() > 1).then_some(DuplicateGroup { name, copies })
        })
        .collect()
}

impl<'a> DuplicateGroup<'a> {
    fn identical(&self) -> bool {
        let hash = self.copies[0].exact_source_hash.as_ref();
        hash.is_some()
            && self
                .copies
                .iter()
                .all(|copy| copy.exact_source_hash.as_ref() == hash)
    }

    fn removal(&self) -> Option<(&'a ScanEntry, &'a ScanEntry)> {
        if !self.identical() {
            return None;
        }
        // A native Pi/OpenCode placement only serves that tool. Keep the shared
        // folder so another tool can continue to discover the same bytes.
        let remove = self.copies.iter().copied().find(|copy| {
            matches!(copy.harness, HarnessId::Pi | HarnessId::OpenCode)
                && copy.scope == HarnessScope::User
                && copy.root_tier == Some(RootTier::User)
                && unchanged_managed(copy)
        })?;
        let keep = self.copies.iter().copied().find(|copy| {
            copy.root_tier == Some(RootTier::Compatibility)
                && copy.scope == remove.scope
                && (unchanged_managed(copy)
                    || copy.receipt_id.is_none()
                        && matches!(
                            copy.classification,
                            ScanClassification::Unmanaged
                                | ScanClassification::ConflictingDuplicate
                        ))
        })?;
        Some((remove, keep))
    }
}

fn unchanged_managed(copy: &ScanEntry) -> bool {
    // Scan may classify both copies as conflicting before it displays ownership.
    // The receipt and full capture hashes still establish the unchanged state.
    matches!(
        copy.classification,
        ScanClassification::ManagedUnchanged | ScanClassification::ConflictingDuplicate
    ) && copy.receipt_id.is_some()
        && copy.normalized_destination.is_some()
        && copy.asset_id.is_some()
        && copy
            .receipt_rendered_hash
            .as_ref()
            .is_some_and(|hash| copy.exact_source_hash.as_ref() == Some(hash))
}

pub(super) fn review(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    groups: &[DuplicateGroup<'_>],
) -> Result<Option<usize>, CliError> {
    let mut start = 0;
    loop {
        let end = (start + PAGE_SIZE).min(groups.len());
        dialog.hint("These tools can see multiple copies with the same name. Settings and project context can affect which copy loads.")?;
        let mut choices = groups[start..end]
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let detail = if group.identical() {
                    "identical copies"
                } else {
                    "contents differ"
                };
                (
                    b'1' + u8::try_from(index).expect("fixed page size"),
                    format!(
                        "{} · {} · {detail}",
                        safe(group.name),
                        group.copies[0].harness.as_str()
                    ),
                )
            })
            .collect::<Vec<_>>();
        choices.insert(0, (b'b', "Back".to_owned()));
        if end < groups.len() {
            choices.push((b'n', "Next page".to_owned()));
        }
        if start > 0 {
            choices.push((b'p', "Previous page".to_owned()));
        }
        choices.push((b'q', "Quit".to_owned()));
        match navigation::choose(dialog, "Review duplicate skills", &choices, 0)? {
            b'b' => return Ok(None),
            b'n' => start = end,
            b'p' => start -= PAGE_SIZE,
            b'q' => return Err(super::cancelled()),
            key => {
                let index = start + usize::from(key - b'1');
                let group = &groups[index];
                dialog.heading(&format!(
                    "{} · {}",
                    safe(group.name),
                    group.copies[0].harness.as_str()
                ))?;
                for copy in group.copies.iter().take(PAGE_SIZE) {
                    let label = if unchanged_managed(copy) {
                        "managed by Kitrove"
                    } else if copy.receipt_rendered_hash.is_some() {
                        "managed copy with local edits"
                    } else {
                        "outside Kitrove's management"
                    };
                    dialog.say(&format!("  {} · {label}", location(copy)))?;
                }
                if group.copies.len() > PAGE_SIZE {
                    dialog
                        .hint("Use kitrove scan --verbose to inspect the remaining locations.")?;
                }
                let mut actions = vec![(b'b', "Back")];
                if group.removal().is_some() {
                    actions.push((b'c', "Preview cleanup"));
                } else if group.identical() {
                    dialog.hint("Guided cleanup is available for unchanged user-level copies managed by Kitrove when an identical copy is in a shared folder.")?;
                } else {
                    dialog.hint("Review the different copies before deciding which to keep.")?;
                }
                actions.push((b'q', "Quit"));
                match navigation::choose(dialog, "Duplicate copies", &actions, 0)? {
                    b'c' => return Ok(Some(index)),
                    b'q' => return Err(super::cancelled()),
                    _ => {}
                }
            }
        }
    }
}

pub(super) fn clean(
    dialog: &mut Dialog<impl PromptInput, impl Write>,
    group: &DuplicateGroup<'_>,
    selection: &ScanArgs,
    registry: &PolicyRegistry,
) -> Result<bool, CliError> {
    let (remove, keep) = group.removal().ok_or_else(stale)?;
    let environment = resolve_required_environment_root(selection.environment.as_deref())?;
    let mut args = RemoveArgs {
        asset_id: remove.asset_id.clone().ok_or_else(stale)?,
        target: remove.harness.clone(),
        scope: remove.scope,
        project_root: selection.project_root.clone(),
        environment: Some(environment.clone()),
        json: false,
        approval: ApprovalMode::Preview,
    };
    let destination = remove.normalized_destination.as_deref().ok_or_else(stale)?;
    let digest = preview_exact_skill_removal(
        &args,
        remove.receipt_id.as_ref().ok_or_else(stale)?,
        destination,
    )?;
    dialog.heading("Duplicate cleanup preview")?;
    dialog.say(&format!(
        "  Remove: {}\n  Keep: {}",
        safe(destination),
        location(keep)
    ))?;
    dialog.hint(
        "The saved skill stays in the collection. This only removes the previewed tool copy.",
    )?;
    if navigation::choose_with_approval(
        dialog,
        "Remove the managed duplicate?",
        &[(b'n', "Back"), (b'y', "Remove this copy")],
        0,
        b'y',
    )? != b'y'
    {
        return Ok(false);
    }
    let mut selection = selection.clone();
    selection.environment = Some(environment);
    let refreshed = scan_report(selection, registry)?;
    if !groups(&refreshed).iter().any(|group| {
        group
            .removal()
            .is_some_and(|(a, b)| a == remove && b == keep)
    }) {
        return Err(stale());
    }
    args.approval = ApprovalMode::Confirm(digest);
    run_remove(args, |_| false)?;
    Ok(true)
}

fn stale() -> CliError {
    CliError::new(
        "scan.duplicate_changed",
        "the duplicate copies changed; scan again before removing anything",
    )
}

fn location(entry: &ScanEntry) -> String {
    let relative = entry.source_relative_path.as_deref().unwrap_or_default();
    let root = entry.logical_root.as_ref().map_or("", |root| root.as_str());
    let folder = match root {
        "codex.user.skills" | "pi.user.compatibility.skills" | "opencode.user.agents.skills" => {
            "~/.agents/skills"
        }
        "claude.user.skills" | "opencode.user.claude.skills" => "~/.claude/skills",
        "pi.user.native.skills" => "~/.pi/agent/skills",
        "opencode.user.native.skills" => "~/.config/opencode/skills",
        _ => root,
    };
    format!("{}/{}", safe(folder), safe(relative))
}
