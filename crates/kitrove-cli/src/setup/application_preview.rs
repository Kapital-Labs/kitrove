//! Human presentation of existing plans, fidelity and read-only discovery observations.
use super::*;
use kitrove_model::EnvironmentManifest;
use serde_json::Value;

fn plan_items(value: &Value) -> Vec<&Value> {
    value
        .get("items")
        .and_then(Value::as_array)
        .map_or_else(|| vec![value], |items| items.iter().collect())
}

fn page<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    items: &[&Value],
) -> Result<(), CliError> {
    for item in items {
        let action = match item["disposition"].as_str().unwrap_or("") {
            "install" => "Add",
            "no_op" => "Already current (managed)",
            "restore" => "Restore managed copy",
            "managed_update" => "Update managed copy",
            _ => "Review",
        };
        let id = item["asset_id"].as_str().unwrap_or("shared document");
        let tool = item["target"].as_str().unwrap_or("");
        let destination = item["destination"]
            .as_str()
            .or_else(|| item["relative_destination"].as_str())
            .unwrap_or("see full details");
        dialog.say(&format!(
            "  {action}: {} {}\n    {}",
            safe(id),
            safe(tool),
            safe(destination)
        ))?;
        if let Some(effect) = item["effect"].as_str() {
            dialog.warning(&safe(effect))?;
        }
        for key in ["entries", "regions"] {
            if let Some(entries) = item[key].as_array() {
                for entry in entries {
                    let operation = entry["operation"]
                        .as_str()
                        .or_else(|| entry["disposition"].as_str())
                        .unwrap_or("review");
                    let targets = entry["target"].as_str().map(safe).unwrap_or_else(|| {
                        entry["targets"]
                            .as_array()
                            .map_or_else(String::new, |values| {
                                values
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(safe)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                    });
                    let native = entry["native_name"]
                        .as_str()
                        .map_or_else(String::new, |name| format!(" [{}]", safe(name)));
                    dialog.detail(&format!(
                        "    {}: {}{native} → {targets}",
                        safe(operation),
                        safe(entry["asset_id"].as_str().unwrap_or("item"))
                    ))?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn confirm<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    encoded: &str,
) -> Result<bool, CliError> {
    let value: Value = serde_json::from_str(encoded).map_err(|_| io_error())?;
    let items = plan_items(&value);
    let shared = value["shared_skills"].as_array();
    let current = items
        .iter()
        .filter(|item| item["disposition"] == "no_op")
        .count();
    // Connection effects stay visible even if their document is on a later page.
    let mut removals = 0;
    for item in &items {
        if let Some(effect) = item["effect"].as_str() {
            dialog.warning(&safe(effect))?;
        }
        for key in ["regions", "entries"] {
            if let Some(entries) = item[key].as_array() {
                removals += entries
                    .iter()
                    .filter(|entry| {
                        entry["operation"].as_str() == Some("remove")
                            || entry["disposition"].as_str() == Some("remove")
                    })
                    .count();
            }
        }
    }
    if removals > 0 {
        dialog.warning(&format!("This plan removes {removals} previously managed regions or entries as part of the update. Review the pages or full plan details before approving."))?;
    }
    let mut start = 0;
    loop {
        let end = (start + 12).min(items.len());
        dialog.heading("Add to tools — preview (no writes)")?;
        if let Some(shared) = shared {
            let noun = if shared.len() == 1 { "copy" } else { "copies" };
            dialog.say(&format!(
                "{} extra {noun} skipped · the selected tools can discover these skills in a shared folder",
                shared.len(),
            ))?;
            dialog.hint("Use Full plan details to see where each shared copy will live. Tool settings can affect discovery.")?;
        }
        if current > 0 {
            let noun = if current == 1 {
                "destination"
            } else {
                "destinations"
            };
            dialog.say(&format!("{current} {noun} already current"))?;
        }
        dialog.say(&format!(
            "{} destinations · showing {}–{end}",
            items.len(),
            if items.is_empty() { 0 } else { start + 1 }
        ))?;
        page(dialog, &items[start..end])?;
        let mut choices = vec![
            (b'n', "Back".to_owned()),
            (
                b'y',
                format!("Add to all {} previewed destinations", items.len()),
            ),
            (b'd', "Full plan details".to_owned()),
        ];
        if end < items.len() {
            choices.push((b']', "Next page".to_owned()));
        }
        if start > 0 {
            choices.push((b'[', "Previous page".to_owned()));
        }
        choices.push((b'q', "Quit".to_owned()));
        match super::navigation::choose_with_approval(
            dialog,
            "Add the previewed items?",
            &choices,
            0,
            b'y',
        )? {
            b'y' => return Ok(true),
            b'd' => dialog.summary(encoded)?,
            b']' => start = end,
            b'[' => start = start.saturating_sub(12),
            b'q' => return Err(cancelled()),
            _ => return Ok(false),
        }
    }
}

pub(super) fn compatibility<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    manifest: &EnvironmentManifest,
    assets: &BTreeSet<AssetId>,
    targets: &BTreeSet<HarnessId>,
) -> Result<(), CliError> {
    for id in assets {
        for target in targets {
            if let Some(result) = manifest.assets[id].compatibility.get(target)
                && (!matches!(
                    result.fidelity(),
                    kitrove_model::Fidelity::Native | kitrove_model::Fidelity::Portable
                ) || !result.reasons().is_empty())
            {
                dialog.say(&format!(
                    "Collection fidelity: {} → {}: {:?}",
                    safe(id.as_str()),
                    target.as_str(),
                    result.fidelity()
                ))?;
                for reason in result.reasons() {
                    dialog.detail(&format!(
                        "  {}: {}",
                        safe(&reason.code),
                        safe(&reason.message)
                    ))?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn discovery<R: PromptInput, W: Write>(
    dialog: &mut Dialog<R, W>,
    root: &std::path::Path,
    manifest: &EnvironmentManifest,
    assets: &BTreeSet<AssetId>,
    args: &MaterializeArgs,
) -> Result<(), CliError> {
    let report = match discovery_report(root, args) {
        Ok(report) => report,
        Err(error) => return dialog.warning(&format!("Other discovery locations were not verified [{}]. The exact destination plan still governs writes.", error.code)),
    };
    let observed = assets
        .iter()
        .filter(|&id| {
            manifest.assets[id].kind == kitrove_model::AssetKind::Skill
                && report.entries.iter().any(|entry| {
                    name(entry) == id.as_str()
                        && !(entry.classification
                            == kitrove_core::ScanClassification::ManagedUnchanged
                            && entry.asset_id.as_ref() == Some(id))
                })
        })
        .count();
    if observed > 0 {
        let noun = if observed == 1 { "skill" } else { "skills" };
        dialog.warning(&format!(
            "Found {observed} selected {noun} with the same name in tool search folders. The tool chooses which copy loads."
        ))?;
        if args.targets.len() == 1 && args.targets.contains(&HarnessId::OpenCode) {
            dialog.hint("OpenCode may already discover Claude and shared skills. Adding additional managed copies in the OpenCode destination creates separate definitions; matching IDs may override the existing ones.")?;
        }
        dialog.hint(
            "Use kitrove scan --verbose with the same tool and scope to see the other copies.",
        )?;
    }
    Ok(())
}

pub(super) fn pi_shared_skill_names(
    root: &std::path::Path,
    args: &MaterializeArgs,
) -> Result<BTreeSet<String>, CliError> {
    if args.targets.len() != 1 || !args.targets.contains(&HarnessId::Pi) {
        return Ok(BTreeSet::new());
    }
    Ok(discovery_report(root, args)?
        .entries
        .into_iter()
        .filter(|entry| {
            entry.root_tier == Some(kitrove_adapter_api::RootTier::Compatibility)
                && entry.exact_source_hash.is_some()
        })
        .filter_map(|entry| entry.native_id)
        .collect())
}

fn discovery_report(
    root: &std::path::Path,
    args: &MaterializeArgs,
) -> Result<kitrove_core::ScanReport, CliError> {
    scan_report(
        ScanArgs {
            harnesses: args.targets.clone(),
            scope: if args.scope == HarnessScope::Project {
                ScopeSelection::Project
            } else {
                ScopeSelection::User
            },
            project_root: args.project_root.clone(),
            roots: Vec::new(),
            environment: Some(root.to_owned()),
            json: false,
            verbose: false,
        },
        &crate::registry::try_tier_one_registry().map_err(|_| io_error())?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_selector_pages_and_defaults_to_back() {
        let items = (1..=13)
            .map(|id| serde_json::json!({"asset_id": format!("skill-{id}"), "disposition": "install"}))
            .collect::<Vec<_>>();
        let plan = serde_json::json!({"items": items}).to_string();
        let mut dialog = Dialog {
            input: io::Cursor::new(b"]\n[\n\n"),
            output: Vec::new(),
            color: false,
            terminal_input: false,
        };

        assert!(!confirm(&mut dialog, &plan).unwrap());
        let output = String::from_utf8(dialog.output).unwrap();
        assert_eq!(output.matches("showing 1–12").count(), 2);
        assert!(output.contains("showing 13–13"));
        assert!(output.contains("> [n] Back"));
    }
}
