//! One tool, one scope, one explicitly selected set of skills.
use std::collections::BTreeSet;

use kitrove_model::{AssetId, ContentHash, HarnessId};
use serde_json::{Value, json};

use crate::args::{CliError, MaterializeArgs};
use crate::materialize::run_guided_plan;

use super::{asset_id, decode, invalid_request, ui_unavailable};

pub(super) const MAX_SKILLS: usize = 20;

pub(super) fn ids(fields: &[&str]) -> Result<BTreeSet<AssetId>, CliError> {
    if fields.is_empty() || fields.len() > MAX_SKILLS {
        return Err(invalid_request());
    }
    let skills: BTreeSet<_> = fields
        .iter()
        .map(|value| asset_id(value))
        .collect::<Result<_, _>>()?;
    if skills.len() != fields.len() {
        return Err(invalid_request());
    }
    Ok(skills)
}

pub(super) struct Review {
    pub report: Value,
    pub ready: Option<(MaterializeArgs, ContentHash)>,
}

pub(super) fn review(
    mut arguments: MaterializeArgs,
    tool: &HarnessId,
    grid: &Value,
) -> Result<Review, CliError> {
    let rows = grid["rows"].as_array().ok_or_else(ui_unavailable)?;
    let mut reviews = Vec::new();
    let mut skipped = Vec::new();
    let mut eligible = BTreeSet::new();
    for id in &arguments.assets {
        let cell = rows
            .iter()
            .find(|row| row["id"] == id.as_str())
            .and_then(|row| row["cells"].as_array())
            .and_then(|cells| cells.iter().find(|cell| cell["tool"] == tool.as_str()))
            .ok_or_else(invalid_request)?;
        match cell["state"].as_str() {
            Some("managed" | "shared") => {
                // Re-read this evidence on confirm as well, even though it grants no write.
                skipped.push(json!({"id":id, "state":cell["state"], "reason":cell["message"], "via":cell["via"]}));
            }
            Some("not_seen") => {
                eligible.insert(id.clone());
            }
            Some("update") if cell["via"].is_null() => {
                eligible.insert(id.clone());
            }
            Some("missing") if cell["copies"].as_array().is_some_and(|copies| {
                !copies.is_empty() && copies.iter().all(|copy| copy["kind"] == "missing")
            }) => {
                eligible.insert(id.clone());
            }
            Some("update") => reviews.push(json!({
                "id":id, "reason": "Update this shared copy from its own tool cell. This batch only changes the selected tool."
            })),
            Some("missing") => reviews.push(json!({
                "id":id, "reason": "A recorded copy is missing and another copy was observed. Review the existing copy first."
            })),
            _ => reviews.push(json!({"id":id, "reason":cell["message"]})),
        }
    }

    arguments.assets = eligible.clone();
    let mut plan = None;
    let mut conflict = None;
    if !eligible.is_empty() {
        match run_guided_plan(arguments.clone()).and_then(decode) {
            Ok(candidate) => plan = Some(candidate),
            Err(error) => {
                let in_batch: Vec<_> = eligible.iter().cloned().collect();
                for id in &in_batch {
                    let mut item = arguments.clone();
                    item.assets = BTreeSet::from([id.clone()]);
                    if let Err(blocked) = run_guided_plan(item) {
                        eligible.remove(id);
                        reviews.push(json!({"id":id, "reason":blocked.to_string()}));
                    }
                }
                if in_batch.len() == eligible.len() {
                    conflict = Some(error.to_string());
                    // No individual failure explains the combined failure. Require a new selection.
                    eligible.clear();
                }
            }
        }
    }

    let status = if !reviews.is_empty() || conflict.is_some() {
        "blocked"
    } else if plan.is_none() {
        "no_changes"
    } else {
        "ready"
    };
    let mut report = json!({
        "operation":"bulk_placement", "status":status, "tool":tool, "scope":arguments.scope,
        "skipped":skipped, "review":reviews, "conflict":conflict, "eligible":eligible,
        "plan": if status == "ready" { plan } else { None },
    });
    let ready = if status == "ready" {
        let core_digest = report["plan"]["batch_digest"]
            .as_str()
            .ok_or_else(ui_unavailable)?;
        let core_digest = ContentHash::parse(core_digest).map_err(|_| ui_unavailable())?;
        let review_digest =
            ContentHash::digest(format!("kitrove-dashboard-bulk-v1\0{report}").as_bytes());
        report["batch_digest"] = json!(review_digest);
        Some((arguments, core_digest))
    } else {
        None
    };
    Ok(Review { report, ready })
}
