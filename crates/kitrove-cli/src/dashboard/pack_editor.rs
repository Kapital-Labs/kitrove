use std::{collections::BTreeSet, path::Path};

use kitrove_model::{AssetId, ContentHash, Source};
use serde_json::Value;

use crate::{
    args::{ApprovalMode, CliError, PackCreateArgs, PackUpdateArgs},
    pack::{run_pack_create, run_pack_update},
    portable::{CompletedCommand, load_manifest},
};

use super::{asset_id, decode, invalid_request};

const MAX_CHANGES: usize = 20;

pub(super) fn create(
    root: &Path,
    id: &str,
    fields: &[&str],
    approval: ApprovalMode,
) -> Result<Value, CliError> {
    bounded(fields)?;
    let members: BTreeSet<_> = fields
        .iter()
        .map(|field| asset_id(field))
        .collect::<Result<_, _>>()?;
    if members.len() != fields.len() {
        return Err(invalid_request());
    }
    let completed = run_pack_create(
        PackCreateArgs {
            authored: true,
            pack_id: asset_id(id)?,
            members,
            environment: Some(root.to_path_buf()),
            json: true,
            approval,
        },
        |_| false,
    )?;
    approval_result(completed)
}

pub(super) fn update(
    root: &Path,
    id: &str,
    revision: &str,
    changes: &[&str],
    approval: ApprovalMode,
) -> Result<Value, CliError> {
    bounded(changes)?;
    let pack_id = asset_id(id)?;
    let expected_prior = ContentHash::parse(revision).map_err(|_| invalid_request())?;
    let manifest = load_manifest(root)?;
    let pack = manifest.packs.get(&pack_id).ok_or_else(|| {
        CliError::new(
            "pack_update.pack_missing",
            "The saved pack no longer exists.",
        )
    })?;
    if pack.content_hash != expected_prior {
        return Err(CliError::new(
            "pack_update.expected_prior_mismatch",
            "The pack changed. Open its current revision before editing.",
        ));
    }
    if pack.source != Source::AuthoredPack {
        return Err(CliError::new(
            "ui.pack_not_authored",
            "Only authored packs can be edited here.",
        ));
    }
    let mut members: BTreeSet<AssetId> = pack.members.keys().cloned().collect();
    let mut seen = BTreeSet::new();
    for change in changes {
        let (operation, id) = change.split_once(':').ok_or_else(invalid_request)?;
        let id = asset_id(id)?;
        if !seen.insert(id.clone()) {
            return Err(invalid_request());
        }
        let changed = match operation {
            "a" => members.insert(id),
            "r" => members.remove(&id),
            _ => return Err(invalid_request()),
        };
        if !changed {
            return Err(invalid_request());
        }
    }
    let completed = run_pack_update(
        PackUpdateArgs {
            pack_id,
            expected_prior,
            members,
            environment: Some(root.to_path_buf()),
            json: true,
            approval,
        },
        |_| false,
    )?;
    approval_result(completed)
}

fn bounded(entries: &[&str]) -> Result<(), CliError> {
    if entries.is_empty() || entries.len() > MAX_CHANGES {
        return Err(invalid_request());
    }
    Ok(())
}

fn approval_result(completed: CompletedCommand) -> Result<Value, CliError> {
    let mut result = decode(completed)?;
    result["plan_digest"] = result["digest"].clone();
    Ok(result)
}
