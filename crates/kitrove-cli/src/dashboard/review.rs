use std::path::Path;

use kitrove_adapter_api::ScopeSelection;
use kitrove_agent_skills::{CaptureLimits, assess_portable_tree_risk};
use kitrove_core::{
    PolicyRegistry, RenderedSkill, ScanClassification, capture_skill_destination,
    derive_manifest_revision,
};
use kitrove_model::{
    AssetId, AssetKind, EnvironmentManifest, HarnessId, HarnessScope, NormalizedDestination,
    PortablePath, Revision,
};
use serde_json::{Value, json};

use crate::args::{AdoptArgs, ApprovalMode, CliError, MaterializeArgs, ScanArgs};
use crate::portable::load_manifest;
use crate::scan::{inspect_local_receipts, resolve_materialization_anchor, scan_report};
use crate::scan_display::safe;

pub(super) fn read(
    root: &Path,
    id: &AssetId,
    tool: &HarnessId,
    args: &MaterializeArgs,
) -> Result<Value, CliError> {
    let manifest = load_manifest(root)?;
    let asset = manifest
        .assets
        .get(id)
        .filter(|asset| asset.kind == AssetKind::Skill)
        .ok_or_else(super::invalid_request)?;
    let (rendered, destination) = target(root, &manifest, id, tool, args)?;
    let inspected = inspect_local_receipts();
    let receipt =
        crate::setup::select_skill_receipt(inspected.as_ref(), id, tool, args.scope, &destination);
    let Ok(current) =
        capture_skill_destination(Path::new(destination.as_str()), CaptureLimits::default())
    else {
        return Ok(json!({"state":"unverified", "destination":safe(destination.as_str())}));
    };
    let state = match (receipt, &current) {
        (Err(()), _) => "unverified",
        (Ok(None), None) => "absent",
        (Ok(None), Some(_)) => "unmanaged",
        (Ok(Some(_)), None) => "missing",
        (Ok(Some(receipt)), Some(copy)) => match (
            receipt.source_hash != asset.content_hash,
            receipt.rendered_hash != copy.exact_source_hash,
        ) {
            (false, false) => "current",
            (true, false) => "saved_changed",
            (false, true) => "tool_changed",
            (true, true) => "both_changed",
        },
    };
    let revision = manifest_revision(&manifest)?;
    let can_collect_edit = state == "tool_changed"
        && receipt.is_ok_and(|receipt| {
            receipt.is_some_and(|receipt| receipt.environment_revision == revision)
        });
    let mut files = None;
    let mut supporting = None;
    if let Some(copy) = current {
        let tool_path =
            PortablePath::parse(&copy.original_document_name).expect("captured document");
        let saved_path = PortablePath::parse(rendered.document_name()).expect("rendered document");
        let left = &copy.exact.files;
        let right = &rendered.tree().files;
        supporting = Some(
            left.iter()
                .filter(|(path, file)| **path != tool_path && right.get(*path) != Some(*file))
                .count()
                + right
                    .keys()
                    .filter(|path| **path != saved_path && !left.contains_key(*path))
                    .count(),
        );
        if assess_portable_tree_risk(&copy.exact).is_ok()
            && assess_portable_tree_risk(rendered.tree()).is_ok()
        {
            files = excerpt(&left[&tool_path].bytes, &right[&saved_path].bytes);
        }
    }
    Ok(
        json!({"state":state, "destination":safe(destination.as_str()), "excerpt":files,
        "supporting_changes":supporting, "can_collect_edit":can_collect_edit}),
    )
}

fn target(
    root: &Path,
    manifest: &EnvironmentManifest,
    id: &AssetId,
    tool: &HarnessId,
    args: &MaterializeArgs,
) -> Result<(RenderedSkill, NormalizedDestination), CliError> {
    let object =
        kitrove_core::load_portable_skill_object(manifest, id, root, CaptureLimits::default())
            .map_err(|error| CliError::new(error.code(), error.message()))?;
    let policy = crate::adapters::target_policy(tool, args.scope)?;
    let anchor = resolve_materialization_anchor(args.scope, args.project_root.as_deref())?;
    let rendered = kitrove_core::render_portable_skill(&object, &policy)
        .map_err(|error| CliError::new(error.code(), error.message()))?;
    let destination =
        kitrove_core::resolve_target_destination(&anchor, &policy, rendered.package_name())
            .map_err(|error| CliError::new(error.code(), error.message()))?;
    Ok((rendered, destination))
}

fn manifest_revision(manifest: &EnvironmentManifest) -> Result<Revision, CliError> {
    derive_manifest_revision(manifest).map_err(|_| {
        CliError::new(
            "ui.collection_revision",
            "Kitrove could not verify the collection revision.",
        )
    })
}

fn excerpt(left: &[u8], right: &[u8]) -> Option<Value> {
    if left.len() > 8192 || right.len() > 8192 {
        return None;
    }
    let (left, right) = (
        std::str::from_utf8(left).ok()?,
        std::str::from_utf8(right).ok()?,
    );
    let before: Vec<_> = left.split_inclusive('\n').collect();
    let after: Vec<_> = right.split_inclusive('\n').collect();
    let first = before
        .iter()
        .zip(&after)
        .take_while(|(a, b)| a == b)
        .count();
    let last = before[first..]
        .iter()
        .rev()
        .zip(after[first..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let side = |lines: &[&str]| {
        let parts = &lines[first..lines.len() - last];
        let excerpt: Vec<_> = parts
            .iter()
            .take(12)
            .map(|line| {
                safe(line.trim_end_matches('\n'))
                    .chars()
                    .take(180)
                    .collect::<String>()
            })
            .collect();
        json!({"lines":excerpt, "omitted": parts.len().saturating_sub(12)})
    };
    Some(json!({"start":first + 1, "tool":side(&before), "saved":side(&after)}))
}

pub(super) fn update_from_tool(
    root: &Path,
    scan: &ScanArgs,
    registry: &PolicyRegistry,
    id: AssetId,
    tool: HarnessId,
    arguments: &MaterializeArgs,
    approval: ApprovalMode,
) -> Result<AdoptArgs, CliError> {
    let manifest = load_manifest(root)?;
    let revision = manifest
        .assets
        .get(&id)
        .filter(|asset| asset.kind == AssetKind::Skill)
        .map(|asset| asset.content_hash.clone())
        .ok_or_else(super::invalid_request)?;
    let scope = arguments.scope;
    let (_, destination) = target(root, &manifest, &id, &tool, arguments)?;
    let inspected = inspect_local_receipts();
    let base = manifest_revision(&manifest)?;
    let receipt = crate::setup::select_skill_receipt(
        inspected.as_ref(), &id, &tool, scope, &destination,
    )
    .ok().flatten()
    .filter(|receipt| receipt.source_hash == revision && receipt.environment_revision == base)
    .ok_or_else(|| CliError::new(
        "ui.update_receipt_stale",
        "Kitrove can compare these copies but cannot collect this edit against the current collection revision. Both copies were left in place.",
    ))?;
    let receipt_id = receipt.receipt_id().map_err(|_| super::invalid_request())?;
    let mut selection = scan.clone();
    selection.harnesses = [tool.clone()].into_iter().collect();
    selection.scope = match scope {
        HarnessScope::User => ScopeSelection::User,
        HarnessScope::Project => ScopeSelection::Project,
    };
    let report = scan_report(selection.clone(), registry)?;
    let eligible: Vec<_> = report
        .entries
        .iter()
        .filter(|row| {
            row.harness == tool
                && row.scope == scope
                && row.asset_id.as_ref() == Some(&id)
                && row.receipt_id.as_ref() == Some(&receipt_id)
                && row.normalized_destination.as_deref() == Some(destination.as_str())
                && row.classification == ScanClassification::ManagedModified
        })
        .filter_map(|row| row.observation_id.as_ref())
        .collect();
    let [observation] = eligible.as_slice() else {
        return Err(CliError::new(
            "ui.update_source_changed",
            "No single eligible edited managed copy was found. Review current copies again.",
        ));
    };
    Ok(AdoptArgs {
        approval,
        observation_id: observation.as_str().to_owned(),
        asset_id: None,
        update_asset_id: Some(id),
        expected_prior: Some(revision),
        binding: None,
        harnesses: selection.harnesses,
        scope: selection.scope,
        project_root: selection.project_root,
        roots: Vec::new(),
        environment: selection.environment,
        json: true,
    })
}
