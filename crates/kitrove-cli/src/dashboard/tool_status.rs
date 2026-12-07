//! A read-only projection of the scan and validated receipts, never a placement plan.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use kitrove_adapter_api::{FindingSeverity, FindingSubject, ObservationId, ScopeSelection};
use kitrove_core::{
    AcceptedObservedCandidate, ObservedCandidate, PolicyRegistry, ScanClassification, ScanEntry,
    ScanMode, ScanReport,
};
use kitrove_model::{
    Asset, AssetId, AssetKind, ContentHash, Fidelity, HarnessId, HarnessScope, ReceiptId,
};
use serde_json::{Value, json};

use crate::args::{CliError, ScanArgs};
use crate::portable::load_manifest;
use crate::scan::{inspect_local_receipts, scan_report};
use crate::scan_display::safe;

type Entries<'a, K> = BTreeMap<(HarnessId, K), Vec<&'a ScanEntry>>;
type Observations<'a> = BTreeMap<&'a ObservationId, &'a AcceptedObservedCandidate>;

pub(super) fn read(
    root: &Path,
    scan: &ScanArgs,
    registry: &PolicyRegistry,
    scope: HarnessScope,
) -> Result<Value, CliError> {
    let manifest = load_manifest(root)?;
    let mut scan = scan.clone();
    scan.scope = match scope {
        HarnessScope::User => ScopeSelection::User,
        HarnessScope::Project => ScopeSelection::Project,
    };
    let report = scan_report(scan.clone(), registry)?;
    let receipts = inspect_local_receipts();
    if load_manifest(root)? != manifest {
        return Err(CliError::new(
            "ui.scan_stale",
            "The collection changed during the scan. Refresh to check it again.",
        ));
    }

    let mut placements = Placements::new(&report, scope);
    if let Some(receipts) = &receipts {
        placements.receipts.extend(
            receipts
                .valid
                .iter()
                .map(|record| (&record.receipt_id, &record.receipt)),
        );
    }
    let rows: Vec<_> = manifest
        .assets
        .values()
        .filter(|asset| asset.kind == AssetKind::Skill)
        .map(|asset| {
            let cells = scan
                .harnesses
                .iter()
                .map(|tool| placements.cell(asset, tool));
            json!({"id": asset.id.as_str(), "cells": cells.collect::<Vec<_>>()})
        })
        .collect();
    let limited = report.mode != ScanMode::Classified
        || report.findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Attention
                && (finding.code.starts_with("scan.receipt_")
                    || finding.code.starts_with("scan.policy_")
                    || matches!(finding.subject, FindingSubject::Root(_)))
        })
        || report.entries.iter().any(|entry| {
            entry.observation_id.is_none()
                && entry.asset_id.is_none()
                && entry
                    .findings
                    .iter()
                    .any(|finding| finding.severity == FindingSeverity::Attention)
        });
    Ok(json!({"rows": rows, "limited": limited, "scope": scope.as_str()}))
}

struct Placements<'a> {
    names: Entries<'a, &'a str>,
    variants: Entries<'a, &'a ContentHash>,
    assets: BTreeMap<&'a AssetId, Vec<&'a ScanEntry>>,
    observations: Observations<'a>,
    receipts: BTreeMap<&'a ReceiptId, &'a kitrove_model::DeploymentReceipt>,
}

impl<'a> Placements<'a> {
    fn new(report: &'a ScanReport, scope: HarnessScope) -> Self {
        let mut result = Self {
            names: BTreeMap::new(),
            variants: BTreeMap::new(),
            assets: BTreeMap::new(),
            observations: report
                .observations()
                .iter()
                .filter_map(|entry| match entry {
                    ObservedCandidate::Accepted(candidate) => {
                        Some((candidate.observation_id(), candidate.as_ref()))
                    }
                    ObservedCandidate::Failed(_) => None,
                })
                .collect(),
            receipts: BTreeMap::new(),
        };
        for entry in report.entries.iter().filter(|entry| entry.scope == scope) {
            if let Some(name) = &entry.native_id {
                result
                    .names
                    .entry((entry.harness.clone(), name))
                    .or_default()
                    .push(entry);
            }
            if let Some(hash) = &entry.portable_hash {
                result
                    .variants
                    .entry((entry.harness.clone(), hash))
                    .or_default()
                    .push(entry);
            }
            if let Some(id) = &entry.asset_id {
                result.assets.entry(id).or_default().push(entry);
            }
        }
        result
    }

    fn cell(&self, asset: &Asset, tool: &HarnessId) -> Value {
        let owners = self.assets.get(&asset.id).map_or(&[][..], Vec::as_slice);
        let names: BTreeSet<_> = std::iter::once(asset.id.as_str())
            .chain(owners.iter().filter_map(|entry| entry.native_id.as_deref()))
            .collect();
        let candidates = owners
            .iter()
            .copied()
            .filter(|entry| &entry.harness == tool)
            .chain(names.into_iter().flat_map(|name| {
                self.names
                    .get(&(tool.clone(), name))
                    .into_iter()
                    .flatten()
                    .copied()
            }))
            .chain(asset.portable.as_ref().into_iter().flat_map(|portable| {
                self.variants
                    .get(&(tool.clone(), &portable.object_hash))
                    .into_iter()
                    .flatten()
                    .copied()
            }));
        let mut copies: Vec<&ScanEntry> = Vec::new();
        for entry in candidates {
            if !copies
                .iter()
                .any(|other| std::ptr::eq(*other, entry) || self.same_copy(other, entry))
            {
                copies.push(entry);
            }
        }
        let mut managed = None;
        let mut shared = None;
        let mut missing = false;
        let mut unknown = false;
        let mut edited = false;
        let mut saved_changed = false;
        let mut observed = 0;
        let mut evidence = Vec::new();
        for entry in copies {
            let owner = if entry.asset_id.as_ref() == Some(&asset.id) {
                Some(entry)
            } else {
                owners
                    .iter()
                    .copied()
                    .find(|owner| owner.receipt_id.is_some() && self.same_copy(owner, entry))
            };
            let kind = match owner {
                Some(owner) if owner.classification == ScanClassification::MissingManaged => {
                    missing = true;
                    "missing"
                }
                Some(owner) if owner.classification == ScanClassification::Unknown => {
                    unknown = true;
                    "unverified"
                }
                Some(owner) => {
                    observed += 1;
                    if let Some(receipt) = self.verified_receipt(owner) {
                        saved_changed |= receipt.source_hash != asset.content_hash;
                        edited |= owner.exact_source_hash.as_ref() != Some(&receipt.rendered_hash);
                        if &owner.harness == tool {
                            managed = Some(owner);
                            "managed"
                        } else {
                            shared = Some(owner);
                            "shared"
                        }
                    } else {
                        unknown = true;
                        "unverified"
                    }
                }
                None => {
                    observed += usize::from(entry.exact_source_hash.is_some());
                    unknown |= entry.classification == ScanClassification::Unknown;
                    "outside"
                }
            };
            let path = owner
                .and_then(|entry| entry.normalized_destination.as_deref())
                .map(safe);
            let location = entry.logical_root.as_ref().map(|root| root.as_str());
            evidence.push(json!({
                "kind": kind, "path": path, "root": location,
                "relative_path": entry.source_relative_path.as_deref().map(safe),
                "owner": owner.map(|entry| entry.harness.as_str()),
            }));
        }
        let (state, message) = if observed > 1 {
            (
                "duplicates",
                "More than one distinct copy was observed in this tool’s search folders.",
            )
        } else if missing {
            (
                "missing",
                "Kitrove recorded a placement, but the managed copy is missing.",
            )
        } else if unknown {
            (
                "unverified",
                "Kitrove could not verify a copy or its recorded ownership.",
            )
        } else if edited {
            (
                "edited",
                if saved_changed {
                    "Both the saved skill and the managed copy changed after placement."
                } else {
                    "The managed copy changed after placement. Compare before updating."
                },
            )
        } else if saved_changed {
            (
                "update",
                "The saved skill has changed since the managed copy was placed.",
            )
        } else if managed.is_some() {
            (
                "managed",
                "The copy matches Kitrove’s placement receipt and saved skill revision.",
            )
        } else if shared.is_some() {
            (
                "shared",
                "This tool’s scan found the same physical copy managed for another tool.",
            )
        } else if observed > 0 {
            (
                "outside",
                "A matching name or bundle was observed without an exact placement receipt for this skill.",
            )
        } else if !asset.compatibility.get(tool).is_some_and(|result| {
            matches!(
                result.fidelity(),
                Fidelity::Native | Fidelity::Portable | Fidelity::Adapted
            )
        }) {
            (
                "incompatible",
                "The saved compatibility result does not permit placement in this tool.",
            )
        } else {
            (
                "not_seen",
                "No matching copy was observed in this scope. Preview to check placement.",
            )
        };
        let via = shared.map(|entry| entry.harness.as_str());
        let fidelity = asset
            .compatibility
            .get(tool)
            .map(kitrove_model::FidelityResult::fidelity);
        json!({"tool": tool.as_str(), "state": state, "message": message, "via": via, "fidelity": fidelity, "copies": evidence})
    }

    fn verified_receipt(&self, entry: &ScanEntry) -> Option<&kitrove_model::DeploymentReceipt> {
        let receipt = *self.receipts.get(entry.receipt_id.as_ref()?)?;
        (entry.asset_id.as_ref() == Some(&receipt.asset_id)
            && entry.harness == receipt.harness
            && entry.scope == receipt.scope
            && entry.receipt_rendered_hash.as_ref() == Some(&receipt.rendered_hash)
            && entry.normalized_destination.as_deref() == Some(receipt.destination.as_str()))
        .then_some(receipt)
    }

    fn same_copy(&self, first: &ScanEntry, second: &ScanEntry) -> bool {
        let evidence = |entry: &ScanEntry| self.observations.get(entry.observation_id.as_ref()?);
        evidence(first)
            .zip(evidence(second))
            .is_some_and(|(left, right)| left.shares_captured_source(right))
            || first.normalized_destination.is_some()
                && first.normalized_destination == second.normalized_destination
                && first.exact_source_hash == second.exact_source_hash
                && first.scope == second.scope
    }
}
