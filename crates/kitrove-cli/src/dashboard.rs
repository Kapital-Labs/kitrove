//! A foreground dashboard bound to the numeric loopback address.
mod bulk;
mod http;
mod pack_editor;
mod review;
mod tool_status;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use kitrove_adapter_api::ScopeSelection;
use kitrove_core::{
    DashboardEvent, DashboardEventKind, DashboardPlacement, PolicyRegistry, append_dashboard_event,
    read_dashboard_history, render_scan_json,
};
use kitrove_model::{AssetId, ContentHash, HarnessId, HarnessScope, ReceiptId};
use serde_json::{Value, json};

use crate::args::{
    AdoptArgs, ApprovalMode, CliError, DashboardArgs, EnvironmentArgs, MaterializeArgs,
    PackAdoptArgs, PackDiscoverArgs, RemoveArgs, ScanArgs, SyncArgs, SyncRemoteArgs,
    TrustAuditArgs, tier_one_harnesses,
};
use crate::doctor::run_doctor;
use crate::materialize::{run_confirmed_guided_apply, run_guided_plan};
use crate::pack::{
    adopt_pack_at_revision, dashboard_pack_inspection, dashboard_saved_pack_inspection,
    run_pack_discover, run_pack_list,
};
use crate::portable::{CompletedCommand, load_manifest, run_adopt, run_status};
use crate::registry::try_tier_one_registry;
use crate::removal::{preview_checked_skill_removal, run_remove};
use crate::scan::{
    resolve_project_root_containing_working_directory, resolve_required_environment_root,
    resolve_required_state_root, scan_report, select_default_scan_collection,
};
use crate::sync::{run_exact_sync_apply, run_sync_plan};
use crate::trust::run_trust_audit;
use http::{Method, Request, Response};

const INDEX: &str = include_str!("dashboard/index.html");
const STYLE: &str = include_str!("dashboard/styles.css");
const SCRIPT: &str = include_str!("dashboard/app.js");

pub(crate) fn run(arguments: DashboardArgs) -> Result<(), CliError> {
    let sync_label = arguments
        .sync_remote
        .as_ref()
        .map(remote_label)
        .transpose()?;
    let project_root = arguments
        .project_root
        .as_deref()
        .map(resolve_project_root_containing_working_directory)
        .transpose()?;
    let mut scan = ScanArgs {
        harnesses: tier_one_harnesses(),
        scope: if project_root.is_some() {
            ScopeSelection::All
        } else {
            ScopeSelection::User
        },
        project_root,
        roots: Vec::new(),
        environment: arguments.environment,
        json: true,
        verbose: false,
    };
    select_default_scan_collection(&mut scan);
    scan.environment = match resolve_required_environment_root(scan.environment.as_deref()) {
        Ok(root) => Some(root),
        Err(error) if scan.environment.is_none() && error.code == "cli.environment_missing" => None,
        Err(error) => return Err(error),
    };
    let registry = try_tier_one_registry().map_err(|_| {
        CliError::new(
            "scan.registry_invalid",
            "the compiled policy registry is invalid",
        )
    })?;
    let mut random = [0u8; 24];
    getrandom::fill(&mut random).map_err(|_| ui_unavailable())?;
    let mut token = String::with_capacity(random.len() * 2);
    for byte in random {
        write!(token, "{byte:02x}").map_err(|_| ui_unavailable())?;
    }
    let mut dashboard = Dashboard {
        scan,
        registry,
        pack_remote: arguments
            .pack_folder
            .map(SyncRemoteArgs::Filesystem)
            .or_else(|| arguments.sync_remote.clone()),
        sync_remote: arguments.sync_remote,
        sync_label,
        pending: None,
    };
    http::serve(
        |origin| {
            let mut output = io::stdout().lock();
            writeln!(
                output,
                "Open Kitrove in your browser:\n{origin}/#{token}\n\nPress Ctrl+C to stop."
            )?;
            output.flush()
        },
        |request, origin| dashboard.respond(request, &token, origin),
    )
    .map_err(|_| ui_unavailable())
}

struct Dashboard {
    scan: ScanArgs,
    registry: PolicyRegistry,
    sync_remote: Option<SyncRemoteArgs>,
    sync_label: Option<Value>,
    pack_remote: Option<SyncRemoteArgs>,
    pending: Option<(String, ContentHash)>,
}

impl Dashboard {
    fn environment(&self) -> EnvironmentArgs {
        EnvironmentArgs {
            environment: self.scan.environment.clone(),
            json: true,
        }
    }

    fn root(&self) -> Result<&std::path::Path, CliError> {
        self.scan.environment.as_deref().ok_or_else(|| {
            CliError::new(
                "cli.environment_missing",
                "Start a collection with kitrove init, then reopen this dashboard.",
            )
        })
    }

    fn respond(&mut self, request: &Request<'_>, token: &str, origin: &str) -> Response {
        if request.method == Method::Get {
            let asset = match request.path {
                "/" => Some(("text/html; charset=utf-8", INDEX)),
                "/styles.css" => Some(("text/css; charset=utf-8", STYLE)),
                "/app.js" => Some(("text/javascript; charset=utf-8", SCRIPT)),
                _ => None,
            };
            if let Some((content_type, content)) = asset {
                return Response {
                    status: "200 OK",
                    content_type,
                    body: content.to_owned(),
                };
            }
        }
        if !request.path.starts_with("/api/") {
            return Response::error("404 Not Found", "Dashboard page not found.");
        }
        if !request.authorized(token, origin) {
            return Response::error(
                "403 Forbidden",
                "Open the dashboard address printed by Kitrove.",
            );
        }
        let result = if request.method == Method::Post {
            request
                .path
                .strip_prefix("/api/confirm/")
                .ok_or_else(invalid_request)
                .and_then(|path| self.confirm(path))
        } else if let Some(path) = request.path.strip_prefix("/api/preview/") {
            self.preview(path)
        } else {
            self.read(request.path)
        };
        let (status, value) = match result {
            Ok(value) => ("200 OK", value),
            Err(error) => (
                "422 Unprocessable Content",
                json!({"code":error.code,"message":error.to_string()}),
            ),
        };
        Response {
            status,
            content_type: "application/json; charset=utf-8",
            body: value.to_string(),
        }
    }

    fn read(&self, path: &str) -> Result<Value, CliError> {
        match path {
            "/api/session" => Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "has_collection": self.scan.environment.is_some(),
                "has_project": self.scan.project_root.is_some(),
                "sync_folder": match &self.sync_remote {
                    Some(SyncRemoteArgs::Filesystem(path)) => Some(path.to_string_lossy()),
                    _ => None,
                },
                "sync_remote": self.sync_label,
                "pack_source": self.pack_remote.as_ref().map(remote_label).transpose()?,
            })),
            "/api/collection" => {
                let manifest = load_manifest(self.root()?)?;
                let items: Vec<_> = manifest
                    .assets
                    .values()
                    .map(|asset| {
                        json!({
                            "id": asset.id.as_str(), "kind": asset.kind,
                        })
                    })
                    .collect();
                Ok(json!({
                    "items": items,
                    "status": decode(run_status(self.environment())?)?,
                    "packs": decode(run_pack_list(self.environment())?)?["packs"],
                }))
            }
            "/api/inventory" => {
                let report = scan_report(self.scan.clone(), &self.registry)?;
                let scan = render_scan_json(&report).map_err(|_| ui_unavailable())?;
                let entries: Value = serde_json::from_str(&scan).map_err(|_| ui_unavailable())?;
                Ok(
                    json!({"scan":entries,"duplicates":crate::setup::dashboard_duplicate_groups(&report)}),
                )
            }
            "/api/activity" => {
                let root = self.root()?;
                let state = resolve_required_state_root()?;
                let events = read_dashboard_history(&state, root)
                    .map_err(|error| CliError::new("ui.history_unavailable", error.message()))?;
                Ok(json!({"events": events}))
            }
            "/api/pack-source" => {
                self.root()?;
                decode(run_pack_discover(PackDiscoverArgs {
                    remote: self.pack_remote.clone().ok_or_else(invalid_request)?,
                    json: true,
                })?)
            }
            "/api/health" => {
                self.root()?;
                decode(run_doctor(self.environment())?)
            }
            "/api/trust" => {
                self.root()?;
                decode(run_trust_audit(TrustAuditArgs {
                    asset_id: None,
                    environment: self.scan.environment.clone(),
                    json: true,
                })?)
            }
            path => {
                let fields: Vec<_> = path.split('/').collect();
                match fields.as_slice() {
                    ["", "api", "tools", scope] => {
                        let scope = self.scope(scope)?;
                        tool_status::read(self.root()?, &self.scan, &self.registry, scope)
                    }
                    ["", "api", "pack", id] => {
                        let root = self.root()?;
                        let manifest = load_manifest(root)?;
                        dashboard_saved_pack_inspection(root, &manifest, &asset_id(id)?)
                    }
                    ["", "api", "compare", id, tool, scope] => {
                        let id = asset_id(id)?;
                        let request = self.materialize(false, id.clone(), tool, scope)?;
                        let comparison =
                            crate::setup::dashboard_comparison(self.root()?, &id, &request)?;
                        Ok(json!({"comparison":comparison}))
                    }
                    ["", "api", "review", id, tool, scope] => {
                        let id = asset_id(id)?;
                        let request = self.materialize(false, id.clone(), tool, scope)?;
                        review::read(self.root()?, &id, &harness(tool)?, &request)
                    }
                    ["", "api", "pack-source", id, revision] => {
                        let id = asset_id(id)?;
                        let revision =
                            ContentHash::parse(*revision).map_err(|_| invalid_request())?;
                        let incoming = dashboard_pack_inspection(
                            self.pack_remote.clone().ok_or_else(invalid_request)?,
                            &id,
                            &revision,
                        )?;
                        let root = self.root()?;
                        let current = load_manifest(root)?;
                        let local = if current.packs.contains_key(&id) {
                            Some(dashboard_saved_pack_inspection(root, &current, &id)?)
                        } else {
                            None
                        };
                        Ok(json!({"incoming":incoming, "local":local}))
                    }
                    _ => Err(invalid_request()),
                }
            }
        }
    }

    fn preview(&mut self, path: &str) -> Result<Value, CliError> {
        self.pending = None;
        let result = self.action(path, None)?;
        if result["phase"] != "blocked"
            && result["status"] != "blocked"
            && let Some(digest) = result["batch_digest"]
                .as_str()
                .or_else(|| result["plan_digest"].as_str())
        {
            let digest = ContentHash::parse(digest).map_err(|_| ui_unavailable())?;
            self.pending = Some((path.to_owned(), digest));
        }
        Ok(result)
    }

    fn confirm(&mut self, path: &str) -> Result<Value, CliError> {
        let (operation, digest) = path.rsplit_once('/').ok_or_else(invalid_request)?;
        let digest = ContentHash::parse(digest).map_err(|_| invalid_request())?;
        if !self
            .pending
            .as_ref()
            .is_some_and(|(previous, expected)| previous == operation && expected == &digest)
        {
            return Err(CliError::new(
                "ui.plan_stale",
                "Open a fresh preview before confirming.",
            ));
        }
        self.pending = None;
        let mut result = self.action(operation, Some(digest))?;
        // Recording is separate from the product transaction. Failure after a
        // successful commit must not encourage users to retry the operation.
        if self.record_activity(operation, &result).is_err() {
            result["history_warning"] = json!(
                "Changes completed, but the activity entry could not be saved. No retry is needed."
            );
        }
        Ok(result)
    }

    fn record_activity(&self, operation: &str, result: &Value) -> Result<(), CliError> {
        use DashboardEventKind::{
            Collection, FolderSync, GitSync, Placement, Removal, UndoPlacement,
        };
        let parts: Vec<_> = operation.split('/').collect();
        let (action, items, target) = match parts.as_slice() {
            ["place", _, id, tool, scope] => {
                (Placement, vec![asset_id(id)?], Some((*tool, *scope)))
            }
            ["bulk", tool, scope, ..] => {
                // Only rows of the committed physical batch, not observational no-ops.
                let mut items = BTreeSet::new();
                for item in result["items"].as_array().ok_or_else(ui_unavailable)? {
                    items.insert(asset_id(
                        item["asset_id"].as_str().ok_or_else(ui_unavailable)?,
                    )?);
                }
                (
                    Placement,
                    items.into_iter().collect(),
                    Some((*tool, *scope)),
                )
            }
            ["remove", id, tool, scope] => (Removal, vec![asset_id(id)?], Some((*tool, *scope))),
            ["remove-duplicate", id, tool, _] => {
                (Removal, vec![asset_id(id)?], Some((*tool, "user")))
            }
            ["undo", id, tool, scope, _, _] => {
                (UndoPlacement, vec![asset_id(id)?], Some((*tool, *scope)))
            }
            ["collect", _] => (
                Collection,
                vec![asset_id(
                    result["asset_id"].as_str().ok_or_else(ui_unavailable)?,
                )?],
                None,
            ),
            ["collect-edit", id, _, _]
            | ["pack-intake", id, _]
            | ["pack-create", id, ..]
            | ["pack-update", id, ..] => (Collection, vec![asset_id(id)?], None),
            ["sync"] => (
                if matches!(self.sync_remote, Some(SyncRemoteArgs::Filesystem(_))) {
                    FolderSync
                } else {
                    GitSync
                },
                Vec::new(),
                None,
            ),
            _ => return Err(invalid_request()),
        };
        let state = resolve_required_state_root()?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ui_unavailable())?
            .as_secs();
        append_dashboard_event(
            &state,
            self.root()?,
            DashboardEvent {
                action,
                timestamp,
                items,
                tool: target.map(|(tool, _)| harness(tool)).transpose()?,
                scope: target.map(|(_, scope)| self.scope(scope)).transpose()?,
                installed_receipt: if matches!(parts.as_slice(), ["place", "item", ..]) {
                    serde_json::from_value(result["installed_skill_receipt"].clone())
                        .map_err(|_| ui_unavailable())?
                } else {
                    None
                },
            },
        )
        .map_err(|error| CliError::new("ui.history_unavailable", error.message()))
    }

    fn action(&self, path: &str, digest: Option<ContentHash>) -> Result<Value, CliError> {
        self.root()?;
        let fields: Vec<_> = path.split('/').collect();
        let confirmed = digest.is_some();
        let approval = |digest: Option<ContentHash>| {
            digest.map_or(ApprovalMode::Preview, ApprovalMode::Confirm)
        };
        let completed = match fields.as_slice() {
            ["bulk", tool, scope, ids @ ..] => {
                let tool = harness(tool)?;
                let scope = self.scope(scope)?;
                let arguments = self.materialize_selection(
                    bulk::ids(ids)?,
                    BTreeSet::new(),
                    tool.clone(),
                    scope,
                );
                let grid = tool_status::read(self.root()?, &self.scan, &self.registry, scope)?;
                let review = bulk::review(arguments, &tool, &grid)?;
                let Some(digest) = digest else {
                    return Ok(review.report);
                };
                if review.report["batch_digest"].as_str() != Some(digest.as_str()) {
                    return Err(CliError::new(
                        "ui.plan_stale",
                        "The selected skills or destinations changed. Preview the batch again.",
                    ));
                }
                let (arguments, core_digest) = review.ready.ok_or_else(invalid_request)?;
                run_confirmed_guided_apply(arguments, &core_digest)
            }
            ["place", kind @ ("item" | "pack"), id, tool, scope] => {
                let arguments = self.materialize(*kind == "pack", asset_id(id)?, tool, scope)?;
                match digest {
                    None => run_guided_plan(arguments),
                    Some(digest) => run_confirmed_guided_apply(arguments, &digest),
                }
            }
            ["collect", observation] if observation.starts_with("observation-") => run_adopt(
                AdoptArgs {
                    approval: approval(digest),
                    observation_id: (*observation).to_owned(),
                    asset_id: None,
                    update_asset_id: None,
                    expected_prior: None,
                    binding: None,
                    harnesses: self.scan.harnesses.clone(),
                    scope: self.scan.scope,
                    project_root: self.scan.project_root.clone(),
                    roots: Vec::new(),
                    environment: self.scan.environment.clone(),
                    json: true,
                },
                &self.registry,
                |_| false,
            ),
            ["collect-edit", id, tool, scope] => {
                let id = asset_id(id)?;
                let arguments = self.materialize(false, id.clone(), tool, scope)?;
                run_adopt(
                    review::update_from_tool(
                        self.root()?,
                        &self.scan,
                        &self.registry,
                        id,
                        harness(tool)?,
                        &arguments,
                        approval(digest),
                    )?,
                    &self.registry,
                    |_| false,
                )
            }
            ["pack-create", id, members @ ..] => {
                return pack_editor::create(self.root()?, id, members, approval(digest));
            }
            ["pack-update", id, prior, changes @ ..] => {
                return pack_editor::update(self.root()?, id, prior, changes, approval(digest));
            }
            ["pack-intake", id, revision] => {
                let revision = ContentHash::parse(*revision).map_err(|_| invalid_request())?;
                let completed = adopt_pack_at_revision(
                    PackAdoptArgs {
                        pack_id: asset_id(id)?,
                        remote: self.pack_remote.clone().ok_or_else(invalid_request)?,
                        environment: self.scan.environment.clone(),
                        assume_yes: false,
                        approval: approval(digest),
                        json: true,
                    },
                    Some(revision),
                    |_| false,
                )?;
                let mut result = decode(completed)?;
                result["plan_digest"] = result["digest"].clone();
                return Ok(result);
            }
            ["remove", id, tool, scope] => run_remove(
                RemoveArgs {
                    asset_id: asset_id(id)?,
                    target: harness(tool)?,
                    scope: self.scope(scope)?,
                    project_root: self.scan.project_root.clone(),
                    environment: self.scan.environment.clone(),
                    json: true,
                    approval: approval(digest),
                },
                |_| false,
            ),
            ["undo", id, tool, scope, receipt, fingerprint] => self.undo(
                asset_id(id)?,
                harness(tool)?,
                self.scope(scope)?,
                DashboardPlacement {
                    receipt_id: ReceiptId::parse(*receipt).map_err(|_| invalid_request())?,
                    fingerprint: ContentHash::parse(*fingerprint).map_err(|_| invalid_request())?,
                },
                digest,
            ),
            ["remove-duplicate", id, tool, evidence] => {
                let tool = harness(tool)?;
                let id = asset_id(id)?;
                let evidence = ContentHash::parse(*evidence).map_err(|_| invalid_request())?;
                let report = scan_report(self.scan.clone(), &self.registry)?;
                let (copy, kept) =
                    crate::setup::dashboard_duplicate_removal(&report, &id, &tool, &evidence)?;
                let arguments = RemoveArgs {
                    asset_id: id,
                    target: tool,
                    scope: HarnessScope::User,
                    project_root: self.scan.project_root.clone(),
                    environment: self.scan.environment.clone(),
                    json: true,
                    approval: approval(digest.clone()),
                };
                let fresh = preview_checked_skill_removal(
                    &arguments,
                    copy.receipt_id.as_ref().ok_or_else(invalid_request)?,
                    copy.normalized_destination
                        .as_deref()
                        .ok_or_else(invalid_request)?,
                    None,
                )?;
                let output = checked_removal(arguments, digest, &fresh)?;
                let mut result = decode(output)?;
                result["keep_shared_copy"] = json!(kept);
                return Ok(result);
            }
            ["sync"] => {
                let arguments = SyncArgs {
                    remote: self.sync_remote.clone().ok_or_else(invalid_request)?,
                    environment: self.scan.environment.clone(),
                    confirm: digest,
                    json: true,
                };
                if confirmed {
                    run_exact_sync_apply(arguments)
                } else {
                    run_sync_plan(arguments)
                }
            }
            _ => return Err(invalid_request()),
        }?;
        if confirmed && completed.status != 0 {
            return Err(CliError::new(
                "ui.action_incomplete",
                "Kitrove did not complete the confirmed action. Refresh and inspect the current state.",
            ));
        }
        decode(completed)
    }

    fn undo(
        &self,
        id: AssetId,
        tool: HarnessId,
        scope: HarnessScope,
        receipt: DashboardPlacement,
        approval: Option<ContentHash>,
    ) -> Result<CompletedCommand, CliError> {
        let state = resolve_required_state_root()?;
        let history = read_dashboard_history(&state, self.root()?)
            .map_err(|error| CliError::new("ui.history_unavailable", error.message()))?;
        let latest = history.iter().find(|event| {
            event.items.contains(&id)
                && event.tool.as_ref() == Some(&tool)
                && event.scope == Some(scope)
        });
        if latest.and_then(|event| event.installed_receipt.as_ref()) != Some(&receipt) {
            return Err(CliError::new(
                "ui.undo_unavailable",
                "No matching initial placement remains in dashboard history.",
            ));
        }
        let found = crate::scan::inspect_local_receipts()
            .and_then(|inspection| inspection.valid.into_iter().find(|entry|
                entry.receipt_id == receipt.receipt_id && entry.receipt.asset_id == id
                && entry.receipt.harness == tool && entry.receipt.scope == scope))
            .ok_or_else(|| CliError::new("ui.undo_changed", "This placement receipt changed. Review the current copy before taking another action."))?;
        let arguments = RemoveArgs {
            asset_id: id,
            target: tool,
            scope,
            project_root: self.scan.project_root.clone(),
            environment: self.scan.environment.clone(),
            json: true,
            approval: approval
                .clone()
                .map_or(ApprovalMode::Preview, ApprovalMode::Confirm),
        };
        let fresh = preview_checked_skill_removal(
            &arguments,
            &receipt.receipt_id,
            found.receipt.destination.as_str(),
            Some(&receipt),
        )?;
        checked_removal(arguments, approval, &fresh)
    }

    fn materialize(
        &self,
        pack: bool,
        id: AssetId,
        tool: &str,
        scope: &str,
    ) -> Result<MaterializeArgs, CliError> {
        self.root()?;
        let (assets, packs) = if pack {
            (BTreeSet::new(), BTreeSet::from([id]))
        } else {
            (BTreeSet::from([id]), BTreeSet::new())
        };
        Ok(self.materialize_selection(assets, packs, harness(tool)?, self.scope(scope)?))
    }

    fn materialize_selection(
        &self,
        assets: BTreeSet<AssetId>,
        packs: BTreeSet<AssetId>,
        tool: HarnessId,
        scope: HarnessScope,
    ) -> MaterializeArgs {
        MaterializeArgs {
            profile: None,
            assets,
            packs,
            targets: BTreeSet::from([tool]),
            scope,
            project_root: self.scan.project_root.clone(),
            version_binaries: Vec::new(),
            environment: self.scan.environment.clone(),
            json: true,
        }
    }

    fn scope(&self, value: &str) -> Result<HarnessScope, CliError> {
        match value {
            "user" => Ok(HarnessScope::User),
            "project" if self.scan.project_root.is_some() => Ok(HarnessScope::Project),
            _ => Err(invalid_request()),
        }
    }
}

fn decode(completed: CompletedCommand) -> Result<Value, CliError> {
    serde_json::from_str(&completed.output).map_err(|_| ui_unavailable())
}

fn asset_id(value: &str) -> Result<AssetId, CliError> {
    AssetId::parse(value).map_err(|_| invalid_request())
}

fn checked_removal(
    arguments: RemoveArgs,
    approval: Option<ContentHash>,
    planned: &ContentHash,
) -> Result<CompletedCommand, CliError> {
    let stale = || CliError::new("ui.plan_stale", "The selected copy changed. Preview again.");
    if let Some(approved) = &approval
        && approved != planned
    {
        return Err(stale());
    }
    let result = run_remove(arguments, |_| false)?;
    if approval.is_none()
        && serde_json::from_str::<Value>(&result.output).map_err(|_| ui_unavailable())?
            ["batch_digest"].as_str() != Some(planned.as_str())
    {
        return Err(stale());
    }
    Ok(result)
}

fn remote_label(remote: &SyncRemoteArgs) -> Result<Value, CliError> {
    let (kind, location, terminal) = match remote {
        SyncRemoteArgs::Filesystem(path) => ("folder", path.to_string_lossy(), false),
        SyncRemoteArgs::Git { url, credentials } => {
            kitrove_core::GitRemoteUrl::parse(url).map_err(crate::sync::backend_error)?;
            (
                "https",
                url.as_str().into(),
                matches!(credentials, crate::args::GitCredentialSource::Terminal),
            )
        }
        SyncRemoteArgs::Ssh { url, .. } => {
            kitrove_core::SshGitRemoteUrl::parse(url).map_err(crate::sync::backend_error)?;
            ("ssh", url.as_str().into(), false)
        }
    };
    Ok(json!({"kind":kind,"location":location,"terminal":terminal}))
}

fn harness(value: &str) -> Result<HarnessId, CliError> {
    match HarnessId::parse(value) {
        Ok(
            value @ (HarnessId::Claude | HarnessId::Codex | HarnessId::Pi | HarnessId::OpenCode),
        ) => Ok(value),
        _ => Err(invalid_request()),
    }
}

fn invalid_request() -> CliError {
    CliError::new(
        "ui.invalid_request",
        "The requested dashboard action is unavailable.",
    )
}

fn ui_unavailable() -> CliError {
    CliError::new(
        "ui.unavailable",
        "The local dashboard could not complete this request.",
    )
}
