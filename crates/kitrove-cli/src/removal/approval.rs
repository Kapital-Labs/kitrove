use super::{
    build_pack_removal, build_removal, render_pack_removal_plan, render_pack_removal_result,
    render_plan, render_result,
};
use crate::args::{ApprovalMode, CliError, PackRemoveArgs, RemoveArgs};
use crate::batch_recovery::{recover_pending_batch, require_no_pending_batch};
use crate::portable::CompletedCommand;
use kitrove_agent_skills::CaptureLimits;
use kitrove_core::{AtomicApplyItem, DashboardPlacement, commit_atomic_apply_batch};
use kitrove_model::{ContentHash, LocalState, ReceiptId};
use std::path::Path;

pub(crate) fn preview_exact_skill_removal(
    arguments: &RemoveArgs,
    receipt_id: &ReceiptId,
    destination: &str,
) -> Result<ContentHash, CliError> {
    preview_checked_skill_removal(arguments, receipt_id, destination, None)
}

pub(crate) fn preview_checked_skill_removal(
    arguments: &RemoveArgs,
    receipt_id: &ReceiptId,
    destination: &str,
    placement: Option<&DashboardPlacement>,
) -> Result<ContentHash, CliError> {
    prepare(&ApprovalMode::Preview, arguments.environment.as_deref())?;
    let removal = build_removal(arguments)?;
    if let [AtomicApplyItem::Skill(plan)] = removal.batch.items()
        && plan.receipt_id() == receipt_id
        && plan.destination().as_str() == destination
    {
        let state =
            LocalState::from_json(removal.batch.observed_local_state_text()).map_err(|_| {
                CliError::new(
                    "remove.local_state_invalid",
                    "machine-local receipt authority is invalid",
                )
            })?;
        if let Some(expected) = placement
            && state
                .receipts
                .get(receipt_id)
                .and_then(DashboardPlacement::from_receipt)
                .as_ref()
                != Some(expected)
        {
            return Err(CliError::new(
                "ui.undo_changed",
                "This placement receipt changed. Review the current copy before taking another action.",
            ));
        }
        if state
            .pack_applications
            .values()
            .any(|claim| claim.receipts.contains(receipt_id))
        {
            return Err(CliError::new(
                "remove.duplicate_pack_owned",
                "this copy belongs to an installed pack; manage it through that pack",
            ));
        }
        return Ok(removal.batch.digest().clone());
    }
    Err(CliError::new(
        "remove.plan_stale",
        "the removal plan does not match the copy found by scan",
    ))
}

pub(crate) fn run_remove(
    arguments: RemoveArgs,
    mut confirm: impl FnMut(&str) -> bool,
) -> Result<CompletedCommand, CliError> {
    prepare(&arguments.approval, arguments.environment.as_deref())?;
    let first = build_removal(&arguments)?;
    let output = render_plan(&first.batch, arguments.json)?;
    if matches!(arguments.approval, ApprovalMode::Preview) {
        return Ok(CompletedCommand { output, status: 0 });
    }
    approve(
        &arguments.approval,
        first.batch.digest(),
        &output,
        &mut confirm,
        "remove.confirmation_required",
    )?;
    prepare(&arguments.approval, arguments.environment.as_deref())?;
    let refreshed = build_removal(&arguments)?;
    if refreshed.batch.digest() != first.batch.digest() {
        return Err(CliError::new(
            "remove.plan_stale",
            "removal authority changed after confirmation",
        ));
    }
    let outcome = commit_atomic_apply_batch(
        &refreshed.batch,
        &refreshed.environment_root,
        &refreshed.state_root,
        CaptureLimits::default(),
    )
    .map_err(|error| CliError::new(error.code(), error.message()))?;
    Ok(CompletedCommand {
        output: render_result(&refreshed.batch, outcome, arguments.json)?,
        status: 0,
    })
}

pub(crate) fn run_pack_remove(
    arguments: PackRemoveArgs,
    mut confirm: impl FnMut(&str) -> bool,
) -> Result<CompletedCommand, CliError> {
    prepare(&arguments.approval, arguments.environment.as_deref())?;
    let first = build_pack_removal(&arguments)?;
    let output = render_pack_removal_plan(&arguments, &first.batch)?;
    if matches!(arguments.approval, ApprovalMode::Preview) {
        return Ok(CompletedCommand { output, status: 0 });
    }
    approve(
        &arguments.approval,
        first.batch.digest(),
        &output,
        &mut confirm,
        "pack_remove.confirmation_required",
    )?;
    prepare(&arguments.approval, arguments.environment.as_deref())?;
    let refreshed = build_pack_removal(&arguments)?;
    if refreshed.batch.digest() != first.batch.digest() {
        return Err(CliError::new(
            "pack_remove.plan_stale",
            "pack removal authority changed after confirmation",
        ));
    }
    let outcome = commit_atomic_apply_batch(
        &refreshed.batch,
        &refreshed.environment_root,
        &refreshed.state_root,
        CaptureLimits::default(),
    )
    .map_err(|error| CliError::new(error.code(), error.message()))?;
    Ok(CompletedCommand {
        output: render_pack_removal_result(&arguments, &refreshed.batch, outcome)?,
        status: 0,
    })
}

fn prepare(mode: &ApprovalMode, environment: Option<&Path>) -> Result<(), CliError> {
    match mode {
        ApprovalMode::Interactive => recover_pending_batch(environment),
        ApprovalMode::Preview | ApprovalMode::Confirm(_) => {
            require_no_pending_batch("remove.recovery_required")
        }
    }
}

fn approve(
    mode: &ApprovalMode,
    digest: &ContentHash,
    output: &str,
    confirm: &mut impl FnMut(&str) -> bool,
    confirmation_code: &'static str,
) -> Result<(), CliError> {
    match mode {
        ApprovalMode::Confirm(expected) if digest == expected => Ok(()),
        ApprovalMode::Confirm(_) => Err(CliError::new(
            "remove.plan_stale",
            "the removal batch differs from --confirm; obtain fresh approval",
        )),
        ApprovalMode::Interactive if confirm(output) => Ok(()),
        ApprovalMode::Interactive => Err(CliError::new(
            confirmation_code,
            "the removal plan was not confirmed; no changes were made",
        )),
        ApprovalMode::Preview => unreachable!("preview returns before confirmation"),
    }
}
