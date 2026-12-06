use kitrove_agent_skills::CaptureLimits;
use kitrove_core::{
    ApplyDisposition, AtomicApplyItem, DashboardPlacement, commit_atomic_apply_batch,
};
use kitrove_model::ContentHash;

use super::{build_atomic_batch, build_plans, render_batch_result, render_plans};
use crate::args::{CliError, MaterializeArgs};
use crate::batch_recovery::{recover_pending_batch, require_no_pending_batch};
use crate::portable::CompletedCommand;

pub(crate) fn run_apply(
    arguments: MaterializeArgs,
    confirm: impl FnMut(&str) -> bool,
) -> Result<CompletedCommand, CliError> {
    run_apply_with_approval(arguments, None, false, false, confirm)
}

pub(crate) fn run_guided_apply(
    arguments: MaterializeArgs,
    confirm: impl FnMut(&str) -> bool,
) -> Result<CompletedCommand, CliError> {
    run_apply_with_approval(arguments, None, true, false, confirm)
}

pub(crate) fn run_confirmed_apply(
    arguments: MaterializeArgs,
    expected: &ContentHash,
) -> Result<CompletedCommand, CliError> {
    run_apply_with_approval(arguments, Some(expected), false, false, |_| false)
}

pub(crate) fn run_confirmed_guided_apply(
    arguments: MaterializeArgs,
    expected: &ContentHash,
) -> Result<CompletedCommand, CliError> {
    run_apply_with_approval(arguments, Some(expected), true, true, |_| false)
}

fn run_apply_with_approval(
    arguments: MaterializeArgs,
    expected: Option<&ContentHash>,
    share_skill_folders: bool,
    dashboard_receipt: bool,
    mut confirm: impl FnMut(&str) -> bool,
) -> Result<CompletedCommand, CliError> {
    let json = arguments.json;
    if expected.is_some() {
        require_no_pending_batch("apply.recovery_required")?;
    } else {
        recover_pending_batch(arguments.environment.as_deref())?;
    }
    let first = build_plans(&arguments, share_skill_folders)?;
    let first_batch = build_atomic_batch(&first)?;
    let plan_output = render_plans(&first, &first_batch, json)?;
    if let Some(expected) = expected {
        if first_batch.digest() != expected {
            return Err(CliError::new(
                "apply.plan_stale",
                "the current atomic batch does not match --confirm; generate and approve a fresh plan",
            ));
        }
    } else if !confirm(&plan_output) {
        return Err(CliError::new(
            "apply.confirmation_required",
            "the apply plan was not confirmed; no changes were made",
        ));
    }
    if expected.is_some() {
        require_no_pending_batch("apply.recovery_required")?;
    } else {
        recover_pending_batch(arguments.environment.as_deref())?;
    }
    let refreshed = build_plans(&arguments, share_skill_folders)?;
    let refreshed_batch = build_atomic_batch(&refreshed)?;
    if refreshed_batch.digest() != first_batch.digest()
        || refreshed.pack_selections != first.pack_selections
        || refreshed.shared_skills != first.shared_skills
    {
        return Err(CliError::new(
            "apply.plan_stale",
            "materialization authority changed after confirmation",
        ));
    }
    let outcome = commit_atomic_apply_batch(
        &refreshed_batch,
        &refreshed.environment_root,
        &refreshed.state_root,
        CaptureLimits::default(),
    )
    .map_err(|error| CliError::new(error.code(), error.message()))?;
    let mut output = render_batch_result(&refreshed_batch, outcome, json)?;
    if dashboard_receipt
        && json
        && let [AtomicApplyItem::Skill(plan)] = refreshed_batch.items()
        && plan.disposition() == ApplyDisposition::Install
        && refreshed.pack_selections.is_empty()
    {
        let mut report: serde_json::Value =
            serde_json::from_str(&output).map_err(|_| super::serialization_error())?;
        if let Some(receipt) = DashboardPlacement::from_receipt(plan.proposed_receipt()) {
            report["installed_skill_receipt"] = serde_json::json!(receipt);
        }
        output = report.to_string();
    }
    Ok(CompletedCommand { output, status: 0 })
}
