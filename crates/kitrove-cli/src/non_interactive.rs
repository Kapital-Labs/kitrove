//! Classifies every typed command before running it in unattended mode.

use crate::args::{ApprovalMode, CliError, Command, GitCredentialSource, SyncRemoteArgs};

pub(crate) fn validate(command: &Command) -> Result<(), CliError> {
    let message = match command {
        Command::Setup | Command::Configure(_) | Command::Dashboard(_) => {
            Some("this command opens an interactive interface; use explicit CLI commands instead")
        }
        Command::Lock(_) => {
            Some("inspect storage and run lock repair in a separate operator invocation")
        }
        Command::Scan(arguments) if !arguments.json && !arguments.verbose => {
            Some("non-interactive scan requires --json or --verbose")
        }
        Command::Apply(_) => {
            Some("preview with plan, then use apply --confirm with the exact batch digest")
        }
        Command::Adopt(arguments) => approval_message(&arguments.approval),
        Command::Remove(arguments) => approval_message(&arguments.approval),
        Command::PackCreate(arguments) => approval_message(&arguments.approval),
        Command::PackUpdate(arguments) => approval_message(&arguments.approval),
        Command::PackRemove(arguments) => approval_message(&arguments.approval),
        Command::PackAdopt(arguments) => {
            approval_message(&arguments.approval).or_else(|| remote_message(&arguments.remote))
        }
        Command::PackRollback(arguments) => {
            approval_message(&arguments.approval).or_else(|| remote_message(&arguments.remote))
        }
        Command::SyncPlan(arguments) | Command::SyncApply(arguments) => {
            remote_message(&arguments.remote)
        }
        Command::PackDiscover(arguments) => remote_message(&arguments.remote),
        Command::Help
        | Command::DoctorHelp
        | Command::RecoverHelp
        | Command::About
        | Command::NorthStar
        | Command::Invariants
        | Command::Version
        | Command::VersionProbe(_)
        | Command::Init(_)
        | Command::Scan(_)
        | Command::Status(_)
        | Command::Doctor(_)
        | Command::Recover(_)
        | Command::Plan(_)
        | Command::ConfirmedApply(_, _)
        | Command::TrustPlan(_)
        | Command::TrustApply(_)
        | Command::TrustAudit(_)
        | Command::PackList(_)
        | Command::PackInspect(_) => None,
    };
    match message {
        Some(message) => Err(CliError::new("cli.interactive_required", message)),
        None => Ok(()),
    }
}

fn approval_message(approval: &ApprovalMode) -> Option<&'static str> {
    match approval {
        ApprovalMode::Interactive => {
            Some("non-interactive commands require --plan or --confirm with the exact digest")
        }
        ApprovalMode::Preview | ApprovalMode::Confirm(_) => None,
    }
}

fn remote_message(remote: &SyncRemoteArgs) -> Option<&'static str> {
    match remote {
        SyncRemoteArgs::Git {
            credentials: GitCredentialSource::Terminal,
            ..
        } => Some("non-interactive HTTPS Git requires --git-env-credentials"),
        SyncRemoteArgs::Git {
            credentials: GitCredentialSource::Environment,
            ..
        }
        | SyncRemoteArgs::Filesystem(_)
        | SyncRemoteArgs::Ssh { .. } => None,
    }
}
