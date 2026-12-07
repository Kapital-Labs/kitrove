//! Machine-local activity metadata. This is not receipt, recovery, or approval authority.
use std::fmt;
use std::path::Path;

use kitrove_model::{
    AssetId, ContentHash, DeploymentReceipt, HarnessId, HarnessScope, PortablePath, ReceiptId,
};
use kitrove_state_lifecycle::StateAuthority;
use serde::{Deserialize, Serialize};

use crate::object_mutation::{ObjectStore, guarded_backup_path};

const HISTORY_VERSION: u32 = 1;
const MAX_EVENTS: usize = 100;
const MAX_ITEMS: usize = 20;
const MAX_BYTES: usize = 512 * 1024;

/// An action successfully confirmed in a dashboard.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardEventKind {
    Placement,
    Removal,
    UndoPlacement,
    Collection,
    FolderSync,
    GitSync,
}

/// Identity of exactly the receipt produced by a fresh placement, not authorization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardPlacement {
    pub receipt_id: ReceiptId,
    pub fingerprint: ContentHash,
}

impl DashboardPlacement {
    pub fn from_receipt(receipt: &DeploymentReceipt) -> Option<Self> {
        let mut bytes = b"kitrove-dashboard-placement-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(receipt).ok()?);
        Some(Self {
            receipt_id: receipt.receipt_id().ok()?,
            fingerprint: ContentHash::digest(&bytes),
        })
    }
}

/// Closed, local-only metadata. No paths, raw content, credentials, or plan hashes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardEvent {
    pub action: DashboardEventKind,
    pub timestamp: u64,
    pub items: Vec<AssetId>,
    pub tool: Option<HarnessId>,
    pub scope: Option<HarnessScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_receipt: Option<DashboardPlacement>,
}

impl DashboardEvent {
    fn valid(&self) -> bool {
        if self.timestamp > 253_402_300_799
            || self.items.len() > MAX_ITEMS
            || self.items.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return false;
        }
        let selected_tool = matches!(
            self.tool,
            Some(HarnessId::Claude | HarnessId::Codex | HarnessId::Pi | HarnessId::OpenCode)
        ) && self.scope.is_some();
        if self.installed_receipt.is_some()
            && (self.action != DashboardEventKind::Placement || self.items.len() != 1)
        {
            return false;
        }
        match self.action {
            DashboardEventKind::Placement => selected_tool && !self.items.is_empty(),
            DashboardEventKind::Removal | DashboardEventKind::UndoPlacement => {
                selected_tool && self.items.len() == 1
            }
            DashboardEventKind::Collection => {
                self.tool.is_none() && self.scope.is_none() && self.items.len() == 1
            }
            DashboardEventKind::FolderSync | DashboardEventKind::GitSync => {
                self.tool.is_none() && self.scope.is_none() && self.items.is_empty()
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct History {
    version: u32,
    events: Vec<DashboardEvent>,
}

/// A closed, path-independent history failure. Product operations do not rely on this log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DashboardHistoryError {
    Invalid,
    Storage,
    Interrupted,
}

impl fmt::Display for DashboardHistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl DashboardHistoryError {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Invalid => "Dashboard history has an unsupported or invalid format.",
            Self::Storage => "Dashboard history storage could not be accessed safely.",
            Self::Interrupted => {
                "Dashboard history has an unfinished write. The files were left in place."
            }
        }
    }
}

impl std::error::Error for DashboardHistoryError {}

/// Lists the most recent confirmed actions at this local collection location.
/// Listing never creates a file. History is advisory and private to this machine.
pub fn read_dashboard_history(
    state_root: &Path,
    collection_root: &Path,
) -> Result<Vec<DashboardEvent>, DashboardHistoryError> {
    let authority =
        StateAuthority::open_existing(state_root).map_err(|_| DashboardHistoryError::Storage)?;
    let _lifecycle = authority
        .try_lock_shared()
        .map_err(|_| DashboardHistoryError::Storage)?;
    let store =
        ObjectStore::open_private_state(state_root).map_err(|_| DashboardHistoryError::Storage)?;
    separate_collection(&store, collection_root)?;
    let (file, pending) = paths(collection_root)?;
    let previous = checked_text(&store, &file, &pending)?;
    parse(previous.as_deref())
}

/// Retains up to the most recent 100 confirmed actions. All storage uses the
/// existing private-state boundary and guarded exact-prior file replacement.
pub fn append_dashboard_event(
    state_root: &Path,
    collection_root: &Path,
    event: DashboardEvent,
) -> Result<(), DashboardHistoryError> {
    if !event.valid() {
        return Err(DashboardHistoryError::Invalid);
    }
    let authority =
        StateAuthority::open_existing(state_root).map_err(|_| DashboardHistoryError::Storage)?;
    let lifecycle = authority
        .try_lock_exclusive()
        .map_err(|_| DashboardHistoryError::Storage)?;
    let access = authority
        .exclusive_access(&lifecycle)
        .map_err(|_| DashboardHistoryError::Storage)?;
    let store = ObjectStore::open_private_state_for_mutation(access.state_root_path())
        .map_err(|_| DashboardHistoryError::Storage)?;
    separate_collection(&store, collection_root)?;
    let (file, pending) = paths(collection_root)?;
    let previous = checked_text(&store, &file, &pending)?;
    let history = serde_json::to_string(&prepend(parse(previous.as_deref())?, event))
        .map_err(|_| DashboardHistoryError::Invalid)?;
    if history.len() > MAX_BYTES {
        return Err(DashboardHistoryError::Invalid);
    }
    access
        .revalidate()
        .map_err(|_| DashboardHistoryError::Storage)?;
    store
        .stage_private_text(&pending, &history, MAX_BYTES)
        .map_err(|_| DashboardHistoryError::Storage)?;
    store
        .install_staged_text_guarded_from_old(
            &pending,
            &file,
            previous.as_deref(),
            &history,
            MAX_BYTES,
        )
        .map_err(|_| DashboardHistoryError::Storage)?;
    access
        .revalidate()
        .map_err(|_| DashboardHistoryError::Storage)
}

fn prepend(mut events: Vec<DashboardEvent>, event: DashboardEvent) -> History {
    events.truncate(MAX_EVENTS - 1);
    events.insert(0, event);
    History {
        version: HISTORY_VERSION,
        events,
    }
}

fn separate_collection(store: &ObjectStore, root: &Path) -> Result<(), DashboardHistoryError> {
    let collection = ObjectStore::open(root).map_err(|_| DashboardHistoryError::Storage)?;
    collection
        .require_non_overlapping_root(store)
        .map_err(|_| DashboardHistoryError::Storage)
}

fn paths(collection_root: &Path) -> Result<(PortablePath, PortablePath), DashboardHistoryError> {
    let location = collection_root
        .to_str()
        .filter(|_| collection_root.is_absolute())
        .ok_or(DashboardHistoryError::Invalid)?;
    let hash = ContentHash::digest(format!("kitrove-dashboard-history-v1\0{location}").as_bytes());
    let digest = hash
        .as_str()
        .strip_prefix("blake3:")
        .ok_or(DashboardHistoryError::Invalid)?;
    let path = |suffix| {
        PortablePath::parse(format!(".kitrove/dashboard-history-{digest}.{suffix}"))
            .map_err(|_| DashboardHistoryError::Invalid)
    };
    Ok((path("json")?, path("pending")?))
}

fn checked_text(
    store: &ObjectStore,
    file: &PortablePath,
    pending: &PortablePath,
) -> Result<Option<String>, DashboardHistoryError> {
    let read = |path| {
        store
            .read_text(path, MAX_BYTES)
            .map_err(|_| DashboardHistoryError::Storage)
    };
    let backup = guarded_backup_path(pending).map_err(|_| DashboardHistoryError::Storage)?;
    if read(pending)?.is_some() || read(&backup)?.is_some() {
        return Err(DashboardHistoryError::Interrupted);
    }
    read(file)
}

fn parse(text: Option<&str>) -> Result<Vec<DashboardEvent>, DashboardHistoryError> {
    let Some(text) = text else {
        return Ok(Vec::new());
    };
    let history: History =
        serde_json::from_str(text).map_err(|_| DashboardHistoryError::Invalid)?;
    if history.version != HISTORY_VERSION
        || history.events.len() > MAX_EVENTS
        || !history.events.iter().all(DashboardEvent::valid)
    {
        return Err(DashboardHistoryError::Invalid);
    }
    Ok(history.events)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(timestamp: u64) -> DashboardEvent {
        DashboardEvent {
            action: DashboardEventKind::Placement,
            timestamp,
            items: vec![AssetId::parse("review").unwrap()],
            tool: Some(HarnessId::Codex),
            scope: Some(HarnessScope::User),
            installed_receipt: None,
        }
    }

    #[test]
    fn retention_keeps_newest_confirmations_and_rejects_oversize_history() {
        let existing: Vec<_> = (0..100).rev().map(event).collect();
        let over_limit = History {
            version: HISTORY_VERSION,
            events: (0..101).map(event).collect(),
        };
        assert_eq!(
            parse(Some(&serde_json::to_string(&over_limit).unwrap())),
            Err(DashboardHistoryError::Invalid)
        );
        let next = prepend(existing, event(100));
        let roundtrip = parse(Some(&serde_json::to_string(&next).unwrap())).unwrap();
        assert_eq!(roundtrip.len(), MAX_EVENTS);
        assert_eq!(roundtrip[0].timestamp, 100);
        assert_eq!(roundtrip[99].timestamp, 1);
    }
}
