use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use crate::{
    SyncBackend, SyncBackendRead, SyncBaseInput, SyncBaseStore, SyncCommitOutcome, SyncDisposition,
    SyncPlan, SyncPlanOutcome, SyncRecoveryOutcome, VerifiedSkillObjectCatalog,
    adoption::tests::capabilities, commit_sync_portable_snapshot, commit_sync_transaction,
    plan_sync, recover_sync_transaction, sync_backend::tests::assert_backend_lifecycle_contract,
    sync_transaction_journal_path, test_authority,
};

use super::{super::backend::ProtocolBackend, *};

// Two independently instantiated clients share only the mock remote object store.
// Each backend has its own read/apply-session authority.
#[derive(Clone, Default)]
struct SharedTransport(Rc<RefCell<MemoryTransport>>);

impl ControlTransport for SharedTransport {
    fn get(&self, key: &str, maximum: u64) -> Result<Option<RemoteObject>> {
        self.0.borrow().get(key, maximum)
    }

    fn prefix_empty(&self, prefix: &str) -> Result<bool> {
        self.0.borrow().prefix_empty(prefix)
    }

    fn put(
        &mut self,
        key: &str,
        body: &[u8],
        predicate: &ConditionalWriteObservation,
    ) -> WriteResult {
        self.0.borrow_mut().put(key, body, predicate)
    }
}

fn empty_snapshot() -> PortableSnapshotV1 {
    PortableSnapshotV1::new(
        EnvironmentManifest {
            schema_version: SchemaVersion::V1,
            assets: BTreeMap::new(),
            packs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            required_bindings: BTreeSet::new(),
        },
        BTreeSet::new(),
        SyncLimits::default(),
    )
    .unwrap()
}

fn catalog(objects: &[VerifiedObjectEnvelope]) -> VerifiedSkillObjectCatalog {
    VerifiedSkillObjectCatalog::new_with_documents(
        objects.iter().filter_map(|object| match object {
            VerifiedObjectEnvelope::Portable { object, .. } => Some(object.clone()),
            _ => None,
        }),
        objects.iter().filter_map(|object| match object {
            VerifiedObjectEnvelope::Native { object, .. } => Some(object.clone()),
            _ => None,
        }),
        objects.iter().filter_map(|object| match object {
            VerifiedObjectEnvelope::NativeExtension { object, .. } => Some(object.clone()),
            _ => None,
        }),
        objects.iter().filter_map(|object| match object {
            VerifiedObjectEnvelope::Document { object, .. } => Some(object.clone()),
            _ => None,
        }),
    )
    .unwrap()
}

fn plan(
    local: PortableSnapshotV1,
    base: Option<SyncBaseInput>,
    remote: RemoteSnapshot,
    objects: &[VerifiedObjectEnvelope],
) -> Box<SyncPlan> {
    let SyncPlanOutcome::Ready(plan) = plan_sync(
        local,
        base,
        remote,
        &catalog(objects),
        &capabilities(),
        SyncLimits::default(),
    )
    .unwrap() else {
        panic!("synthetic synchronization must be ready");
    };
    plan
}

fn initialize(environment: &Path, state: &Path, initial: &PortableSnapshotV1) {
    test_authority::initialize_portable_environment(
        environment,
        initial.manifest_toml(),
        initial.lock_json(),
    )
    .unwrap();
    test_authority::initialize_empty_private_root(state).unwrap();
}

#[test]
fn offline_adapter_uses_shared_backend_lifecycle_contract() {
    let backend = ProtocolBackend::new(ns(), MemoryTransport::default());
    assert_backend_lifecycle_contract(&backend);
    let limits = SyncLimits::default();
    let read = backend.begin_read(limits).unwrap();
    assert!(backend.begin_apply(limits).is_err());
    drop(read);
    assert!(backend.begin_apply(limits).is_ok());
}

#[test]
fn offline_adapter_real_transaction_recovers_and_two_collections_share_verified_capabilities() {
    transaction_scenario(true);
}

#[test]
fn offline_adapter_skill_transaction_updates_and_returns_verified_history() {
    transaction_scenario(false);
}

fn transaction_scenario(include_documents: bool) {
    let limits = SyncLimits::default();
    let shared = SharedTransport::default();
    let source_backend = ProtocolBackend::new(ns(), shared.clone());
    let destination_backend = ProtocolBackend::new(ns(), shared.clone());
    assert_eq!(
        source_backend.remote_key(),
        destination_backend.remote_key()
    );

    let temporary = test_authority::trusted_tempdir(".kitrove-cloud-offline-backend-");
    let root = temporary.path().canonicalize().unwrap();
    let source = root.join("source");
    let source_state = root.join("source-state");
    let destination = root.join("destination");
    let destination_state = root.join("destination-state");
    let empty = empty_snapshot();
    initialize(&source, &source_state, &empty);
    initialize(&destination, &destination_state, &empty);
    let (mut collection, mut objects) = capability_snapshot();
    if !include_documents {
        let mut manifest = collection.manifest().clone();
        manifest
            .assets
            .retain(|_, asset| asset.kind == kitrove_model::AssetKind::Skill);
        objects.retain(|object| object.descriptor().kind().is_tree_backed());
        let descriptors = objects
            .iter()
            .map(VerifiedObjectEnvelope::descriptor)
            .cloned()
            .collect();
        collection = PortableSnapshotV1::new(manifest, descriptors, limits).unwrap();
    }
    commit_sync_portable_snapshot(
        &source,
        &empty,
        &collection,
        &objects,
        &ContentHash::digest(b"synthetic-seed"),
        limits,
    )
    .unwrap();

    let send = plan(
        collection.clone(),
        None,
        source_backend.inspect(limits).unwrap(),
        &objects,
    );
    assert_eq!(send.disposition(), SyncDisposition::Publish);
    shared.0.borrow_mut().pointer_fault = Some(PointerFault::LostBefore);
    let interrupted = commit_sync_transaction(
        &source,
        &source_state,
        &source_backend,
        source_backend.remote_key(),
        &send,
        &objects,
        Some(id('a')),
        limits,
    )
    .unwrap_err();
    assert_eq!(interrupted.code(), "sync.publication_uncertain");
    assert_eq!(shared.0.borrow().pointer_attempts, 1);
    let source_journal = source_state.join(
        sync_transaction_journal_path(source_backend.remote_key())
            .unwrap()
            .as_str(),
    );
    assert!(source_journal.exists());
    assert!(source_backend.inspect(limits).unwrap().snapshot().is_none());

    // Core resumes the exact persisted predicate and logical intent after the lost attempt.
    assert_eq!(
        recover_sync_transaction(
            &source,
            &source_state,
            &source_backend,
            source_backend.remote_key(),
            limits
        )
        .unwrap(),
        SyncRecoveryOutcome::Completed
    );
    assert_eq!(shared.0.borrow().pointer_attempts, 2);
    assert!(!source_journal.exists());
    let source_base = SyncBaseStore::open(&source_state)
        .unwrap()
        .inspect(source_backend.remote_key(), limits)
        .unwrap()
        .unwrap();
    assert_eq!(source_base.input().snapshot(), &collection);
    let first_revision = source_backend.inspect(limits).unwrap().revision().clone();
    assert_eq!(source_base.input().backend_revision(), &first_revision);

    let mut read = destination_backend.begin_read(limits).unwrap();
    let remote = read.inspect(limits).unwrap();
    assert_eq!(remote.snapshot(), Some(&collection));
    let fetched: Vec<_> = collection
        .objects()
        .iter()
        .map(|descriptor| read.fetch_object(descriptor, limits).unwrap())
        .collect();
    drop(read);
    for object in &objects {
        assert_eq!(
            fetched
                .iter()
                .find(|item| item.descriptor() == object.descriptor()),
            Some(object)
        );
    }
    let receive = plan(empty, None, remote, &fetched);
    assert_eq!(receive.disposition(), SyncDisposition::Receive);
    assert_eq!(
        commit_sync_transaction(
            &destination,
            &destination_state,
            &destination_backend,
            destination_backend.remote_key(),
            &receive,
            &fetched,
            None,
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    assert_eq!(shared.0.borrow().pointer_attempts, 2);
    assert_eq!(
        std::fs::read_to_string(destination.join("kitrove.toml")).unwrap(),
        collection.manifest_toml()
    );
    assert_eq!(
        std::fs::read_to_string(destination.join("kitrove.lock.json")).unwrap(),
        collection.lock_json()
    );

    // An unchanged transaction revalidates the destination's actual receipt-backed
    // portable objects against the fetched exact envelopes.
    let destination_base = SyncBaseStore::open(&destination_state)
        .unwrap()
        .inspect(destination_backend.remote_key(), limits)
        .unwrap()
        .unwrap();
    assert_eq!(destination_base.input().snapshot(), &collection);

    // The existing semantic merge recomputes fidelity evidence for the adopted skill.
    // The initial merge can therefore publish changed metadata with the exact same objects.
    let normalize = plan(
        collection.clone(),
        Some(destination_base.input().clone()),
        destination_backend.inspect(limits).unwrap(),
        &fetched,
    );
    assert_eq!(normalize.disposition(), SyncDisposition::Merge);
    assert_eq!(normalize.merged().objects(), collection.objects());
    let retained_documents: Vec<_> = collection
        .manifest()
        .assets
        .iter()
        .filter(|(_, asset)| asset.kind != kitrove_model::AssetKind::Skill)
        .collect();
    assert_eq!(
        retained_documents.len(),
        if include_documents { 2 } else { 0 }
    );
    for (id, asset) in retained_documents {
        assert_eq!(normalize.merged().manifest().assets.get(id), Some(asset));
    }
    let normalized = normalize.merged().clone();
    assert_eq!(
        commit_sync_transaction(
            &destination,
            &destination_state,
            &destination_backend,
            destination_backend.remote_key(),
            &normalize,
            &fetched,
            Some(id('b')),
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    let normalized_revision = destination_backend
        .inspect(limits)
        .unwrap()
        .revision()
        .clone();
    assert_eq!(shared.0.borrow().pointer_attempts, 3);

    // The other independent client receives the approved metadata revision.
    let catch_up = plan(
        collection.clone(),
        Some(source_base.input().clone()),
        source_backend.inspect(limits).unwrap(),
        &objects,
    );
    assert_eq!(catch_up.disposition(), SyncDisposition::Receive);
    assert_eq!(catch_up.merged(), &normalized);
    assert_eq!(
        commit_sync_transaction(
            &source,
            &source_state,
            &source_backend,
            source_backend.remote_key(),
            &catch_up,
            &objects,
            None,
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    let source_base = SyncBaseStore::open(&source_state)
        .unwrap()
        .inspect(source_backend.remote_key(), limits)
        .unwrap()
        .unwrap();
    let destination_base = SyncBaseStore::open(&destination_state)
        .unwrap()
        .inspect(destination_backend.remote_key(), limits)
        .unwrap()
        .unwrap();

    let unchanged = plan(
        normalized.clone(),
        Some(destination_base.input().clone()),
        destination_backend.inspect(limits).unwrap(),
        &fetched,
    );
    assert_eq!(unchanged.disposition(), SyncDisposition::Unchanged);
    assert_eq!(
        commit_sync_transaction(
            &destination,
            &destination_state,
            &destination_backend,
            destination_backend.remote_key(),
            &unchanged,
            &fetched,
            None,
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    assert_eq!(shared.0.borrow().pointer_attempts, 3);

    // Make another approved local portable revision. History must contain all exact
    // publications via the ordinary SyncBackendRead contract.
    let mut manifest = normalized.manifest().clone();
    manifest
        .required_bindings
        .insert(BindingName::parse("extra").unwrap());
    let updated = PortableSnapshotV1::new(manifest, normalized.objects().clone(), limits).unwrap();
    commit_sync_portable_snapshot(
        &source,
        &normalized,
        &updated,
        &objects,
        &ContentHash::digest(b"synthetic-change"),
        limits,
    )
    .unwrap();
    let send = plan(
        updated.clone(),
        Some(source_base.input().clone()),
        source_backend.inspect(limits).unwrap(),
        &objects,
    );
    assert_eq!(send.disposition(), SyncDisposition::Publish);
    assert_eq!(
        commit_sync_transaction(
            &source,
            &source_state,
            &source_backend,
            source_backend.remote_key(),
            &send,
            &objects,
            Some(id('c')),
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    let second_revision = source_backend.inspect(limits).unwrap().revision().clone();
    assert_eq!(shared.0.borrow().pointer_attempts, 4);

    let mut read = destination_backend.begin_read(limits).unwrap();
    let history = read.inspect_history(limits).unwrap();
    assert_eq!(history.snapshots().len(), 3);
    assert_eq!(history.snapshots()[0].snapshot(), &updated);
    assert_eq!(history.snapshots()[0].revision(), &second_revision);
    assert_eq!(history.snapshots()[1].snapshot(), &normalized);
    assert_eq!(history.snapshots()[1].revision(), &normalized_revision);
    assert_eq!(history.snapshots()[2].snapshot(), &collection);
    assert_eq!(history.snapshots()[2].revision(), &first_revision);
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod http_tests;
