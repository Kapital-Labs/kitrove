use std::cell::RefCell;

use crate::{
    BackendError, ConditionalWriteObservation, PublicationIntent, SyncBackendRead,
    sync_backend::{sealed::Sealed, tests::assert_backend_lifecycle_contract},
};

use super::*;

struct MockConditionalBackend {
    state: RefCell<MockState>,
    remote_key: RemoteKey,
}

struct MockState {
    remote: RemoteSnapshot,
    published: Option<PublicationIntent>,
    publish_attempts: usize,
    inspections: usize,
    change_on_inspection: Option<usize>,
    change_on_prepare: bool,
    misleading_ready: bool,
}

impl MockConditionalBackend {
    fn new(remote: RemoteSnapshot) -> Self {
        Self {
            state: RefCell::new(MockState {
                remote,
                published: None,
                publish_attempts: 0,
                inspections: 0,
                change_on_inspection: None,
                change_on_prepare: false,
                misleading_ready: false,
            }),
            remote_key: RemoteKey::parse(format!("remote:blake3:{}", "a".repeat(64))).unwrap(),
        }
    }

    fn absent() -> Self {
        Self::new(
            RemoteSnapshot::absent(RemoteRevision::parse("mock:absent").unwrap())
                .with_conditional_observation(ConditionalWriteObservation::absent())
                .unwrap(),
        )
    }

    fn present(snapshot: PortableSnapshotV1) -> Self {
        Self::new(
            RemoteSnapshot::present(RemoteRevision::parse("mock:existing").unwrap(), snapshot)
                .with_conditional_observation(
                    ConditionalWriteObservation::present("initial-provider-token").unwrap(),
                )
                .unwrap(),
        )
    }

    fn change_token(&self) {
        let mut state = self.state.borrow_mut();
        replace_token(&mut state);
    }
}

fn replace_token(state: &mut MockState) {
    state.remote = state
        .remote
        .clone()
        .with_conditional_observation(
            ConditionalWriteObservation::present("different-provider-token").unwrap(),
        )
        .unwrap();
}

fn unavailable() -> BackendError {
    BackendError::new("mock.unavailable", "mock operation is unavailable")
}

impl Sealed for MockConditionalBackend {}

struct MockSession<'a>(&'a MockConditionalBackend);

impl SyncBackend for MockConditionalBackend {
    type ReadSession<'a> = MockSession<'a>;
    type ApplySession<'a> = MockSession<'a>;

    fn inspect(&self, _: SyncLimits) -> Result<RemoteSnapshot, BackendError> {
        let mut state = self.state.borrow_mut();
        state.inspections += 1;
        if state.change_on_inspection == Some(state.inspections) {
            replace_token(&mut state);
        }
        Ok(state.remote.clone())
    }

    fn fetch_object(
        &self,
        _: &ObjectDescriptor,
        _: SyncLimits,
    ) -> Result<VerifiedObjectEnvelope, BackendError> {
        Err(unavailable())
    }

    fn begin_read(&self, _: SyncLimits) -> Result<Self::ReadSession<'_>, BackendError> {
        Ok(MockSession(self))
    }

    fn begin_apply(&self, _: SyncLimits) -> Result<Self::ApplySession<'_>, BackendError> {
        Ok(MockSession(self))
    }
}

impl SyncBackendRead for MockSession<'_> {
    fn inspect(&mut self, limits: SyncLimits) -> Result<RemoteSnapshot, BackendError> {
        self.0.inspect(limits)
    }

    fn fetch_object(
        &mut self,
        descriptor: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> Result<VerifiedObjectEnvelope, BackendError> {
        self.0.fetch_object(descriptor, limits)
    }
}

impl SyncBackendApply for MockSession<'_> {
    fn inspect(&mut self, limits: SyncLimits) -> Result<RemoteSnapshot, BackendError> {
        self.0.inspect(limits)
    }

    fn fetch_object(
        &mut self,
        descriptor: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> Result<VerifiedObjectEnvelope, BackendError> {
        self.0.fetch_object(descriptor, limits)
    }

    fn prepare_publication(
        &mut self,
        expected: &RemoteRevision,
        publication: &PublicationId,
        staged: &PortableSnapshotV1,
        objects: &[VerifiedObjectEnvelope],
        limits: SyncLimits,
    ) -> Result<PublicationIntent, BackendError> {
        assert!(
            objects.is_empty(),
            "mock fixtures use no immutable payloads"
        );
        let mut state = self.0.state.borrow_mut();
        if state.change_on_prepare {
            replace_token(&mut state);
        }
        if state.remote.revision() != expected {
            return Err(unavailable());
        }
        let proposed = RemoteRevision::parse(format!(
            "mock:{}",
            ContentHash::digest(
                format!(
                    "{}:{}",
                    publication.as_str(),
                    staged.snapshot_digest().as_str()
                )
                .as_bytes()
            )
            .as_str()
        ))
        .unwrap();
        Ok(
            PublicationIntent::from_persisted(expected.as_str().to_owned(), proposed, limits)?
                .with_conditional_observation(
                    state.remote.conditional_observation().unwrap().clone(),
                ),
        )
    }

    fn publish(
        &mut self,
        intent: &PublicationIntent,
        staged: &PortableSnapshotV1,
        objects: &[VerifiedObjectEnvelope],
        _: SyncLimits,
    ) -> Result<PublicationStatus, BackendError> {
        assert!(
            objects.is_empty(),
            "mock fixtures use no immutable payloads"
        );
        let mut state = self.0.state.borrow_mut();
        state.publish_attempts += 1;
        // Model an atomic predicate over the selected logical head and its opaque token.
        if state.remote.revision().as_str() != intent.as_persisted()
            || intent.conditional_observation().is_none()
            || state.remote.conditional_observation() != intent.conditional_observation()
        {
            return Ok(PublicationStatus::Uncertain);
        }
        let token = ConditionalWriteObservation::present(format!(
            "provider-token-{}",
            state.publish_attempts
        ))
        .unwrap();
        state.remote = RemoteSnapshot::present(intent.proposed_revision().clone(), staged.clone())
            .with_conditional_observation(token)
            .unwrap();
        state.published = Some(intent.clone());
        Ok(PublicationStatus::Published(
            intent.proposed_revision().clone(),
        ))
    }

    fn reconcile(
        &mut self,
        intent: &PublicationIntent,
        _: SyncLimits,
    ) -> Result<PublicationStatus, BackendError> {
        let state = self.0.state.borrow();
        if state.published.as_ref() == Some(intent)
            && state.remote.revision() == intent.proposed_revision()
        {
            return Ok(PublicationStatus::Published(
                intent.proposed_revision().clone(),
            ));
        }
        if state.misleading_ready
            || (state.remote.revision().as_str() == intent.as_persisted()
                && intent.conditional_observation().is_some()
                && state.remote.conditional_observation() == intent.conditional_observation())
        {
            return Ok(PublicationStatus::Ready);
        }
        Ok(PublicationStatus::Uncertain)
    }
}

fn publication_plan(
    backend: &MockConditionalBackend,
    state_root: &Path,
    local: &PortableSnapshotV1,
) -> Box<SyncPlan> {
    let limits = SyncLimits::default();
    let remote = backend.inspect(limits).unwrap();
    let prior = remote.snapshot().unwrap();
    let bases = SyncBaseStore::open_or_create(state_root).unwrap();
    let base_plan = plan(prior.clone(), remote.clone());
    bases
        .commit(
            &backend.remote_key,
            None,
            prior,
            remote.revision(),
            &[],
            base_plan.digest(),
            limits,
        )
        .unwrap();
    let retained = bases.inspect(&backend.remote_key, limits).unwrap().unwrap();
    let SyncPlanOutcome::Ready(plan) = plan_sync(
        local.clone(),
        Some(retained.input().clone()),
        remote,
        &VerifiedSkillObjectCatalog::new([], []).unwrap(),
        &capabilities(),
        limits,
    )
    .unwrap() else {
        panic!("fixture must be ready");
    };
    assert_eq!(plan.disposition(), crate::SyncDisposition::Publish);
    plan
}

fn journal_exists(backend: &MockConditionalBackend, state_root: &Path) -> bool {
    state_root
        .join(
            sync_transaction_journal_path(&backend.remote_key)
                .unwrap()
                .as_str(),
        )
        .exists()
}

#[test]
fn conditional_shared_backend_lifecycle_and_competing_create() {
    let backend = MockConditionalBackend::absent();
    assert_backend_lifecycle_contract(&backend);

    let backend = MockConditionalBackend::absent();
    let limits = SyncLimits::default();
    let staged = snapshot(Some("workspace"));
    let absent = backend.inspect(limits).unwrap();
    let mut first = backend.begin_apply(limits).unwrap();
    let mut second = backend.begin_apply(limits).unwrap();
    let winner = first
        .prepare_publication(absent.revision(), &publication(), &staged, &[], limits)
        .unwrap();
    let loser = second
        .prepare_publication(
            absent.revision(),
            &competing_publication(),
            &staged,
            &[],
            limits,
        )
        .unwrap();
    assert_eq!(
        first.publish(&winner, &staged, &[], limits).unwrap(),
        PublicationStatus::Published(winner.proposed_revision().clone())
    );
    assert_eq!(
        second.publish(&loser, &staged, &[], limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(
        second.reconcile(&loser, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(
        backend.inspect(limits).unwrap().revision(),
        winner.proposed_revision()
    );
}

#[test]
fn conditional_bootstrap_and_receive_commit_without_republication() {
    let limits = SyncLimits::default();
    let source = snapshot(Some("workspace"));
    let backend = MockConditionalBackend::absent();
    let (_source_environment, source_root) = environment(&source);
    let (_source_state, source_state) = empty_root();
    let publish = plan(source.clone(), backend.inspect(limits).unwrap());
    assert_eq!(
        commit_sync_transaction(
            &source_root,
            &source_state,
            &backend,
            &backend.remote_key,
            &publish,
            &[],
            Some(publication()),
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    assert_eq!(backend.state.borrow().publish_attempts, 1);
    let published = backend.inspect(limits).unwrap();
    let local = snapshot(None);
    let (_destination_environment, destination_root) = environment(&local);
    let (_destination_state, destination_state) = empty_root();
    let receive = plan(local, published.clone());
    assert_eq!(
        commit_sync_transaction(
            &destination_root,
            &destination_state,
            &backend,
            &backend.remote_key,
            &receive,
            &[],
            None,
            limits,
        )
        .unwrap(),
        SyncCommitOutcome::Committed
    );
    assert_eq!(backend.state.borrow().publish_attempts, 1);
    assert_eq!(
        std::fs::read_to_string(destination_root.join("kitrove.toml")).unwrap(),
        source.manifest_toml()
    );
    let retained = SyncBaseStore::open(&destination_state)
        .unwrap()
        .inspect(&backend.remote_key, limits)
        .unwrap()
        .unwrap();
    assert_eq!(retained.input().backend_revision(), published.revision());
    assert_eq!(retained.input().snapshot(), &source);
    assert!(!journal_exists(&backend, &destination_state));
}

#[test]
fn conditional_apply_rejects_changed_preparation_predicate_before_journal() {
    let limits = SyncLimits::default();
    let local = snapshot(Some("workspace"));
    let backend = MockConditionalBackend::present(snapshot(None));
    let (_environment, environment_root) = environment(&local);
    let (_state, state_root) = empty_root();
    let plan = publication_plan(&backend, &state_root, &local);
    backend.state.borrow_mut().change_on_prepare = true;

    let error = commit_sync_transaction(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        &plan,
        &[],
        Some(publication()),
        limits,
    )
    .unwrap_err();
    assert_eq!(error.code(), "sync.remote_stale");
    assert_eq!(backend.state.borrow().publish_attempts, 0);
    assert!(!journal_exists(&backend, &state_root));
    let retained = SyncBaseStore::open(&state_root)
        .unwrap()
        .inspect(&backend.remote_key, limits)
        .unwrap()
        .unwrap();
    assert_eq!(retained.input().snapshot(), &snapshot(None));
}

#[test]
fn conditional_recovery_blocks_mismatched_ready_without_attempting_write() {
    let limits = SyncLimits::default();
    for phase in [SyncJournalPhase::Prepared, SyncJournalPhase::Publishing] {
        let local = snapshot(Some("workspace"));
        let backend = MockConditionalBackend::present(snapshot(None));
        let (_environment, environment_root) = environment(&local);
        let (_state, state_root) = empty_root();
        let plan = publication_plan(&backend, &state_root, &local);
        let error = commit_sync_transaction_inner(
            &environment_root,
            &state_root,
            &backend,
            &backend.remote_key,
            &plan,
            &[],
            Some(publication()),
            limits,
            Some(phase),
            false,
        )
        .unwrap_err();
        assert_eq!(error.code(), "sync.test_interrupted");
        backend.change_token();
        // The independent core check must refuse even a backend that mistakenly reports Ready.
        backend.state.borrow_mut().misleading_ready = true;
        let error = recover_sync_transaction(
            &environment_root,
            &state_root,
            &backend,
            &backend.remote_key,
            limits,
        )
        .unwrap_err();
        assert_eq!(error.code(), "sync.recovery_blocked");
        assert_eq!(backend.state.borrow().publish_attempts, 0);
        assert!(journal_exists(&backend, &state_root));
        let retained = SyncBaseStore::open(&state_root)
            .unwrap()
            .inspect(&backend.remote_key, limits)
            .unwrap()
            .unwrap();
        assert_eq!(retained.input().snapshot(), &snapshot(None));
    }
}

#[test]
fn conditional_recovery_retries_exact_predicate_or_reconciles_published_intent() {
    let limits = SyncLimits::default();
    for already_published in [false, true] {
        let local = snapshot(Some("workspace"));
        let backend = MockConditionalBackend::present(snapshot(None));
        let (_environment, environment_root) = environment(&local);
        let (_state, state_root) = empty_root();
        let plan = publication_plan(&backend, &state_root, &local);
        let error = commit_sync_transaction_inner(
            &environment_root,
            &state_root,
            &backend,
            &backend.remote_key,
            &plan,
            &[],
            Some(publication()),
            limits,
            if already_published {
                None
            } else {
                Some(SyncJournalPhase::Publishing)
            },
            already_published,
        )
        .unwrap_err();
        assert_eq!(error.code(), "sync.test_interrupted");
        assert_eq!(
            backend.state.borrow().publish_attempts,
            usize::from(already_published)
        );
        assert_eq!(
            recover_sync_transaction(
                &environment_root,
                &state_root,
                &backend,
                &backend.remote_key,
                limits,
            )
            .unwrap(),
            SyncRecoveryOutcome::Completed
        );
        assert_eq!(backend.state.borrow().publish_attempts, 1);
        assert!(!journal_exists(&backend, &state_root));
        let retained = SyncBaseStore::open(&state_root)
            .unwrap()
            .inspect(&backend.remote_key, limits)
            .unwrap()
            .unwrap();
        let remote = backend.inspect(limits).unwrap();
        assert_eq!(retained.input().snapshot(), &local);
        assert_eq!(retained.input().backend_revision(), remote.revision());
        assert_ne!(
            remote.conditional_observation().unwrap().token(),
            Some(remote.revision().as_str())
        );
    }
}

#[test]
fn conditional_receive_refuses_stale_token_before_journal_and_during_recovery() {
    let limits = SyncLimits::default();
    let local = snapshot(None);
    let backend = MockConditionalBackend::present(snapshot(Some("workspace")));
    let (_environment, environment_root) = environment(&local);
    let (_state, state_root) = empty_root();
    let ready = plan(local.clone(), backend.inspect(limits).unwrap());
    backend.change_token();
    let error = commit_sync_transaction(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        &ready,
        &[],
        None,
        limits,
    )
    .unwrap_err();
    assert_eq!(error.code(), "sync.remote_stale");
    assert!(!journal_exists(&backend, &state_root));

    // On a clean fixture, change the token between initial apply inspection and
    // the check immediately following durable local staging.
    let backend = MockConditionalBackend::present(snapshot(Some("workspace")));
    let ready = plan(local.clone(), backend.inspect(limits).unwrap());
    backend.state.borrow_mut().change_on_inspection = Some(3);
    let error = commit_sync_transaction(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        &ready,
        &[],
        None,
        limits,
    )
    .unwrap_err();
    assert_eq!(error.code(), "sync.remote_stale");
    assert!(journal_exists(&backend, &state_root));
    let error = recover_sync_transaction(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        limits,
    )
    .unwrap_err();
    assert_eq!(error.code(), "sync.remote_stale");
    assert!(journal_exists(&backend, &state_root));
    assert_eq!(backend.state.borrow().publish_attempts, 0);
    assert_eq!(
        std::fs::read_to_string(environment_root.join("kitrove.toml")).unwrap(),
        local.manifest_toml()
    );
    assert!(
        SyncBaseStore::open(&state_root)
            .unwrap()
            .inspect(&backend.remote_key, limits)
            .unwrap()
            .is_none()
    );
}

#[test]
fn conditional_recovery_rejects_substituted_valid_journal_token() {
    let limits = SyncLimits::default();
    let local = snapshot(Some("workspace"));
    let backend = MockConditionalBackend::present(snapshot(None));
    let (_environment, environment_root) = environment(&local);
    let (_state, state_root) = empty_root();
    let plan = publication_plan(&backend, &state_root, &local);
    let error = commit_sync_transaction_inner(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        &plan,
        &[],
        Some(publication()),
        limits,
        Some(SyncJournalPhase::Prepared),
        false,
    )
    .unwrap_err();
    assert_eq!(error.code(), "sync.test_interrupted");
    backend.change_token();
    let journal_path = state_root.join(
        sync_transaction_journal_path(&backend.remote_key)
            .unwrap()
            .as_str(),
    );
    let original = std::fs::read_to_string(&journal_path).unwrap();
    assert_eq!(original.matches("initial-provider-token").count(), 1);
    let substituted = original.replace("initial-provider-token", "different-provider-token");
    crate::test_authority::write_owned_fixture_file(&journal_path, &substituted).unwrap();
    let recovered = recover_sync_transaction(
        &environment_root,
        &state_root,
        &backend,
        &backend.remote_key,
        limits,
    );
    assert_eq!(backend.state.borrow().publish_attempts, 0);
    assert_eq!(recovered.unwrap_err().code(), "sync.journal_invalid");
    assert_eq!(std::fs::read_to_string(&journal_path).unwrap(), substituted);
    assert_eq!(
        std::fs::read_to_string(environment_root.join("kitrove.toml")).unwrap(),
        local.manifest_toml()
    );
    let retained = SyncBaseStore::open(&state_root)
        .unwrap()
        .inspect(&backend.remote_key, limits)
        .unwrap()
        .unwrap();
    assert_eq!(retained.input().snapshot(), &snapshot(None));
    assert_eq!(
        backend.inspect(limits).unwrap().snapshot(),
        Some(&snapshot(None))
    );
}

#[test]
fn conditional_receive_recovery_accepts_token_drift_only_after_durable_observation() {
    let limits = SyncLimits::default();
    for (phase, revision_changed, body_changed, authority_missing) in [
        (SyncJournalPhase::Prepared, false, false, false),
        (SyncJournalPhase::RemotePublished, false, false, false),
        (SyncJournalPhase::RemotePublished, true, false, false),
        (SyncJournalPhase::RemotePublished, false, true, false),
        (SyncJournalPhase::RemotePublished, false, false, true),
    ] {
        let local = snapshot(None);
        let remote = snapshot(Some("workspace"));
        let backend = MockConditionalBackend::present(remote.clone());
        let (_environment, environment_root) = environment(&local);
        let (_state, state_root) = empty_root();
        let ready = plan(local.clone(), backend.inspect(limits).unwrap());
        let error = commit_sync_transaction_inner(
            &environment_root,
            &state_root,
            &backend,
            &backend.remote_key,
            &ready,
            &[],
            None,
            limits,
            Some(phase),
            false,
        )
        .unwrap_err();
        assert_eq!(error.code(), "sync.test_interrupted");
        let mut replacement = RemoteSnapshot::present(
            RemoteRevision::parse(if revision_changed {
                "mock:changed"
            } else {
                "mock:existing"
            })
            .unwrap(),
            if body_changed {
                local.clone()
            } else {
                remote.clone()
            },
        );
        if !authority_missing {
            replacement = replacement
                .with_conditional_observation(
                    ConditionalWriteObservation::present("different-provider-token").unwrap(),
                )
                .unwrap();
        }
        backend.state.borrow_mut().remote = replacement;
        let recovered = recover_sync_transaction(
            &environment_root,
            &state_root,
            &backend,
            &backend.remote_key,
            limits,
        );
        assert_eq!(backend.state.borrow().publish_attempts, 0);
        let retained = SyncBaseStore::open(&state_root)
            .unwrap()
            .inspect(&backend.remote_key, limits)
            .unwrap();
        let manifest = std::fs::read_to_string(environment_root.join("kitrove.toml")).unwrap();
        if phase == SyncJournalPhase::RemotePublished
            && !revision_changed
            && !body_changed
            && !authority_missing
        {
            assert_eq!(recovered.unwrap(), SyncRecoveryOutcome::Completed);
            assert!(!journal_exists(&backend, &state_root));
            assert_eq!(manifest, remote.manifest_toml());
            assert_eq!(retained.unwrap().input().snapshot(), &remote);
        } else {
            assert_eq!(recovered.unwrap_err().code(), "sync.remote_stale");
            assert!(journal_exists(&backend, &state_root));
            assert_eq!(manifest, local.manifest_toml());
            assert!(retained.is_none());
        }
    }
}
