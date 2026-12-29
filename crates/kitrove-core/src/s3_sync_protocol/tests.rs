use kitrove_model::{BindingName, EnvironmentManifest, PortablePath, SchemaVersion};

use super::*;

enum Slot {
    Object(RemoteObject),
    Deleted,
    Denied,
}

#[derive(Clone, Copy)]
enum PointerFault {
    LostBefore,
    LostAfter,
    Conflict,
    Denied,
    ChangeTokenBefore,
}

#[derive(Clone, Copy)]
enum ImmutableFault {
    LostBefore,
    LostAfter,
    ConcurrentExact,
    ConcurrentDifferent,
}

#[derive(Default)]
struct MemoryTransport {
    objects: BTreeMap<String, Slot>,
    sequence: usize,
    pointer_attempts: usize,
    pointer_fault: Option<PointerFault>,
    immutable_fault: Option<ImmutableFault>,
    listing_refusal: Option<Refusal>,
}

impl MemoryTransport {
    fn insert(&mut self, key: String, body: impl AsRef<[u8]>) {
        self.sequence += 1;
        self.objects.insert(
            key,
            Slot::Object(RemoteObject {
                body: body.as_ref().to_vec(),
                token: format!("\"opaque-token-{}\"", self.sequence),
            }),
        );
    }

    fn rewrite_token(&mut self, key: &str) {
        self.sequence += 1;
        if let Some(Slot::Object(object)) = self.objects.get_mut(key) {
            object.token = format!("\"opaque-token-{}\"", self.sequence);
        }
    }
}

impl ControlTransport for MemoryTransport {
    fn get(&self, key: &str, maximum: u64) -> Result<Option<RemoteObject>> {
        match self.objects.get(key) {
            None => Ok(None),
            Some(Slot::Deleted) => Err(Refusal::Deleted),
            Some(Slot::Denied) => Err(Refusal::Denied),
            Some(Slot::Object(object)) => {
                if object.body.len() as u64 > maximum {
                    return Err(Refusal::Limit);
                }
                Ok(Some(RemoteObject {
                    body: object.body.clone(),
                    token: object.token.clone(),
                }))
            }
        }
    }

    fn prefix_empty(&self, prefix: &str) -> Result<bool> {
        if let Some(refusal) = self.listing_refusal {
            return Err(refusal);
        }
        Ok(!self.objects.keys().any(|key| key.starts_with(prefix)))
    }

    fn put(
        &mut self,
        key: &str,
        body: &[u8],
        predicate: &ConditionalWriteObservation,
    ) -> WriteResult {
        let fault = if key.ends_with("/current.json") {
            self.pointer_attempts += 1;
            self.pointer_fault.take()
        } else {
            None
        };
        if matches!(fault, Some(PointerFault::ChangeTokenBefore)) {
            self.rewrite_token(key);
        }
        let matches = match (self.objects.get(key), predicate.token()) {
            (None | Some(Slot::Deleted), None) => true,
            (Some(Slot::Object(object)), Some(token)) => object.token == token,
            (Some(Slot::Denied), _) => return WriteResult::Denied,
            _ => false,
        };
        if !matches {
            return WriteResult::PredicateFailed;
        }
        match fault {
            Some(PointerFault::LostBefore) => return WriteResult::Ambiguous,
            Some(PointerFault::Conflict) => return WriteResult::Conflict,
            Some(PointerFault::Denied) => return WriteResult::Denied,
            _ => {}
        }
        if !key.ends_with("/current.json") {
            match self.immutable_fault.take() {
                Some(ImmutableFault::LostBefore) => return WriteResult::Ambiguous,
                Some(ImmutableFault::LostAfter) => {
                    self.insert(key.to_owned(), body);
                    return WriteResult::Ambiguous;
                }
                Some(ImmutableFault::ConcurrentExact) => {
                    self.insert(key.to_owned(), body);
                    return WriteResult::PredicateFailed;
                }
                Some(ImmutableFault::ConcurrentDifferent) => {
                    self.insert(key.to_owned(), "foreign bytes");
                    return WriteResult::PredicateFailed;
                }
                None => {}
            }
        }
        self.insert(key.to_owned(), body);
        if matches!(fault, Some(PointerFault::LostAfter)) {
            WriteResult::Ambiguous
        } else {
            WriteResult::Written
        }
    }
}

fn publish(
    namespace: &Namespace,
    transport: &mut MemoryTransport,
    intent: &PublicationIntent,
    value: &PortableSnapshotV1,
    limits: SyncLimits,
) -> Result<PublicationStatus> {
    super::publish(namespace, transport, intent, value, &[], limits)
}

fn ns() -> Namespace {
    Namespace::new(
        "us-east-1",
        "123456789012",
        "example-bucket",
        "team/Collection",
    )
    .unwrap()
}

fn snapshot(binding: &str) -> PortableSnapshotV1 {
    PortableSnapshotV1::new(
        EnvironmentManifest {
            schema_version: SchemaVersion::V1,
            assets: BTreeMap::new(),
            packs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            required_bindings: BTreeSet::from([BindingName::parse(binding).unwrap()]),
        },
        BTreeSet::new(),
        SyncLimits::default(),
    )
    .unwrap()
}

fn id(letter: char) -> PublicationId {
    PublicationId::parse(format!(
        "publication:blake3:{}",
        letter.to_string().repeat(64)
    ))
    .unwrap()
}

fn prepare_current(
    namespace: &Namespace,
    transport: &MemoryTransport,
    marker: char,
    snapshot: &PortableSnapshotV1,
) -> PublicationIntent {
    let limits = SyncLimits::default();
    let selected = inspect(namespace, transport, limits).unwrap();
    prepare(
        namespace,
        transport,
        &selected.remote,
        &id(marker),
        snapshot,
        limits,
    )
    .unwrap()
}

fn advance(
    namespace: &Namespace,
    transport: &mut MemoryTransport,
    marker: char,
    snapshot: &PortableSnapshotV1,
) -> PublicationIntent {
    let intent = prepare_current(namespace, transport, marker, snapshot);
    assert_eq!(
        publish(
            namespace,
            transport,
            &intent,
            snapshot,
            SyncLimits::default()
        )
        .unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    intent
}

#[test]
fn canonical_namespace_derives_closed_keys_and_binds_remote_identity() {
    let namespace = ns();
    assert_eq!(
        namespace.current(),
        "team/Collection/kitrove-sync-v1/current.json"
    );
    let digest = ContentHash::digest(b"fixture");
    let descriptor = ObjectDescriptor::new(
        SnapshotObjectKind::NativeSkillObject,
        PortablePath::parse("objects/local").unwrap(),
        digest.clone(),
        1,
    )
    .unwrap();
    assert_eq!(
        namespace.object(&descriptor),
        format!(
            "team/Collection/kitrove-sync-v1/objects/native_skill_object/{}/{}",
            digest.as_str().trim_start_matches("blake3:"),
            blake3::hash(b"kitrove-s3-object-root-v1\0objects/local").to_hex()
        )
    );
    assert_ne!(namespace.head(&digest), namespace.object(&descriptor));
    assert_eq!(namespace.remote_key, ns().remote_key);
    for alternate in [
        Namespace::new(
            "us-west-2",
            "123456789012",
            "example-bucket",
            "team/Collection",
        )
        .unwrap(),
        Namespace::new(
            "us-east-1",
            "123456789013",
            "example-bucket",
            "team/Collection",
        )
        .unwrap(),
        Namespace::new(
            "us-east-1",
            "123456789012",
            "another-bucket",
            "team/Collection",
        )
        .unwrap(),
        Namespace::new(
            "us-east-1",
            "123456789012",
            "example-bucket",
            "team/collection",
        )
        .unwrap(),
    ] {
        assert_ne!(namespace.remote_key, alternate.remote_key);
    }
    for bad_prefix in [
        "",
        "/team",
        "team/",
        "team//data",
        "../team",
        "team/./data",
        "team/%2f",
        "team?x",
        "team#fragment",
        "team\\data",
        "é",
    ] {
        assert!(Namespace::new("us-east-1", "123456789012", "example-bucket", bad_prefix).is_err());
    }
    for bad_bucket in [
        "uppercaseBucket",
        "a.b",
        "-bad",
        "bad-",
        "xn--abc",
        "bucket--x-s3",
        "bucket-s3alias",
        "ab",
    ] {
        assert!(Namespace::new("us-east-1", "123456789012", bad_bucket, "team").is_err());
    }
    for bad_region in [
        "https://host",
        "cn-north-1",
        "us-gov-west-1",
        "us-east-01",
        "US-east-1",
        "us-east",
    ] {
        assert!(Namespace::new(bad_region, "123456789012", "example-bucket", "team").is_err());
    }
    assert!(Namespace::new("us-east-1", "1234", "example-bucket", "team").is_err());
    assert!(
        Namespace::new(
            "us-east-1",
            "123456789012",
            "example-bucket",
            &"x".repeat(1024)
        )
        .is_err()
    );
}

#[test]
fn bootstrap_is_nonmutating_until_intent_and_exact_selected_head() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let mut transport = MemoryTransport::default();
    let value = snapshot("workspace");
    let before = inspect(&namespace, &transport, limits).unwrap();
    assert!(before.remote.snapshot().is_none());
    assert_eq!(
        before.remote.conditional_observation(),
        Some(&ConditionalWriteObservation::absent())
    );
    let intent = prepare(
        &namespace,
        &transport,
        &before.remote,
        &id('a'),
        &value,
        limits,
    )
    .unwrap();
    assert!(transport.objects.is_empty());
    assert_eq!(transport.pointer_attempts, 0);
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    let selected = inspect(&namespace, &transport, limits).unwrap();
    assert_eq!(selected.remote.snapshot(), Some(&value));
    assert_eq!(selected.remote.revision(), intent.proposed_revision());
    assert_ne!(
        selected.remote.conditional_observation().unwrap().token(),
        Some(intent.proposed_revision().as_str())
    );
    assert_eq!(selected.history.len(), 1);
    let head = transport
        .get(
            &namespace.head(&selected.history[0].digest),
            limits.max_control_bytes(),
        )
        .unwrap()
        .unwrap();
    let current = transport
        .get(&namespace.current(), limits.max_control_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(head.body, current.body);
}

#[test]
fn lost_response_before_commit_requires_exact_retry_and_orphans_never_bootstrap() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let mut transport = MemoryTransport::default();
    let value = snapshot("workspace");
    let intent = prepare_current(&namespace, &transport, 'a', &value);
    transport.pointer_fault = Some(PointerFault::LostBefore);
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert!(
        inspect(&namespace, &transport, limits)
            .unwrap()
            .remote
            .snapshot()
            .is_none()
    );
    let absent = inspect(&namespace, &transport, limits).unwrap();
    assert!(matches!(
        prepare(
            &namespace,
            &transport,
            &absent.remote,
            &id('b'),
            &value,
            limits
        ),
        Err(Refusal::Unverified)
    ));
    assert_eq!(
        reconcile(&namespace, &transport, &intent, limits).unwrap(),
        PublicationStatus::Ready
    );
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(transport.pointer_attempts, 2);
}

#[test]
fn selected_ancestry_proves_lost_success_and_later_publication_without_replay() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let mut transport = MemoryTransport::default();
    let first_snapshot = snapshot("workspace");
    let first = prepare_current(&namespace, &transport, 'a', &first_snapshot);
    transport.pointer_fault = Some(PointerFault::LostAfter);
    assert_eq!(
        publish(&namespace, &mut transport, &first, &first_snapshot, limits).unwrap(),
        PublicationStatus::Published(first.proposed_revision().clone())
    );
    let second_snapshot = snapshot("second");
    let second = advance(&namespace, &mut transport, 'b', &second_snapshot);
    assert_ne!(first.proposed_revision(), second.proposed_revision());
    assert_eq!(
        reconcile(&namespace, &transport, &first, limits).unwrap(),
        PublicationStatus::Published(first.proposed_revision().clone())
    );
    assert_eq!(
        publish(&namespace, &mut transport, &first, &first_snapshot, limits).unwrap(),
        PublicationStatus::Published(first.proposed_revision().clone())
    );
    assert_eq!(transport.pointer_attempts, 2);

    // A staged orphan is not a selected ancestor, even with an equal snapshot.
    let orphan = prepare_current(&namespace, &transport, 'c', &second_snapshot);
    let (record, digest) = validate_intent(&orphan, limits).unwrap();
    transport.insert(namespace.head(&digest), canonical(&record).unwrap());
    advance(&namespace, &mut transport, 'd', &second_snapshot);
    assert_eq!(
        reconcile(&namespace, &transport, &orphan, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(transport.pointer_attempts, 3);
}

#[test]
fn competing_creates_and_same_body_different_etag_never_refresh_approved_token() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let mut transport = MemoryTransport::default();
    let first = snapshot("workspace");
    let contender = prepare_current(&namespace, &transport, 'b', &first);
    advance(&namespace, &mut transport, 'a', &first);
    assert_eq!(
        publish(&namespace, &mut transport, &contender, &first, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(transport.pointer_attempts, 1);

    let next = snapshot("next");
    let stale = prepare_current(&namespace, &transport, 'c', &next);
    transport.rewrite_token(&namespace.current());
    let approved_new = prepare_current(&namespace, &transport, 'c', &next);
    assert_eq!(stale.proposed_revision(), approved_new.proposed_revision());
    assert_ne!(
        stale.conditional_observation(),
        approved_new.conditional_observation()
    );
    assert_eq!(
        reconcile(&namespace, &transport, &stale, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(
        publish(&namespace, &mut transport, &stale, &next, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(transport.pointer_attempts, 1);

    // Race after the last inspection: the actual conditional PUT refuses the old token.
    transport.pointer_fault = Some(PointerFault::ChangeTokenBefore);
    assert_eq!(
        publish(&namespace, &mut transport, &approved_new, &next, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(
        reconcile(&namespace, &transport, &approved_new, limits).unwrap(),
        PublicationStatus::Uncertain
    );
    assert_eq!(transport.pointer_attempts, 2);
}

#[test]
fn conditional_conflict_and_denial_never_claim_success() {
    let namespace = ns();
    let limits = SyncLimits::default();
    for fault in [PointerFault::Conflict, PointerFault::Denied] {
        let mut transport = MemoryTransport::default();
        let value = snapshot("workspace");
        let intent = prepare_current(&namespace, &transport, 'a', &value);
        transport.pointer_fault = Some(fault);
        assert_eq!(
            publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
            PublicationStatus::Uncertain
        );
        assert_eq!(
            reconcile(&namespace, &transport, &intent, limits).unwrap(),
            PublicationStatus::Ready
        );
        assert_eq!(transport.pointer_attempts, 1);
    }
}

#[test]
fn immutable_race_and_lost_acknowledgement_require_exact_reinspection() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let value = snapshot("workspace");
    for fault in [ImmutableFault::ConcurrentExact, ImmutableFault::LostAfter] {
        let mut transport = MemoryTransport::default();
        let intent = prepare_current(&namespace, &transport, 'a', &value);
        transport.immutable_fault = Some(fault);
        assert_eq!(
            publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
            PublicationStatus::Published(intent.proposed_revision().clone())
        );
        assert_eq!(transport.pointer_attempts, 1);
    }
    let mut transport = MemoryTransport::default();
    let intent = prepare_current(&namespace, &transport, 'a', &value);
    transport.immutable_fault = Some(ImmutableFault::ConcurrentDifferent);
    assert!(matches!(
        publish(&namespace, &mut transport, &intent, &value, limits),
        Err(Refusal::Invalid)
    ));
    assert_eq!(transport.pointer_attempts, 0);
    assert_eq!(
        transport
            .get(
                &namespace.snapshot(value.snapshot_digest()),
                limits.max_snapshot_bytes()
            )
            .unwrap()
            .unwrap()
            .body,
        b"foreign bytes"
    );

    let mut transport = MemoryTransport::default();
    let intent = prepare_current(&namespace, &transport, 'a', &value);
    transport.immutable_fault = Some(ImmutableFault::LostBefore);
    assert!(matches!(
        publish(&namespace, &mut transport, &intent, &value, limits),
        Err(Refusal::Unverified)
    ));
    assert_eq!(transport.pointer_attempts, 0);
    assert_eq!(
        reconcile(&namespace, &transport, &intent, limits).unwrap(),
        PublicationStatus::Ready
    );
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &value, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(transport.pointer_attempts, 1);
}

#[test]
fn immutable_collision_and_missing_or_corrupted_selected_ancestry_fail_closed() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let value = snapshot("workspace");
    let mut transport = MemoryTransport::default();
    let intent = prepare_current(&namespace, &transport, 'a', &value);
    let key = namespace.snapshot(value.snapshot_digest());
    transport.insert(key.clone(), "wrong bytes");
    assert!(matches!(
        publish(&namespace, &mut transport, &intent, &value, limits),
        Err(Refusal::Invalid)
    ));
    assert_eq!(
        transport
            .get(&key, limits.max_snapshot_bytes())
            .unwrap()
            .unwrap()
            .body,
        b"wrong bytes"
    );
    assert_eq!(transport.pointer_attempts, 0);
    transport.objects.insert(key.clone(), Slot::Deleted);
    assert!(matches!(
        publish(&namespace, &mut transport, &intent, &value, limits),
        Err(Refusal::Deleted)
    ));
    assert_eq!(transport.pointer_attempts, 0);

    let mut transport = MemoryTransport::default();
    let first = advance(&namespace, &mut transport, 'a', &value);
    let first_digest = validate_intent(&first, limits).unwrap().1;
    advance(&namespace, &mut transport, 'b', &snapshot("second"));
    let head_key = namespace.head(&first_digest);
    let removed = transport.objects.remove(&head_key).unwrap();
    assert!(matches!(
        reconcile(&namespace, &transport, &first, limits),
        Err(Refusal::Missing)
    ));
    transport.insert(head_key.clone(), "tampered");
    assert!(matches!(
        reconcile(&namespace, &transport, &first, limits),
        Err(Refusal::Invalid)
    ));
    transport.objects.insert(head_key, removed);
    transport.objects.remove(&key);
    assert!(matches!(
        reconcile(&namespace, &transport, &first, limits),
        Err(Refusal::Missing)
    ));
}

#[test]
fn missing_is_distinct_from_denial_or_delete_marker_and_nonempty_bootstrap() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let mut transport = MemoryTransport::default();
    transport.objects.insert(namespace.current(), Slot::Denied);
    assert!(matches!(
        inspect(&namespace, &transport, limits),
        Err(Refusal::Denied)
    ));
    transport.objects.insert(namespace.current(), Slot::Deleted);
    assert!(matches!(
        inspect(&namespace, &transport, limits),
        Err(Refusal::Deleted)
    ));
    transport.objects.remove(&namespace.current());
    let absent = inspect(&namespace, &transport, limits).unwrap();
    for refusal in [Refusal::Denied, Refusal::Unverified] {
        transport.listing_refusal = Some(refusal);
        assert!(matches!(
            prepare(&namespace, &transport, &absent.remote, &id('a'), &snapshot("workspace"), limits),
            Err(actual) if actual == refusal
        ));
    }
    transport.listing_refusal = None;
    transport.insert(format!("{}unknown", namespace.reserved_prefix()), "foreign");
    let absent = inspect(&namespace, &transport, limits).unwrap();
    assert!(matches!(
        prepare(
            &namespace,
            &transport,
            &absent.remote,
            &id('a'),
            &snapshot("workspace"),
            limits
        ),
        Err(Refusal::Unverified)
    ));
    assert_eq!(transport.pointer_attempts, 0);
}

#[test]
fn head_and_intent_canonical_shape_rejects_unknown_fields_generation_and_digest_forgery() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let transport = MemoryTransport::default();
    let intent = prepare_current(&namespace, &transport, 'a', &snapshot("workspace"));
    let body = intent.as_persisted();
    for changed in [
        body.replace("\"schema_version\": 1", "\"schema_version\": 2"),
        body.replace("\"generation\": 1", "\"generation\": 2"),
        body.replace(
            "\"prior\": null",
            "\"prior\": null,\n  \"unexpected\": true",
        ),
        body.trim_end().to_owned(),
    ] {
        assert_ne!(body, changed);
        assert!(parse_head(&changed, limits).is_err());
    }
    let wrong_revision =
        PublicationIntent::from_persisted(body.to_owned(), absent_revision(), limits)
            .unwrap()
            .with_conditional_observation(ConditionalWriteObservation::absent());
    assert!(matches!(
        validate_intent(&wrong_revision, limits),
        Err(Refusal::Invalid)
    ));
    let wrong_presence = PublicationIntent::from_persisted(
        body.to_owned(),
        intent.proposed_revision().clone(),
        limits,
    )
    .unwrap()
    .with_conditional_observation(ConditionalWriteObservation::present("token").unwrap());
    assert!(matches!(
        validate_intent(&wrong_presence, limits),
        Err(Refusal::Invalid)
    ));
}

#[test]
fn selected_history_count_and_control_budget_are_bounded() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    advance(&namespace, &mut transport, 'a', &snapshot("workspace"));
    advance(&namespace, &mut transport, 'b', &snapshot("second"));
    let limits = SyncLimits::default();
    let constrained = |control, history| {
        SyncLimits::new(
            limits.max_snapshot_bytes(),
            control,
            limits.max_manifest_bytes(),
            limits.max_lock_bytes(),
            limits.max_object_count(),
            limits.max_object_bytes(),
            limits.max_total_object_bytes(),
            limits.max_conflicts(),
            limits.max_components(),
            history,
        )
        .unwrap()
    };
    assert!(matches!(
        inspect(
            &namespace,
            &transport,
            constrained(limits.max_control_bytes(), 1)
        ),
        Err(Refusal::Limit)
    ));
    assert!(matches!(
        inspect(
            &namespace,
            &transport,
            constrained(64, limits.max_backend_history())
        ),
        Err(Refusal::Limit)
    ));
}

fn capability_snapshot() -> (PortableSnapshotV1, Vec<VerifiedObjectEnvelope>) {
    use crate::VerifiedDocumentObject;
    use kitrove_instructions::{InstructionBody, StoredInstruction};
    use kitrove_model::{
        Asset, AssetId, AssetKind, ComponentProvenance, ContentClass, PortableContent, Revision,
        Source,
    };

    let (adoption, _, _) = crate::adoption::tests::ready_plan_with_support_directories(1);
    let asset = adoption.asset();
    let portable = asset.portable.as_ref().unwrap();
    let native = asset
        .native_variants
        .get(adoption.origin_harness())
        .unwrap();
    let mut objects = vec![
        VerifiedObjectEnvelope::portable(portable.root.clone(), adoption.portable_object().clone())
            .unwrap(),
        VerifiedObjectEnvelope::native(native.root.clone(), adoption.native_object().clone())
            .unwrap(),
    ];
    let mut manifest = adoption.proposed_manifest().clone();
    let instruction =
        StoredInstruction::new(InstructionBody::parse("Review carefully.\n", 1024).unwrap());
    // Two independently named assets can legitimately store exactly the same capability bytes.
    for name in ["instruction-one", "instruction-two"] {
        let id = AssetId::parse(name).unwrap();
        let root = PortablePath::parse(format!("objects/{name}/portable")).unwrap();
        let provenance = ComponentProvenance::new(
            Source::Local {
                path: PortablePath::parse(format!("sources/{name}.md")).unwrap(),
            },
            Revision::parse("revision-1").unwrap(),
            ContentHash::digest(b"instruction-source"),
            None,
        )
        .unwrap();
        let provenance_id = provenance.provenance_id();
        let envelope = VerifiedObjectEnvelope::document(
            root.clone(),
            VerifiedDocumentObject::PortableInstruction(instruction.clone()),
        )
        .unwrap();
        objects.push(envelope);
        let mut asset = Asset {
            id: id.clone(),
            kind: AssetKind::Instruction,
            content_hash: ContentHash::digest(b"pending"),
            provenance: BTreeMap::from([(provenance_id.clone(), provenance)]),
            portable: Some(PortableContent {
                format: StoredInstruction::format().to_owned(),
                root,
                object_hash: instruction.object_hash().clone(),
                provenance: provenance_id,
            }),
            native_variants: BTreeMap::new(),
            compatibility: BTreeMap::new(),
            content_class: ContentClass::AgentActive,
            required_bindings: BTreeSet::new(),
        };
        asset.refresh_content_hash();
        assert!(manifest.assets.insert(id, asset).is_none());
    }
    let descriptors = objects
        .iter()
        .map(VerifiedObjectEnvelope::descriptor)
        .cloned()
        .collect();
    (
        PortableSnapshotV1::new(manifest, descriptors, SyncLimits::default()).unwrap(),
        objects,
    )
}

#[test]
fn capability_envelopes_are_verified_before_publication_and_through_selected_history() {
    let namespace = ns();
    let limits = SyncLimits::default();
    let (value, objects) = capability_snapshot();
    let mut transport = MemoryTransport::default();
    let intent = prepare_current(&namespace, &transport, 'a', &value);
    // Missing or duplicate descriptors cannot advance the pointer or stage objects.
    assert!(matches!(
        super::publish(
            &namespace,
            &mut transport,
            &intent,
            &value,
            &objects[..3],
            limits
        ),
        Err(Refusal::Invalid)
    ));
    let duplicate = vec![objects[0].clone(); objects.len()];
    assert!(matches!(
        super::publish(
            &namespace,
            &mut transport,
            &intent,
            &value,
            &duplicate,
            limits
        ),
        Err(Refusal::Invalid)
    ));
    assert!(transport.objects.is_empty());

    let first = &objects[2];
    let second = &objects[3];
    assert_eq!(
        first.descriptor().object_hash(),
        second.descriptor().object_hash()
    );
    assert_ne!(first.descriptor().root(), second.descriptor().root());
    let first_key = namespace.object(first.descriptor());
    let second_key = namespace.object(second.descriptor());
    assert_ne!(first_key, second_key);
    let wrong_root = second.to_wire_v1(limits).unwrap();
    // The authentic body for a different root cannot be used under this root's key.
    transport.insert(first_key.clone(), &wrong_root);
    assert!(matches!(
        super::publish(
            &namespace,
            &mut transport,
            &intent,
            &value,
            &objects,
            limits
        ),
        Err(Refusal::Invalid)
    ));
    assert_eq!(transport.pointer_attempts, 0);
    assert_eq!(
        transport.get(&first_key, u64::MAX).unwrap().unwrap().body,
        wrong_root
    );
    transport.objects.remove(&first_key);

    // Reusing already verified staged bodies is safe after an interrupted publication.
    transport.pointer_fault = Some(PointerFault::LostAfter);
    assert_eq!(
        super::publish(
            &namespace,
            &mut transport,
            &intent,
            &value,
            &objects,
            limits
        )
        .unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    let remote = inspect(&namespace, &transport, limits).unwrap();
    assert_eq!(remote.remote.snapshot(), Some(&value));
    for object in &objects {
        assert_eq!(
            fetch_envelope(&namespace, &transport, object.descriptor(), limits).unwrap(),
            *object
        );
    }
    assert_eq!(transport.pointer_attempts, 1);

    // A later valid head still requires the earlier selected capability bytes for proof.
    advance(&namespace, &mut transport, 'b', &snapshot("successor"));
    assert_eq!(
        reconcile(&namespace, &transport, &intent, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    let removed = transport.objects.remove(&first_key).unwrap();
    assert!(matches!(
        reconcile(&namespace, &transport, &intent, limits),
        Err(Refusal::Missing)
    ));
    transport.insert(first_key.clone(), wrong_root);
    assert!(matches!(
        reconcile(&namespace, &transport, &intent, limits),
        Err(Refusal::Invalid)
    ));
    transport.objects.insert(first_key, removed);
    assert_eq!(
        reconcile(&namespace, &transport, &intent, limits).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(transport.pointer_attempts, 2);
}

fn bounded_history(
    snapshot_bytes: u64,
    control_bytes: u64,
    manifest_and_lock: (u64, u64),
    object_count: usize,
    object_bytes: u64,
    total_object_bytes: u64,
    history: usize,
) -> SyncLimits {
    let defaults = SyncLimits::default();
    SyncLimits::new(
        snapshot_bytes,
        control_bytes,
        manifest_and_lock.0,
        manifest_and_lock.1,
        object_count,
        object_bytes,
        total_object_bytes,
        defaults.max_conflicts(),
        defaults.max_components(),
        history,
    )
    .unwrap()
}

fn assert_prospective_refusal(
    namespace: &Namespace,
    transport: &mut MemoryTransport,
    intent: &PublicationIntent,
    next: &PortableSnapshotV1,
    objects: &[VerifiedObjectEnvelope],
    limits: SyncLimits,
) {
    let before = inspect(namespace, transport, limits).unwrap().remote;
    let sequence = transport.sequence;
    let attempts = transport.pointer_attempts;
    let keys = transport.objects.len();
    // A durable intent prepared under larger limits must also be refused before any
    // mutation when recovered or applied with these tighter limits.
    assert!(matches!(
        super::publish(namespace, transport, intent, next, objects, limits),
        Err(Refusal::Limit)
    ));
    assert_eq!(transport.pointer_attempts, attempts);
    assert_eq!(transport.sequence, sequence);
    assert_eq!(transport.objects.len(), keys);
    assert!(inspect(namespace, transport, limits).unwrap().remote == before);
    let record = parse_head(intent.as_persisted(), SyncLimits::default()).unwrap();
    assert!(matches!(
        prepare(
            namespace,
            transport,
            &before,
            &record.publication_id,
            next,
            limits
        ),
        Err(Refusal::Limit)
    ));
    assert_eq!(transport.pointer_attempts, attempts);
    assert_eq!(transport.sequence, sequence);
}

#[test]
fn prospective_publication_refuses_full_history_before_pointer_write() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    let defaults = SyncLimits::default();
    advance(&namespace, &mut transport, 'a', &snapshot("first"));
    let next = snapshot("second");
    let intent = prepare_current(&namespace, &transport, 'b', &next);
    let constrained = bounded_history(
        defaults.max_snapshot_bytes(),
        defaults.max_control_bytes(),
        (defaults.max_manifest_bytes(), defaults.max_lock_bytes()),
        defaults.max_object_count(),
        defaults.max_object_bytes(),
        defaults.max_total_object_bytes(),
        1,
    );
    assert_prospective_refusal(&namespace, &mut transport, &intent, &next, &[], constrained);

    let exact = bounded_history(
        defaults.max_snapshot_bytes(),
        defaults.max_control_bytes(),
        (defaults.max_manifest_bytes(), defaults.max_lock_bytes()),
        defaults.max_object_count(),
        defaults.max_object_bytes(),
        defaults.max_total_object_bytes(),
        2,
    );
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &next, exact).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, exact)
            .unwrap()
            .history
            .len(),
        2
    );
}

#[test]
fn prospective_publication_refuses_aggregate_control_before_pointer_write() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    let defaults = SyncLimits::default();
    let next = snapshot("first");
    let initial = prepare_current(&namespace, &transport, 'a', &next);
    let initial_size = initial.as_persisted().len() as u64;
    let limits = |control| {
        bounded_history(
            defaults.max_snapshot_bytes(),
            control,
            (defaults.max_manifest_bytes(), defaults.max_lock_bytes()),
            defaults.max_object_count(),
            defaults.max_object_bytes(),
            defaults.max_total_object_bytes(),
            defaults.max_backend_history(),
        )
    };
    // The current pointer and its immutable head have identical bytes, both charged.
    assert_prospective_refusal(
        &namespace,
        &mut transport,
        &initial,
        &next,
        &[],
        limits(initial_size * 2 - 1),
    );
    assert_eq!(
        publish(
            &namespace,
            &mut transport,
            &initial,
            &next,
            limits(initial_size * 2)
        )
        .unwrap(),
        PublicationStatus::Published(initial.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, limits(initial_size * 2))
            .unwrap()
            .history
            .len(),
        1
    );

    let successor = snapshot("second");
    let intent = prepare_current(&namespace, &transport, 'b', &successor);
    // The previous current pointer is replaced; only its archived head remains.
    let total = initial_size + 2 * intent.as_persisted().len() as u64;
    assert_prospective_refusal(
        &namespace,
        &mut transport,
        &intent,
        &successor,
        &[],
        limits(total - 1),
    );
    assert_eq!(
        publish(
            &namespace,
            &mut transport,
            &intent,
            &successor,
            limits(total)
        )
        .unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, limits(total))
            .unwrap()
            .history
            .len(),
        2
    );
}

#[test]
fn prospective_publication_refuses_aggregate_snapshots_and_reuses_identical_digest() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    let defaults = SyncLimits::default();
    let first = snapshot("first");
    let second = snapshot("second");
    let initial_size = first.to_json(defaults).unwrap().len() as u64;
    let second_size = second.to_json(defaults).unwrap().len() as u64;
    let manifest_bytes = first
        .manifest_toml()
        .len()
        .max(second.manifest_toml().len()) as u64;
    let lock_bytes = first.lock_json().len().max(second.lock_json().len()) as u64;
    let limits = |snapshots| {
        bounded_history(
            snapshots,
            defaults.max_control_bytes(),
            (manifest_bytes, lock_bytes),
            defaults.max_object_count(),
            defaults.max_object_bytes(),
            defaults.max_total_object_bytes(),
            defaults.max_backend_history(),
        )
    };
    advance(&namespace, &mut transport, 'a', &first);
    // Republishing an identical digest consumes no additional snapshot budget.
    let duplicate = prepare_current(&namespace, &transport, 'b', &first);
    assert_eq!(
        publish(
            &namespace,
            &mut transport,
            &duplicate,
            &first,
            limits(initial_size)
        )
        .unwrap(),
        PublicationStatus::Published(duplicate.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, limits(initial_size))
            .unwrap()
            .snapshots
            .len(),
        1
    );
    let intent = prepare_current(&namespace, &transport, 'c', &second);
    let total = initial_size + second_size;
    assert_prospective_refusal(
        &namespace,
        &mut transport,
        &intent,
        &second,
        &[],
        limits(total - 1),
    );
    assert_eq!(
        publish(&namespace, &mut transport, &intent, &second, limits(total)).unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, limits(total))
            .unwrap()
            .snapshots
            .len(),
        2
    );
}

fn single_instruction_snapshot(name: &str) -> (PortableSnapshotV1, Vec<VerifiedObjectEnvelope>) {
    let (value, mut objects) = capability_snapshot();
    let mut manifest = value.manifest().clone();
    manifest.assets.retain(|id, _| id.as_str() == name);
    let root = manifest
        .assets
        .values()
        .next()
        .unwrap()
        .portable
        .as_ref()
        .unwrap()
        .root
        .clone();
    objects.retain(|object| object.descriptor().root() == &root);
    let descriptors = objects
        .iter()
        .map(VerifiedObjectEnvelope::descriptor)
        .cloned()
        .collect();
    (
        PortableSnapshotV1::new(manifest, descriptors, SyncLimits::default()).unwrap(),
        objects,
    )
}

#[test]
fn prospective_publication_refuses_aggregate_objects_and_reuses_exact_descriptor() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    let defaults = SyncLimits::default();
    let (first, first_objects) = single_instruction_snapshot("instruction-one");
    let (second, second_objects) = single_instruction_snapshot("instruction-two");
    let a = first_objects[0].descriptor();
    let b = second_objects[0].descriptor();
    assert_eq!(a.object_hash(), b.object_hash());
    assert_ne!(a.root(), b.root());
    let total = a.encoded_len() + b.encoded_len();
    let per_object = a.encoded_len().max(b.encoded_len());
    let limits = |count, bytes| {
        bounded_history(
            defaults.max_snapshot_bytes(),
            defaults.max_control_bytes(),
            (defaults.max_manifest_bytes(), defaults.max_lock_bytes()),
            count,
            per_object,
            bytes,
            defaults.max_backend_history(),
        )
    };
    let initial = prepare_current(&namespace, &transport, 'a', &first);
    assert_eq!(
        super::publish(
            &namespace,
            &mut transport,
            &initial,
            &first,
            &first_objects,
            limits(1, per_object)
        )
        .unwrap(),
        PublicationStatus::Published(initial.proposed_revision().clone())
    );
    let duplicate = prepare_current(&namespace, &transport, 'b', &first);
    assert_eq!(
        super::publish(
            &namespace,
            &mut transport,
            &duplicate,
            &first,
            &first_objects,
            limits(1, per_object)
        )
        .unwrap(),
        PublicationStatus::Published(duplicate.proposed_revision().clone())
    );
    let intent = prepare_current(&namespace, &transport, 'c', &second);
    assert_prospective_refusal(
        &namespace,
        &mut transport,
        &intent,
        &second,
        &second_objects,
        limits(1, total),
    );
    assert_prospective_refusal(
        &namespace,
        &mut transport,
        &intent,
        &second,
        &second_objects,
        limits(2, total - 1),
    );
    assert_eq!(
        super::publish(
            &namespace,
            &mut transport,
            &intent,
            &second,
            &second_objects,
            limits(2, total)
        )
        .unwrap(),
        PublicationStatus::Published(intent.proposed_revision().clone())
    );
    assert_eq!(
        inspect(&namespace, &transport, limits(2, total))
            .unwrap()
            .history
            .len(),
        3
    );
}

#[test]
fn prospective_prepare_rejects_history_extension_before_creating_intent() {
    let namespace = ns();
    let mut transport = MemoryTransport::default();
    let defaults = SyncLimits::default();
    advance(&namespace, &mut transport, 'a', &snapshot("first"));
    let constrained = bounded_history(
        defaults.max_snapshot_bytes(),
        defaults.max_control_bytes(),
        (defaults.max_manifest_bytes(), defaults.max_lock_bytes()),
        defaults.max_object_count(),
        defaults.max_object_bytes(),
        defaults.max_total_object_bytes(),
        1,
    );
    let selected = inspect(&namespace, &transport, constrained).unwrap();
    assert!(matches!(
        prepare(
            &namespace,
            &transport,
            &selected.remote,
            &id('b'),
            &snapshot("next"),
            constrained
        ),
        Err(Refusal::Limit)
    ));
    assert_eq!(transport.pointer_attempts, 1);
}

mod backend_tests;

// The TLS fixture never writes its key to disk or alters system trust.
// Use the existing ring provider and only rcgen's certificate encoder.
pub(super) fn synthetic_tls_for_host(
    host: &str,
) -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivatePkcs8KeyDer<'static>,
) {
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };

    struct FixtureKey(EcdsaKeyPair);
    impl rcgen::PublicKeyData for FixtureKey {
        fn der_bytes(&self) -> &[u8] {
            self.0.public_key().as_ref()
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }
    impl rcgen::SigningKey for FixtureKey {
        fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
            self.0
                .sign(&SystemRandom::new(), msg)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| rcgen::Error::RemoteKeyError)
        }
    }

    let rng = SystemRandom::new();
    let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let encoded = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
    let key = FixtureKey(EcdsaKeyPair::from_pkcs8(algorithm, encoded.as_ref(), &rng).unwrap());
    let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
    params.serial_number = Some(1_u64.into());
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).unwrap();
    (cert.der().clone(), encoded.as_ref().to_vec().into())
}
