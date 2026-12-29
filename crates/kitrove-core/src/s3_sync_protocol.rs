//! Offline S3 control-record protocol prototype exercised only by tests.
//! The direct HTTPS transport remains test-gated without a production DNS or CLI path.
//! Capability envelopes use the verified wire codec and selected-history checks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kitrove_model::{
    ContentHash, ObjectDescriptor, PublicationId, RemoteKey, RemoteRevision, SnapshotDigest,
    SnapshotObjectKind, SyncLimits,
};
use serde::{Deserialize, Serialize};

use crate::{
    ConditionalWriteObservation, PortableSnapshotV1, PublicationIntent, PublicationStatus,
    RemoteSnapshot, VerifiedObjectEnvelope, sync_backend::validate_descriptor_budget,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Busy,
    Invalid,
    Missing,
    Deleted,
    Denied,
    Stale,
    Unverified,
    Limit,
}

type Result<T> = std::result::Result<T, Refusal>;

const NAMESPACE: &str = "kitrove-sync-v1";
const MAX_KEY_BYTES: usize = 1024;
const ABSENT_REVISION: &str = "s3:absent:v1";

struct Namespace {
    region: String,
    owner: String,
    bucket: String,
    root: String,
    remote_key: RemoteKey,
}

impl Namespace {
    // Region availability and endpoint selection still require provider qualification.
    // This model accepts only a conservative canonical commercial-region identifier.
    fn new(region: &str, owner: &str, bucket: &str, prefix: &str) -> Result<Self> {
        if region.len() > 32 || prefix.len() > MAX_KEY_BYTES {
            return Err(Refusal::Limit);
        }
        let region_parts: Vec<_> = region.split('-').collect();
        let region_valid = region_parts.len() >= 3
            && region_parts[0].len() == 2
            && region_parts[..region_parts.len() - 1]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
            && region_parts.last().is_some_and(|part| {
                !part.is_empty()
                    && !part.starts_with('0')
                    && part.bytes().all(|b| b.is_ascii_digit())
            })
            && !region.starts_with("cn-")
            && !region_parts
                .iter()
                .any(|part| matches!(*part, "gov" | "iso" | "isob" | "isoe" | "isof" | "eusc"));
        let bucket_valid = (3..=63).contains(&bucket.len())
            && bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && bucket
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && bucket
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && !["xn--", "sthree-", "amzn-s3-demo-"]
                .iter()
                .any(|p| bucket.starts_with(p))
            && !["-s3alias", "--ol-s3", "--x-s3", "--table-s3"]
                .iter()
                .any(|p| bucket.ends_with(p));
        let prefix_valid = !prefix.is_empty()
            && prefix.split('/').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        if !region_valid
            || !bucket_valid
            || !prefix_valid
            || owner.len() != 12
            || !owner.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Refusal::Invalid);
        }
        let root = format!("{prefix}/{NAMESPACE}");
        if root.len() + "/objects/portable_prompt_command/".len() + 64 + 1 + 64 > MAX_KEY_BYTES {
            return Err(Refusal::Limit);
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"kitrove-s3-remote-v1\0");
        for part in ["aws", region, owner, bucket, prefix] {
            hash.update(&(part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        let remote_key = RemoteKey::parse(format!("remote:blake3:{}", hash.finalize().to_hex()))
            .map_err(|_| Refusal::Invalid)?;
        Ok(Self {
            region: region.to_owned(),
            owner: owner.to_owned(),
            bucket: bucket.to_owned(),
            root,
            remote_key,
        })
    }

    fn current(&self) -> String {
        format!("{}/current.json", self.root)
    }

    fn reserved_prefix(&self) -> String {
        format!("{}/", self.root)
    }

    fn head(&self, digest: &ContentHash) -> String {
        format!(
            "{}/heads/{}.json",
            self.root,
            digest
                .as_str()
                .strip_prefix("blake3:")
                .expect("validated digest")
        )
    }

    fn snapshot(&self, digest: &SnapshotDigest) -> String {
        format!(
            "{}/snapshots/{}.json",
            self.root,
            digest
                .as_str()
                .strip_prefix("snapshot:blake3:")
                .expect("validated digest")
        )
    }

    fn object(&self, descriptor: &ObjectDescriptor) -> String {
        let kind = match descriptor.kind() {
            SnapshotObjectKind::PortableSkillTree => "portable_skill_tree",
            SnapshotObjectKind::NativeSkillObject => "native_skill_object",
            SnapshotObjectKind::NativeExtensionObject => "native_extension_object",
            SnapshotObjectKind::PortableInstruction => "portable_instruction",
            SnapshotObjectKind::NativeInstruction => "native_instruction",
            SnapshotObjectKind::PortablePromptCommand => "portable_prompt_command",
            SnapshotObjectKind::NativePromptCommand => "native_prompt_command",
            SnapshotObjectKind::PortableAgent => "portable_agent",
            SnapshotObjectKind::NativeAgent => "native_agent",
            SnapshotObjectKind::PortableMcp => "portable_mcp",
            SnapshotObjectKind::NativeMcp => "native_mcp",
        };
        // Object identity is intrinsic to content, whereas snapshot roots belong to
        // individual assets. Distinct roots with the same content must coexist.
        let mut root_hash = blake3::Hasher::new();
        root_hash.update(b"kitrove-s3-object-root-v1\0");
        root_hash.update(descriptor.root().as_str().as_bytes());
        format!(
            "{}/objects/{kind}/{}/{}",
            self.root,
            descriptor
                .object_hash()
                .as_str()
                .strip_prefix("blake3:")
                .expect("validated hash"),
            root_hash.finalize().to_hex()
        )
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorHead {
    generation: u64,
    digest: ContentHash,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadRecord {
    schema_version: u32,
    generation: u64,
    publication_id: PublicationId,
    snapshot_digest: SnapshotDigest,
    prior: Option<PriorHead>,
}

fn canonical(value: &impl Serialize) -> Result<String> {
    let mut text = serde_json::to_string_pretty(value).map_err(|_| Refusal::Invalid)?;
    text.push('\n');
    Ok(text)
}

fn parse_head(text: &str, limits: SyncLimits) -> Result<HeadRecord> {
    if text.len() as u64 > limits.max_control_bytes() {
        return Err(Refusal::Limit);
    }
    let head: HeadRecord = serde_json::from_str(text).map_err(|_| Refusal::Invalid)?;
    if head.schema_version != 1
        || canonical(&head)? != text
        || match &head.prior {
            None => head.generation != 1,
            Some(prior) => {
                prior.generation == 0 || prior.generation.checked_add(1) != Some(head.generation)
            }
        }
    {
        return Err(Refusal::Invalid);
    }
    Ok(head)
}

fn head_digest(bytes: &str) -> ContentHash {
    let mut hash = blake3::Hasher::new();
    hash.update(b"kitrove-s3-head-v1\0");
    hash.update(bytes.as_bytes());
    ContentHash::parse(format!("blake3:{}", hash.finalize().to_hex())).expect("BLAKE3 hash")
}

fn revision(digest: &ContentHash) -> RemoteRevision {
    RemoteRevision::parse(format!("s3:head:v1:{}", digest.as_str())).expect("bounded revision")
}

fn absent_revision() -> RemoteRevision {
    RemoteRevision::parse(ABSENT_REVISION).expect("compiled absent revision")
}

struct RemoteObject {
    body: Vec<u8>,
    token: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteResult {
    Written,
    PredicateFailed,
    Conflict,
    Ambiguous,
    Denied,
}

// This interface deliberately exposes observed missing/deleted/denied as distinct
// classes and carries the bounded body and token from one GET response.
trait ControlTransport {
    // A direct transport charges each read/apply session as one bounded operation.
    // Memory protocol fixtures have no external I/O budget to initialize.
    fn begin_operation(&self, _limits: SyncLimits) -> Result<()> {
        Ok(())
    }
    fn end_operation(&self) {}
    fn get(&self, key: &str, maximum: u64) -> Result<Option<RemoteObject>>;
    fn prefix_empty(&self, prefix: &str) -> Result<bool>;
    fn put(
        &mut self,
        key: &str,
        body: &[u8],
        predicate: &ConditionalWriteObservation,
    ) -> WriteResult;
}

struct ReadBudget(u64);

impl ReadBudget {
    fn get(
        &mut self,
        transport: &impl ControlTransport,
        key: &str,
    ) -> Result<Option<RemoteObject>> {
        let result = transport.get(key, self.0)?;
        if let Some(object) = &result {
            self.0 = self
                .0
                .checked_sub(object.body.len() as u64)
                .ok_or(Refusal::Limit)?;
        }
        Ok(result)
    }
}

struct VerifiedHead {
    digest: ContentHash,
    record: HeadRecord,
}

struct Selected {
    remote: RemoteSnapshot,
    history: Vec<VerifiedHead>,
    snapshots: BTreeMap<SnapshotDigest, Arc<PortableSnapshotV1>>,
    archived_control_bytes: u64,
    snapshot_bytes: u64,
}

fn parse_snapshot(
    text: &str,
    digest: &SnapshotDigest,
    limits: SyncLimits,
) -> Result<PortableSnapshotV1> {
    let snapshot = PortableSnapshotV1::from_json(text, limits).map_err(|_| Refusal::Invalid)?;
    if snapshot.snapshot_digest() != digest
        || snapshot.to_json(limits).map_err(|_| Refusal::Invalid)? != text
    {
        return Err(Refusal::Invalid);
    }
    Ok(snapshot)
}

fn inspect(
    namespace: &Namespace,
    transport: &impl ControlTransport,
    limits: SyncLimits,
) -> Result<Selected> {
    let mut controls = ReadBudget(limits.max_control_bytes());
    let Some(current) = controls.get(transport, &namespace.current())? else {
        let remote = RemoteSnapshot::absent(absent_revision())
            .with_conditional_observation(ConditionalWriteObservation::absent())
            .map_err(|_| Refusal::Invalid)?;
        return Ok(Selected {
            remote,
            history: Vec::new(),
            snapshots: BTreeMap::new(),
            archived_control_bytes: 0,
            snapshot_bytes: 0,
        });
    };
    let condition =
        ConditionalWriteObservation::present(current.token).map_err(|_| Refusal::Invalid)?;
    let text = std::str::from_utf8(&current.body).map_err(|_| Refusal::Invalid)?;
    let current_record = parse_head(text, limits)?;
    let selected_digest = head_digest(text);
    let mut expected_digest = selected_digest.clone();
    let mut expected_generation = current_record.generation;
    let mut seen = BTreeSet::new();
    let mut publications = BTreeSet::new();
    let mut verified_snapshots = BTreeMap::new();
    let mut snapshot_budget = ReadBudget(limits.max_snapshot_bytes());
    let mut history = Vec::new();
    let mut archived_control_bytes = 0_u64;
    loop {
        if history.len() >= limits.max_backend_history() {
            return Err(Refusal::Limit);
        }
        if !seen.insert(expected_digest.clone()) {
            return Err(Refusal::Invalid);
        }
        let object = controls
            .get(transport, &namespace.head(&expected_digest))?
            .ok_or(Refusal::Missing)?;
        archived_control_bytes = archived_control_bytes
            .checked_add(object.body.len() as u64)
            .ok_or(Refusal::Limit)?;
        let text = std::str::from_utf8(&object.body).map_err(|_| Refusal::Invalid)?;
        let record = parse_head(text, limits)?;
        if head_digest(text) != expected_digest
            || record.generation != expected_generation
            || !publications.insert(record.publication_id.as_str().to_owned())
            || (history.is_empty() && object.body != current.body)
        {
            return Err(Refusal::Invalid);
        }
        if !verified_snapshots.contains_key(&record.snapshot_digest) {
            let raw = snapshot_budget
                .get(transport, &namespace.snapshot(&record.snapshot_digest))?
                .ok_or(Refusal::Missing)?;
            let text = std::str::from_utf8(&raw.body).map_err(|_| Refusal::Invalid)?;
            let snapshot = parse_snapshot(text, &record.snapshot_digest, limits)?;
            verified_snapshots.insert(record.snapshot_digest.clone(), Arc::new(snapshot));
        }
        let prior = record.prior.clone();
        history.push(VerifiedHead {
            digest: expected_digest,
            record,
        });
        let Some(prior) = prior else { break };
        expected_digest = prior.digest;
        expected_generation = prior.generation;
    }
    let descriptors = history_descriptors(verified_snapshots.values().map(Arc::as_ref), limits)?;
    for descriptor in descriptors {
        // The exact descriptor gives a finite body cap before the transport allocates.
        // Shared count/aggregate logical limits above also bound the total framed reads.
        fetch_envelope(namespace, transport, descriptor, limits)?;
    }
    let snapshot = verified_snapshots
        .get(&current_record.snapshot_digest)
        .ok_or(Refusal::Missing)?;
    let remote = RemoteSnapshot::present(revision(&selected_digest), snapshot.as_ref().clone())
        .with_conditional_observation(condition)
        .map_err(|_| Refusal::Invalid)?;
    Ok(Selected {
        remote,
        history,
        snapshots: verified_snapshots,
        archived_control_bytes,
        snapshot_bytes: limits.max_snapshot_bytes() - snapshot_budget.0,
    })
}

fn history_descriptors<'a>(
    snapshots: impl Iterator<Item = &'a PortableSnapshotV1>,
    limits: SyncLimits,
) -> Result<BTreeSet<&'a ObjectDescriptor>> {
    let mut descriptors = BTreeSet::new();
    for descriptor in snapshots.flat_map(PortableSnapshotV1::objects) {
        descriptors.insert(descriptor);
        if descriptors.len() > limits.max_object_count() {
            return Err(Refusal::Limit);
        }
    }
    validate_descriptor_budget(descriptors.iter().copied(), limits).map_err(|_| Refusal::Limit)?;
    Ok(descriptors)
}

fn validate_prospective_history(
    selected: &Selected,
    snapshot: &PortableSnapshotV1,
    head_bytes: u64,
    snapshot_bytes: u64,
    limits: SyncLimits,
) -> Result<()> {
    // Readers charge the replacement current body and its immutable head, plus
    // every archived predecessor. The old current body itself is replaced.
    if selected.history.len() >= limits.max_backend_history()
        || head_bytes
            .checked_mul(2)
            .and_then(|length| length.checked_add(selected.archived_control_bytes))
            .is_none_or(|length| length > limits.max_control_bytes())
    {
        return Err(Refusal::Limit);
    }
    // Inspect reads each distinct snapshot once and charges each exact descriptor
    // once across the entire selected lineage, including its proposed successor.
    if !selected.snapshots.contains_key(snapshot.snapshot_digest())
        && selected
            .snapshot_bytes
            .checked_add(snapshot_bytes)
            .is_none_or(|length| length > limits.max_snapshot_bytes())
    {
        return Err(Refusal::Limit);
    }
    history_descriptors(
        selected
            .snapshots
            .values()
            .map(Arc::as_ref)
            .chain(std::iter::once(snapshot)),
        limits,
    )?;
    Ok(())
}

fn prepare(
    namespace: &Namespace,
    transport: &impl ControlTransport,
    expected: &RemoteSnapshot,
    publication_id: &PublicationId,
    snapshot: &PortableSnapshotV1,
    limits: SyncLimits,
) -> Result<PublicationIntent> {
    let selected = inspect(namespace, transport, limits)?;
    if &selected.remote != expected {
        return Err(Refusal::Stale);
    }
    validate_descriptor_budget(snapshot.objects(), limits).map_err(|_| Refusal::Limit)?;
    if selected
        .history
        .iter()
        .any(|head| &head.record.publication_id == publication_id)
    {
        return Err(Refusal::Invalid);
    }
    let prior = selected.history.first().map(|head| PriorHead {
        generation: head.record.generation,
        digest: head.digest.clone(),
    });
    if prior.is_none() && !transport.prefix_empty(&namespace.reserved_prefix())? {
        return Err(Refusal::Unverified);
    }
    let generation = match &prior {
        Some(prior) => prior.generation.checked_add(1).ok_or(Refusal::Limit)?,
        None => 1,
    };
    let head = HeadRecord {
        schema_version: 1,
        generation,
        publication_id: publication_id.clone(),
        snapshot_digest: snapshot.snapshot_digest().clone(),
        prior,
    };
    let body = canonical(&head)?;
    let snapshot_body = snapshot.to_json(limits).map_err(|_| Refusal::Invalid)?;
    validate_prospective_history(
        &selected,
        snapshot,
        body.len() as u64,
        snapshot_body.len() as u64,
        limits,
    )?;
    let logical = revision(&head_digest(&body));
    let condition = selected
        .remote
        .conditional_observation()
        .cloned()
        .ok_or(Refusal::Invalid)?;
    Ok(PublicationIntent::from_persisted(body, logical, limits)
        .map_err(|_| Refusal::Limit)?
        .with_conditional_observation(condition))
}

fn validate_intent(
    intent: &PublicationIntent,
    limits: SyncLimits,
) -> Result<(HeadRecord, ContentHash)> {
    let body = intent.as_persisted();
    let record = parse_head(body, limits)?;
    let hash = head_digest(body);
    let condition = intent.conditional_observation().ok_or(Refusal::Invalid)?;
    if intent.proposed_revision() != &revision(&hash)
        || condition.token().is_some() != record.prior.is_some()
    {
        return Err(Refusal::Invalid);
    }
    Ok((record, hash))
}

fn fetch_envelope(
    namespace: &Namespace,
    transport: &impl ControlTransport,
    descriptor: &ObjectDescriptor,
    limits: SyncLimits,
) -> Result<VerifiedObjectEnvelope> {
    let byte_limit = VerifiedObjectEnvelope::wire_v1_byte_limit(descriptor, limits)
        .map_err(|_| Refusal::Limit)?;
    let object = transport
        .get(&namespace.object(descriptor), byte_limit)?
        .ok_or(Refusal::Missing)?;
    VerifiedObjectEnvelope::from_wire_v1(descriptor, &object.body, limits)
        .map_err(|_| Refusal::Invalid)
}

fn stage_exact(
    transport: &mut impl ControlTransport,
    key: &str,
    body: &[u8],
    max_bytes: u64,
) -> Result<()> {
    if body.len() as u64 > max_bytes {
        return Err(Refusal::Limit);
    }
    if let Some(existing) = transport.get(key, max_bytes)? {
        return if existing.body == body {
            Ok(())
        } else {
            Err(Refusal::Invalid)
        };
    }
    // A known delete marker fails the GET above. A racing privileged delete is
    // outside the cooperating-writer guarantee and must be prohibited by policy.
    if transport.put(key, body, &ConditionalWriteObservation::absent()) == WriteResult::Denied {
        return Err(Refusal::Denied);
    }
    let existing = transport.get(key, max_bytes)?.ok_or(Refusal::Unverified)?;
    if existing.body != body {
        return Err(Refusal::Invalid);
    }
    Ok(())
}

fn reconcile(
    namespace: &Namespace,
    transport: &impl ControlTransport,
    intent: &PublicationIntent,
    limits: SyncLimits,
) -> Result<PublicationStatus> {
    let (proposed, digest) = validate_intent(intent, limits)?;
    let selected = inspect(namespace, transport, limits)?;
    Ok(classify_publication(&selected, intent, &proposed, &digest))
}

fn classify_publication(
    selected: &Selected,
    intent: &PublicationIntent,
    proposed: &HeadRecord,
    digest: &ContentHash,
) -> PublicationStatus {
    if selected
        .history
        .iter()
        .any(|head| &head.digest == digest && &head.record == proposed)
    {
        return PublicationStatus::Published(intent.proposed_revision().clone());
    }
    let prior_matches = match (&proposed.prior, selected.history.first()) {
        (None, None) => true,
        (Some(prior), Some(current)) => {
            prior.digest == current.digest && prior.generation == current.record.generation
        }
        _ => false,
    };
    if prior_matches
        && selected.remote.conditional_observation() == intent.conditional_observation()
    {
        return PublicationStatus::Ready;
    }
    PublicationStatus::Uncertain
}

fn validate_publication_objects(
    snapshot: &PortableSnapshotV1,
    objects: &[VerifiedObjectEnvelope],
    limits: SyncLimits,
) -> Result<()> {
    validate_descriptor_budget(snapshot.objects(), limits).map_err(|_| Refusal::Limit)?;
    if objects.len() != snapshot.objects().len() {
        return Err(Refusal::Invalid);
    }
    let provided: BTreeSet<_> = objects
        .iter()
        .map(VerifiedObjectEnvelope::descriptor)
        .cloned()
        .collect();
    if provided.len() != objects.len() || &provided != snapshot.objects() {
        return Err(Refusal::Invalid);
    }
    Ok(())
}

fn publish(
    namespace: &Namespace,
    transport: &mut impl ControlTransport,
    intent: &PublicationIntent,
    snapshot: &PortableSnapshotV1,
    objects: &[VerifiedObjectEnvelope],
    limits: SyncLimits,
) -> Result<PublicationStatus> {
    let (proposed, digest) = validate_intent(intent, limits)?;
    validate_publication_objects(snapshot, objects, limits)?;
    let snapshot_body = snapshot.to_json(limits).map_err(|_| Refusal::Invalid)?;
    parse_snapshot(&snapshot_body, &proposed.snapshot_digest, limits)?;
    // A verified already-published intent needs no further mutation attempt.
    let selected = inspect(namespace, transport, limits)?;
    match classify_publication(&selected, intent, &proposed, &digest) {
        PublicationStatus::Published(revision) => {
            return Ok(PublicationStatus::Published(revision));
        }
        PublicationStatus::Uncertain => return Ok(PublicationStatus::Uncertain),
        PublicationStatus::Ready => {}
    }
    // A recovered durable intent may be applied with different limits. Recheck
    // the prospective lineage before staging any bytes or advancing current.
    validate_prospective_history(
        &selected,
        snapshot,
        intent.as_persisted().len() as u64,
        snapshot_body.len() as u64,
        limits,
    )?;
    drop(selected);
    // Stage complete verified capability bodies before immutable controls and the pointer.
    // An encoder-invalid envelope may not advance current, and staged orphans have no authority.
    for envelope in objects {
        let descriptor = envelope.descriptor();
        let wire = envelope.to_wire_v1(limits).map_err(|_| Refusal::Invalid)?;
        let byte_limit = VerifiedObjectEnvelope::wire_v1_byte_limit(descriptor, limits)
            .map_err(|_| Refusal::Limit)?;
        stage_exact(transport, &namespace.object(descriptor), &wire, byte_limit)?;
    }
    stage_exact(
        transport,
        &namespace.snapshot(&proposed.snapshot_digest),
        snapshot_body.as_bytes(),
        limits.max_snapshot_bytes(),
    )?;
    stage_exact(
        transport,
        &namespace.head(&digest),
        intent.as_persisted().as_bytes(),
        limits.max_control_bytes(),
    )?;
    // Acknowledgements, failures and lost responses all require selected-history proof.
    let _ = transport.put(
        &namespace.current(),
        intent.as_persisted().as_bytes(),
        intent.conditional_observation().ok_or(Refusal::Invalid)?,
    );
    match reconcile(namespace, transport, intent, limits)? {
        PublicationStatus::Published(revision) => Ok(PublicationStatus::Published(revision)),
        PublicationStatus::Ready | PublicationStatus::Uncertain => Ok(PublicationStatus::Uncertain),
    }
}

mod backend;
#[cfg(test)]
#[path = "s3_http_transport.rs"]
mod http_transport;
mod provider_xml;
#[cfg(test)]
mod tests;
