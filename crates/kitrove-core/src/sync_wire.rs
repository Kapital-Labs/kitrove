//! Canonical, bounded binary wire representation of one verified synchronization envelope.
//! Logical descriptor sizes exclude wire framing. Transport readers must bound the body
//! by the expected descriptor before allocation and apply aggregate synchronization budgets.

use std::collections::BTreeMap;

use kitrove_agent_skills::{
    CapturedFile, CapturedTree, FileMode, MAX_CAPTURE_DEPTH, NativeSkillObject, StoredSkillTree,
    hash_tree,
};
use kitrove_model::{ContentHash, ObjectDescriptor, PortablePath, SnapshotObjectKind, SyncLimits};

use crate::{BackendError, NativeExtensionObject, VerifiedDocumentObject, VerifiedObjectEnvelope};

const MAGIC: &[u8] = b"KTRVOBJ\x01";
const HASH_BYTES: usize = 71; // "blake3:" and 64 lowercase hexadecimal digits.
const FIXED_WIRE_BYTES: u64 = 8 + 1 + 4 + HASH_BYTES as u64 + 8 + 8 + 4;
const FILE_FRAMING_BYTES: u64 = 4 + 8; // Path length and payload length. Mode belongs to logical bytes.

impl VerifiedObjectEnvelope {
    /// Maximum version-1 body bytes for an expected, already validated descriptor.
    /// Enforce this bound before reading a remote body. It includes the canonical descriptor
    /// root and framing, but does not replace aggregate object-count and logical-byte budgets.
    pub fn wire_v1_byte_limit(
        expected: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> Result<u64, BackendError> {
        validate_path(expected.root(), limits.max_control_bytes())?;
        if expected.encoded_len() > limits.max_object_bytes() {
            return Err(limit());
        }
        let max_files = if expected.kind().is_tree_backed() {
            (limits.max_components() as u64).min(expected.encoded_len() / 2)
        } else {
            0
        };
        wire_len(expected, max_files)
    }

    /// Encodes an exact verified envelope into the canonical version-1 wire representation.
    pub fn to_wire_v1(&self, limits: SyncLimits) -> Result<Vec<u8>, BackendError> {
        let descriptor = self.descriptor();
        let maximum = Self::wire_v1_byte_limit(descriptor, limits)?;
        let parts = parts(self);
        if parts.kind != descriptor.kind() || parts.hash != descriptor.object_hash() {
            return Err(invalid());
        }
        let files = parts.tree.map(|tree| &tree.files);
        let count = files.map_or(0, BTreeMap::len);
        if count > limits.max_components() {
            return Err(limit());
        }
        let mut logical = 0_u64;
        if let Some(files) = files {
            for (path, file) in files {
                logical = logical
                    .checked_add(path.as_str().len() as u64)
                    .and_then(|length| length.checked_add(1))
                    .and_then(|length| length.checked_add(file.bytes.len() as u64))
                    .ok_or_else(limit)?;
                if logical > descriptor.encoded_len() {
                    return Err(invalid());
                }
                validate_path(path, descriptor.encoded_len())?;
                validate_no_file_ancestor(path, files)?;
            }
        }
        // Bound the tree against the descriptor before generating native metadata,
        // whose existing canonical encoder may clone the captured tree.
        let metadata = canonical_metadata(self)?;
        logical = logical
            .checked_add(metadata.len() as u64)
            .ok_or_else(limit)?;
        if logical != descriptor.encoded_len() {
            return Err(invalid());
        }
        let length = wire_len(descriptor, count as u64)?;
        if length > maximum {
            return Err(limit());
        }
        let length = usize::try_from(length).map_err(|_| limit())?;
        let mut output = Vec::new();
        output.try_reserve_exact(length).map_err(|_| limit())?;
        output.extend_from_slice(MAGIC);
        output.push(kind_tag(parts.kind));
        write_path(&mut output, descriptor.root())?;
        output.extend_from_slice(descriptor.object_hash().as_str().as_bytes());
        output.extend_from_slice(&logical.to_be_bytes());
        output.extend_from_slice(&(metadata.len() as u64).to_be_bytes());
        output.extend_from_slice(&u32::try_from(count).map_err(|_| limit())?.to_be_bytes());
        output.extend_from_slice(metadata.as_bytes());
        if let Some(files) = files {
            for (path, file) in files {
                write_path(&mut output, path)?;
                output.push(match file.mode {
                    FileMode::Regular => 0,
                    FileMode::Executable => 1,
                });
                output.extend_from_slice(&(file.bytes.len() as u64).to_be_bytes());
                output.extend_from_slice(&file.bytes);
            }
        }
        debug_assert_eq!(output.len(), length);
        Ok(output)
    }

    /// Decodes one canonical wire body against the exact expected descriptor. Reconstructs the
    /// existing stored types and compares their canonical metadata, tree identity and descriptor.
    /// Refuses unknown framing, mode, version, path aliases, truncation and trailing data.
    pub fn from_wire_v1(
        expected: &ObjectDescriptor,
        wire: &[u8],
        limits: SyncLimits,
    ) -> Result<Self, BackendError> {
        let maximum = Self::wire_v1_byte_limit(expected, limits)?;
        if wire.len() as u64 > maximum {
            return Err(limit());
        }
        let mut input = Reader(wire);
        if input.take(MAGIC.len())? != MAGIC
            || input.byte()? != kind_tag(expected.kind())
            || input.path_bytes()? != expected.root().as_str().as_bytes()
            || input.take(HASH_BYTES)? != expected.object_hash().as_str().as_bytes()
            || input.u64()? != expected.encoded_len()
        {
            return Err(invalid());
        }
        let metadata_len = input.u64()?;
        let count = input.u32()? as usize;
        if count > limits.max_components() {
            return Err(limit());
        }
        if (!expected.kind().is_tree_backed() && count != 0)
            || wire.len() as u64 != wire_len(expected, count as u64)?
            || metadata_len > expected.encoded_len()
        {
            return Err(invalid());
        }
        let metadata = std::str::from_utf8(input.take_len(metadata_len)?).map_err(|_| invalid())?;
        let mut files = BTreeMap::new();
        let mut logical = metadata_len;
        for _ in 0..count {
            let path_bytes = input.path_bytes()?;
            if path_bytes.len() as u64 > expected.encoded_len() {
                return Err(limit());
            }
            let path_str = std::str::from_utf8(path_bytes).map_err(|_| invalid())?;
            let path = PortablePath::parse(path_str).map_err(|_| invalid())?;
            validate_path(&path, expected.encoded_len())?;
            validate_no_file_ancestor(&path, &files)?;
            if files
                .last_key_value()
                .is_some_and(|(prior, _)| prior >= &path)
            {
                return Err(invalid());
            }
            let mode = match input.byte()? {
                0 => FileMode::Regular,
                1 => FileMode::Executable,
                _ => return Err(invalid()),
            };
            let length = input.u64()?;
            logical = logical
                .checked_add(path_bytes.len() as u64)
                .and_then(|value| value.checked_add(1))
                .and_then(|value| value.checked_add(length))
                .ok_or_else(limit)?;
            if logical > expected.encoded_len() {
                return Err(invalid());
            }
            let bytes = input.take_len(length)?.to_vec();
            files.insert(path, CapturedFile { mode, bytes });
        }
        if logical != expected.encoded_len() || !input.0.is_empty() {
            return Err(invalid());
        }
        let payload_hash = hash_tree(&files);
        let tree = CapturedTree {
            files,
            hash: payload_hash.clone(),
        };
        let root = expected.root().clone();
        let reconstructed = match expected.kind() {
            SnapshotObjectKind::PortableSkillTree => Self::portable(
                root,
                StoredSkillTree::from_stored(metadata, tree).map_err(|_| invalid())?,
            )?,
            SnapshotObjectKind::NativeSkillObject => Self::native(
                root,
                NativeSkillObject::from_stored(metadata, tree).map_err(|_| invalid())?,
            )?,
            SnapshotObjectKind::NativeExtensionObject => Self::native_extension(
                root,
                NativeExtensionObject::from_stored(metadata, tree).map_err(|_| invalid())?,
            )?,
            kind => Self::document(
                root,
                VerifiedDocumentObject::from_json(
                    kind,
                    metadata,
                    usize::try_from(expected.encoded_len()).map_err(|_| limit())?,
                )?,
            )?,
        };
        let rebuilt = parts(&reconstructed);
        // Existing stored-tree decoders restore file modes from metadata. Validate the
        // incoming mode framing independently rather than allowing it to be normalized away.
        if reconstructed.descriptor() != expected
            || canonical_metadata(&reconstructed)? != metadata
            || rebuilt.tree.is_some_and(|tree| tree.hash != payload_hash)
        {
            return Err(invalid());
        }
        Ok(reconstructed)
    }
}

struct Parts<'a> {
    kind: SnapshotObjectKind,
    hash: &'a ContentHash,
    tree: Option<&'a CapturedTree>,
}

fn parts(envelope: &VerifiedObjectEnvelope) -> Parts<'_> {
    match envelope {
        VerifiedObjectEnvelope::Portable { object, .. } => Parts {
            kind: SnapshotObjectKind::PortableSkillTree,
            hash: &object.tree().hash,
            tree: Some(object.tree()),
        },
        VerifiedObjectEnvelope::Native { object, .. } => Parts {
            kind: SnapshotObjectKind::NativeSkillObject,
            hash: object.hash(),
            tree: Some(object.tree()),
        },
        VerifiedObjectEnvelope::NativeExtension { object, .. } => Parts {
            kind: SnapshotObjectKind::NativeExtensionObject,
            hash: object.hash(),
            tree: Some(object.tree()),
        },
        VerifiedObjectEnvelope::Document { object, .. } => Parts {
            kind: object.kind(),
            hash: object.object_hash(),
            tree: None,
        },
    }
}

fn canonical_metadata(envelope: &VerifiedObjectEnvelope) -> Result<String, BackendError> {
    Ok(match envelope {
        VerifiedObjectEnvelope::Portable { object, .. } => object.metadata_json(),
        VerifiedObjectEnvelope::Native { object, .. } => object.metadata_json(),
        VerifiedObjectEnvelope::NativeExtension { object, .. } => object.metadata_json(),
        VerifiedObjectEnvelope::Document { object, .. } => object.to_json()?,
    })
}

fn wire_len(descriptor: &ObjectDescriptor, file_count: u64) -> Result<u64, BackendError> {
    descriptor
        .encoded_len()
        .checked_add(FIXED_WIRE_BYTES)
        .and_then(|length| length.checked_add(descriptor.root().as_str().len() as u64))
        .and_then(|length| length.checked_add(file_count.checked_mul(FILE_FRAMING_BYTES)?))
        .ok_or_else(limit)
}

fn validate_path(path: &PortablePath, maximum_bytes: u64) -> Result<(), BackendError> {
    let path = path.as_str();
    // The ordinary capture depth already bounds the supported directory inventory.
    if path.len() as u64 > maximum_bytes
        || u32::try_from(path.len()).is_err()
        || path.split('/').count() > MAX_CAPTURE_DEPTH + 1
    {
        return Err(limit());
    }
    if !path
        .split('/')
        .all(kitrove_model::is_lossless_windows_component)
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_no_file_ancestor(
    path: &PortablePath,
    files: &BTreeMap<PortablePath, CapturedFile>,
) -> Result<(), BackendError> {
    for (index, _) in path.as_str().match_indices('/') {
        let prefix = PortablePath::parse(&path.as_str()[..index]).map_err(|_| invalid())?;
        if files.contains_key(&prefix) {
            return Err(invalid());
        }
    }
    Ok(())
}

const fn kind_tag(kind: SnapshotObjectKind) -> u8 {
    match kind {
        SnapshotObjectKind::PortableSkillTree => 1,
        SnapshotObjectKind::NativeSkillObject => 2,
        SnapshotObjectKind::NativeExtensionObject => 3,
        SnapshotObjectKind::PortableInstruction => 4,
        SnapshotObjectKind::NativeInstruction => 5,
        SnapshotObjectKind::PortablePromptCommand => 6,
        SnapshotObjectKind::NativePromptCommand => 7,
        SnapshotObjectKind::PortableAgent => 8,
        SnapshotObjectKind::NativeAgent => 9,
        SnapshotObjectKind::PortableMcp => 10,
        SnapshotObjectKind::NativeMcp => 11,
    }
}

fn write_path(output: &mut Vec<u8>, path: &PortablePath) -> Result<(), BackendError> {
    let bytes = path.as_str().as_bytes();
    output.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| limit())?
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], BackendError> {
        let (head, tail) = self.0.split_at_checked(length).ok_or_else(invalid)?;
        self.0 = tail;
        Ok(head)
    }

    fn take_len(&mut self, length: u64) -> Result<&'a [u8], BackendError> {
        self.take(usize::try_from(length).map_err(|_| limit())?)
    }

    fn byte(&mut self) -> Result<u8, BackendError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, BackendError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four-byte slice"),
        ))
    }

    fn u64(&mut self) -> Result<u64, BackendError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("eight-byte slice"),
        ))
    }

    fn path_bytes(&mut self) -> Result<&'a [u8], BackendError> {
        let length = self.u32()? as usize;
        self.take(length)
    }
}

const fn invalid() -> BackendError {
    BackendError::new(
        "sync_backend.wire_invalid",
        "immutable object wire framing or identity is invalid",
    )
}

const fn limit() -> BackendError {
    BackendError::new(
        "sync_backend.wire_limit",
        "immutable object wire framing exceeds the supported bounds",
    )
}

#[cfg(test)]
mod tests;
