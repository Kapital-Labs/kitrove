use kitrove_agent_skills::SkillSourceLayout;
use kitrove_agents::{
    Agent, AgentDescription, AgentInstructions, AgentLimits, AgentName, NativeAgentDialect,
    StoredAgent, StoredNativeAgent, parse_native_agent,
};
use kitrove_instructions::{InstructionBody, NativeInstructionRegion, StoredInstruction};
use kitrove_mcp::{
    McpHttpsEndpoint, McpParseLimits, McpServer, McpServerName, NativeMcpDialect, StoredMcpServer,
    StoredNativeMcpEntry, parse_native_mcp_document,
};
use kitrove_model::{AssetId, HarnessId};
use kitrove_prompt_commands::{
    ALL_ARGUMENTS_PLACEHOLDER, NativePromptDialect, PromptArgumentMode, PromptBody, PromptCommand,
    PromptCommandLimits, PromptCommandName, PromptDescription,
    StoredNativePromptCommand as StoredNativePromptObject,
    StoredPromptCommand as StoredPromptObject, parse_native_prompt_command,
};

use super::*;

fn path(value: &str) -> PortablePath {
    PortablePath::parse(value).unwrap()
}

fn capture(entries: &[(&str, FileMode, &[u8])]) -> CapturedTree {
    let files = entries
        .iter()
        .map(|(name, mode, bytes)| {
            (
                path(name),
                CapturedFile {
                    mode: *mode,
                    bytes: bytes.to_vec(),
                },
            )
        })
        .collect();
    CapturedTree {
        hash: hash_tree(&files),
        files,
    }
}

fn portable() -> VerifiedObjectEnvelope {
    VerifiedObjectEnvelope::portable(
        path("objects/review/portable"),
        StoredSkillTree::new(capture(&[
            ("a.txt", FileMode::Regular, b"abc"),
            ("b.txt", FileMode::Executable, b"\0\xff\x80"),
        ]))
        .unwrap(),
    )
    .unwrap()
}

fn document(name: &str, object: VerifiedDocumentObject) -> VerifiedObjectEnvelope {
    VerifiedObjectEnvelope::document(path(name), object).unwrap()
}

fn fixtures() -> Vec<VerifiedObjectEnvelope> {
    let native_skill = NativeSkillObject::new(
        SkillSourceLayout::Directory,
        "SKILL.md",
        "review",
        capture(&[("SKILL.md", FileMode::Regular, b"Review carefully.\n")]),
    )
    .unwrap();
    let extension = NativeExtensionObject::new(
        HarnessId::Pi,
        crate::NativeExtensionLayout::Standalone,
        "review.ts",
        "review",
        capture(&[(
            "review.ts",
            FileMode::Regular,
            b"export const review = true;\n",
        )]),
    )
    .unwrap();
    let instruction =
        StoredInstruction::new(InstructionBody::parse("Review carefully.\n", 1024).unwrap());
    let native_instruction = NativeInstructionRegion::new(
        AssetId::parse("review").unwrap(),
        b"<!-- kitrove:instruction review begin -->\nReview carefully.  \n<!-- kitrove:instruction review end -->".to_vec(),
    ).unwrap();
    let prompt = StoredPromptObject::new(
        PromptCommand::try_new(
            PromptCommandName::parse("review").unwrap(),
            Some(PromptDescription::parse("Review a selected area").unwrap()),
            PromptBody::parse(&format!("Review {ALL_ARGUMENTS_PLACEHOLDER}.\n"), 1024).unwrap(),
            PromptArgumentMode::AllArguments,
        )
        .unwrap(),
    );
    let native_prompt = StoredNativePromptObject::new(
        parse_native_prompt_command(
            NativePromptDialect::PiLatest,
            "review.md",
            b"---\ndescription: Review an area\n---\nReview $ARGUMENTS.\n",
            PromptCommandLimits::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let agent = StoredAgent::new(Agent::new(
        AgentName::parse("review").unwrap(),
        AgentDescription::parse("Review changes").unwrap(),
        AgentInstructions::parse("Review carefully.\n", 1024).unwrap(),
    ));
    let native_agent = StoredNativeAgent::new(
        parse_native_agent(
            NativeAgentDialect::ClaudeCurrent,
            "review.md",
            b"---\nname: review\ndescription: Review changes\n---\nReview carefully.\n",
            AgentLimits::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let mcp = StoredMcpServer::new(
        McpServer::new(
            McpServerName::parse("company-tools").unwrap(),
            McpHttpsEndpoint::parse("https://mcp.example.com/mcp").unwrap(),
            None,
        )
        .unwrap(),
    );
    let dialect = NativeMcpDialect::ClaudeCurrent;
    let parsed = parse_native_mcp_document(
        r#"{"mcpServers":{"docs":{"type":"http","url":"https://mcp.example.com/mcp"}}}"#,
        dialect,
        McpParseLimits::default(),
    )
    .unwrap();
    let native_mcp = StoredNativeMcpEntry::new(
        dialect,
        parsed.exact_document_hash().clone(),
        &parsed.entries()[0],
    )
    .unwrap();
    vec![
        portable(),
        VerifiedObjectEnvelope::native(path("objects/review/native"), native_skill).unwrap(),
        VerifiedObjectEnvelope::native_extension(path("objects/extension/native"), extension)
            .unwrap(),
        document(
            "objects/instruction/portable",
            VerifiedDocumentObject::PortableInstruction(instruction),
        ),
        document(
            "objects/instruction/native",
            VerifiedDocumentObject::NativeInstruction(native_instruction),
        ),
        document(
            "objects/prompt/portable",
            VerifiedDocumentObject::PortablePromptCommand(prompt),
        ),
        document(
            "objects/prompt/native",
            VerifiedDocumentObject::NativePromptCommand(native_prompt),
        ),
        document(
            "objects/agent/portable",
            VerifiedDocumentObject::PortableAgent(agent),
        ),
        document(
            "objects/agent/native",
            VerifiedDocumentObject::NativeAgent(native_agent),
        ),
        document(
            "objects/mcp/portable",
            VerifiedDocumentObject::PortableMcp(mcp),
        ),
        document(
            "objects/mcp/native",
            VerifiedDocumentObject::NativeMcp(native_mcp),
        ),
    ]
}

#[test]
fn wire_v1_round_trips_every_existing_envelope_kind_exactly() {
    let limits = SyncLimits::default();
    let cases = fixtures();
    assert_eq!(cases.len(), 11);
    for envelope in cases {
        let descriptor = envelope.descriptor();
        let encoded = envelope.to_wire_v1(limits).unwrap();
        assert!(
            encoded.len() as u64
                <= VerifiedObjectEnvelope::wire_v1_byte_limit(descriptor, limits).unwrap()
        );
        let decoded = VerifiedObjectEnvelope::from_wire_v1(descriptor, &encoded, limits).unwrap();
        assert_eq!(decoded, envelope);
        assert_eq!(decoded.to_wire_v1(limits).unwrap(), encoded);
    }
}

#[test]
fn wire_v1_layout_is_byte_for_byte_stable() {
    let envelope = portable();
    let descriptor = envelope.descriptor();
    let metadata = b"{\n  \"schema_version\": 1,\n  \"files\": {\n    \"a.txt\": \"regular\",\n    \"b.txt\": \"executable\"\n  }\n}\n";
    let mut expected = b"KTRVOBJ\x01\x01\0\0\0\x17objects/review/portable".to_vec();
    expected.extend_from_slice(descriptor.object_hash().as_str().as_bytes());
    expected.extend_from_slice(&(metadata.len() as u64 + 18).to_be_bytes());
    expected.extend_from_slice(&(metadata.len() as u64).to_be_bytes());
    expected.extend_from_slice(b"\0\0\0\x02");
    expected.extend_from_slice(metadata);
    expected.extend_from_slice(b"\0\0\0\x05a.txt\0\0\0\0\0\0\0\0\x03abc");
    expected.extend_from_slice(b"\0\0\0\x05b.txt\x01\0\0\0\0\0\0\0\x03\0\xff\x80");
    assert_eq!(
        envelope.to_wire_v1(SyncLimits::default()).unwrap(),
        expected
    );
}

struct FrameOffsets {
    path_len: usize,
    path: usize,
    mode: usize,
    payload_len: usize,
    bytes: usize,
    end: usize,
}

fn frame(wire: &[u8], start: usize) -> FrameOffsets {
    let path_length = u32::from_be_bytes(wire[start..start + 4].try_into().unwrap()) as usize;
    let path = start + 4;
    let mode = path + path_length;
    let payload_len = mode + 1;
    let bytes = payload_len + 8;
    let length = u64::from_be_bytes(wire[payload_len..bytes].try_into().unwrap()) as usize;
    FrameOffsets {
        path_len: start,
        path,
        mode,
        payload_len,
        bytes,
        end: bytes + length,
    }
}

fn frame_offsets(
    envelope: &VerifiedObjectEnvelope,
    wire: &[u8],
) -> (usize, FrameOffsets, FrameOffsets) {
    let metadata_len_offset =
        MAGIC.len() + 1 + 4 + envelope.descriptor().root().as_str().len() + HASH_BYTES + 8;
    let metadata_len = u64::from_be_bytes(
        wire[metadata_len_offset..metadata_len_offset + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let metadata_start = FIXED_WIRE_BYTES as usize + envelope.descriptor().root().as_str().len();
    let first = frame(wire, metadata_start + metadata_len);
    let second = frame(wire, first.end);
    (metadata_start, first, second)
}

#[test]
fn wire_rejects_noncanonical_header_length_version_and_payload_mutations() {
    let limits = SyncLimits::default();
    let envelope = portable();
    let expected = envelope.descriptor();
    let wire = envelope.to_wire_v1(limits).unwrap();
    let (metadata_start, first, second) = frame_offsets(&envelope, &wire);
    let mut cases = Vec::new();
    for offset in [
        0,
        MAGIC.len() - 1,
        MAGIC.len(),
        metadata_start - 20,
        first.bytes,
        second.bytes,
    ] {
        let mut changed = wire.clone();
        changed[offset] ^= 1;
        cases.push(changed);
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    cases.push(trailing);
    for end in [0, 7, metadata_start, first.bytes, wire.len() - 1] {
        cases.push(wire[..end].to_vec());
    }
    let mut bad_root_length = wire.clone();
    bad_root_length[MAGIC.len() + 1..MAGIC.len() + 5].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push(bad_root_length);
    let mut bad_file_length = wire.clone();
    bad_file_length[first.payload_len..first.bytes].copy_from_slice(&u64::MAX.to_be_bytes());
    cases.push(bad_file_length);
    let mut bad_file_count = wire.clone();
    bad_file_count[metadata_start - 4..metadata_start].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push(bad_file_count);
    for changed in cases {
        assert!(VerifiedObjectEnvelope::from_wire_v1(expected, &changed, limits).is_err());
    }
}

#[test]
fn wire_rejects_duplicate_unsorted_unsafe_paths_and_mode_normalization() {
    let limits = SyncLimits::default();
    let envelope = portable();
    let expected = envelope.descriptor();
    let wire = envelope.to_wire_v1(limits).unwrap();
    let (metadata_start, first, second) = frame_offsets(&envelope, &wire);
    let mut duplicate = wire.clone();
    duplicate[second.path..second.mode].copy_from_slice(b"a.txt");
    let mut reordered = wire.clone();
    reordered[first.path_len..second.end].copy_from_slice(
        &[
            &wire[second.path_len..second.end],
            &wire[first.path_len..first.end],
        ]
        .concat(),
    );
    let mut traversal = wire.clone();
    traversal[first.path..first.mode].copy_from_slice(b"../aa");
    let mut device = wire.clone();
    device[first.path..first.mode].copy_from_slice(b"CON.x");
    let mut mode = wire.clone();
    mode[first.mode] = 2;
    let mut different_valid_mode = wire.clone();
    different_valid_mode[first.mode] = 1;
    let mut noncanonical_metadata = wire.clone();
    let whitespace = wire[metadata_start..first.path_len]
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap();
    noncanonical_metadata[metadata_start + whitespace] = b'\t';
    for changed in [
        duplicate,
        reordered,
        traversal,
        device,
        mode,
        different_valid_mode,
        noncanonical_metadata,
    ] {
        assert!(VerifiedObjectEnvelope::from_wire_v1(expected, &changed, limits).is_err());
    }
}

#[test]
fn wire_binds_full_expected_descriptor_and_refuses_forged_encoder_authority() {
    let limits = SyncLimits::default();
    let envelope = portable();
    let expected = envelope.descriptor();
    let wire = envelope.to_wire_v1(limits).unwrap();
    for changed in [
        ObjectDescriptor::new(
            expected.kind(),
            path("objects/otherx/portable"),
            expected.object_hash().clone(),
            expected.encoded_len(),
        )
        .unwrap(),
        ObjectDescriptor::new(
            expected.kind(),
            expected.root().clone(),
            ContentHash::digest(b"different"),
            expected.encoded_len(),
        )
        .unwrap(),
        ObjectDescriptor::new(
            expected.kind(),
            expected.root().clone(),
            expected.object_hash().clone(),
            expected.encoded_len() + 1,
        )
        .unwrap(),
        ObjectDescriptor::new(
            SnapshotObjectKind::NativeSkillObject,
            expected.root().clone(),
            expected.object_hash().clone(),
            expected.encoded_len(),
        )
        .unwrap(),
    ] {
        assert!(VerifiedObjectEnvelope::from_wire_v1(&changed, &wire, limits).is_err());
    }
    let VerifiedObjectEnvelope::Portable { object, descriptor } = envelope else {
        unreachable!()
    };
    let forged = VerifiedObjectEnvelope::Portable {
        descriptor: ObjectDescriptor::new(
            descriptor.kind(),
            descriptor.root().clone(),
            ContentHash::digest(b"forged"),
            descriptor.encoded_len(),
        )
        .unwrap(),
        object,
    };
    assert!(forged.to_wire_v1(limits).is_err());
}

#[test]
fn wire_refuses_file_ancestors_lossy_names_and_bounded_overhead() {
    let limits = SyncLimits::default();
    for entries in [
        vec![
            ("a", FileMode::Regular, b"x".as_slice()),
            ("a/b", FileMode::Regular, b"x".as_slice()),
        ],
        vec![("CLOCK$.txt", FileMode::Regular, b"x".as_slice())],
        vec![("trailing. ", FileMode::Regular, b"x".as_slice())],
        vec![("control\0", FileMode::Regular, b"x".as_slice())],
    ] {
        let envelope = VerifiedObjectEnvelope::portable(
            path("objects/review/portable"),
            StoredSkillTree::new(capture(&entries)).unwrap(),
        )
        .unwrap();
        assert!(envelope.to_wire_v1(limits).is_err());
    }
    let limited = SyncLimits::new(
        limits.max_snapshot_bytes(),
        limits.max_control_bytes(),
        limits.max_manifest_bytes(),
        limits.max_lock_bytes(),
        limits.max_object_count(),
        limits.max_object_bytes(),
        limits.max_total_object_bytes(),
        limits.max_conflicts(),
        1,
        limits.max_backend_history(),
    )
    .unwrap();
    let envelope = portable();
    let encoded = envelope.to_wire_v1(limits).unwrap();
    assert!(envelope.to_wire_v1(limited).is_err());
    assert!(
        VerifiedObjectEnvelope::from_wire_v1(envelope.descriptor(), &encoded, limited).is_err()
    );
    assert_eq!(
        encoded.len() as u64,
        envelope.descriptor().encoded_len()
            + FIXED_WIRE_BYTES
            + envelope.descriptor().root().as_str().len() as u64
            + 2 * FILE_FRAMING_BYTES
    );
}

#[test]
fn wire_payload_path_bytes_use_logical_object_budget_independent_of_root_overhead() {
    let limits = SyncLimits::default();
    let constrained = SyncLimits::new(
        limits.max_snapshot_bytes(),
        32,
        limits.max_manifest_bytes(),
        limits.max_lock_bytes(),
        limits.max_object_count(),
        limits.max_object_bytes(),
        limits.max_total_object_bytes(),
        limits.max_conflicts(),
        limits.max_components(),
        limits.max_backend_history(),
    )
    .unwrap();
    let envelope = VerifiedObjectEnvelope::portable(
        path("objects/review/portable"),
        StoredSkillTree::new(capture(&[(
            "references/long-but-portable-reference-name.md",
            FileMode::Regular,
            b"text",
        )]))
        .unwrap(),
    )
    .unwrap();
    let bytes = envelope.to_wire_v1(constrained).unwrap();
    assert_eq!(
        VerifiedObjectEnvelope::from_wire_v1(envelope.descriptor(), &bytes, constrained).unwrap(),
        envelope
    );
}

#[test]
fn malicious_wire_case_fold_unicode_and_ancestor_aliases_inherit_stored_tree_refusal() {
    #[derive(serde::Serialize)]
    struct Metadata<'a> {
        schema_version: u32,
        files: BTreeMap<&'a str, &'a str>,
    }

    for names in [
        ["Alpha", "alpha"],
        ["A", "a/child"],
        ["é", "e\u{301}"],
        ["Straße", "STRASSE"],
        ["Références/file", "Re\u{301}fe\u{301}rences/other"],
    ] {
        let tree = capture(&[
            (names[0], FileMode::Regular, b"first"),
            (names[1], FileMode::Regular, b"second"),
        ]);
        let metadata = format!(
            "{}\n",
            serde_json::to_string_pretty(&Metadata {
                schema_version: 1,
                files: names.into_iter().map(|name| (name, "regular")).collect(),
            })
            .unwrap()
        );

        // Direct evidence that the existing stored-tree invariant is the cause.
        assert_eq!(
            StoredSkillTree::from_stored(&metadata, tree.clone())
                .unwrap_err()
                .code(),
            "stored_tree.path_collision"
        );
        let logical = metadata.len() as u64
            + tree
                .files
                .iter()
                .map(|(path, file)| path.as_str().len() as u64 + 1 + file.bytes.len() as u64)
                .sum::<u64>();
        let descriptor = ObjectDescriptor::new(
            SnapshotObjectKind::PortableSkillTree,
            path("objects/review/portable"),
            tree.hash.clone(),
            logical,
        )
        .unwrap();
        // Forge exact framing and a consistent intrinsic hash, bypassing the verified encoder.
        let mut wire = MAGIC.to_vec();
        wire.push(kind_tag(descriptor.kind()));
        write_path(&mut wire, descriptor.root()).unwrap();
        wire.extend_from_slice(descriptor.object_hash().as_str().as_bytes());
        wire.extend_from_slice(&logical.to_be_bytes());
        wire.extend_from_slice(&(metadata.len() as u64).to_be_bytes());
        wire.extend_from_slice(&2_u32.to_be_bytes());
        wire.extend_from_slice(metadata.as_bytes());
        for (path, file) in tree.files {
            write_path(&mut wire, &path).unwrap();
            wire.push(0);
            wire.extend_from_slice(&(file.bytes.len() as u64).to_be_bytes());
            wire.extend_from_slice(&file.bytes);
        }
        assert!(
            VerifiedObjectEnvelope::from_wire_v1(&descriptor, &wire, SyncLimits::default())
                .is_err()
        );
    }
}
