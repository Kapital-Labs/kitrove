//! User-facing pack evidence. Metadata declarations are descriptive, never authorization.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use kitrove_agent_skills::{CaptureLimits, StoredSkillTree, parse_skill_document};
use kitrove_core::{
    PackInspection, PortableSnapshotV1, SyncBackendRead, VerifiedObjectEnvelope,
    load_portable_skill_object_bounded,
};
use kitrove_model::{
    Asset, AssetId, AssetKind, EnvironmentManifest, SnapshotObjectKind, SyncLimits,
};
use serde_json::{Value, json};

use super::{content_class, fidelity_json, source_text};
use crate::scan_display::safe;

// This optional detail view never needs to read arbitrarily large packs or bundles.
const MAX_DECLARATION_READS: usize = 16;
const MAX_DECLARATION_OBJECT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_DECLARATION_TEXT_CHARS: usize = 512;

pub(super) struct MemberDetails {
    content_class: &'static str,
    required_bindings: Vec<String>,
    origins: Vec<RecordedOrigin>,
    pub(super) compatibility: BTreeMap<String, Value>,
    declarations: Declarations,
}

struct RecordedOrigin {
    variant: String,
    source: String,
    revision: String,
    exact_source_hash: String,
    scope: Option<&'static str>,
}

enum Declarations {
    VerifiedPortable {
        license: Option<String>,
        compatibility: Option<String>,
    },
    NoPortableSkill,
    Unavailable,
    InspectionLimit,
}

impl Declarations {
    fn as_json(&self) -> Value {
        match self {
            Self::VerifiedPortable {
                license,
                compatibility,
            } => {
                json!({"status": "verified_portable", "license": license, "compatibility": compatibility})
            }
            Self::NoPortableSkill => json!({"status": "no_portable_skill"}),
            Self::Unavailable => json!({"status": "unavailable"}),
            Self::InspectionLimit => json!({"status": "inspection_limit"}),
        }
    }
}

pub(super) type InspectionDetails = BTreeMap<AssetId, MemberDetails>;

pub(super) fn as_json(details: &InspectionDetails) -> Value {
    let members = details
        .iter()
        .map(|(id, member)| {
            let origins = member
                .origins
                .iter()
                .map(|origin| {
                    json!({
                        "variant": origin.variant,
                        "source": origin.source,
                        "revision": origin.revision,
                        "exact_source_hash": origin.exact_source_hash,
                        "scope": origin.scope,
                    })
                })
                .collect::<Vec<_>>();
            (
                id.as_str().to_owned(),
                json!({
                    "content_class": member.content_class,
                    "required_bindings": member.required_bindings,
                    "origins": origins,
                    "declarations": member.declarations.as_json(),
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    Value::Object(members)
}

pub(super) fn local(
    root: &Path,
    manifest: &EnvironmentManifest,
    inspection: &PackInspection,
) -> InspectionDetails {
    collect(manifest, inspection, |asset| {
        load_portable_skill_object_bounded(
            manifest,
            &asset.id,
            root,
            CaptureLimits::default(),
            MAX_DECLARATION_OBJECT_BYTES,
        )
        .ok()
        .map_or(Declarations::Unavailable, |object| declarations(&object))
    })
}

pub(super) fn remote(
    read: &mut impl SyncBackendRead,
    snapshot: &PortableSnapshotV1,
    inspection: &PackInspection,
) -> InspectionDetails {
    collect(snapshot.manifest(), inspection, |asset| {
        let Some(portable) = &asset.portable else {
            return Declarations::NoPortableSkill;
        };
        let Some(descriptor) = snapshot.objects().iter().find(|object| {
            object.kind() == SnapshotObjectKind::PortableSkillTree
                && object.root() == &portable.root
                && object.object_hash() == &portable.object_hash
        }) else {
            return Declarations::Unavailable;
        };
        if descriptor.encoded_len() > MAX_DECLARATION_OBJECT_BYTES {
            return Declarations::InspectionLimit;
        }
        match read.fetch_object(descriptor, SyncLimits::default()) {
            Ok(VerifiedObjectEnvelope::Portable { object, .. }) => declarations(&object),
            _ => Declarations::Unavailable,
        }
    })
}

fn collect(
    manifest: &EnvironmentManifest,
    inspection: &PackInspection,
    mut read: impl FnMut(&Asset) -> Declarations,
) -> InspectionDetails {
    let mut remaining = MAX_DECLARATION_READS;
    inspection
        .components()
        .iter()
        .filter_map(|component| {
            let asset = manifest.assets.get(component.id())?;
            let declarations = if asset.kind != AssetKind::Skill
                || asset
                    .portable
                    .as_ref()
                    .is_none_or(|portable| portable.format != "agent-skills/v1")
            {
                Declarations::NoPortableSkill
            } else if remaining == 0 {
                Declarations::InspectionLimit
            } else {
                remaining -= 1;
                read(asset)
            };
            Some((asset.id.clone(), member_details(asset, declarations)))
        })
        .collect()
}

fn member_details(asset: &Asset, declarations: Declarations) -> MemberDetails {
    let mut origins = Vec::new();
    if let Some(portable) = &asset.portable
        && let Some(record) = asset.provenance.get(&portable.provenance)
    {
        origins.push(recorded_origin("portable".to_owned(), record));
    }
    for (tool, native) in &asset.native_variants {
        if let Some(record) = asset.provenance.get(&native.provenance) {
            origins.push(recorded_origin(format!("native/{tool}"), record));
        }
    }
    MemberDetails {
        content_class: content_class(asset.content_class),
        required_bindings: asset
            .required_bindings
            .iter()
            .map(|binding| binding.as_str().to_owned())
            .collect(),
        origins,
        compatibility: asset
            .compatibility
            .iter()
            .map(|(tool, result)| (tool.as_str().to_owned(), fidelity_json(result)))
            .collect(),
        declarations,
    }
}

fn recorded_origin(variant: String, record: &kitrove_model::ComponentProvenance) -> RecordedOrigin {
    RecordedOrigin {
        variant,
        source: source_text(record.source()),
        revision: record.revision().as_str().to_owned(),
        exact_source_hash: record.exact_source_hash().as_str().to_owned(),
        scope: record.origin_scope().map(|scope| scope.as_str()),
    }
}

fn declarations(object: &StoredSkillTree) -> Declarations {
    let Some(file) = object
        .tree()
        .files
        .iter()
        .find(|(path, _)| path.as_str() == "SKILL.md")
        .map(|(_, file)| file)
    else {
        return Declarations::Unavailable;
    };
    let Ok(document) = parse_skill_document(Path::new("SKILL.md"), &file.bytes) else {
        return Declarations::Unavailable;
    };
    Declarations::VerifiedPortable {
        license: document.manifest.license.and_then(bounded_text),
        compatibility: document.manifest.compatibility.and_then(bounded_text),
    }
}

fn bounded_text(text: String) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    let mut chars = text.chars();
    let mut displayed: String = chars.by_ref().take(MAX_DECLARATION_TEXT_CHARS).collect();
    if chars.next().is_some() {
        displayed.push_str(" [truncated]");
    }
    Some(displayed)
}

pub(super) fn append_text(output: &mut String, details: &MemberDetails) {
    let bindings = if details.required_bindings.is_empty() {
        "none recorded".to_owned()
    } else {
        details.required_bindings.join(", ")
    };
    writeln!(
        output,
        "  content class: {}\n  required bindings: {}",
        details.content_class, bindings,
    )
    .expect("writing to a string cannot fail");
    if details.origins.is_empty() {
        output.push_str("  member origin: unknown\n");
    }
    for origin in &details.origins {
        writeln!(
            output,
            "  {} origin: {}{}\n    source revision: {}\n    exact source hash: {}",
            origin.variant,
            safe(&origin.source),
            origin
                .scope
                .map_or(String::new(), |scope| format!(" ({scope})")),
            safe(&origin.revision),
            origin.exact_source_hash,
        )
        .expect("writing to a string cannot fail");
    }
    match &details.declarations {
        Declarations::VerifiedPortable {
            license,
            compatibility,
        } => {
            writeln!(
                output,
                "  portable skill license declaration: {}\n  portable skill environment declaration: {}",
                license.as_deref().map_or_else(|| "not declared".to_owned(), safe),
                compatibility.as_deref().map_or_else(|| "not declared".to_owned(), safe),
            )
            .expect("writing to a string cannot fail");
        }
        Declarations::NoPortableSkill => {
            output.push_str(
                "  license and environment declarations: unknown (no supported portable skill)\n",
            );
        }
        Declarations::Unavailable => {
            output.push_str("  license and environment declarations: unknown (portable metadata unavailable or unreadable within inspection limit)\n");
        }
        Declarations::InspectionLimit => {
            output.push_str("  license and environment declarations: unknown (inspection limit)\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kitrove_agent_skills::{CapturedFile, CapturedTree, FileMode, hash_tree};
    use kitrove_model::PortablePath;

    fn captured_skill(frontmatter: &str) -> StoredSkillTree {
        let files = BTreeMap::from([(
            PortablePath::parse("SKILL.md").unwrap(),
            CapturedFile {
                mode: FileMode::Regular,
                bytes: format!(
                    "---\nname: example\ndescription: Example skill.\n{frontmatter}---\nExample.\n"
                )
                .into_bytes(),
            },
        )]);
        StoredSkillTree::new(CapturedTree {
            hash: hash_tree(&files),
            files,
        })
        .unwrap()
    }

    #[test]
    fn absent_declarations_are_not_inferred_from_the_skill_body() {
        let record = declarations(&captured_skill(""));
        let value = record.as_json();
        assert_eq!(value["status"], "verified_portable");
        assert!(value["license"].is_null());
        assert!(value["compatibility"].is_null());
    }

    #[test]
    fn malformed_declarations_stay_unknown() {
        let record = declarations(&captured_skill("license: [MIT, Apache-2.0]\n"));
        assert_eq!(record.as_json()["status"], "unavailable");
    }

    #[test]
    fn long_metadata_is_explicitly_truncated_and_empty_metadata_is_absent() {
        assert_eq!(bounded_text("  ".to_owned()), None);
        let text = bounded_text("x".repeat(MAX_DECLARATION_TEXT_CHARS + 5)).unwrap();
        assert_eq!(
            text,
            format!("{} [truncated]", "x".repeat(MAX_DECLARATION_TEXT_CHARS))
        );
    }
}
