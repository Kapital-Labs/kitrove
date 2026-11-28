use super::tests::{machine, manifest, script, skill};
use super::*;

fn start(a: &std::path::Path, collection_input: &str) -> String {
    script(
        a,
        &format!(
            "1\n{}\na\nyes\n{collection_input}",
            a.join("collection").display()
        ),
        false,
        "",
    )
}

fn pi_copy(a: &std::path::Path, id: &str) {
    let source = a.join(format!("home/.claude/skills/{id}/SKILL.md"));
    let destination = a.join(format!("home/.pi/agent/skills/{id}/SKILL.md"));
    std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
    std::fs::copy(source, destination).unwrap();
}

#[test]
fn default_preview_collects_one_physical_skill_seen_by_claude_and_opencode() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-shared-source-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Preserve this source.");
    let original = a.join("home/.claude/skills/shared/SKILL.md");
    let before = std::fs::read(&original).unwrap();
    let output = start(&a, "\ny\nn\n5\n");
    assert!(
        output.contains("1 skill name · 1 source copy selected · 1 ready to collect"),
        "{output}"
    );
    assert!(output.contains("A source also seen through another tool is counted once."));
    assert!(!output.contains("Choose a tool's copies to preview"));
    let adopted = manifest(&a);
    let id = AssetId::parse("shared".to_owned()).unwrap();
    assert_eq!(adopted.assets.len(), 1);
    assert_eq!(adopted.assets[&id].native_variants.len(), 1);
    assert!(
        adopted.assets[&id]
            .native_variants
            .contains_key(&HarnessId::Claude)
    );
    assert_eq!(std::fs::read(original).unwrap(), before);
    assert!(!a.join("home/.config/opencode/skills/shared").exists());
}

#[test]
fn all_ambiguous_preview_has_no_empty_write_approval_or_success() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-empty-preview-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Preserve this source.");
    // Equal bytes in a separate folder still require choosing an origin.
    pi_copy(&a, "shared");
    let output = start(&a, "\nn\n5\n");
    assert!(manifest(&a).assets.is_empty());
    assert!(output.contains("No skills ready to collect. Nothing has changed."));
    assert!(!output.contains("Collect the previewed skills"));
    assert!(!output.contains("Adopted 0 skills"));
}

#[test]
fn explicit_tool_selection_preserves_its_native_bytes_without_merging_other_copies() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-source-choice-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Claude content.");
    let claude = a.join("home/.claude/skills/shared/SKILL.md");
    std::fs::write(
        &claude,
        "---\nname: shared\ndescription: Claude.\nmodel: local-model\n---\nClaude content.\n",
    )
    .unwrap();
    let codex = a.join("home/.agents/skills/shared/SKILL.md");
    std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
    std::fs::write(
        &codex,
        "---\nname: shared\ndescription: Different.\n---\nDifferent source.\n",
    )
    .unwrap();
    let before = [
        std::fs::read(&claude).unwrap(),
        std::fs::read(&codex).unwrap(),
    ];
    let output = start(&a, "from claude\nd\ny\nn\n5\n");
    let adopted = manifest(&a);
    let id = AssetId::parse("shared".to_owned()).unwrap();
    assert_eq!(adopted.assets.len(), 1);
    assert_eq!(adopted.assets[&id].native_variants.len(), 1);
    let native = kitrove_core::load_native_skill_object(
        &adopted,
        &id,
        &HarnessId::Claude,
        &a.join("collection"),
        CaptureLimits::default(),
    )
    .unwrap();
    assert_eq!(
        native.tree().files[&kitrove_model::PortablePath::parse("SKILL.md".to_owned()).unwrap()]
            .bytes,
        before[0]
    );
    assert_eq!(std::fs::read(&claude).unwrap(), before[0]);
    assert_eq!(std::fs::read(&codex).unwrap(), before[1]);
    let (preview, details) = output.split_once("? Collect these skills?").unwrap();
    assert!(preview.contains("Ready: shared"));
    assert!(!preview.contains("skill.native_field_omitted"));
    assert!(details.contains("Partial"));
    assert!(output.contains("skill.native_field_omitted"));
    assert!(output.contains("Adopted 1 skills"));
    let state = kitrove_model::LocalState::from_json(
        &std::fs::read_to_string(a.join("state/state.json")).unwrap(),
    )
    .unwrap();
    assert!(state.receipts.is_empty());
    assert!(state.trust.is_empty());
}

#[test]
fn source_choice_exclusions_bind_original_inventory_numbers() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-source-exclude-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "alpha", "Alpha.");
    skill(&a, "beta", "Beta.");
    let output = start(&a, "v\nfrom claude,-2\nd\ny\nn\n5\n");
    assert_eq!(
        manifest(&a)
            .assets
            .keys()
            .map(AssetId::as_str)
            .collect::<Vec<_>>(),
        ["alpha"]
    );
    assert!(output.contains("Excluded: 2. beta"));
    assert!(a.join("home/.claude/skills/beta/SKILL.md").is_file());
}

#[test]
fn empty_preview_can_choose_a_source_without_rescanning_or_restarting_setup() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-reselect-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Keep original.");
    pi_copy(&a, "shared");
    let output = start(&a, "\n\nfrom claude\ny\nn\n5\n");
    assert_eq!(manifest(&a).assets.len(), 1);
    assert_eq!(output.matches("available to preview").count(), 1);
    assert!(output.contains("No skills ready to collect"));
    assert!(!output.contains("Adopted 0 skills"));
}

#[test]
fn omission_output_is_bounded_but_details_retain_all_original_entries() {
    for details in [false, true] {
        let tmp = kitrove_testkit::trusted_tempdir(".setup-omission-summary-");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let a = machine(&root, "a");
        for n in 0..30 {
            let id = format!("shared-{n:02}");
            skill(&a, &id, "Original source.");
            pi_copy(&a, &id);
        }
        let output = start(&a, if details { "\nd\nn\n5\n" } else { "\nn\n5\n" });
        assert!(manifest(&a).assets.is_empty());
        assert!(output.contains("30 skill names · 60 source copies selected · 0 ready to collect"));
        if details {
            assert!(output.contains(". shared-29 (pi"));
        } else {
            assert_eq!(output.matches("Omitted:").count(), 0);
            assert!(output.contains("Show all skipped-item details"));
        }
        assert!(!output.contains("Collect the previewed skills"));
    }
}

#[test]
fn occupied_names_remain_unchanged_and_never_count_as_successful_adoptions() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-occupied-source-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Keep original.");
    start(&a, "1\ny\nn\n5\n");
    let before = std::fs::read(a.join("collection/kitrove.toml")).unwrap();
    let output = script(&a, "1\nall\nn\n5\n", true, "");
    assert_eq!(
        std::fs::read(a.join("collection/kitrove.toml")).unwrap(),
        before
    );
    assert!(output.contains("already collected (exact native content matches)"));
    assert!(!output.contains("Choose a tool's copies to preview"));
    assert!(!output.contains("copies share a name across the selected sources"));
    assert!(!output.contains("Collect the previewed skills"));
    assert!(!output.contains("Adopted 0 skills"));
}

#[test]
fn empty_preview_rejects_yes_and_eof_stops_without_writes() {
    for (input, error) in [
        ("\ny\nn\n5\n", ""),
        ("\n", "setup.cancelled"),
        ("\nq\n", "setup.cancelled"),
    ] {
        let tmp = kitrove_testkit::trusted_tempdir(".setup-empty-cancel-");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let a = machine(&root, "a");
        skill(&a, "shared", "Keep original.");
        pi_copy(&a, "shared");
        let output = script(
            &a,
            &format!("1\n{}\na\nyes\n{input}", a.join("collection").display()),
            false,
            error,
        );
        assert!(manifest(&a).assets.is_empty());
        assert!(!output.contains("Adopted 0 skills"));
        assert!(!output.contains("Collect the previewed skills"));
    }
}

#[test]
fn invalid_source_selectors_reprompt_without_changing_the_collection() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-source-invalid-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Keep original.");
    let output = start(
        &a,
        "from absent\nfrom claude,1\nfrom claude,-0\nfrom claude,-999\nfrom claude,\nfrom claude,-1,2\nn\n5\n",
    );
    assert!(manifest(&a).assets.is_empty());
    assert_eq!(output.matches("Use a displayed tool").count(), 6);
}

#[test]
fn empty_duplicate_preview_offers_numbered_sources_and_requires_a_new_approval() {
    for approve in [false, true] {
        let tmp = kitrove_testkit::trusted_tempdir(".setup-guided-source-");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let a = machine(&root, "a");
        skill(&a, "shared", "Claude original.");
        let codex = a.join("home/.agents/skills/shared/SKILL.md");
        std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
        let original =
            b"---\nname: shared\ndescription: Codex copy.\n---\nDifferent native bytes.\n";
        std::fs::write(&codex, original).unwrap();
        let output = start(
            &a,
            if approve {
                "all\n2\ny\nn\n5\n"
            } else {
                "all\n2\nn\n5\n"
            },
        );
        assert!(output.contains("Choose a tool's copies to preview"));
        assert!(output.contains("1. claude (1 selected copy)"));
        assert!(output.contains("2. codex (1 selected copy)"));
        assert!(output.contains("Choosing a tool only previews; nothing is collected yet."));
        assert!(!output.contains("Omitted:"), "details should be opt-in");
        assert_eq!(output.matches("available to preview").count(), 1);
        let adopted = manifest(&a);
        assert_eq!(adopted.assets.len(), usize::from(approve));
        if approve {
            let id = AssetId::parse("shared".to_owned()).unwrap();
            assert_eq!(adopted.assets[&id].native_variants.len(), 1);
            let native = kitrove_core::load_native_skill_object(
                &adopted,
                &id,
                &HarnessId::Codex,
                &a.join("collection"),
                CaptureLimits::default(),
            )
            .unwrap();
            assert_eq!(
                native.tree().files
                    [&kitrove_model::PortablePath::parse("SKILL.md".to_owned()).unwrap()]
                    .bytes,
                original
            );
        }
        assert_eq!(std::fs::read(codex).unwrap(), original);
        let local = kitrove_model::LocalState::from_json(
            &std::fs::read_to_string(a.join("state/state.json")).unwrap(),
        )
        .unwrap();
        assert!(local.receipts.is_empty());
        assert!(local.trust.is_empty());
    }
}

#[test]
fn guided_source_choice_preserves_original_number_exclusions() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-guided-exclude-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "alpha", "Alpha original.");
    skill(&a, "beta", "Beta original.");
    for id in ["alpha", "beta"] {
        let path = a.join(format!("home/.agents/skills/{id}/SKILL.md"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            format!("---\nname: {id}\ndescription: Codex copy.\n---\nDifferent bytes.\n"),
        )
        .unwrap();
    }
    // Original beta indices include Claude, Codex and Pi's shared view.
    let output = start(&a, "v\nall,-2,-4,-6\n1\ny\nn\n5\n");
    assert!(
        output.contains("Choose a tool's copies to preview"),
        "{output}"
    );
    assert_eq!(
        manifest(&a)
            .assets
            .keys()
            .map(AssetId::as_str)
            .collect::<Vec<_>>(),
        ["alpha"]
    );
    assert!(a.join("home/.claude/skills/beta/SKILL.md").is_file());
}

#[test]
fn guided_source_choice_rejects_unlisted_numbers_and_yes_without_adoption() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-guided-invalid-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    skill(&a, "shared", "Claude original.");
    pi_copy(&a, "shared");
    let output = start(&a, "all\n0\n9\ny\nn\n5\n");
    assert_eq!(
        output.matches("Choose a tool's copies to preview").count(),
        4
    );
    assert!(output.contains("No skills ready to collect"));
    assert!(!output.contains("Collect the previewed skills"), "{output}");
    assert!(manifest(&a).assets.is_empty());
}

#[test]
fn guided_duplicate_choice_can_show_details_or_cancel_without_adoption() {
    for (input, error) in [
        ("all\nd\nn\n5\n", ""),
        ("all\nq\n", "setup.cancelled"),
        ("all\n", "setup.cancelled"),
    ] {
        let tmp = kitrove_testkit::trusted_tempdir(".setup-guided-cancel-");
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let a = machine(&root, "a");
        skill(&a, "shared", "Original source.");
        pi_copy(&a, "shared");
        let output = script(
            &a,
            &format!("1\n{}\na\nyes\n{input}", a.join("collection").display()),
            false,
            error,
        );
        assert!(output.contains("Choose a tool's copies to preview"));
        assert!(manifest(&a).assets.is_empty());
        assert!(!output.contains("Collect the previewed skills"));
        if input.contains("\nd\n") {
            assert!(output.contains("Omitted: 1. shared"));
            assert_eq!(output.matches(". shared (pi").count(), 1);
        }
    }
}
