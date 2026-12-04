use super::tests::{machine, script};
use super::*;

fn prepared() -> (tempfile::TempDir, PathBuf) {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-tools-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    let skill = a.join("home/.pi/agent/skills/alpha");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: alpha\ndescription: Review changes carefully.\n---\nRead the diff.\n",
    )
    .unwrap();
    script(
        &a,
        &format!(
            "1\n{}\na\ny\nfrom pi\ny\nn\n5\n",
            a.join("collection").display()
        ),
        false,
        "",
    );
    // The captured source stays native evidence; empty all destinations before apply.
    std::fs::remove_dir_all(a.join("home/.pi/agent/skills/alpha")).unwrap();
    (tmp, a)
}

#[test]
fn all_four_tools_choose_destination_first_and_install_skills_without_version_probe() {
    for (key, destination) in [
        ("1", ".claude/skills"),
        ("2", ".agents/skills"),
        ("3", ".pi/agent/skills"),
        ("4", ".config/opencode/skills"),
    ] {
        let (_tmp, a) = prepared();
        let output = script(&a, &format!("2\n{key}\n1\ns\n1\ny\n5\n"), true, "");
        assert!(output.find("Which AI tools").unwrap() < output.find("Which saved items").unwrap());
        assert!(!output.contains("Absolute trusted"));
        assert!(output.contains("1. alpha [Skill] · Ready to add / update"));
        assert!(!output.contains("Review changes carefully."));
        assert!(output.contains("Files added"));
        assert!(output.contains("ready        Preview skills ready to add or update"));
        assert!(output.contains("help         All selection commands"));
        assert!(!output.contains("all,-3,-8"));
        assert!(
            a.join("home")
                .join(destination)
                .join("alpha/SKILL.md")
                .is_file()
        );
    }
}

#[test]
fn guided_apply_uses_shared_folders_for_all_tools() {
    for (scope, selection, anchor, claude, codex, pi, opencode) in [
        (
            "1",
            "r",
            "home",
            ".claude/skills",
            ".agents/skills",
            ".pi/agent/skills",
            ".config/opencode/skills",
        ),
        (
            "2",
            "s\n1",
            "working",
            ".claude/skills",
            ".agents/skills",
            ".pi/skills",
            ".opencode/skills",
        ),
    ] {
        let (_tmp, a) = prepared();
        let project = if scope == "2" {
            format!("{}\n", a.join(anchor).display())
        } else {
            String::new()
        };
        let output = script(
            &a,
            &format!("2\nm\nall\n{scope}\n{project}{selection}\ny\n5\n"),
            true,
            "",
        );
        assert!(output.contains("2 extra copies skipped"));
        assert!(output.contains("2 destinations · showing 1–2"));
        for kept in [claude, codex] {
            assert!(a.join(anchor).join(kept).join("alpha/SKILL.md").is_file());
        }
        for skipped in [pi, opencode] {
            assert!(!a.join(anchor).join(skipped).join("alpha").exists());
        }
    }
}

#[test]
fn guided_apply_preserves_an_existing_managed_native_copy() {
    let (_tmp, a) = prepared();
    script(&a, "2\n3\n1\nr\ny\n5\n", true, "");
    let native = a.join("home/.pi/agent/skills/alpha/SKILL.md");
    let bytes = std::fs::read(&native).unwrap();
    let output = script(&a, "2\nm\nall\n1\nr\ny\n5\n", true, "");
    assert!(output.contains("1 extra copy skipped"));
    assert!(output.contains("1 destination already current"));
    assert_eq!(std::fs::read(&native).unwrap(), bytes);
    assert!(a.join("home/.agents/skills/alpha/SKILL.md").is_file());
    assert!(!a.join("home/.config/opencode/skills/alpha").exists());
}

#[test]
fn scan_offers_to_remove_only_the_confirmed_identical_managed_copy() {
    fn scan(a: &std::path::Path, input: &str) -> String {
        super::tests::script_target(
            a,
            input,
            true,
            "",
            "setup::inventory::tests::duplicate_scan_child",
        )
    }

    let (_tmp, a) = prepared();
    script(&a, "2\n3\n1\nr\ny\n5\n", true, "");
    let native = a.join("home/.pi/agent/skills/alpha/SKILL.md");
    let shared = a.join("home/.agents/skills/alpha/SKILL.md");
    let bytes = std::fs::read(&native).unwrap();
    let collection = a.join("home/Kitrove");
    std::fs::rename(a.join("collection"), &collection).unwrap();
    let manifest = std::fs::read(collection.join("kitrove.toml")).unwrap();
    std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
    std::fs::write(&shared, &bytes).unwrap();

    let skipped = scan(&a, "c\n1\nc\nn\nq\n");
    assert!(skipped.contains("Review duplicate skills (1)"));
    assert!(skipped.contains("Duplicate cleanup preview"), "{skipped}");
    assert!(native.is_file());

    let reference = shared.parent().unwrap().join("reference.md");
    std::fs::write(&reference, "A different supporting file.").unwrap();
    let different = scan(&a, "c\n1\nq\n");
    assert!(different.contains("contents differ"));
    assert!(!different.contains("Preview cleanup"));
    assert_eq!(
        std::fs::read(&reference).unwrap(),
        b"A different supporting file."
    );
    std::fs::remove_file(&reference).unwrap();

    let removed = scan(&a, "c\n1\nc\ny\nq\n");
    assert!(removed.contains("Removed the managed duplicate"));
    assert_eq!(removed.matches("Review duplicate skills (1)").count(), 1);
    assert!(!removed.contains("No files changed."));
    assert!(!native.exists());
    assert_eq!(std::fs::read(&shared).unwrap(), bytes);
    assert_eq!(
        std::fs::read(collection.join("kitrove.toml")).unwrap(),
        manifest
    );
}

#[test]
fn pi_ready_selection_skips_new_shared_names_but_allows_explicit_and_managed_placement() {
    let (_tmp, a) = prepared();
    let shared = a.join("home/.agents/skills/alpha/SKILL.md");
    std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
    let shared_bytes =
        b"---\nname: alpha\ndescription: Shared definition.\n---\nKeep the shared definition.\n";
    std::fs::write(&shared, shared_bytes).unwrap();
    let beta = a.join("home/.pi/agent/skills/beta/SKILL.md");
    std::fs::create_dir_all(beta.parent().unwrap()).unwrap();
    std::fs::write(
        &beta,
        "---\nname: beta\ndescription: Synthetic skill.\n---\nKeep the Pi definition.\n",
    )
    .unwrap();
    script(&a, "1\nfrom pi\ny\nn\n5\n", true, "");
    std::fs::remove_dir_all(beta.parent().unwrap()).unwrap();

    let pi_alpha = beta
        .parent()
        .unwrap()
        .with_file_name("alpha")
        .join("SKILL.md");
    let preview = script(&a, "2\n3\n1\nr\ny\n5\n", true, "");
    assert!(preview.contains("Skipped 1 skill with the same name in Pi's shared folders."));
    assert!(preview.contains("1 of 2 selected skills ready to add"));
    assert!(beta.is_file());
    assert!(!pi_alpha.exists());
    assert_eq!(std::fs::read(&shared).unwrap(), shared_bytes);

    let explicit = script(&a, "2\n3\n1\ns\n1\ny\n5\n", true, "");
    assert!(explicit.contains("Found 1 selected skill with the same name in tool search folders."));
    let installed = std::fs::read(&pi_alpha).unwrap();
    assert_ne!(installed, shared_bytes);
    std::fs::remove_dir_all(pi_alpha.parent().unwrap()).unwrap();
    let restore = script(&a, "2\n3\n1\nr\ny\n5\n", true, "");
    assert!(restore.contains("Restore managed copy: alpha"));
    assert_eq!(std::fs::read(&pi_alpha).unwrap(), installed);
    assert_eq!(std::fs::read(&shared).unwrap(), shared_bytes);
}

#[test]
fn project_scope_for_each_tool_writes_only_the_confirmed_project() {
    for (key, destination) in [
        ("1", ".claude/skills"),
        ("2", ".agents/skills"),
        ("3", ".pi/skills"),
        ("4", ".opencode/skills"),
    ] {
        let (_tmp, a) = prepared();
        let project = a.join("working");
        let output = script(
            &a,
            &format!("2\n{key}\n2\n{}\ns\n1\ny\n5\n", project.display()),
            true,
            "",
        );
        assert!(project.join(destination).join("alpha/SKILL.md").is_file());
        for user in [
            ".claude/skills",
            ".agents/skills",
            ".pi/agent/skills",
            ".config/opencode/skills",
        ] {
            assert!(!a.join("home").join(user).join("alpha").exists());
        }
        assert!(output.contains("This project"));
        if key == "2" {
            assert!(output.contains("Pi and OpenCode may also find"));
        }
    }
}

#[test]
fn apply_preview_enter_still_skips_writes_and_does_not_probe_tools() {
    let (_tmp, a) = prepared();
    let output = script(&a, "2\nm\n3,4\n1\ns\n1\n\n5\n", true, "");
    assert!(output.contains("Application skipped"));
    for destination in [".pi/agent/skills/alpha", ".config/opencode/skills/alpha"] {
        assert!(!a.join("home").join(destination).exists());
    }
}

#[test]
fn unmanaged_destination_is_reported_without_overwrite_or_adoption_of_ownership() {
    let (_tmp, a) = prepared();
    let existing = a.join("home/.config/opencode/skills/alpha");
    std::fs::create_dir_all(&existing).unwrap();
    std::fs::write(existing.join("SKILL.md"), "User owned content.").unwrap();
    let output = script(
        &a,
        "2\n4\n1\ns\n1\n5\n",
        true,
        "apply.destination_unmanaged",
    );
    assert!(output.contains("Compare existing copy"));
    assert_eq!(
        std::fs::read_to_string(existing.join("SKILL.md")).unwrap(),
        "User owned content."
    );
}

#[test]
fn newly_collected_items_can_go_directly_to_a_tool_with_separate_confirmation() {
    let tmp = kitrove_testkit::trusted_tempdir(".setup-next-tool-");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let a = machine(&root, "a");
    super::tests::skill(&a, "alpha", "Read the diff.");
    let output = script(
        &a,
        &format!(
            "1\n{}\na\ny\nfrom claude\ny\na\n4\n1\n\ny\n5\n",
            a.join("collection").display()
        ),
        false,
        "",
    );
    assert!(output.contains("Next: add the collected skills to a tool?"));
    assert!(output.contains("just collected"));
    assert!(output.contains("additional managed copies in the OpenCode destination"));
    assert!(output.contains("matching IDs may override"));
    assert!(
        a.join("home/.config/opencode/skills/alpha/SKILL.md")
            .is_file()
    );
    assert!(
        output.find("Adopted 1 skills").unwrap() < output.find("Add to tools — preview").unwrap()
    );
}

#[test]
fn repeated_apply_reports_managed_current_content_without_rewriting_it() {
    let (_tmp, a) = prepared();
    script(&a, "2\n4\n1\ns\n1\ny\n5\n", true, "");
    let target = a.join("home/.config/opencode/skills/alpha/SKILL.md");
    let before = std::fs::read(&target).unwrap();
    let output = script(&a, "2\n4\n1\ns\n1\ny\n5\n", true, "");
    assert!(output.contains("Already current (managed)"));
    assert_eq!(std::fs::read(target).unwrap(), before);
}

#[test]
fn collecting_another_skill_keeps_existing_tool_copies_current() {
    for (key, destination) in [
        ("1", ".claude/skills"),
        ("2", ".agents/skills"),
        ("3", ".pi/agent/skills"),
        ("4", ".config/opencode/skills"),
    ] {
        let (_tmp, a) = prepared();
        script(&a, &format!("2\n{key}\n1\ns\n1\ny\n5\n"), true, "");
        let target = a.join("home").join(destination).join("alpha/SKILL.md");
        let before = std::fs::read(&target).unwrap();
        let modified = std::fs::metadata(&target).unwrap().modified().unwrap();
        super::tests::skill(&a, "beta", "A newly collected unrelated skill.");
        script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
        let beta_target = a.join("home").join(destination).join("beta/SKILL.md");
        let beta_before = std::fs::read(&beta_target).ok();
        let output = script(&a, &format!("2\n{key}\n1\ns\n1\ny\n5\n"), true, "");
        assert!(output.contains("Already current (managed)"));
        assert!(!output.contains("bounded recovery authority"));
        assert_eq!(std::fs::read(&target).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&target).unwrap().modified().unwrap(),
            modified
        );
        assert_eq!(std::fs::read(&beta_target).ok(), beta_before);
    }
}

#[test]
fn filtered_all_selects_only_filtered_items_and_preserves_original_numbers() {
    let (_tmp, a) = prepared();
    let beta = a.join("home/.pi/agent/skills/beta");
    std::fs::create_dir_all(&beta).unwrap();
    std::fs::write(
        beta.join("SKILL.md"),
        "---\nname: beta\ndescription: Another test skill.\n---\nPreserve beta.\n",
    )
    .unwrap();
    script(&a, "1\nfrom pi\ny\nn\n5\n", true, "");
    let output = script(&a, "2\n4\n1\ns\n/alpha\nall\ny\n5\n", true, "");
    assert!(output.contains("1. alpha"));
    assert!(
        a.join("home/.config/opencode/skills/alpha/SKILL.md")
            .is_file()
    );
    assert!(!a.join("home/.config/opencode/skills/beta").exists());
}

#[test]
fn large_preview_is_paged_and_hostile_labels_cannot_inject_prompt_lines() {
    let items: Vec<_> = (0..30).map(|i| serde_json::json!({
        "asset_id": format!("skill-{i:02}"), "destination": format!("/synthetic/{i}"), "disposition": "install",
    })).collect();
    let encoded = serde_json::json!({"items": items}).to_string();
    let mut dialog = Dialog {
        input: io::Cursor::new("n\n"),
        output: Vec::new(),
        color: false,
        terminal_input: false,
    };
    assert!(!super::application_preview::confirm(&mut dialog, &encoded).unwrap());
    let output = String::from_utf8(dialog.output).unwrap();
    assert!(output.contains("skill-00"));
    assert!(!output.contains("skill-29"));
    assert!(output.contains("30 destinations"));
    let encoded = serde_json::json!({"asset_id": "skill\n? Fake approval\u{1b}[2J", "destination":"/synthetic", "disposition":"install"}).to_string();
    let mut dialog = Dialog {
        input: io::Cursor::new("n\n"),
        output: Vec::new(),
        color: false,
        terminal_input: false,
    };
    assert!(!super::application_preview::confirm(&mut dialog, &encoded).unwrap());
    let output = String::from_utf8(dialog.output).unwrap();
    assert!(!output.contains("\n? Fake approval"));
    assert!(!output.contains('\u{1b}'));
}

#[test]
fn opencode_version_prompt_tracks_selected_asset_kinds_including_pack_leaves() {
    use kitrove_core::{
        InstructionAdoptionOutcome, commit_instruction_adoption, observe_instruction_document,
        plan_instruction_adoption,
    };
    let (_tmp, a) = prepared();
    let source = a.join("working");
    std::fs::write(source.join("AGENTS.md"), "<!-- kitrove:instruction review begin -->\nReview the whole diff.\n<!-- kitrove:instruction review end -->\n").unwrap();
    let policy =
        crate::adapters::instruction_target_policy(&HarnessId::Codex, HarnessScope::Project)
            .unwrap();
    let observation = observe_instruction_document(&source, &policy, Default::default()).unwrap();
    let id = AssetId::parse("review").unwrap();
    let InstructionAdoptionOutcome::Ready(plan) = plan_instruction_adoption(
        &observation,
        &id,
        &super::tests::manifest(&a),
        &crate::adapters::tier_one_instruction_capabilities().unwrap(),
    )
    .unwrap() else {
        panic!("fixture must be adoptable");
    };
    commit_instruction_adoption(
        &plan,
        &observation,
        &a.join("collection"),
        CaptureLimits::default(),
    )
    .unwrap();
    let pack = kitrove_core::plan_authored_pack_creation(
        &super::tests::manifest(&a),
        AssetId::parse("toolkit").unwrap(),
        BTreeSet::from([id]),
    )
    .unwrap();
    kitrove_core::commit_pack_creation(&pack, &a.join("collection"), CaptureLimits::default())
        .unwrap();
    // Skill-only selection ignores the unselected gated instruction and pack.
    let skill = script(&a, "2\n4\n1\ns\n2\nn\n5\n", true, "");
    assert!(!skill.contains("Absolute trusted"));
    // Both a direct instruction and the instruction reached through a pack need V2 evidence.
    for selection in ["1", "3"] {
        let gated = script(&a, &format!("2\n4\n1\ns\n{selection}\n\n5\n"), true, "");
        assert!(gated.contains("Absolute trusted opencode2 executable path"));
        assert!(!gated.contains("Add to tools — preview"));
    }
    assert!(!a.join("home/.config/opencode").exists());
}

#[test]
fn ready_shortcut_excludes_unmanaged_conflicts_without_touching_them() {
    let (_tmp, a) = prepared();
    let beta = a.join("home/.pi/agent/skills/beta");
    std::fs::create_dir_all(&beta).unwrap();
    std::fs::write(
        beta.join("SKILL.md"),
        "---\nname: beta\ndescription: Another skill.\n---\nKeep beta.\n",
    )
    .unwrap();
    script(&a, "1\nfrom pi\ny\nn\n5\n", true, "");
    let conflict = a.join("home/.config/opencode/skills/alpha/SKILL.md");
    std::fs::create_dir_all(conflict.parent().unwrap()).unwrap();
    std::fs::write(&conflict, "User-owned alpha.\n").unwrap();
    let output = script(&a, "2\n4\n1\n\ny\n5\n", true, "");
    assert!(
        output.contains("1 of 2 selected skills ready to add"),
        "{output}"
    );
    assert!(output.contains("Left out of this preview · existing copy to compare (1)"));
    assert!(!output.contains("Skills and packs ·"), "{output}");
    assert!(output.contains("1 destination"), "{output}");
    assert!(
        a.join("home/.config/opencode/skills/beta/SKILL.md")
            .is_file()
    );
    assert_eq!(
        std::fs::read_to_string(conflict).unwrap(),
        "User-owned alpha.\n"
    );
}

#[test]
fn incompatible_bulk_selection_offers_ready_preview_without_automatic_application() {
    let (_tmp, a) = prepared();
    super::tests::skill(&a, "beta", "A separately selected compatible skill.");
    std::fs::write(
        a.join("home/.claude/skills/beta/SKILL.md"),
        "---\nname: beta\n---\nA description inferred from Claude's first paragraph.\n",
    )
    .unwrap();
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    assert_eq!(
        super::tests::manifest(&a).assets[&AssetId::parse("beta").unwrap()].compatibility
            [&HarnessId::OpenCode]
            .fidelity(),
        kitrove_model::Fidelity::Partial
    );
    let declined = script(&a, "2\n4\n1\ns\nall\nr\n\n5\n", true, "");
    assert!(
        declined.contains("Preview ready items from this selection"),
        "{declined}"
    );
    assert!(
        declined.contains("Previewing 1 of 2 selected items"),
        "{declined}"
    );
    assert_eq!(declined.matches("Add to tools").count(), 1, "{declined}");
    assert!(declined.contains("Application skipped"));
    assert!(!a.join("home/.config/opencode/skills").exists());

    let output = script(&a, "2\n4\n1\ns\nall\nr\ny\n5\n", true, "");
    assert!(output.contains("Some items are incompatible"));
    assert!(output.contains("Choose different items"));
    assert!(output.contains("Not compatible with the selected tools"));
    assert!(!a.join("home/.config/opencode/skills/beta").exists());
    assert!(
        a.join("home/.config/opencode/skills/alpha/SKILL.md")
            .is_file()
    );
    let state: kitrove_model::LocalState =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert_eq!(state.receipts.len(), 1);
    assert_eq!(
        state.receipts.values().next().unwrap().asset_id.as_str(),
        "alpha"
    );
}

#[test]
fn bulk_ready_preview_respects_filter_and_exclusions_with_unmanaged_conflict() {
    let (_tmp, a) = prepared();
    for name in ["alpha-added", "alpha-excluded", "other"] {
        super::tests::skill(&a, name, "A saved skill for scoped selection.");
    }
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    let target = a.join("home/.config/opencode/skills");
    let existing = target.join("alpha/SKILL.md");
    std::fs::create_dir_all(existing.parent().unwrap()).unwrap();
    std::fs::write(&existing, "User-owned alpha.").unwrap();

    let output = script(&a, "2\n4\n1\ns\nhelp\n/alpha\nall,-3\nr\ny\n5\n", true, "");
    assert!(output.contains("Selection help"));
    assert!(
        output.contains("Previewing 1 of 2 selected items"),
        "{output}"
    );
    assert!(target.join("alpha-added/SKILL.md").is_file());
    assert!(!target.join("alpha-excluded").exists());
    assert!(!target.join("other").exists());
    assert_eq!(
        std::fs::read_to_string(existing).unwrap(),
        "User-owned alpha."
    );
}

#[test]
fn structured_preview_keeps_removals_and_later_page_connection_effects_visible() {
    let mut items = vec![serde_json::json!({
        "relative_destination": "AGENTS.md", "disposition": "managed_update",
        "regions": [{"asset_id": "old-region", "operation": "remove", "targets": ["codex"], "scope":"project"}]
    })];
    items.extend((0..11).map(|i| serde_json::json!({"asset_id":format!("skill-{i}"),"disposition":"install","destination":"/synthetic"})));
    items.push(serde_json::json!({"relative_destination":"opencode.json", "disposition":"managed_update", "effect":"A future harness load may connect to the declared MCP endpoint", "entries":[{"asset_id":"remote-tools", "native_name":"review-tools", "target":"opencode", "disposition":"install"}]}));
    let encoded = serde_json::json!({"items":items}).to_string();
    let mut dialog = Dialog {
        input: io::Cursor::new("n\n"),
        output: Vec::new(),
        color: false,
        terminal_input: false,
    };
    assert!(!super::application_preview::confirm(&mut dialog, &encoded).unwrap());
    let output = String::from_utf8(dialog.output).unwrap();
    assert!(output.contains("remove: old-region"));
    assert!(output.contains("may connect to the declared MCP endpoint"));
    assert!(
        !output.contains("remote-tools"),
        "later-page items stay paged; their connection effect stays visible"
    );
}

#[test]
fn core_recovery_guard_is_not_hidden_by_advisory_destination_readiness() {
    let (_tmp, a) = prepared();
    let target = a.join("home/.config/opencode/skills/alpha/SKILL.md");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "User-owned target.\n").unwrap();
    let journal = a.join("state/.kitrove/atomic-apply-journal.json");
    let invalid = b"{\"not\":\"valid journal authority\"}";
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
        std::fs::write(&journal, invalid).unwrap();
        std::fs::set_permissions(
            journal.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    {
        kitrove_windows_security::ensure_private_directory_for_tests(journal.parent().unwrap())
            .unwrap();
        kitrove_windows_security::write_current_user_owned_file_for_tests(&journal, invalid)
            .unwrap();
    }
    assert_eq!(
        kitrove_core::inspect_atomic_apply_batch_journal(&a.join("state"))
            .unwrap_err()
            .code(),
        "apply.batch_journal_invalid"
    );
    let before = std::fs::read(&journal).unwrap();
    let output = script(&a, "2\n4\n1\ns\n1\n", true, "apply.batch_journal_invalid");
    assert!(output.contains("Compare existing copy"));
    assert_eq!(std::fs::read(journal).unwrap(), before);
    assert_eq!(
        std::fs::read_to_string(target).unwrap(),
        "User-owned target.\n"
    );
}

#[test]
fn saved_pack_is_first_and_applies_all_members_with_one_preview() {
    let (_tmp, a) = prepared();
    let pack = kitrove_core::plan_authored_pack_creation(
        &super::tests::manifest(&a),
        AssetId::parse("z-review-pack").unwrap(),
        BTreeSet::from([AssetId::parse("alpha").unwrap()]),
    )
    .unwrap();
    kitrove_core::commit_pack_creation(&pack, &a.join("collection"), CaptureLimits::default())
        .unwrap();
    let output = script(&a, "2\n4\n1\ns\n1\ny\n5\n", true, "");
    assert!(output.contains("[2] Add saved skills or packs to a tool"));
    assert!(
        output.contains("1. z-review-pack [Pack · 1 item]"),
        "{output}"
    );
    assert!(output.find("1. z-review-pack").unwrap() < output.find("2. alpha").unwrap());
    assert!(output.contains("kitrove apply"));
    assert!(
        a.join("home/.config/opencode/skills/alpha/SKILL.md")
            .is_file()
    );
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert!(
        !state["pack_applications"].as_object().unwrap().is_empty(),
        "{state}"
    );
}

#[test]
fn guided_pack_keeps_ownership_of_the_shared_placements() {
    let (_tmp, a) = prepared();
    let pack = kitrove_core::plan_authored_pack_creation(
        &super::tests::manifest(&a),
        AssetId::parse("review-pack").unwrap(),
        BTreeSet::from([AssetId::parse("alpha").unwrap()]),
    )
    .unwrap();
    kitrove_core::commit_pack_creation(&pack, &a.join("collection"), CaptureLimits::default())
        .unwrap();
    let output = script(&a, "2\nm\nall\n1\ns\n1\ny\n5\n", true, "");
    assert!(output.contains("2 extra copies skipped"));
    let state = kitrove_model::LocalState::from_json(
        &std::fs::read_to_string(a.join("state/state.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(state.pack_applications.len(), 1);
    let claim = state.pack_applications.values().next().unwrap();
    assert_eq!(
        claim.targets,
        BTreeSet::from([HarnessId::Claude, HarnessId::Codex])
    );
    assert_eq!(claim.receipts, state.receipts.keys().cloned().collect());
}

fn prepared_scripted_skill() -> (tempfile::TempDir, PathBuf) {
    prepared_scripted_skill_bytes(b"from pathlib import Path\nPath('KITROVE_SCRIPT_EXECUTED').write_text('bad')\nraise SystemExit('must never execute')\n")
}
fn prepared_scripted_skill_bytes(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let (temporary, a) = prepared();
    super::tests::skill(
        &a,
        "rv",
        "Use helper.py only when the tool user permits it.",
    );
    std::fs::write(a.join("home/.claude/skills/rv/helper.py"), bytes).unwrap();
    let output = script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    assert!(output.contains("Adopted 1 skills"), "{output}");
    let state: kitrove_model::LocalState =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert!(state.trust.is_empty() && state.receipts.is_empty());
    (temporary, a)
}

#[test]
fn scripted_skill_needs_separate_exact_local_approval_for_each_tool() {
    for (tool, folder) in [
        ("1", ".claude/skills"),
        ("2", ".agents/skills"),
        ("3", ".pi/agent/skills"),
        ("4", ".config/opencode/skills"),
    ] {
        let (_tmp, a) = prepared_scripted_skill();
        let native = std::fs::read(a.join("home/.claude/skills/rv/helper.py")).unwrap();
        // A managed destination must be empty; native evidence remains in collection.
        std::fs::remove_dir_all(a.join("home/.claude/skills/rv")).unwrap();
        let output = script(&a, &format!("2\n{tool}\n1\ns\n2\ny\ny\n5\n"), true, "");
        assert!(output.contains("Script-containing skill: rv"), "{output}");
        assert!(
            output.find("Exact bundle approved locally").unwrap()
                < output.find("Add the previewed items?").unwrap()
        );
        assert_eq!(
            std::fs::read(a.join("home").join(folder).join("rv/helper.py")).unwrap(),
            native
        );
        let state: kitrove_model::LocalState =
            serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
        let id = AssetId::parse("rv").unwrap();
        assert!(matches!(
            state
                .trust
                .get(&super::tests::manifest(&a).assets[&id].content_hash),
            Some(kitrove_model::TrustDecision::Trusted { .. })
        ));
        assert_eq!(state.receipts.len(), 1);
        assert!(!a.join("working/KITROVE_SCRIPT_EXECUTED").exists());
        assert!(!a.join("home/KITROVE_SCRIPT_EXECUTED").exists());
    }
}

#[test]
fn skipping_script_approval_keeps_entire_pack_unapplied_and_trust_empty() {
    let (_tmp, a) = prepared_scripted_skill();
    let pack = kitrove_core::plan_authored_pack_creation(
        &super::tests::manifest(&a),
        AssetId::parse("work-pack").unwrap(),
        BTreeSet::from([
            AssetId::parse("alpha").unwrap(),
            AssetId::parse("rv").unwrap(),
        ]),
    )
    .unwrap();
    kitrove_core::commit_pack_creation(&pack, &a.join("collection"), CaptureLimits::default())
        .unwrap();
    let output = script(&a, "2\n4\n1\ns\n1\n\n5\n", true, "");
    assert!(output.contains("Selection was not applied"));
    assert!(!a.join("home/.config/opencode/skills").exists());
    let state: kitrove_model::LocalState =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert!(
        state.trust.is_empty() && state.receipts.is_empty() && state.pack_applications.is_empty()
    );
}

#[test]
fn stored_script_file_inspection_escapes_controls_pages_long_lines_and_grants_no_trust() {
    let bytes = format!("# stored source \u{1b}[2J{}\n", "a".repeat(300));
    let (_tmp, a) = prepared_scripted_skill_bytes(bytes.as_bytes());
    let output = script(&a, "2\n4\n1\ns\n2\nf\n2\n\n\n5\n", true, "");
    assert!(output.contains("Stored file:"));
    assert!(output.contains("\\u{1b}[2J"));
    assert!(!output.contains('\u{1b}'));
    assert!(
        !output.contains(&"a".repeat(200)),
        "source lines must be wrapped into bounded rows"
    );
    assert!(output.contains("Selection was not applied"));
    let state: kitrove_model::LocalState =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert!(state.trust.is_empty() && state.receipts.is_empty());
    assert!(!a.join("home/.config/opencode/skills").exists());
}

#[test]
fn next_actions_compare_exact_unmanaged_copy_without_claiming_ownership() {
    let (_tmp, a) = prepared();
    let manifest = super::tests::manifest(&a);
    let object = kitrove_core::load_portable_skill_object(
        &manifest,
        &AssetId::parse("alpha").unwrap(),
        &a.join("collection"),
        CaptureLimits::default(),
    )
    .unwrap();
    let destination = a.join("home/.config/opencode/skills/alpha");
    std::fs::create_dir_all(&destination).unwrap();
    let document =
        &object.tree().files[&kitrove_model::PortablePath::parse("SKILL.md").unwrap()].bytes;
    std::fs::write(destination.join("SKILL.md"), document).unwrap();
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let manifest_before = std::fs::read(a.join("collection/kitrove.toml")).unwrap();
    let output = script(&a, "2\n4\n1\ns\ncompare 1\nn\n5\n", true, "");
    assert!(output.contains("Compare existing copy"), "{output}");
    assert!(output.contains("Exact bundle contents match"), "{output}");
    let encoded_destination = destination.to_str().unwrap();
    let displayed_destination = kitrove_model::NormalizedDestination::parse(
        encoded_destination
            .strip_prefix(r"\\?\")
            .unwrap_or(encoded_destination),
    )
    .unwrap();
    assert!(output.contains(displayed_destination.as_str()), "{output}");
    assert!(
        output.contains("Matching contents do not grant Kitrove ownership"),
        "{output}"
    );
    assert_eq!(
        std::fs::read(destination.join("SKILL.md")).unwrap(),
        *document
    );
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
    assert_eq!(
        std::fs::read(a.join("collection/kitrove.toml")).unwrap(),
        manifest_before
    );
    let refused = script(&a, "2\n4\n1\ns\n1\n", true, "apply.destination_unmanaged");
    assert!(refused.contains("Compare existing copy"));
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
}

#[test]
fn next_actions_compare_detects_supporting_file_difference() {
    let (_tmp, a) = prepared();
    let manifest = super::tests::manifest(&a);
    let object = kitrove_core::load_portable_skill_object(
        &manifest,
        &AssetId::parse("alpha").unwrap(),
        &a.join("collection"),
        CaptureLimits::default(),
    )
    .unwrap();
    let destination = a.join("home/.config/opencode/skills/alpha");
    std::fs::create_dir_all(&destination).unwrap();
    std::fs::write(
        destination.join("SKILL.md"),
        &object.tree().files[&kitrove_model::PortablePath::parse("SKILL.md").unwrap()].bytes,
    )
    .unwrap();
    let extra = destination.join("NOTES.md");
    std::fs::write(&extra, "Keep this user-owned supporting file.\n").unwrap();
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let output = script(&a, "2\n4\n1\ns\ndiff 1\nn\n5\n", true, "");
    assert!(output.contains("Different bundle contents"), "{output}");
    assert!(output.contains("Supporting files added, removed or changed: 1"));
    assert!(!output.contains("Keep this user-owned supporting file."));
    assert!(!output.contains("Exact bundle contents match"));
    assert_eq!(
        std::fs::read_to_string(extra).unwrap(),
        "Keep this user-owned supporting file.\n"
    );
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
}

#[test]
fn drift_review_reports_which_copy_changed_and_only_previews_safe_updates() {
    const COMPARE: &str = "2\n4\n1\ns\ncompare 1\nn\n5\n";
    const PI_EDIT: &str = "Saved revision from the reviewed Pi copy.";
    const OPENCODE_EDIT: &str = "Independent OpenCode edit.";
    let (_tmp, a) = prepared();
    script(&a, "2\n4\n1\ns\n1\ny\n5\n", true, "");
    let opencode = a.join("home/.config/opencode/skills/alpha/SKILL.md");
    let pi = a.join("home/.pi/agent/skills/alpha/SKILL.md");
    let original = std::fs::read_to_string(&opencode).unwrap();
    let edited = |body| original.replace("Read the diff.", body);

    // An unrelated collection change must not affect alpha's comparison.
    super::tests::skill(&a, "beta", "Unrelated adoption");
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    let current = script(&a, COMPARE, true, "");
    assert!(current.contains("Neither copy changed"), "{current}");

    // Apply to Pi on the current manifest so its receipt can authorize a reverse update.
    script(&a, "2\n3\n1\ns\n1\ny\n5\n", true, "");
    std::fs::write(&opencode, edited(OPENCODE_EDIT)).unwrap();
    let local = script(&a, COMPARE, true, "");
    assert!(local.contains("The tool copy changed. The saved skill is unchanged"));
    assert!(local.contains("Tool copy changed (compare 1)"));
    assert!(!local.contains(OPENCODE_EDIT));
    assert!(!local.contains("Select 1 to preview placing"));

    std::fs::write(&pi, edited(PI_EDIT)).unwrap();
    super::tests::script_target(
        &a,
        "",
        true,
        "",
        "setup::application_tests::collect_edited_pi_fixture",
    );

    let state_path = a.join("state/state.json");
    let manifest_path = a.join("collection/kitrove.toml");
    let state = std::fs::read(&state_path).unwrap();
    let manifest = std::fs::read(&manifest_path).unwrap();
    let local_before = std::fs::read(&opencode).unwrap();
    let both = script(&a, COMPARE, true, "");
    assert!(both.contains("Both the saved skill and the tool copy changed"));
    assert!(both.contains("Review both versions"));
    assert!(!both.contains("Select 1 to preview placing"));
    assert!(!both.contains(PI_EDIT) && !both.contains(OPENCODE_EDIT));
    let blocked = script(&a, "2\n4\n1\ns\n1\ncompare 1\nn\n5\n", true, "");
    assert!(blocked.contains("A tool copy was edited after Kitrove added it"));
    assert!(blocked.contains("Both the saved skill and the tool copy changed"));
    assert!(!blocked.contains("Add the previewed items?"));
    let diff = script(&a, "2\n4\n1\ns\ndiff 1\nn\n5\n", true, "");
    assert!(diff.contains(&format!("- {OPENCODE_EDIT}")), "{diff}");
    assert!(diff.contains(&format!("+ {PI_EDIT}")), "{diff}");
    assert_eq!(std::fs::read(&opencode).unwrap(), local_before);
    assert_eq!(std::fs::read(&state_path).unwrap(), state);
    assert_eq!(std::fs::read(&manifest_path).unwrap(), manifest);

    std::fs::write(&opencode, &original).unwrap();
    let saved = script(&a, "2\n4\n1\ns\ncompare 1\n1\nn\n5\n", true, "");
    assert!(saved.contains("The saved skill changed. The tool copy is unchanged"));
    assert!(saved.contains("Select 1 to preview placing"), "{saved}");
    assert!(saved.contains("Add the previewed items?"));
    assert_eq!(std::fs::read_to_string(&opencode).unwrap(), original);
    assert_eq!(std::fs::read(&state_path).unwrap(), state);

    std::fs::remove_dir_all(opencode.parent().unwrap()).unwrap();
    let missing = script(&a, COMPARE, true, "");
    assert!(missing.contains("The previously placed tool copy is missing"));
    assert!(!opencode.exists());
}

#[test]
#[ignore = "isolated by script_target with a disposable HOME and collection"]
fn collect_edited_pi_fixture() {
    let root = PathBuf::from(std::env::var_os("KITROVE_TEST_COLLECTION").unwrap());
    let id = AssetId::parse("alpha").unwrap();
    let expected_prior = load_manifest(&root).unwrap().assets[&id]
        .content_hash
        .clone();
    let mut reviewed = false;
    let registry = crate::registry::tier_one_registry();
    let result = run_adopt(
        AdoptArgs {
            approval: crate::args::ApprovalMode::Interactive,
            observation_id: "alpha".to_owned(),
            asset_id: None,
            update_asset_id: Some(id),
            expected_prior: Some(expected_prior),
            binding: None,
            harnesses: BTreeSet::from([HarnessId::Pi]),
            scope: ScopeSelection::User,
            project_root: None,
            roots: Vec::new(),
            environment: Some(root),
            json: true,
        },
        &registry,
        |_| {
            reviewed = true;
            true
        },
    )
    .unwrap();
    assert!(reviewed);
    assert!(
        result.output.contains("committed_with_receipt"),
        "{}",
        result.output
    );
}

#[test]
fn drift_review_blocks_ownership_inference_from_malformed_receipt() {
    let (_tmp, a) = prepared();
    script(&a, "2\n4\n1\ns\n1\ny\n5\n", true, "");
    let path = a.join("state/state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let receipt = state["receipts"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    receipt["rendered_hash"] = serde_json::json!("invalid");
    let corrupt = serde_json::to_vec(&state).unwrap();
    std::fs::write(&path, &corrupt).unwrap();
    let output = script(&a, "2\n4\n1\ns\ncompare 1\nn\n5\n", true, "");
    assert!(
        output.contains("could not verify the last placement"),
        "{output}"
    );
    assert!(output.contains("Exact bundle contents match"));
    assert!(!output.contains("Existing copy is unmanaged"));
    assert!(!output.contains("Neither copy changed"));
    assert!(!output.contains("Select 1 to preview placing"));
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
}

#[test]
fn drift_review_diff_will_not_show_text_from_an_unsafe_bundle() {
    let (_tmp, a) = prepared();
    let destination = a.join("home/.config/opencode/skills/alpha");
    std::fs::create_dir_all(&destination).unwrap();
    std::fs::write(
        destination.join("SKILL.md"),
        "---\nname: alpha\ndescription: Local example.\n---\nUnsafe bundle body canary.\n",
    )
    .unwrap();
    std::fs::write(destination.join(".env"), "EXAMPLE=fixture-only").unwrap();
    let output = script(&a, "2\n4\n1\ns\ndiff 1\nn\n5\n", true, "");
    assert!(output.contains("Existing bundle contents could not be verified"));
    assert!(!output.contains("Unsafe bundle body canary"));
    assert!(!output.contains("fixture-only"));
}

#[test]
fn next_actions_why_explains_stored_incompatibility_without_applying() {
    let (_tmp, a) = prepared();
    super::tests::skill(
        &a,
        "beta",
        "A description inferred from Claude's first paragraph.",
    );
    std::fs::write(
        a.join("home/.claude/skills/beta/SKILL.md"),
        "---\nname: beta\n---\nA description inferred from Claude's first paragraph.\n",
    )
    .unwrap();
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    let manifest = super::tests::manifest(&a);
    let reasons = manifest.assets[&AssetId::parse("beta").unwrap()].compatibility
        [&HarnessId::OpenCode]
        .reasons();
    assert!(!reasons.is_empty());
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let output = script(&a, "2\n4\n1\ns\nwhy 2\nn\n5\n", true, "");
    assert!(output.contains("(why 2)"), "{output}");
    assert!(output.contains(&safe(&reasons[0].message)), "{output}");
    assert!(
        output.contains("Choose another tool or leave this item out"),
        "{output}"
    );
    assert!(!output.contains("Add the previewed items?"));
    assert!(!a.join("home/.config/opencode/skills").exists());
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
}

#[test]
fn next_actions_review_keeps_script_trust_separate_from_placement_approval() {
    let (_tmp, a) = prepared_scripted_skill();
    let output = script(&a, "2\n4\n1\ns\nreview 2\ny\n\n5\n", true, "");
    assert!(output.contains("Review scripts"), "{output}");
    assert!(
        output.contains("This page: 1 ready · 1 review scripts"),
        "{output}"
    );
    assert!(
        output.find("Script-containing skill: rv").unwrap()
            < output.find("Exact bundle approved locally").unwrap()
    );
    assert!(
        output.find("Exact bundle approved locally").unwrap()
            < output.find("Add the previewed items?").unwrap()
    );
    assert!(output.contains("Application skipped"));
    let state: kitrove_model::LocalState =
        serde_json::from_slice(&std::fs::read(a.join("state/state.json")).unwrap()).unwrap();
    assert_eq!(state.trust.len(), 1);
    assert!(state.receipts.is_empty());
    assert!(!a.join("home/.config/opencode/skills").exists());
    assert!(!a.join("working/KITROVE_SCRIPT_EXECUTED").exists());
}

#[cfg(unix)]
#[test]
fn next_actions_compare_keeps_symlink_destination_unverified() {
    let (_tmp, a) = prepared();
    let external = a.join("user-owned");
    std::fs::create_dir(&external).unwrap();
    let document =
        b"---\nname: alpha\ndescription: Keep the user-owned copy.\n---\nKeep this content.\n";
    std::fs::write(external.join("SKILL.md"), document).unwrap();
    let destination = a.join("home/.config/opencode/skills/alpha");
    std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&external, &destination).unwrap();
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let output = script(&a, "2\n4\n1\ns\ncompare 1\nn\n5\n", true, "");
    assert!(
        output.contains("Existing bundle contents could not be verified"),
        "{output}"
    );
    assert!(!output.contains("Exact bundle contents match"));
    assert!(!output.contains("Different bundle contents"));
    assert_eq!(std::fs::read_link(destination).unwrap(), external);
    assert_eq!(std::fs::read(external.join("SKILL.md")).unwrap(), document);
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
}

#[test]
fn next_actions_reject_hidden_or_invalid_original_numbers_without_side_effects() {
    let (_tmp, a) = prepared();
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let output = script(
        &a,
        "2\n4\n1\ns\n/missing\ncompare 1\nreview 0\nwhy 99\nn\n5\n",
        true,
        "",
    );
    assert_eq!(
        output
            .matches("Choose one original number in this filter")
            .count(),
        3,
        "{output}"
    );
    assert!(!output.contains("Compare existing copy: alpha"));
    assert!(!output.contains("Destination check: alpha"));
    assert!(!output.contains("Add the previewed items?"));
    assert!(!a.join("home/.config/opencode").exists());
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
}

#[test]
fn next_actions_page_summary_keeps_off_page_checks_explicit() {
    let (_tmp, a) = prepared();
    for index in 1..=12 {
        super::tests::skill(&a, &format!("s{index:02}"), "A saved skill for pagination.");
    }
    std::fs::write(
        a.join("home/.claude/skills/s12/SKILL.md"),
        "---\nname: s12\nmodel: test-model\n---\nA description inferred from Claude's first paragraph.\n",
    )
    .unwrap();
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let manifest_before = std::fs::read(a.join("collection/kitrove.toml")).unwrap();

    let initial = script(&a, "2\n4\n1\ns\nn\n5\n", true, "");
    assert!(initial.contains("This page: 12 ready"), "{initial}");
    assert!(
        !initial.contains("1 incompatible"),
        "off-page blockers do not belong to the page summary: {initial}"
    );
    assert!(!initial.contains("13. s12"));

    let explained = script(&a, "2\n4\n1\ns\nwhy 13\nnext\nready\nn\n5\n", true, "");
    assert!(explained.contains("Destination check: s12"), "{explained}");
    assert!(
        explained.contains("claude.description_first_paragraph"),
        "{explained}"
    );
    assert!(
        explained.contains("skill.native_field_omitted"),
        "{explained}"
    );
    assert!(
        explained.contains("This page: 1 incompatible"),
        "{explained}"
    );
    assert!(explained.contains("13. s12"), "{explained}");
    assert!(explained.contains("12 destinations"), "{explained}");
    assert!(!a.join("home/.config/opencode/skills").exists());
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
    assert_eq!(
        std::fs::read(a.join("collection/kitrove.toml")).unwrap(),
        manifest_before
    );
}

#[test]
fn next_actions_compact_rows_keep_description_and_reason_in_selected_details() {
    let (_tmp, a) = prepared();
    super::tests::skill(&a, "beta", "Keep exact native fields.");
    let description = "Long description for reviewing the selected skill. ".repeat(4);
    let description: String = description.chars().take(160).collect();
    std::fs::write(a.join("home/.claude/skills/beta/SKILL.md"), format!("---\nname: beta\ndescription: {description}\nmodel: test-model\n---\nKeep exact native fields.\n")).unwrap();
    script(&a, "1\nfrom claude\ny\nn\n5\n", true, "");
    let state_before = std::fs::read(a.join("state/state.json")).unwrap();
    let manifest_before = std::fs::read(a.join("collection/kitrove.toml")).unwrap();
    let manifest = super::tests::manifest(&a);
    let reason = &manifest.assets[&AssetId::parse("beta").unwrap()].compatibility
        [&HarnessId::OpenCode]
        .reasons()[0];
    assert_eq!(reason.code, "skill.native_field_omitted");

    let initial = script(&a, "2\n4\n1\ns\nn\n5\n", true, "");
    assert!(
        !initial.contains(&description),
        "default rows should keep long descriptions in selected details: {initial}"
    );
    assert!(
        initial.contains("1. alpha [Skill] · Ready to add / update"),
        "{initial}"
    );
    assert!(
        initial.contains("2. beta [Skill] · Not compatible with the selected tools (why 2)"),
        "{initial}"
    );
    assert!(!initial.contains(&reason.code));

    let explained = script(&a, "2\n4\n1\ns\nwhy 2\nn\n5\n", true, "");
    assert_eq!(
        explained.matches(&description).count(),
        1,
        "show the chosen description once: {explained}"
    );
    assert!(explained.contains(&reason.code), "{explained}");
    assert!(explained.contains(&safe(&reason.message)), "{explained}");
    assert!(!explained.contains("Add the previewed items?"));
    assert!(!a.join("home/.config/opencode/skills").exists());
    assert_eq!(
        std::fs::read(a.join("state/state.json")).unwrap(),
        state_before
    );
    assert_eq!(
        std::fs::read(a.join("collection/kitrove.toml")).unwrap(),
        manifest_before
    );
}
