#![forbid(unsafe_code)]

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use kitrove_core::{FilesystemSyncBackend, sync_transaction_journal_path};
use kitrove_model::ContentHash;
use serde_json::Value;

struct Fixture {
    _directory: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    collection: PathBuf,
    state: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = kitrove_testkit::trusted_tempdir(".kitrove-non-interactive-");
        let root = fs::canonicalize(directory.path()).unwrap();
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        Self {
            _directory: directory,
            collection: root.join("collection"),
            state: root.join("state"),
            home,
            root,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kitrove"));
        command
            .current_dir(&self.root)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("local-app-data"))
            .env("KITROVE_ENV", &self.collection)
            .env("KITROVE_STATE_HOME", &self.state)
            .env_remove("XDG_DATA_HOME");
        command
    }

    fn guarded(&self, args: &[&str]) -> Output {
        let mut process = self.command();
        process
            .args(["--json-errors", "--non-interactive"])
            .args(args);
        with_open_stdin(&mut process)
    }

    fn initialize(&self) {
        let output = self.guarded(&[
            "init",
            "--environment",
            self.collection.to_str().unwrap(),
            "--machine-id",
            "synthetic-automation",
            "--json",
        ]);
        assert!(output.status.success(), "{output:?}");
    }

    fn authority(&self) -> [Vec<u8>; 3] {
        [
            fs::read(self.collection.join("kitrove.toml")).unwrap(),
            fs::read(self.collection.join("kitrove.lock.json")).unwrap(),
            fs::read(self.state.join("state.json")).unwrap(),
        ]
    }
}

// Leave a pipe open without sending a reply. Closing stdin would conceal a
// blocking prompt that merely handles EOF by declining the action.
fn with_open_stdin(command: &mut Command) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() >= Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("non-interactive command did not exit with an open input pipe");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(input);
    child.wait_with_output().unwrap()
}

fn error(output: &Output, code: &str, status: i32) {
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"schema_version": 1, "error": {"code": code}, "exit_code": status})
    );
}

fn json(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn refuses_prompting_routes_before_dispatch_with_an_open_or_closed_input() {
    let fixture = Fixture::new();
    let digest = ContentHash::digest(b"synthetic digest");
    let hash = digest.as_str();
    let remote = "https://example.invalid/owner/repository.git";
    let folder = fixture.root.join("unused-remote");
    let filesystem = folder.to_str().unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec!["init"],
        vec!["configure"],
        vec!["configure", "--json"],
        vec!["ui"],
        vec!["lock", "--json"],
        vec!["scan"],
        vec!["apply"],
        vec!["apply", "--asset", "example", "--target", "codex", "--json"],
        vec!["adopt", "example", "--harness", "claude", "--json"],
        vec![
            "remove", "--asset", "example", "--target", "codex", "--json",
        ],
        vec![
            "pack", "create", "--pack", "example", "--member", "skill", "--json",
        ],
        vec![
            "pack",
            "update",
            "--pack",
            "example",
            "--member",
            "skill",
            "--expected-prior",
            hash,
        ],
        vec![
            "pack",
            "remove",
            "--pack",
            "example",
            "--expected-prior",
            hash,
        ],
        vec![
            "pack",
            "adopt",
            "--pack",
            "example",
            "--filesystem",
            filesystem,
        ],
        vec![
            "pack",
            "adopt",
            "--pack",
            "example",
            "--filesystem",
            filesystem,
            "--yes",
        ],
        vec![
            "pack",
            "rollback",
            "--pack",
            "example",
            "--expected-prior",
            hash,
            "--to",
            hash,
            "--filesystem",
            filesystem,
            "--yes",
        ],
        vec!["sync", "plan", "--git", remote],
        vec!["sync", "apply", "--git", remote, "--confirm", hash],
        vec!["pack", "discover", "--git", remote],
        vec![
            "pack", "adopt", "--pack", "example", "--git", remote, "--plan",
        ],
        vec![
            "pack",
            "rollback",
            "--pack",
            "example",
            "--expected-prior",
            hash,
            "--to",
            hash,
            "--git",
            remote,
            "--plan",
        ],
    ];
    for args in cases {
        let open_input = fixture.guarded(&args);
        error(&open_input, "cli.interactive_required", 2);
        let closed_input = fixture
            .command()
            .args(["--json-errors", "--non-interactive"])
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        error(&closed_input, "cli.interactive_required", 2);
        assert!(!fixture.collection.exists());
        assert!(!fixture.state.exists());
        assert!(!folder.exists());
    }
}

#[test]
fn guarded_exact_approval_retains_existing_plan_and_commit_contract() {
    let fixture = Fixture::new();
    fixture.initialize();
    let source = fixture.home.join(".claude/skills/review/SKILL.md");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    let original =
        b"---\nname: review\ndescription: Synthetic automation fixture.\n---\nReview carefully.\n";
    fs::write(&source, original).unwrap();
    let before = fixture.authority();
    let scan = fixture.guarded(&["scan", "--harness", "claude", "--scope", "user", "--json"]);
    assert!(matches!(scan.status.code(), Some(0 | 3)), "{scan:?}");
    assert!(scan.stderr.is_empty());
    serde_json::from_slice::<Value>(&scan.stdout).unwrap();
    let _trust = json(&fixture.guarded(&["trust", "audit", "--json"]));
    assert_eq!(fixture.authority(), before);
    let mut queued = fixture
        .command()
        .args([
            "--json-errors",
            "--non-interactive",
            "adopt",
            "review",
            "--harness",
            "claude",
            "--scope",
            "user",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = queued.stdin.take().unwrap().write_all(b"yes\n") {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
    let output = queued.wait_with_output().unwrap();
    error(&output, "cli.interactive_required", 2);
    assert_eq!(fixture.authority(), before);
    let adoption = json(&fixture.guarded(&[
        "adopt",
        "review",
        "--harness",
        "claude",
        "--scope",
        "user",
        "--plan",
        "--json",
    ]));
    assert_eq!(fixture.authority(), before);
    let adopted = json(&fixture.guarded(&[
        "adopt",
        "review",
        "--harness",
        "claude",
        "--scope",
        "user",
        "--confirm",
        adoption["plan_digest"].as_str().unwrap(),
        "--json",
    ]));
    assert_eq!(adopted["phase"], "complete");
    assert_eq!(fs::read(source).unwrap(), original);
    let plan =
        json(&fixture.guarded(&["plan", "--asset", "review", "--target", "codex", "--json"]));
    let after_adoption = fixture.authority();
    let destination = fixture.home.join(".agents/skills/review/SKILL.md");
    let journal = fixture.state.join(".kitrove/atomic-apply-journal.json");
    let invalid_journal = b"synthetic invalid recovery authority";
    assert!(!journal.try_exists().unwrap());
    #[cfg(windows)]
    {
        // Reach the parser with the same protected DACL as a real private journal.
        kitrove_windows_security::ensure_private_directory_for_tests(journal.parent().unwrap())
            .unwrap();
        kitrove_windows_security::write_current_user_owned_file_for_tests(
            &journal,
            invalid_journal,
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        fs::create_dir_all(journal.parent().unwrap()).unwrap();
        kitrove_testkit::owned_fixture::create(&journal, invalid_journal);
    }
    let diagnostic_plan = json(
        &fixture
            .command()
            .args(["plan", "--asset", "review", "--target", "codex", "--json"])
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );
    assert_eq!(diagnostic_plan["batch_digest"], plan["batch_digest"]);
    let guarded_plan =
        fixture.guarded(&["plan", "--asset", "review", "--target", "codex", "--json"]);
    error(&guarded_plan, "apply.batch_journal_invalid", 1);
    assert_eq!(fixture.authority(), after_adoption);
    assert_eq!(fs::read(&journal).unwrap(), invalid_journal);
    assert!(!destination.exists());
    fs::remove_file(journal).unwrap();
    let refused = fixture.guarded(&[
        "apply",
        "--asset",
        "review",
        "--target",
        "codex",
        "--confirm",
        ContentHash::digest(b"stale").as_str(),
        "--json",
    ]);
    error(&refused, "apply.plan_stale", 1);
    assert_eq!(fixture.authority(), after_adoption);
    assert!(!destination.exists());
    let applied = json(&fixture.guarded(&[
        "apply",
        "--asset",
        "review",
        "--target",
        "codex",
        "--confirm",
        plan["batch_digest"].as_str().unwrap(),
        "--json",
    ]));
    assert_eq!(applied["batch_digest"], plan["batch_digest"]);
    assert_eq!(applied["outcome"], "committed");
    assert!(destination.is_file());

    let before_pack = fixture.authority();
    let pack = json(&fixture.guarded(&[
        "pack",
        "create",
        "--authored",
        "--pack",
        "suite",
        "--member",
        "review",
        "--plan",
        "--json",
    ]));
    assert_eq!(fixture.authority(), before_pack);
    let saved = json(&fixture.guarded(&[
        "pack",
        "create",
        "--authored",
        "--pack",
        "suite",
        "--member",
        "review",
        "--confirm",
        pack["digest"].as_str().unwrap(),
        "--json",
    ]));
    assert_eq!(saved["digest"], pack["digest"]);
    assert_eq!(saved["outcome"], "committed");
    assert_eq!(fixture.authority()[2], before_pack[2]);

    let remote = fixture.root.join("remote");
    fs::create_dir(&remote).unwrap();
    let remote = remote.to_str().unwrap();
    let sync_plan = json(&fixture.guarded(&["sync", "plan", "--filesystem", remote, "--json"]));
    assert_eq!(sync_plan["schema_version"], 1);
    assert_eq!(sync_plan["operation"], "sync_plan");
    assert_eq!(sync_plan["status"], "ready");
    assert_eq!(sync_plan["disposition"], "publish");
    let sync_result = json(&fixture.guarded(&[
        "sync",
        "apply",
        "--filesystem",
        remote,
        "--confirm",
        sync_plan["plan_digest"].as_str().unwrap(),
        "--json",
    ]));
    assert_eq!(sync_result["schema_version"], 1);
    assert_eq!(sync_result["operation"], "sync_apply");
    assert_eq!(sync_result["status"], "committed");
    assert_eq!(sync_result["plan_digest"], sync_plan["plan_digest"]);
}

#[test]
fn guarded_sync_refuses_pending_recovery_before_consuming_confirmation() {
    let fixture = Fixture::new();
    fixture.initialize();
    let remote = fixture.root.join("remote");
    fs::create_dir(&remote).unwrap();
    let backend = FilesystemSyncBackend::open(&remote).unwrap();
    let relative = sync_transaction_journal_path(backend.remote_key()).unwrap();
    let journal = fixture.state.join(Path::new(relative.as_str()));
    fs::create_dir_all(journal.parent().unwrap()).unwrap();
    let pending = b"synthetic pending recovery marker";
    kitrove_testkit::owned_fixture::create(&journal, pending);
    let before = fixture.authority();
    let output = fixture.guarded(&[
        "sync",
        "apply",
        "--filesystem",
        remote.to_str().unwrap(),
        "--confirm",
        ContentHash::digest(b"unrelated digest").as_str(),
        "--json",
    ]);
    error(&output, "sync.recovery_required", 1);
    assert_eq!(fixture.authority(), before);
    assert_eq!(fs::read(journal).unwrap(), pending);
}

#[test]
fn selector_keeps_existing_help_and_json_error_order() {
    let fixture = Fixture::new();
    let default = fixture.command().args(["--version"]).output().unwrap();
    let guarded = fixture.guarded(&["--version"]);
    assert!(guarded.status.success());
    assert_eq!(guarded.stdout, default.stdout);
    let human = fixture
        .command()
        .args(["--non-interactive", "apply"])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&human.stderr).starts_with("error[cli.interactive_required]"));
    let repeated = fixture.guarded(&["--non-interactive", "--version"]);
    error(&repeated, "cli.command_unknown", 2);
    let late = fixture
        .command()
        .args(["--non-interactive", "--json-errors", "apply"])
        .output()
        .unwrap();
    assert_eq!(late.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&late.stderr).starts_with("error[cli.command_unknown]"));
    let misplaced = fixture
        .command()
        .args(["--version", "--non-interactive"])
        .output()
        .unwrap();
    assert_eq!(misplaced.status.code(), Some(2));
}

#[test]
fn explicit_remote_provider_reaches_existing_validation_without_network() {
    let fixture = Fixture::new();
    let malformed = "not-a-url";
    let known_hosts = fixture.root.join("unused-known-hosts");
    for operation in [["sync", "plan"], ["pack", "discover"]] {
        for remote in [
            ["--git", malformed, "--git-env-credentials"].as_slice(),
            [
                "--ssh",
                malformed,
                "--known-hosts",
                known_hosts.to_str().unwrap(),
            ]
            .as_slice(),
        ] {
            let mut arguments = operation.to_vec();
            arguments.extend_from_slice(remote);
            arguments.push("--json");
            let guarded = fixture.guarded(&arguments);
            let regular = fixture
                .command()
                .arg("--json-errors")
                .args(&arguments)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(guarded.status.code(), Some(1));
            assert_eq!(regular.status.code(), guarded.status.code());
            assert_eq!(regular.stderr, guarded.stderr);
            assert!(guarded.stdout.is_empty());
            let report: Value = serde_json::from_slice(&guarded.stderr).unwrap();
            assert_ne!(report["error"]["code"], "cli.interactive_required");
        }
    }
    assert!(!fixture.state.exists());
    assert!(!fixture.collection.exists());
}
