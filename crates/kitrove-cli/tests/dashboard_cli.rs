#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

struct Dashboard {
    child: Child,
    host: String,
    token: String,
    promotion_stages: mpsc::Receiver<&'static str>,
}

impl Dashboard {
    fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        // Only relay the existing Windows test-support stages. All other child
        // output is discarded, including arbitrary paths and content.
        let (sender, promotion_stages) = mpsc::sync_channel(12);
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                let Some(stage) =
                    line.strip_prefix("Windows owned-object promotion failed at stage: ")
                else {
                    continue;
                };
                let stage = match stage {
                    "names" => "names",
                    "open" => "open",
                    "identity" => "identity",
                    "owner" => "owner",
                    "links" => "links",
                    "rename" => "rename",
                    _ => continue,
                };
                let _ = sender.try_send(stage);
            }
        });
        let mut server = Self {
            child,
            host: String::new(),
            token: String::new(),
            promotion_stages,
        };
        let mut stdout = BufReader::new(server.child.stdout.take().unwrap());
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let ready = stdout.read_line(&mut line).is_ok() && line.starts_with("Open Kitrove");
            line.clear();
            if ready && stdout.read_line(&mut line).is_ok() {
                let _ = sender.send(line);
            }
        });
        let line = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("dashboard must print an address");
        let (origin, token) = line.trim().split_once("/#").unwrap();
        server.host = origin.strip_prefix("http://").unwrap().to_owned();
        assert!(server.host.starts_with("127.0.0.1:"));
        server.token = token.to_owned();
        assert_eq!(server.token.len(), 48);
        server
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        session: bool,
        origin: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.host).unwrap();
        let timeout = Some(Duration::from_secs(10));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n",
            self.host
        )
        .unwrap();
        if session {
            write!(stream, "X-Kitrove-Session: {}\r\n", self.token).unwrap();
        }
        if let Some(origin) = origin {
            write!(stream, "Origin: {origin}\r\n").unwrap();
        }
        write!(stream, "Content-Length: 0\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("Cache-Control: no-store"));
        assert!(headers.contains("frame-ancestors 'none'"));
        let status = headers.split(' ').nth(1).unwrap().parse().unwrap();
        (status, body.to_owned())
    }

    fn get(&self, path: &str) -> Value {
        let (status, body) = self.request("GET", path, true, None);
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    fn preview(&self, operation: &str) -> String {
        let value = self.get(&format!("/api/preview/{operation}"));
        value["batch_digest"]
            .as_str()
            .or(value["plan_digest"].as_str())
            .unwrap_or_else(|| panic!("plan must include a digest: {value}"))
            .to_owned()
    }

    fn tool_cell(&self, scope: &str, name: &str, tool: &str) -> Value {
        let result = self.get(&format!("/api/tools/{scope}"));
        let row = result["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == name)
            .unwrap_or_else(|| panic!("{name} absent from {result}"));
        row["cells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["tool"] == tool)
            .unwrap()
            .clone()
    }

    fn confirm(&self, operation: &str, digest: &str) -> (u16, String) {
        self.request(
            "POST",
            &format!("/api/confirm/{operation}/{digest}"),
            true,
            Some(&format!("http://{}", self.host)),
        )
    }

    fn promotion_failure_stage(&self) -> &'static str {
        if cfg!(windows) {
            self.promotion_stages
                .recv_timeout(Duration::from_millis(500))
                .unwrap_or("not_reported")
        } else {
            "not_applicable"
        }
    }
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn dashboard_requires_same_origin_and_exact_current_plans_to_change_files() {
    dashboard_receipt_backed_update(true);
}

#[test]
fn dashboard_updates_an_untouched_kitrove_placement() {
    dashboard_receipt_backed_update(false);
}

fn dashboard_receipt_backed_update(check_drift: bool) {
    let prior_kind = if check_drift {
        "original_placement_restored"
    } else {
        "kitrove_installed"
    };
    let fixture = kitrove_testkit::trusted_tempdir(".kitrove-dashboard-cli-");
    let root = fs::canonicalize(fixture.path()).unwrap();
    let home = root.join("home");
    let collection = root.join("collection");
    let state = root.join("state");
    let remote = root.join("shared");
    fs::create_dir(&remote).unwrap();
    let source = home.join(".claude/skills/review");
    fs::create_dir_all(&source).unwrap();
    let original =
        "---\nname: review\ndescription: Synthetic dashboard fixture.\n---\nReview carefully.\n";
    fs::write(source.join("SKILL.md"), original).unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kitrove"));
        cmd.current_dir(&root)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", home.join("local-app-data"))
            .env("KITROVE_ENV", &collection)
            .env("KITROVE_STATE_HOME", &state)
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null());
        cmd
    };
    let init = command()
        .args([
            "init",
            "--machine-id",
            "dashboard-fixture",
            "--json",
            "--environment",
        ])
        .arg(&collection)
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");
    let manifest = collection.join("kitrove.toml");
    let before = fs::read(&manifest).unwrap();
    let server = Dashboard::start(command().arg("ui").arg("--sync-folder").arg(&remote));

    assert_eq!(server.request("GET", "/api/collection", false, None).0, 403);
    assert_eq!(server.request("GET", "/api/tools/user", false, None).0, 403);
    assert_eq!(
        server.request("GET", "/api/tools/project", true, None).0,
        422
    );
    assert_eq!(server.get("/api/activity")["events"], serde_json::json!([]));
    assert!(fs::read_dir(state.join(".kitrove")).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("dashboard-history-")
    }));
    assert_eq!(
        server
            .request("GET", "/api/session", true, Some("http://localhost"))
            .0,
        403
    );
    assert_eq!(
        server.get("/api/session")["sync_folder"],
        remote.to_str().unwrap()
    );
    let stock = server.get("/api/inventory");
    let skill = stock["scan"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["native_id"] == "review")
        .unwrap();
    let operation = format!("collect/{}", skill["observation_id"].as_str().unwrap());
    let digest = server.preview(&operation);
    assert_eq!(fs::read(&manifest).unwrap(), before);
    assert_eq!(
        server
            .request(
                "POST",
                &format!("/api/confirm/{operation}/{digest}"),
                true,
                None
            )
            .0,
        403
    );
    assert_eq!(
        server
            .request(
                "GET",
                &format!("/api/confirm/{operation}/{digest}"),
                true,
                None
            )
            .0,
        422
    );
    assert_eq!(fs::read(&manifest).unwrap(), before);
    let (status, body) = server.confirm(&operation, &digest);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        fs::read_to_string(source.join("SKILL.md")).unwrap(),
        original
    );
    assert_eq!(server.confirm(&operation, &digest).0, 422);
    assert_eq!(server.get("/api/collection")["items"][0]["id"], "review");
    assert_eq!(
        server.tool_cell("user", "review", "claude")["state"],
        "outside"
    );
    assert_eq!(
        server.tool_cell("user", "review", "codex")["state"],
        "not_seen"
    );
    assert_eq!(
        server.get("/api/activity")["events"][0]["action"],
        "collection"
    );

    let place = "place/item/review/codex/user";
    let destination = home.join(".agents/skills/review");
    let digest = server.preview(place);
    assert!(!destination.exists());
    fs::create_dir_all(&destination).unwrap();
    let file = destination.join("SKILL.md");
    fs::write(&file, "unmanaged fixture").unwrap();
    assert_eq!(server.confirm(place, &digest).0, 422);
    assert_eq!(fs::read_to_string(&file).unwrap(), "unmanaged fixture");
    fs::remove_dir_all(&destination).unwrap();
    assert_eq!(
        server.confirm(place, &digest).0,
        422,
        "fresh preview required"
    );

    let digest = server.preview(place);
    let (status, body) = server.confirm(place, &digest);
    assert_eq!(status, 200, "{body}");
    assert!(file.is_file());
    let placed = fs::read(&file).unwrap();
    let local_state = fs::read(state.join("state.json")).unwrap();
    let dashboard_activity = server.get("/api/activity");
    assert_eq!(dashboard_activity["events"].as_array().unwrap().len(), 2);
    assert_eq!(dashboard_activity["events"][0]["tool"], "codex");
    assert_eq!(
        server.tool_cell("user", "review", "codex")["state"],
        "managed"
    );
    let shared = server.tool_cell("user", "review", "pi");
    assert_eq!(shared["state"], "shared", "{shared}");
    assert_eq!(shared["via"], "codex");
    assert_eq!(fs::read(state.join("state.json")).unwrap(), local_state);
    assert_eq!(fs::read(&file).unwrap(), placed);

    let duplicate = home.join(".pi/agent/skills/review");
    fs::create_dir_all(&duplicate).unwrap();
    fs::write(duplicate.join("SKILL.md"), &placed).unwrap();
    let pi = server.tool_cell("user", "review", "pi");
    assert_eq!(pi["state"], "duplicates", "{pi}");
    assert_eq!(pi["copies"].as_array().unwrap().len(), 2);
    fs::remove_dir_all(&duplicate).unwrap();

    if check_drift {
        fs::write(&file, format!("{original}\nLocally edited.\n")).unwrap();
        assert_eq!(
            server.tool_cell("user", "review", "codex")["state"],
            "edited"
        );
        // Set aside the original objects on the same volume. Recreating a
        // directory with identical bytes can give it a different owner on
        // Windows, which is not a restoration of the managed placement.
        let parked_document = root.join("parked-managed-skill.md");
        let parked_directory = root.join("parked-managed-skill");
        fs::rename(&file, &parked_document).unwrap();
        assert_eq!(
            server.tool_cell("user", "review", "codex")["state"],
            "unverified",
            "a surviving folder without its skill document is not a missing destination"
        );
        fs::rename(&destination, &parked_directory).unwrap();
        assert_eq!(
            server.tool_cell("user", "review", "codex")["state"],
            "missing"
        );
        fs::rename(&parked_directory, &destination).unwrap();
        fs::rename(&parked_document, &file).unwrap();
        fs::write(&file, &placed).unwrap();
    }
    let prior =
        kitrove_model::EnvironmentManifest::from_toml(&fs::read_to_string(&manifest).unwrap())
            .unwrap()
            .assets
            .values()
            .next()
            .unwrap()
            .content_hash
            .to_string();
    let explicit = root.join("explicit-source");
    fs::create_dir_all(explicit.join("review")).unwrap();
    fs::rename(source.join("SKILL.md"), explicit.join("review/SKILL.md")).unwrap();
    fs::write(
        explicit.join("review/SKILL.md"),
        format!("{original}\nNew saved revision.\n"),
    )
    .unwrap();
    let root_flag = format!("claude:user:{}", explicit.display());
    let scan = command()
        .args([
            "scan",
            "--harness",
            "claude",
            "--scope",
            "user",
            "--root",
            &root_flag,
            "--json",
        ])
        .output()
        .unwrap();
    let inventory: Value = serde_json::from_slice(&scan.stdout).unwrap();
    let source_id = inventory["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["harness"] == "claude" && item["native_id"] == "review")
        .unwrap()["observation_id"]
        .as_str()
        .unwrap();
    let update_flags = [
        "adopt",
        source_id,
        "--update",
        "review",
        "--expected-prior",
        &prior,
        "--harness",
        "claude",
        "--scope",
        "user",
        "--root",
        &root_flag,
        "--json",
    ];
    let update = command().args(update_flags).arg("--plan").output().unwrap();
    assert!(update.status.success(), "{update:?}");
    let plan: Value = serde_json::from_slice(&update.stdout).unwrap();
    let update = command()
        .args(update_flags)
        .args(["--confirm", plan["plan_digest"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(update.status.success(), "{update:?}");
    assert_eq!(
        server.tool_cell("user", "review", "codex")["state"],
        "update"
    );
    assert_eq!(
        server.get("/api/review/review/codex/user")["state"],
        "saved_changed"
    );
    if check_drift {
        fs::write(&file, format!("{original}\nLocal change too.\n")).unwrap();
        let review = server.get("/api/review/review/codex/user");
        assert_eq!(review["state"], "both_changed");
        assert_eq!(review["can_collect_edit"], false);
        assert_eq!(
            server
                .request(
                    "GET",
                    "/api/preview/collect-edit/review/codex/user",
                    true,
                    None
                )
                .0,
            422
        );
        fs::write(&file, &placed).unwrap();
    }
    let shared_update = server.tool_cell("user", "review", "pi");
    assert_eq!(shared_update["state"], "update");
    assert_eq!(shared_update["via"], "codex");
    assert_eq!(fs::read(&file).unwrap(), placed);
    // Refresh the managed copy through the same exact-plan path before testing removal.
    let digest = server.preview(place);
    let before_refresh_state = fs::read(state.join("state.json")).unwrap();
    while server.promotion_stages.try_recv().is_ok() {}
    let (status, body) = server.confirm(place, &digest);
    assert_eq!(
        status,
        200,
        "{body}; prior={prior_kind}; {}; promotion_stage={}",
        fixture_refresh_state(&state, &file, &placed, &before_refresh_state),
        server.promotion_failure_stage()
    );
    assert_ne!(
        fs::read(&file).unwrap(),
        placed,
        "{prior_kind}: no new bytes installed"
    );
    assert!(
        fs::read_to_string(&file)
            .unwrap()
            .contains("New saved revision.")
    );
    assert!(server.get("/api/compare/review/codex/user")["comparison"].is_string());
    assert!(server.get("/api/health")["checks"].is_array());
    let remove = "remove/review/codex/user";
    let digest = server.preview(remove);
    assert!(file.is_file());
    let (status, body) = server.confirm(remove, &digest);
    assert_eq!(status, 200, "{body}");
    assert!(!file.exists());
    assert_eq!(server.get("/api/collection")["items"][0]["id"], "review");

    let digest = server.preview("sync");
    assert_eq!(fs::read_dir(&remote).unwrap().count(), 0);
    let backend = kitrove_core::FilesystemSyncBackend::open(&remote).unwrap();
    let journal = kitrove_core::sync_transaction_journal_path(backend.remote_key()).unwrap();
    let journal = state.join(journal.as_str());
    fs::create_dir_all(journal.parent().unwrap()).unwrap();
    fs::write(&journal, b"unrelated interrupted operation").unwrap();
    let (status, body) = server.confirm("sync", &digest);
    assert_eq!(status, 422, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "sync.recovery_required"
    );
    assert_eq!(
        fs::read(&journal).unwrap(),
        b"unrelated interrupted operation"
    );
    assert_eq!(fs::read_dir(&remote).unwrap().count(), 0);
    fs::remove_dir_all(state.join("sync")).unwrap();

    let digest = server.preview("sync");
    let (status, body) = server.confirm("sync", &digest);
    assert_eq!(status, 200, "{body}");
    assert!(fs::read_dir(&remote).unwrap().count() > 0);
    assert_eq!(
        server.get("/api/activity")["events"][0]["action"],
        "folder_sync"
    );

    let project = root.join("project");
    let project_skill = project.join(".claude/skills/review");
    fs::create_dir_all(&project_skill).unwrap();
    fs::write(project_skill.join("SKILL.md"), original).unwrap();
    let outside = command()
        .args(["ui", "--project-root"])
        .arg(&project)
        .output()
        .unwrap();
    assert!(!outside.status.success(), "{outside:?}");
    assert!(String::from_utf8_lossy(&outside.stderr).contains("ui.project_context_mismatch"));
    let scoped = Dashboard::start(
        command()
            .current_dir(&project)
            .args(["ui", "--project-root"])
            .arg(&project),
    );
    assert_eq!(scoped.get("/api/session")["has_project"], true);
    assert_eq!(
        scoped.tool_cell("project", "review", "claude")["state"],
        "outside"
    );
    assert_eq!(
        scoped.tool_cell("user", "review", "claude")["state"],
        "not_seen"
    );
    let project_plan = scoped.get("/api/preview/place/item/review/codex/project");
    assert_eq!(project_plan["scope"], "project");
    assert!(
        project_plan["destination"]
            .as_str()
            .unwrap()
            .replace('\\', "/")
            .ends_with("/project/.agents/skills/review"),
        "{project_plan}"
    );
    assert!(!project.join(".agents/skills/review").exists());
    drop(scoped);

    for id in ["batch-alpha", "batch-beta", "batch-conflict"] {
        let native = home.join(".claude/skills").join(id);
        fs::create_dir_all(&native).unwrap();
        fs::write(native.join("SKILL.md"), batch_source(id)).unwrap();
    }
    let scan = server.get("/api/inventory");
    for id in ["batch-alpha", "batch-beta", "batch-conflict"] {
        let row = scan["scan"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["harness"] == "claude" && row["native_id"] == id)
            .unwrap();
        let operation = format!("collect/{}", row["observation_id"].as_str().unwrap());
        let digest = server.preview(&operation);
        let (status, body) = server.confirm(&operation, &digest);
        assert_eq!(status, 200, "{body}");
    }

    let blocked_copy = home.join(".agents/skills/batch-conflict");
    let alpha = home.join(".agents/skills/batch-alpha");
    let beta = home.join(".agents/skills/batch-beta");
    fs::create_dir_all(&blocked_copy).unwrap();
    fs::write(
        blocked_copy.join("SKILL.md"),
        batch_source("batch-conflict"),
    )
    .unwrap();
    let before_batch = server.get("/api/activity");
    let state_before = fs::read(state.join("state.json")).unwrap();
    let blocked = server.get("/api/preview/bulk/codex/user/batch-alpha/batch-beta/batch-conflict");
    assert_eq!(blocked["status"], "blocked");
    assert!(blocked["batch_digest"].is_null());
    assert_eq!(
        blocked["eligible"],
        serde_json::json!(["batch-alpha", "batch-beta"])
    );
    assert_eq!(blocked["review"][0]["id"], "batch-conflict");
    assert!(!alpha.exists() && !beta.exists());
    assert_eq!(
        server
            .request(
                "GET",
                "/api/preview/bulk/codex/user/batch-alpha/batch-alpha",
                true,
                None
            )
            .0,
        422
    );

    let batch = "bulk/codex/user/batch-alpha/batch-beta";
    let digest = server.preview(batch);
    assert!(!alpha.exists() && !beta.exists());
    assert_eq!(fs::read(state.join("state.json")).unwrap(), state_before);
    fs::create_dir_all(&beta).unwrap();
    fs::write(beta.join("SKILL.md"), batch_source("batch-beta")).unwrap();
    let (status, stale) = server.confirm(batch, &digest);
    assert_eq!(status, 422, "{stale}");
    assert_eq!(
        serde_json::from_str::<Value>(&stale).unwrap()["code"],
        "ui.plan_stale"
    );
    assert!(!alpha.exists());
    assert_eq!(
        fs::read_to_string(beta.join("SKILL.md")).unwrap(),
        batch_source("batch-beta")
    );
    assert_eq!(server.get("/api/activity"), before_batch);
    fs::remove_dir_all(&beta).unwrap();

    let digest = server.preview(batch);
    let (status, result) = server.confirm(batch, &digest);
    assert_eq!(status, 200, "{result}");
    assert!(alpha.join("SKILL.md").is_file() && beta.join("SKILL.md").is_file());
    let activity = server.get("/api/activity");
    assert_eq!(
        activity["events"][0]["items"],
        serde_json::json!(["batch-alpha", "batch-beta"])
    );
    assert_eq!(activity["events"][0]["scope"], "user");
    assert!(activity["events"][0]["timestamp"].as_u64().unwrap() > 0);
    assert_eq!(
        server.get(&format!("/api/preview/{batch}"))["status"],
        "no_changes"
    );
    assert_eq!(server.get("/api/activity"), activity);
    assert!(
        kitrove_core::read_dashboard_history(&state, &project)
            .unwrap()
            .is_empty()
    );

    let file = fs::read_dir(state.join(".kitrove"))
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("dashboard-history-")
        })
        .unwrap()
        .path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let stored = fs::read_to_string(&file).unwrap();
    assert!(!stored.contains(root.to_str().unwrap()));
    assert!(!stored.contains(&digest));
    drop(server);
    let restarted = Dashboard::start(command().arg("ui"));
    assert_eq!(restarted.get("/api/activity"), activity);

    fs::write(&file, "{\"version\":999,\"events\":[]}").unwrap();
    assert_eq!(restarted.request("GET", "/api/activity", true, None).0, 422);
    let remove = "remove/batch-alpha/codex/user";
    let digest = restarted.preview(remove);
    let (status, result) = restarted.confirm(remove, &digest);
    assert_eq!(status, 200, "{result}");
    assert!(serde_json::from_str::<Value>(&result).unwrap()["history_warning"].is_string());
    assert!(!alpha.exists());
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "{\"version\":999,\"events\":[]}"
    );
}

// Give native CI a closed, read-only phase record if the fixture stops in a
// transaction. Do not print journal contents, paths, or the dashboard token.
fn fixture_refresh_state(
    state: &std::path::Path,
    target: &std::path::Path,
    original_target: &[u8],
    original_state: &[u8],
) -> String {
    fn verdict(path: &std::path::Path, prior: &[u8]) -> &'static str {
        match fs::read(path) {
            Ok(bytes) if bytes == prior => "unchanged",
            Ok(_) => "changed",
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => "missing",
            Err(_) => "unreadable",
        }
    }
    let journal = match kitrove_core::inspect_atomic_apply_batch_journal(state) {
        Ok(status) => format!("{status:?}"),
        Err(error) => error.code().to_owned(),
    };
    let progress = fs::File::open(state.join(".kitrove/atomic-apply-journal.json"))
        .ok()
        .and_then(|file| serde_json::from_reader::<_, Value>(file.take(64 * 1024)).ok())
        .map_or(
            "unavailable",
            |value| match value["participants"][0]["progress"].as_str() {
                Some("prepared") => "prepared",
                Some("quarantine_pending") => "quarantine_pending",
                Some("quarantined") => "quarantined",
                _ => "other",
            },
        );
    format!(
        "fixture journal={journal}, progress={progress}, target={}, private_state={}, pending_marker={}",
        verdict(target, original_target),
        verdict(&state.join("state.json"), original_state),
        state
            .join(".kitrove/atomic-apply-journal.pending")
            .is_file(),
    )
}

fn batch_source(id: &str) -> String {
    format!(
        "---\nname: {id}\ndescription: Synthetic batch fixture.\n---\nCheck only the disposable example.\n"
    )
}

fn machine_command(root: &std::path::Path, name: &str) -> Command {
    let home = root.join(name).join("home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_kitrove"));
    command
        .current_dir(root)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", home.join("local-app-data"))
        .env("KITROVE_ENV", root.join(name).join("collection"))
        .env("KITROVE_STATE_HOME", root.join(name).join("state"))
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null());
    command
}

fn initialize_machine(root: &std::path::Path, name: &str) {
    fs::create_dir_all(root.join(name).join("home")).unwrap();
    let output = machine_command(root, name)
        .args(["init", "--machine-id", name, "--json"])
        .arg("--environment")
        .arg(root.join(name).join("collection"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn confirm_fresh(server: &Dashboard, operation: &str) -> Value {
    let digest = server.preview(operation);
    let (status, result) = server.confirm(operation, &digest);
    assert_eq!(status, 200, "{result}");
    serde_json::from_str(&result).unwrap()
}

fn collect_fixture(server: &Dashboard, id: &str) {
    let scan = server.get("/api/inventory");
    let observation = scan["scan"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["native_id"] == id && item["harness"] == "claude")
        .unwrap()["observation_id"]
        .as_str()
        .unwrap();
    confirm_fresh(server, &format!("collect/{observation}"));
}

#[test]
fn dashboard_reviews_edits_undoes_single_install_and_preserves_shared_duplicate() {
    let fixture = kitrove_testkit::trusted_tempdir(".kitrove-dashboard-review-");
    let root = fs::canonicalize(fixture.path()).unwrap();
    let name = "review-machine";
    initialize_machine(&root, name);
    let home = root.join(name).join("home");
    let manifest = root.join(name).join("collection/kitrove.toml");
    let native = home.join(".claude/skills/revision-demo");
    fs::create_dir_all(&native).unwrap();
    let original = batch_source("revision-demo");
    fs::write(native.join("SKILL.md"), &original).unwrap();
    let server = Dashboard::start(machine_command(&root, name).arg("ui"));
    collect_fixture(&server, "revision-demo");

    let pi = "place/item/revision-demo/pi/user";
    let codex = "place/item/revision-demo/codex/user";
    let private = home.join(".pi/agent/skills/revision-demo/SKILL.md");
    let shared = home.join(".agents/skills/revision-demo/SKILL.md");
    // Establish the native Pi copy before the shared Codex copy exists.
    confirm_fresh(&server, pi);
    confirm_fresh(&server, codex);
    assert_eq!(fs::read(&private).unwrap(), fs::read(&shared).unwrap());
    let duplicates = server.get("/api/inventory");
    let grouped = duplicates["duplicates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["name"] == "revision-demo" && group["tool"] == "pi")
        .unwrap();
    let operation = format!(
        "remove-duplicate/revision-demo/pi/{}",
        grouped["cleanup"]["evidence"].as_str().unwrap()
    );
    let review = server.get(&format!("/api/preview/{operation}"));
    assert!(
        review["keep_shared_copy"]
            .as_str()
            .unwrap()
            .contains(".agents/skills")
    );
    assert!(private.exists() && shared.exists());
    let digest = review["batch_digest"].as_str().unwrap();
    let shared_bytes = fs::read(&shared).unwrap();
    fs::write(&shared, format!("{original}\nOther copy changed.\n")).unwrap();
    assert_eq!(server.confirm(&operation, digest).0, 422);
    assert!(private.exists());
    fs::write(&shared, &shared_bytes).unwrap();
    confirm_fresh(&server, &operation);
    assert!(!private.exists());
    assert_eq!(fs::read(&shared).unwrap(), shared_bytes);

    let activity = server.get("/api/activity");
    let installation = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["tool"] == "codex")
        .unwrap();
    let proof = &installation["installed_receipt"];
    let undo = format!(
        "undo/revision-demo/codex/user/{}/{}",
        proof["receipt_id"].as_str().unwrap(),
        proof["fingerprint"].as_str().unwrap(),
    );
    let digest = server.preview(&undo);
    fs::write(&shared, format!("{original}\nEdit from tool.\n")).unwrap();
    assert_eq!(server.confirm(&undo, &digest).0, 422);
    let review = server.get("/api/review/revision-demo/codex/user");
    assert_eq!(review["state"], "tool_changed");
    assert_eq!(review["can_collect_edit"], true);
    assert!(
        review["excerpt"]["tool"]["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line == "Edit from tool.")
    );

    let collect_edit = "collect-edit/revision-demo/codex/user";
    let before = fs::read(&manifest).unwrap();
    let digest = server.preview(collect_edit);
    assert_eq!(fs::read(&manifest).unwrap(), before);
    let edit = format!("{original}\nLater edit from tool.\n");
    fs::write(&shared, &edit).unwrap();
    assert_eq!(server.confirm(collect_edit, &digest).0, 422);
    assert_eq!(fs::read(&manifest).unwrap(), before);
    confirm_fresh(&server, collect_edit);
    assert_ne!(fs::read(&manifest).unwrap(), before);
    assert_eq!(fs::read_to_string(&shared).unwrap(), edit);
    assert_eq!(
        fs::read_to_string(native.join("SKILL.md")).unwrap(),
        original
    );
    let (status, changed) = server.request("GET", &format!("/api/preview/{undo}"), true, None);
    assert_eq!(status, 422, "{changed}");
    assert_eq!(
        serde_json::from_str::<Value>(&changed).unwrap()["code"],
        "ui.undo_changed"
    );

    // Install a different skill into a fresh user destination and undo after restart.
    let fresh = home.join(".claude/skills/undo-demo");
    fs::create_dir_all(&fresh).unwrap();
    fs::write(fresh.join("SKILL.md"), batch_source("undo-demo")).unwrap();
    collect_fixture(&server, "undo-demo");
    confirm_fresh(&server, "place/item/undo-demo/pi/user");
    let activity = server.get("/api/activity");
    let proof = &activity["events"][0]["installed_receipt"];
    let undo_pi = format!(
        "undo/undo-demo/pi/user/{}/{}",
        proof["receipt_id"].as_str().unwrap(),
        proof["fingerprint"].as_str().unwrap()
    );
    drop(server);
    let restarted = Dashboard::start(machine_command(&root, name).arg("ui"));
    let undo_file = home.join(".pi/agent/skills/undo-demo/SKILL.md");
    assert!(undo_file.exists());
    confirm_fresh(&restarted, &undo_pi);
    assert!(!undo_file.exists());
    assert_eq!(fs::read_to_string(&shared).unwrap(), edit);
    assert_eq!(
        restarted.get("/api/collection")["items"][0]["id"],
        "revision-demo"
    );
    assert_eq!(
        restarted.get("/api/activity")["events"][0]["action"],
        "undo_placement"
    );
}

#[test]
fn dashboard_authors_and_edits_packs_with_exact_membership_approval() {
    let fixture = kitrove_testkit::trusted_tempdir(".kitrove-dashboard-authored-packs-");
    let root = fs::canonicalize(fixture.path()).unwrap();
    let machine = "pack-editor";
    initialize_machine(&root, machine);
    let home = root.join(machine).join("home");
    let collection = root.join(machine).join("collection");
    let state = root.join(machine).join("state");
    let authority = || {
        (
            fs::read(collection.join("kitrove.toml")).unwrap(),
            fs::read(collection.join("kitrove.lock.json")).unwrap(),
        )
    };
    for id in ["first", "second"] {
        let skill = home.join(".claude/skills").join(id);
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), batch_source(id)).unwrap();
    }
    let server = Dashboard::start(machine_command(&root, machine).arg("ui"));
    for id in ["first", "second"] {
        collect_fixture(&server, id);
    }
    let original_state = fs::read(state.join("state.json")).unwrap();
    let before = authority();
    let activity = server.get("/api/activity");
    for operation in [
        "pack-create/team",
        "pack-create/team/first/first",
        "pack-create/team/team",
        "pack-create/team/missing",
    ] {
        assert_eq!(
            server
                .request("GET", &format!("/api/preview/{operation}"), true, None)
                .0,
            422,
            "{operation}",
        );
    }
    let oversized = format!("pack-create/team{}", "/first".repeat(21));
    assert_eq!(
        server
            .request("GET", &format!("/api/preview/{oversized}"), true, None)
            .0,
        422,
    );
    let create = "pack-create/team/first";
    assert_eq!(
        server
            .request("GET", &format!("/api/preview/{create}"), false, None)
            .0,
        403,
    );
    let preview = server.get(&format!("/api/preview/{create}"));
    assert_eq!(preview["operation"], "pack_create_plan");
    assert_eq!(preview["pack"]["source"]["kind"], "authored_pack");
    assert_eq!(preview["added_members"], serde_json::json!(["first"]));
    let digest = preview["plan_digest"].as_str().unwrap();
    assert_eq!(server.confirm("pack-create/other/first", digest).0, 422);
    let wrong = kitrove_model::ContentHash::digest(b"wrong approval");
    assert_eq!(server.confirm(create, wrong.as_str()).0, 422);
    assert_eq!(
        server
            .request(
                "POST",
                &format!("/api/confirm/{create}/{digest}"),
                true,
                Some("https://example.com")
            )
            .0,
        403,
    );
    assert_eq!(authority(), before);
    assert_eq!(server.get("/api/activity"), activity);
    let second = Dashboard::start(machine_command(&root, machine).arg("ui"));
    confirm_fresh(&second, "pack-create/extra/second");
    let before = authority();
    let activity = server.get("/api/activity");
    let (status, body) = server.confirm(create, digest);
    assert_eq!(status, 422, "{body}");
    assert!(body.contains("pack.plan_stale"), "{body}");
    assert_eq!(authority(), before);
    assert_eq!(server.get("/api/activity"), activity);

    let digest = server.preview(create);
    let (status, body) = server.confirm(create, &digest);
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.confirm(create, &digest).0, 422);
    assert_eq!(
        server.get("/api/activity")["events"][0]["items"],
        serde_json::json!(["team"])
    );
    confirm_fresh(&server, "pack-create/umbrella/team");
    let child = server.get("/api/pack/team");
    let prior = child["pack"]["revision"].as_str().unwrap();
    let parent_before = server.get("/api/pack/umbrella");
    let before = authority();
    for delta in [
        "r:second",
        "a:first",
        "a:second/r:second",
        "a:team",
        "r:first",
    ] {
        assert_eq!(
            server
                .request(
                    "GET",
                    &format!("/api/preview/pack-update/team/{prior}/{delta}"),
                    true,
                    None
                )
                .0,
            422,
            "{delta}",
        );
    }
    let operation = format!("pack-update/team/{prior}/a:second/r:first");
    let preview = server.get(&format!("/api/preview/{operation}"));
    assert_eq!(preview["operation"], "pack_update_plan");
    assert_eq!(preview["added_members"], serde_json::json!(["second"]));
    assert_eq!(preview["removed_members"], serde_json::json!(["first"]));
    assert!(
        preview["affected_packs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|pack| pack["pack_id"] == "umbrella")
    );
    assert_eq!(authority(), before);
    confirm_fresh(&second, &format!("pack-update/team/{prior}/a:second"));
    let before = authority();
    assert_eq!(
        server
            .confirm(&operation, preview["plan_digest"].as_str().unwrap())
            .0,
        422
    );
    assert_eq!(authority(), before);
    let child = server.get("/api/pack/team");
    let prior = child["pack"]["revision"].as_str().unwrap();

    let operation = format!("pack-update/team/{prior}/r:first");
    let digest = server.preview(&operation);
    let journal = collection.join(".kitrove/adoption-journal.pending");
    kitrove_testkit::owned_fixture::create(&journal, b"RECOVERY CANARY");
    assert_eq!(server.confirm(&operation, &digest).0, 422);
    assert_eq!(fs::read(&journal).unwrap(), b"RECOVERY CANARY");
    assert_eq!(authority(), before);
    fs::remove_file(&journal).unwrap();
    confirm_fresh(&server, &operation);

    let child = server.get("/api/pack/team");
    let direct: Vec<_> = child["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|member| member["direct"] == true)
        .map(|member| member["id"].as_str().unwrap())
        .collect();
    assert_eq!(direct, ["second"]);
    let parent = server.get("/api/pack/umbrella");
    assert_ne!(
        parent["pack"]["revision"],
        parent_before["pack"]["revision"]
    );
    let parent_components = parent["components"].as_array().unwrap();
    assert!(
        parent_components
            .iter()
            .any(|member| member["id"] == "second")
    );
    assert!(
        !parent_components
            .iter()
            .any(|member| member["id"] == "first")
    );
    assert_eq!(
        server.get("/api/collection")["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        server.get("/api/activity")["events"][0]["items"],
        serde_json::json!(["team"])
    );
    assert_eq!(fs::read(state.join("state.json")).unwrap(), original_state);
    assert!(!home.join(".agents/skills").exists());
    for id in ["first", "second"] {
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills").join(id).join("SKILL.md")).unwrap(),
            batch_source(id),
        );
    }
}

#[test]
fn dashboard_imports_an_exact_pack_and_connects_an_independent_collection() {
    let fixture = kitrove_testkit::trusted_tempdir(".kitrove-dashboard-distribution-");
    let root = fs::canonicalize(fixture.path()).unwrap();
    for machine in ["pack-author", "pack-reader", "other-computer"] {
        initialize_machine(&root, machine);
    }
    let remote = root.join("shared");
    fs::create_dir(&remote).unwrap();
    let native = root.join("pack-author/home/.claude/skills/fixture-skill");
    fs::create_dir_all(&native).unwrap();
    fs::write(
        native.join("SKILL.md"),
        "---\nname: fixture-skill\ndescription: Synthetic pack fixture.\nlicense: MIT\ncompatibility: Requires Git.\n---\nCheck only the disposable example.\n",
    )
    .unwrap();
    let author = Dashboard::start(
        machine_command(&root, "pack-author")
            .args(["ui", "--sync-folder"])
            .arg(&remote),
    );
    collect_fixture(&author, "fixture-skill");
    let flags = [
        "pack",
        "create",
        "--authored",
        "--pack",
        "fixture-pack",
        "--member",
        "fixture-skill",
        "--json",
    ];
    let output = machine_command(&root, "pack-author")
        .args(flags)
        .arg("--plan")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    let output = machine_command(&root, "pack-author")
        .args(flags)
        .args(["--confirm", plan["digest"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    confirm_fresh(&author, "sync");
    let reader = Dashboard::start(
        machine_command(&root, "pack-reader")
            .args(["ui", "--pack-folder"])
            .arg(&remote),
    );
    assert!(reader.get("/api/session")["sync_remote"].is_null());
    let source = reader.get("/api/pack-source");
    let pack = &source["packs"][0];
    assert_eq!(pack["id"], "fixture-pack");
    let revision = pack["revision"].as_str().unwrap();
    let info = reader.get(&format!("/api/pack-source/fixture-pack/{revision}"));
    assert!(info["local"].is_null());
    let skill = info["incoming"]["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["id"] == "fixture-skill")
        .unwrap();
    assert!(skill["compatibility"]["pi"].is_object());
    let member = &info["incoming"]["member_details"]["fixture-skill"];
    assert_eq!(member["content_class"], pack["content_class"]);
    assert_eq!(member["required_bindings"], serde_json::json!([]));
    assert_eq!(member["declarations"]["status"], "verified_portable");
    assert_eq!(member["declarations"]["license"], "MIT");
    assert_eq!(member["declarations"]["compatibility"], "Requires Git.");
    assert_eq!(member["origins"][0]["variant"], "portable");
    assert_eq!(member["origins"][0]["scope"], "user");
    assert!(
        member["origins"][0]["source"]
            .as_str()
            .unwrap()
            .starts_with("harness:claude:")
    );
    assert_eq!(member["origins"][1]["variant"], "native/claude");
    let bad = kitrove_model::ContentHash::digest(b"not this revision");
    assert_eq!(
        reader
            .request(
                "GET",
                &format!("/api/preview/pack-intake/fixture-pack/{bad}"),
                true,
                None
            )
            .0,
        422
    );
    let operation = format!("pack-intake/fixture-pack/{revision}");
    let digest = reader.preview(&operation);
    assert_eq!(
        reader.get("/api/collection")["packs"],
        serde_json::json!([])
    );
    let (status, result) = reader.confirm(&operation, &digest);
    assert_eq!(status, 200, "{result}");
    assert_eq!(
        reader.get("/api/collection")["packs"][0]["id"],
        "fixture-pack"
    );
    assert!(!root.join("pack-reader/home/.agents/skills").exists());
    let local = reader.get("/api/pack/fixture-pack");
    assert_eq!(local["member_details"]["fixture-skill"], *member);
    let text_output = machine_command(&root, "pack-reader")
        .args(["pack", "inspect", "--pack", "fixture-pack"])
        .output()
        .unwrap();
    assert!(text_output.status.success(), "{text_output:?}");
    let text = String::from_utf8(text_output.stdout).unwrap();
    assert!(text.contains("portable skill license declaration: MIT"));
    assert!(text.contains("portable skill environment declaration: Requires Git."));
    assert!(text.contains("native/claude origin: harness:claude:"));
    let json_output = machine_command(&root, "pack-reader")
        .args(["pack", "inspect", "--pack", "fixture-pack", "--json"])
        .output()
        .unwrap();
    assert!(json_output.status.success(), "{json_output:?}");
    let public: Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert!(public.get("member_details").is_none());
    assert!(public["components"][0].get("compatibility").is_none());
    let other = Dashboard::start(
        machine_command(&root, "other-computer")
            .args(["ui", "--sync-folder"])
            .arg(&remote),
    );
    assert_eq!(other.get("/api/collection")["items"], serde_json::json!([]));
    confirm_fresh(&other, "sync");
    assert_eq!(
        other.get("/api/collection")["packs"][0]["id"],
        "fixture-pack"
    );
    assert!(!root.join("other-computer/home/.agents/skills").exists());
    let git = Dashboard::start(machine_command(&root, "pack-reader").args([
        "ui",
        "--git",
        "https://example.com/test/collection.git",
    ]));
    assert_eq!(git.get("/api/session")["sync_remote"]["kind"], "https");
    let embedded = machine_command(&root, "pack-reader")
        .args([
            "ui",
            "--git",
            "https://fixture:should-not-echo@example.com/test/collection.git",
        ])
        .output()
        .unwrap();
    assert!(!embedded.status.success());
    assert!(!String::from_utf8_lossy(&embedded.stderr).contains("should-not-echo"));

    // Missing or unverified local bytes cannot turn a declaration into a claim.
    let collection = root.join("pack-reader/collection");
    let manifest_path = collection.join("kitrove.toml");
    let manifest_bytes = fs::read_to_string(&manifest_path).unwrap();
    let manifest = kitrove_model::EnvironmentManifest::from_toml(&manifest_bytes).unwrap();
    let id = kitrove_model::AssetId::parse("fixture-skill").unwrap();
    let portable = manifest.assets[&id].portable.as_ref().unwrap();
    let object = collection.join(portable.root.as_str());
    let retained = root.join("retained-portable-object");
    fs::rename(&object, &retained).unwrap();
    let unavailable = reader.get("/api/pack/fixture-pack");
    assert_eq!(
        unavailable["member_details"]["fixture-skill"]["declarations"]["status"],
        "unavailable"
    );
    assert!(
        unavailable["member_details"]["fixture-skill"]["declarations"]
            .get("license")
            .is_none()
    );
    assert!(!object.exists());
    assert_eq!(fs::read_to_string(&manifest_path).unwrap(), manifest_bytes);
    fs::rename(retained, object).unwrap();
}
