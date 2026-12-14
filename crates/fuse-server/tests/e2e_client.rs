//! End-to-end test: real fuse-server socket server + real fuse-client binary.
//!
//! No /dev/fuse needed — the socket server runs independently from the FUSE mount.

// Tests may hand-parse output/protocol lines: sanctioned by policy
// (test + allow), NOT available to production code. unknown_lints:
// the custom_parser lint exists only under the servyi driver.
#![allow(unknown_lints)]
#![allow(custom_parser, inline_literal)]

#![allow(clippy::unwrap_used, clippy::panic, unused_results)]

use std::path::{Path, PathBuf};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Arc;

use fuse_protocol::VERSION;
use fuse_server::{run_socket_server, ServerState};

/// Test files belong under cargo's per-target scratch dir
/// (CARGO_TARGET_TMPDIR), not shared /tmp — no collisions with other
/// worktrees/checkouts, and shorter socket paths for sun_path.
fn test_tempdir() -> tempfile::TempDir {
    match std::env::var_os("CARGO_TARGET_TMPDIR") {
        Some(base) => tempfile::tempdir_in(base).expect("tempdir under CARGO_TARGET_TMPDIR"),
        None => tempfile::tempdir().expect("tempdir"),
    }
}

fn client_binary() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest).join("../../target/debug/fuse-client")
}

fn run_client(socket: &Path, args: &[&str]) -> (String, String, i32) {
    let bin = client_binary();
    let output = Command::new(&bin)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("Failed to run fuse-client: {e}"));
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

/// Run the real client binary as bash's `complete -C` would: the
/// completing line and cursor offset arrive in the environment.
fn run_client_completing(socket: &Path, line: &str) -> (String, i32) {
    let bin = client_binary();
    let point = line.len().to_string();
    let output = Command::new(&bin)
        .arg("--socket")
        .arg(socket)
        .arg("--complete")
        .env(fuse_protocol::COMP_LINE, line)
        .env(fuse_protocol::COMP_POINT, point)
        .output()
        .unwrap_or_else(|e| panic!("Failed to run fuse-client --complete: {e}"));
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

/// run_client with extra environment (the respawned server inherits
/// the CLIENT's environment — the tests below pin what that means).
fn run_client_env(socket: &Path, args: &[&str], envs: &[(&str, &std::ffi::OsString)]) -> (String, String, i32) {
    let bin = client_binary();
    let mut cmd = Command::new(&bin);
    cmd.arg("--socket").arg(socket).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap_or_else(|e| panic!("Failed to run fuse-client: {e}"));
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

/// Serializes tests that touch process-global env (ENV_STATE_FILE):
/// cargo runs tests in one binary in parallel, and set_var is global.
static STATE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run `f` with the state file redirected into `dir` — the blast
/// radius of a real `fuse-client restart` (pkill, socket/mount
/// cleanup, respawn) never touches the machine's global paths.
fn with_state_file_in<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    // Poison-tolerant: a panic in one test must not break the other's
    // locking, and the env MUST be restored even on panic.
    let _guard = STATE_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    struct Restore(Option<std::ffi::OsString>);
    impl Drop for Restore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(p) => std::env::set_var(fuse_protocol::ENV_STATE_FILE, p),
                None => std::env::remove_var(fuse_protocol::ENV_STATE_FILE),
            }
        }
    }
    let _restore = Restore(std::env::var_os(fuse_protocol::ENV_STATE_FILE));
    std::env::set_var(
        fuse_protocol::ENV_STATE_FILE,
        dir.join("state.json").to_string_lossy().into_owned(),
    );
    f()
}


fn wait_for_socket(path: &Path, what: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return;
        }
        if std::time::Instant::now() > deadline {
            panic!("{what} never came up at {}", path.display());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A sacrificial process recorded as the state file's server_pid: the
/// restart kills EXACTLY this (never a by-name sweep — that once took
/// down a developer's live gate stack). We own it, we reap it.
///
/// The stand-in is a copy of `sleep` at `dir/<name>` and the state
/// file records THAT path as server_binary — so the pid-reuse guard
/// (cmdline argv[0] must name the recorded binary) verifies and the
/// NamedPid branch fires, exactly as with a real recorded server.
fn sacrificial_server_pid_as(dir: &Path, name: &str) -> (std::process::Child, String) {
    let bin = dir.join(name);
    std::fs::copy("/usr/bin/sleep", &bin).expect("copy sleep as sacrificial server");
    for attempt in 0..20 {
        match Command::new(&bin).arg("120").spawn() {
            Ok(child) => return (child, bin.to_string_lossy().into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("spawn sacrificial {name} (attempt {attempt}): {e}"),
        }
    }
    panic!("sacrificial {name}: still Text file busy after 20 attempts");
}

/// A bystander process NAMED fuse-server (comm matches) that is NOT
/// ours: nothing in a restart may kill it. The by-name fallback once
/// murdered a production daemon this way; this is that incident as a
/// standing regression.
fn fuse_server_named_bystander(dir: &std::path::Path) -> std::process::Child {
    use std::os::unix::fs::PermissionsExt as _;
    let faux = dir.join("fuse-server");
    // DIAG probe build: a logging wrapper instead of a bare sleep
    // copy — every exec of this path appends argv + ppid, so a
    // mysterious second execution names its launcher.
    let script = "#!/bin/sh\nprintf 'exec argv=[%s] ppid=%s\\n' \"$*\" \"$PPID\" >> \"$0.trace\"\nexec /usr/bin/sleep \"$@\"\n";
    std::fs::write(&faux, script).expect("write wrapper fuse-server");
    std::fs::set_permissions(&faux, std::fs::Permissions::from_mode(0o755)).expect("chmod wrapper");
    Command::new(&faux).arg("120").spawn().expect("spawn bystander wrapper")
}

fn write_state_with_pid(
    dir: &Path,
    socket: &Path,
    oracle: Option<&str>,
    server_pid: u32,
    server_binary: &str,
) {
    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": server_pid,
        "server_binary": server_binary,
        "mount_point": dir.join("mnt").to_string_lossy(),
        "socket": socket.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 300,
        "runtime_wrapper": null,
        "oracle_socket": oracle,
        "secrets": [],
    });
    std::fs::create_dir_all(dir.join("mnt")).unwrap();
    std::fs::write(dir.join("state.json"), state.to_string()).unwrap();
}

fn wait_for_server(socket: &Path) {
    for _ in 0..200 {
        if socket.exists() && std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("Server did not start at {}", socket.display());
}

#[test]
fn e2e_client_binary_against_server() {
    let dir = test_tempdir();
    let socket = dir.path().join("e2e.sock");

    // Start socket server with one pre-loaded secret
    let state = Arc::new({
        let s = ServerState::new();
        s.add("existing.yaml", "/tmp/host/existing.yaml", 5, "hash1");
        s
    });

    let sock = socket.clone();
    let st = Arc::clone(&state);
    let _server = std::thread::spawn(move || {
        let _ = run_socket_server(&sock, st);
    });

    wait_for_server(&socket);

    // ── 1. Status: should see existing.yaml ──
    let (stdout, stderr, code) = run_client(&socket, &["status"]);
    assert_eq!(
        code, 0,
        "status failed: {stderr}{}",
        if stderr.contains("Version mismatch") {
            "\n\nHINT: `target/debug/fuse-client` is stale (cargo test does not rebuild \
             other crates' binaries). Run `cargo build -p fuse-client` and re-run."
        } else {
            ""
        }
    );
    assert!(stdout.contains("existing.yaml"), "status should list existing.yaml: {stdout}");
    assert!(stdout.contains("hash1"), "status should show hash: {stdout}");

    // ── 2. Add a new secret via the binary ──
    let secret_file = dir.path().join("new-secret.txt");
    std::fs::write(&secret_file, b"TOPSECRET").unwrap();

    let (stdout, stderr, code) = run_client(&socket, &[
        "add", "new.yaml",
        "--file", secret_file.to_str().unwrap(),
        "--hash", "abc123",
    ]);
    assert_eq!(code, 0, "add-secret failed: {stderr}");
    assert!(
        stdout.contains("added") && stdout.contains("/fuse/"),
        "add-secret reports the container-view name: {stdout}"
    );

    // ── 3. Status: should now show both secrets ──
    let (stdout, stderr, code) = run_client(&socket, &["status"]);
    assert_eq!(code, 0, "status failed: {stderr}");
    assert!(stdout.contains("existing.yaml"), "should still have existing.yaml: {stdout}");
    assert!(stdout.contains("new.yaml"), "should have new.yaml: {stdout}");
    assert!(stdout.contains("abc123"), "should show new hash: {stdout}");

    // ── 4. List mounts ──
    let (stdout, stderr, code) = run_client(&socket, &["mounts"]);
    assert_eq!(code, 0, "list-mounts failed: {stderr}");
    assert!(stdout.contains("existing.yaml"), "mounts should list existing.yaml: {stdout}");
    assert!(stdout.contains("new.yaml"), "mounts should list new.yaml: {stdout}");

    // ── 5. Version check ──
    let (stdout, stderr, code) = run_client(&socket, &["version"]);
    assert_eq!(code, 0, "get-version failed: {stderr}");
    assert!(stdout.contains(VERSION), "version should be {VERSION}: {stdout}");

    // ── 6. Rotate hash ──
    let (stdout, stderr, code) = run_client(&socket, &[
        "rotate", "new.yaml", "--hash", "newhash",
    ]);
    assert_eq!(code, 0, "rotate-hash failed: {stderr}");
    assert!(stdout.contains("OK"), "rotate should print OK: {stdout}");

    // Verify the hash changed
    let (stdout, _, _) = run_client(&socket, &["status"]);
    assert!(stdout.contains("newhash"), "status should show rotated hash: {stdout}");

    // ── 7. Remove secret ──
    let (stdout, stderr, code) = run_client(&socket, &["remove", "new.yaml"]);
    assert_eq!(code, 0, "remove-secret failed: {stderr}");
    assert!(stdout.contains("OK"), "remove should print OK: {stdout}");

    // Verify it's gone
    let (stdout, _, _) = run_client(&socket, &["status"]);
    assert!(!stdout.contains("new.yaml"), "removed secret should not appear: {stdout}");
    assert!(stdout.contains("existing.yaml"), "existing should still be there: {stdout}");

    // ── 7.5. grant-forever whitelists the observed package hash ──
    state.create_pending("existing.yaml", 4242, Some("pkg_hash_x"), "hash mismatch", None);
    let id = state.pending.iter().next().unwrap().id;
    let (stdout, stderr, code) = run_client(&socket, &["grant-forever", &id.to_string()]);
    assert_eq!(code, 0, "grant-forever failed: {stderr}");
    assert!(stdout.contains("OK"), "grant-forever should print OK: {stdout}");
    let probe = state.attempt_read("existing.yaml", 555, Some("pkg_hash_x"), 0, 5);
    assert!(matches!(probe, fuse_server::ReadOutcome::Granted), "got: {probe:?}");
    let probe2 = state.attempt_read("existing.yaml", 556, Some("pkg_hash_x"), 0, 5);
    assert!(matches!(probe2, fuse_server::ReadOutcome::Granted), "unlimited reads: {probe2:?}");
    // A granted pending lingers until its (absent) reader removes it or
    // it expires — clean it up so the later pending assertions hold.
    state.remove_pending(id);

    // ── 8. Pending: should be empty ──
    let (stdout, _, _) = run_client(&socket, &["pending"]);
    assert!(stdout.contains("No pending"), "should have no pending: {stdout}");

    // ── 9. Log path ──
    let (stdout, _, _) = run_client(&socket, &["logpath"]);
    assert!(stdout.contains("Log path"), "should show log path: {stdout}");

    // ── 10. Remove non-existent → should fail ──
    let (stdout, stderr, code) = run_client(&socket, &["remove", "nonexistent"]);
    assert_eq!(code, 1, "removing nonexistent should exit 1: {stdout} {stderr}");
    assert!(stderr.contains("not found") || stdout.contains("not found") || stderr.contains("Error"),
        "should report error for missing secret: {stdout} | {stderr}");
}

/// The remediation round trip: a pending born while hashd was down
/// carries no hash and an unreachable snapshot; after an operator
/// starts hashd (a stub here), grant-forever must retry the lookup
/// LIVE and succeed on the very same pending.
#[test]
fn grant_forever_retries_hashd_after_remediation() {
    let dir = test_tempdir();
    let socket = dir.path().join("remediation.sock");

    // The kit owns the hashd bind (issue #63). The pending below is
    // created SYNTHETICALLY with an unreachable snapshot (what a read
    // while hashd was down leaves behind) — the only live lookup is
    // grant-forever's retry, so binding the stub up front preserves
    // the remediation shape exactly: same pending, same live retry.
    let stub = gatekeeper_testkit::spawn_hashd_stub(gatekeeper_testkit::HashdReply::Canned(
        "c".repeat(64),
    ));
    std::env::set_var(fuse_protocol::ENV_HASHD_SOCK, stub.path());

    let state = Arc::new({
        let s = ServerState::new();
        s.add("netrc", "/tmp/host/netrc", 6, "wrong_hash");
        s
    });

    // A pending from a read that happened while hashd was down: no
    // hash, stale unreachable snapshot — exactly what the panel shows.
    state.create_pending_with_hash_error(
        "netrc",
        4242,
        None,
        Some("hashd unreachable — No such file or directory (os error 2). Start hashd now: ..."),
        "hash mismatch",
        None,
    );
    let id = state.pending.iter().next().unwrap().id;

    let sock = socket.clone();
    let st = Arc::clone(&state);
    let _server = std::thread::spawn(move || {
        let _ = run_socket_server(&sock, st);
    });
    wait_for_server(&socket);

    let (stdout, stderr, code) = run_client(&socket, &["grant-forever", &id.to_string()]);
    assert_eq!(code, 0, "grant-forever after starting hashd failed: {stderr}");
    assert!(stdout.contains("OK"), "grant-forever should print OK: {stdout}");

    // The live-retried hash became the whitelisted package: unlimited reads.
    let probe = state.attempt_read("netrc", 555, Some(&"c".repeat(64)), 0, 6);
    assert!(matches!(probe, fuse_server::ReadOutcome::Granted), "got: {probe:?}");

    let _ = stub;
    std::env::remove_var(fuse_protocol::ENV_HASHD_SOCK);
}

#[test]
fn restart_spares_processes_that_mention_fuse_server() {
    // BEHAVIOR: an innocent process whose command line merely mentions
    // "fuse-server" survives a real `fuse-client restart`. This is the
    // observed-live bug — `pkill -f fuse-server` matched any argv
    // containing the string, and a restart running under
    // `cargo test -p fuse-server` killed its own test runner —
    // reproduced here with a marked sleep and the REAL client binary,
    // blast radius contained: state file in a tempdir (ENV override),
    // server_binary /bin/true, mount and socket in the tempdir. With
    // the substring kill, the marked sleep dies and this fails.
    let dir = test_tempdir();
    let dead_socket = dir.path().join("dead.sock");

    // $0 carries the marker: the argv mentions "fuse-server" while the
    // process itself is an innocent sleep.
    let mut innocent = Command::new("sh")
        .arg("-c")
        .arg("sleep 60")
        .arg("fuse-server-in-argv-only")
        .spawn()
        .expect("spawn innocent");

    let mut bystander = fuse_server_named_bystander(dir.path());
    let (mut sacrificial, sacrificial_bin) = sacrificial_server_pid_as(dir.path(), "sacrificial-server");
    with_state_file_in(dir.path(), || {
        write_state_with_pid(dir.path(), &dead_socket, None, sacrificial.id(), &sacrificial_bin);
        // Bounded by the client's own 10s server wait.
        let (out, err, code) = run_client(&dead_socket, &["restart"]);
        eprintln!("DIAG client exit={code}\nDIAG stdout:\n{out}\nDIAG stderr:\n{err}");
    });
    let sacrificial_gone = sacrificial.try_wait().map(|w| w.is_some()).unwrap_or(false);
    let _ = sacrificial.kill();
    let _ = sacrificial.wait();
    assert!(
        sacrificial_gone,
        "the VERIFIED recorded pid was not stopped — the restart must still \
         kill exactly the server the state file names"
    );

    let alive = innocent.try_wait().map(|w| w.is_none()).unwrap_or(false);
    let _ = innocent.kill();
    let _ = innocent.wait();
    assert!(
        alive,
        "an innocent process whose argv merely mentions fuse-server was killed by restart"
    );
    let bystander_alive = bystander.try_wait().map(|w| w.is_none()).unwrap_or(false);
    let bystander_status = bystander.wait().expect("wait bystander");
    eprintln!("DIAG bystander status: {bystander_status:?}");
    if let Ok(trace) = std::fs::read_to_string(dir.path().join("fuse-server.trace")) {
        eprintln!("DIAG bystander exec trace:\n{trace}");
    }
    if let Ok(out) = std::process::Command::new("/usr/bin/sleep").arg("--version").output() {
        eprintln!(
            "DIAG /usr/bin/sleep --version: rc={} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if let Ok(md) = std::fs::symlink_metadata("/usr/bin/sleep") {
        eprintln!("DIAG /usr/bin/sleep metadata: {md:?}");
    }
    if let Ok(ps) = std::process::Command::new("ps").args(["-ef"]).output() {
        eprintln!("DIAG ps:\n{}", String::from_utf8_lossy(&ps.stdout));
    }
    if let Ok(log) = std::fs::read_to_string("/tmp/fuse-gatekeeper.log") {
        eprintln!("DIAG server log:\n{log}");
    }
    assert!(
        bystander_alive,
        "a bystander process NAMED fuse-server was killed by restart — \
         the by-name sweep must not run when the state file names the pid"
    );
}

#[test]
fn restart_of_one_stack_spares_the_other_live_stack() {
    // #62's named behavioral test: two REAL policy stacks with
    // distinct cmd+oracle sockets; `fuse-client restart` against
    // stack A's state file; stack B must keep answering its cmd
    // socket throughout. A by-name sweep (the pre-#62 fallback)
    // kills B's server and B goes silent — this fails.
    let dir = test_tempdir();
    let a_cmd = dir.path().join("a-cmd.sock");
    let a_oracle = dir.path().join("a-oracle.sock");
    let b_cmd = dir.path().join("b-cmd.sock");
    let b_oracle = dir.path().join("b-oracle.sock");

    // Stack B: a real policy server we prove stays alive.
    let mut b_server = Command::new(env!("CARGO_BIN_EXE_fuse-server"))
        .arg("--socket").arg(&b_cmd)
        .arg("--oracle-socket").arg(&b_oracle)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn stack B");
    wait_for_server(&b_cmd);

    // Stack A's state file names a verifiable sacrificial "server".
    let (mut sacrificial, sacrificial_bin) =
        sacrificial_server_pid_as(dir.path(), "sacrificial-two-stack");
    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": sacrificial.id(),
        "server_binary": sacrificial_bin,
        "mount_point": dir.path().join("a-mnt").to_string_lossy(),
        "socket": a_cmd.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 300,
        "runtime_wrapper": null,
        "oracle_socket": a_oracle.to_string_lossy(),
        "secrets": [],
    });
    std::fs::create_dir_all(dir.path().join("a-mnt")).unwrap();
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();

    let spawned_pid = with_state_file_in(dir.path(), || {
        let (stdout, _stderr, _code) = run_client(&a_cmd, &["restart"]);
        stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix("Spawned pid ").and_then(|p| p.parse::<i32>().ok()))
    });

    // THE assertion: stack B still answers — its server was never touched.
    assert!(
        UnixStream::connect(&b_cmd).is_ok(),
        "stack B's server was killed by a restart of stack A — the kill is not stack-scoped"
    );
    assert!(
        b_server.try_wait().map(|w| w.is_none()).unwrap_or(false),
        "stack B's server process died"
    );

    if let Some(pid) = spawned_pid {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    let _ = b_server.kill();
    let _ = b_server.wait();
    let _ = sacrificial.kill();
    let _ = sacrificial.wait();
}

#[test]
fn restart_respawns_on_the_state_files_oracle_rendezvous() {
    // BEHAVIOR: a stack recorded with an oracle override comes back on
    // THAT rendezvous — the surviving data daemon retries its socket
    // forever, so a respawn on the global default leaves an alive
    // mount that never syncs again (#59 review finding). Real client,
    // real fuse-server (policy-only: no --mount-point, so no fused and
    // no mount is needed), rendezvous asserted by CONNECTING to it.
    // With the rendezvous dropped from the respawn argv, the oracle
    // socket never listens and this fails.
    let dir = test_tempdir();
    let cmd_sock = dir.path().join("cmd.sock");
    let oracle_sock = dir.path().join("oracle.sock");

    // The recorded pid is a sacrificial sleep (its cmdline will NOT
    // match the recorded binary, so the guard routes to the harmless
    // socket-scoped branch); the RESPAWN target is the real server,
    // which must come back on the custom oracle rendezvous.
    let (mut sacrificial, _sacrificial_bin) =
        sacrificial_server_pid_as(dir.path(), "sacrificial-oracle");
    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": sacrificial.id(),
        "server_binary": env!("CARGO_BIN_EXE_fuse-server"),
        "mount_point": dir.path().join("mnt").to_string_lossy(),
        "socket": cmd_sock.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 300,
        "runtime_wrapper": null,
        "oracle_socket": oracle_sock.to_string_lossy(),
        "secrets": [],
    });
    std::fs::create_dir_all(dir.path().join("mnt")).unwrap();
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();

    let spawned_pid = with_state_file_in(dir.path(), || {
        let (stdout, stderr, code) = run_client(&cmd_sock, &["restart"]);
        assert_eq!(
            code, 0,
            "restart failed: {stderr}\n{stdout}\n(state: {})",
            std::fs::read_to_string(dir.path().join("state.json")).unwrap_or_default()
        );
        // The whole assertion: the respawned server answers on the
        // CUSTOM oracle rendezvous — where the surviving fused connects.
        wait_for_socket(&oracle_sock, "the respawned policy daemon");
        // And the client told us which pid it spawned — that, and only
        // that, is what the cleanup below may kill.
        stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix("Spawned pid ").and_then(|p| p.parse::<i32>().ok()))
    });

    if let Some(pid) = spawned_pid {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    let _ = sacrificial.kill();
    let _ = sacrificial.wait();
}

// ── Shell completion (servyi/servatui#5): dynamic against live state ──
//
// The completions binary path exercises the REAL socket server: first
// words come from the compile-time command table, argument values
// from live `status`/`pending` — the dynamic direction the issue
// thread settled on.
#[test]
fn completion_is_dynamic_against_live_server_state() {
    let dir = test_tempdir();
    let socket = dir.path().join("complete.sock");

    let state = Arc::new({
        let s = ServerState::new();
        s.add("existing.yaml", "/tmp/host/existing.yaml", 5, "hash1");
        s
    });
    // One live pending so PendingIds completion has a real id.
    state.create_pending("existing.yaml", 4242, Some("pkg_hash_x"), "hash mismatch", None);

    let sock = socket.clone();
    let st = Arc::clone(&state);
    let _server = std::thread::spawn(move || {
        let _ = run_socket_server(&sock, st);
    });
    wait_for_server(&socket);

    // ── First word: command names, prefix-filtered, from the table ──
    let (out, code) = run_client_completing(&socket, "fuse-client sta");
    assert_eq!(code, 0, "completion must exit 0: {out}");
    assert_eq!(out.trim_end(), "status", "prefix sta completes to status only: {out}");

    // ── Secret-name argument from the LIVE status reply ──
    let (out, code) = run_client_completing(&socket, "fuse-client reset exi");
    assert_eq!(code, 0);
    assert_eq!(out.trim_end(), "existing.yaml", "reset completes the real secret: {out}");

    // Empty prefix after trailing space lists every candidate.
    let (out, _) = run_client_completing(&socket, "fuse-client reset ");
    assert_eq!(out.trim_end(), "existing.yaml", "empty prefix lists all secrets: {out}");

    // ── Pending-id argument from the LIVE pending reply ──
    let id = state.pending.iter().next().unwrap().id;
    let (out, code) = run_client_completing(&socket, "fuse-client grant ");
    assert_eq!(code, 0);
    assert_eq!(out.trim_end(), id.to_string(), "grant completes the real pending id: {out}");

    // ── Arity guard: the SECOND argument of rotate (the hash) never
    //    completes into secret names ──
    let (out, code) = run_client_completing(&socket, "fuse-client rotate existing.yaml ");
    assert_eq!(code, 0);
    assert_eq!(out, "", "hash position must not complete: {out}");

    // ── Non-completing command: no argument candidates ──
    let (out, code) = run_client_completing(&socket, "fuse-client status x");
    assert_eq!(code, 0);
    assert_eq!(out, "", "status has no argument completion: {out}");

    // ── Offline degradation: dead socket → command names still work,
    //    argument candidates vanish, exit stays 0 ──
    let dead = dir.path().join("dead.sock");
    let (out, code) = run_client_completing(&dead, "fuse-client re");
    assert_eq!(code, 0, "offline completion must not fail the shell: {out}");
    assert!(
        out.lines().any(|l| l == "reset") && out.lines().any(|l| l == "remove"),
        "offline first-word completes command names: {out}"
    );
    let (out, code) = run_client_completing(&dead, "fuse-client reset x");
    assert_eq!(code, 0);
    assert_eq!(out, "", "offline argument completion degrades to empty: {out}");

    // ── bash's REAL invocation: COMP_LINE in the environment, no
    //    --complete flag on argv (complete -C spawns the bare binary) ──
    let bin = client_binary();
    let output = Command::new(&bin)
        .arg("--socket")
        .arg(&socket)
        .env(fuse_protocol::COMP_LINE, "fuse-client grant ")
        .env(fuse_protocol::COMP_POINT, "fuse-client grant ".len().to_string())
        .output()
        .expect("bare COMP_LINE completion");
    let id = state.pending.iter().next().unwrap().id;
    let bare = String::from_utf8_lossy(&output.stdout).to_string();
    assert_eq!(
        bare.trim_end(),
        id.to_string(),
        "COMP_LINE alone must complete the live pending id: {bare}"
    );

    // ── The installed scripts delegate: `completions` emits them ──
    let (out, stderr, code) = run_client(&socket, &["completions", "bash"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(out.contains("complete -C fuse-client fuse-client"), "{out}");
    let (_, stderr, code) = run_client(&socket, &["completions", "tcsh"]);
    assert_eq!(code, 1, "unsupported shell must exit 1: {stderr}");
}
// ── issue #93: restart restores the STACK, not just the process ──

/// Set one env var for the remainder of the scope, restore after
/// (poison-proof, like with_state_file_in's Restore).
struct EnvReset(&'static str, Option<std::ffi::OsString>);
impl EnvReset {
    fn new(key: &'static str, value: Option<&std::ffi::OsStr>) -> Self {
        let old = std::env::var_os(key);
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        EnvReset(key, old)
    }
}
impl Drop for EnvReset {
    fn drop(&mut self) {
        match self.1.take() {
            Some(v) => std::env::set_var(self.0, v),
            None => std::env::remove_var(self.0),
        }
    }
}

/// F1 (#93): the respawn must arm the SAME policy store the stack ran
/// with. The stack's store is chosen by the ORCHESTRATOR's
/// environment (FUSE_GATEKEEPER_POLICY); the respawn inherits the
/// CLIENT's environment instead, so a restart of a custom-store stack
/// arms the user's default store — mounting a DIFFERENT secret set
/// (observed live: a scratch restart mounted the operator's real
/// production secrets). Today this fails: the re-add lands in the
/// default store, not the stack's.
#[test]
fn restart_respawns_on_the_stacks_own_policy_store() {
    let dir = test_tempdir();
    let cmd_sock = dir.path().join("cmd.sock");
    let oracle_sock = dir.path().join("oracle.sock");
    let stack_store = dir.path().join("policy-a.json");
    let xdg = dir.path().join("xdg"); // isolates the DEFAULT store
    std::fs::create_dir_all(dir.path().join("xdg")).unwrap();
    std::fs::create_dir_all(dir.path().join("mnt")).unwrap();

    let secret1 = dir.path().join("one.bin");
    let secret2 = dir.path().join("two.bin");
    std::fs::write(&secret1, b"ONE").unwrap();
    std::fs::write(&secret2, b"TWO").unwrap();

    // The stack's server: runs with the stack's OWN policy store (as
    // run-agent always arranges). Policy-only — no mount needed.
    let mut server = Command::new(env!("CARGO_BIN_EXE_fuse-server"))
        .arg("--socket").arg(&cmd_sock)
        .arg("--oracle-socket").arg(&oracle_sock)
        .arg("--log-path").arg(dir.path().join("server.log"))
        .arg("--secret").arg("s1").arg(&secret1).arg("aa")
        .env("FUSE_GATEKEEPER_POLICY", &stack_store)
        .env("RUST_LOG", "info")
        .spawn().expect("spawn stack server");
    wait_for_socket(&cmd_sock, "stack server");
    assert!(stack_store.exists(), "boot registration persists (store written)");
    assert!(!xdg.join("gatekeeper").exists(), "default store untouched while the stack runs");

    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": server.id(),
        "server_binary": env!("CARGO_BIN_EXE_fuse-server"),
        "mount_point": dir.path().join("mnt").to_string_lossy(),
        "socket": cmd_sock.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 10,
        "runtime_wrapper": null,
        "oracle_socket": oracle_sock.to_string_lossy(),
        // what a faithful orchestrator pins for THIS stack (#93 F1):
        // the restart must apply it to the respawn
        "env": { "FUSE_GATEKEEPER_POLICY": stack_store.to_string_lossy() },
        "secrets": [
            { "fuse_name": "s1", "host_path": secret1.to_string_lossy(), "hash": "aa" },
            { "fuse_name": "s2", "host_path": secret2.to_string_lossy(), "hash": "bb" },
        ],
    });
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();

    let xdg_os: std::ffi::OsString = xdg.to_string_lossy().into_owned().into();
    let state_os: std::ffi::OsString = dir.path().join("state.json").to_string_lossy().into_owned().into();
    let _guard = STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset_state = EnvReset::new(fuse_protocol::ENV_STATE_FILE, Some(&state_os));
    let _reset_xdg = EnvReset::new("XDG_STATE_HOME", Some(&xdg_os));
    let (stdout, stderr, code) = run_client_env(
        &cmd_sock,
        &["restart"],
        &[("XDG_STATE_HOME", &xdg_os)],
    );
    assert_eq!(code, 0, "restart failed: {stderr}\n{stdout}");

    // The re-add (s2) must land in THE STACK'S store…
    let store: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stack_store).unwrap()).unwrap();
    let names: Vec<&str> = store["secrets"]
        .as_array().unwrap()
        .iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert!(
        names.contains(&"s2"),
        "the respawn armed the STACK's store (re-add s2 visible); got {names:?} \
         (if s2 is missing, the respawn armed the DEFAULT store — env loss, #93 F1)"
    );
    // …and the default store must not have been created by the respawn.
    assert!(
        !xdg.join("gatekeeper").exists(),
        "the respawn armed the DEFAULT store (XDG isolated): env loss, #93 F1"
    );

    // cleanup: exactly the pid the client reported spawning
    if let Some(pid) = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Spawned pid ").and_then(|p| p.parse::<i32>().ok()))
    {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    let _ = server.kill();
    let _ = server.wait();
}

/// #94 seam: `--fused-binary` substitutes the supervised data daemon.
/// The fake ignores argv and RUNS — observable as a live process
/// carrying our --mount-point argument — no kernel FUSE needed, so
/// this runs in every container tier.
#[test]
fn fused_binary_seam_substitutes_the_supervised_daemon() {
    let dir = test_tempdir();
    let cmd_sock = dir.path().join("cmd.sock");
    let oracle_sock = dir.path().join("oracle.sock");
    let mnt = dir.path().join("mnt");
    std::fs::create_dir_all(&mnt).unwrap();
    let fake = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/fake-fused");
    assert!(fake.exists(), "fake-fused not built (cargo build --workspace): {}", fake.display());

    let mut server = Command::new(env!("CARGO_BIN_EXE_fuse-server"))
        .arg("--socket").arg(&cmd_sock)
        .arg("--oracle-socket").arg(&oracle_sock)
        .arg("--mount-point").arg(&mnt)
        .arg("--fused-binary").arg(&fake)
        .env("RUST_LOG", "warn")
        .spawn().expect("spawn server");
    wait_for_socket(&cmd_sock, "server");

    // the fake is alive and carries OUR mount point in its argv
    let probe = Command::new("pgrep")
        .arg("-f")
        .arg(format!("{}.*{}", fake.display(), mnt.display()))
        .output().expect("pgrep");
    let found = String::from_utf8_lossy(&probe.stdout);
    assert!(
        probe.status.success() && !found.trim().is_empty(),
        "the seam must spawn the SUBSTITUTED binary (pgrep found nothing)"
    );

    // cleanup: the fake dies with SIGTERM (default disposition)
    for pid in found.split_whitespace() {
        let _ = Command::new("kill").arg(pid).output();
    }
    let _ = server.kill();
    let _ = server.wait();
}

/// F4 (#93): the respawn APPENDS to the server log. Today it
/// truncates — the restart destroys the very log lines that would
/// explain a failed restart (observed live: restart #2's failure was
/// overwritten by nothing).
#[test]
fn restart_appends_to_the_server_log_instead_of_truncating() {
    let dir = test_tempdir();
    let cmd_sock = dir.path().join("cmd.sock");
    let oracle_sock = dir.path().join("oracle.sock");
    let log = dir.path().join("server.log");
    std::fs::create_dir_all(dir.path().join("mnt")).unwrap();
    // history from BEFORE the restart — forensics that must survive it
    std::fs::write(&log, "PRE-RESTART LOG LINE THAT MUST SURVIVE\n").unwrap();

    let mut server = Command::new(env!("CARGO_BIN_EXE_fuse-server"))
        .arg("--socket").arg(&cmd_sock)
        .arg("--oracle-socket").arg(&oracle_sock)
        .arg("--log-path").arg(&log)
        .spawn().expect("spawn server");
    wait_for_socket(&cmd_sock, "server");

    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": server.id(),
        "server_binary": env!("CARGO_BIN_EXE_fuse-server"),
        "mount_point": dir.path().join("mnt").to_string_lossy(),
        "socket": cmd_sock.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 10,
        "runtime_wrapper": null,
        "oracle_socket": oracle_sock.to_string_lossy(),
        "secrets": [],
    });
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();

    let state_os: std::ffi::OsString = dir.path().join("state.json").to_string_lossy().into_owned().into();
    let _guard = STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset_state = EnvReset::new(fuse_protocol::ENV_STATE_FILE, Some(&state_os));
    let (stdout, stderr, code) = run_client(&cmd_sock, &["restart"]);
    assert_eq!(code, 0, "restart failed: {stderr}\n{stdout}");

    let after = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        after.contains("PRE-RESTART LOG LINE THAT MUST SURVIVE"),
        "the respawn truncated the log — restart forensics destroyed, #93 F4; after: {after:?}"
    );

    if let Some(pid) = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Spawned pid ").and_then(|p| p.parse::<i32>().ok()))
    {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    let _ = server.kill();
    let _ = server.wait();
}

// ── #93 adopt-the-survivor: the REAL client flow ────────────────

/// THE user-visible pin: `fuse-client restart` does not replace the
/// data daemon. A supervision stack (speaker fake daemon), a state
/// file naming it, a real `fuse-client restart` — the SAME daemon
/// pid serves before and after; the respawned server ADOPTED it.
#[test]
fn restart_adopts_the_surviving_daemon_end_to_end() {
    let dir = test_tempdir();
    let cmd_sock = dir.path().join("cmd.sock");
    let oracle_sock = dir.path().join("oracle.sock");
    let mnt = dir.path().join("mnt");
    std::fs::create_dir_all(&mnt).unwrap();
    let fake = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/fake-fused");
    assert!(fake.exists(), "fake-fused not built: {}", fake.display());

    let mut server = Command::new(env!("CARGO_BIN_EXE_fuse-server"))
        .arg("--socket").arg(&cmd_sock)
        .arg("--oracle-socket").arg(&oracle_sock)
        .arg("--mount-point").arg(&mnt)
        .arg("--fused-binary").arg(&fake)
        .arg("--adopt-window").arg("3")
        .env("RUST_LOG", "fuse_server=info")
        .spawn().expect("spawn server");
    wait_for_socket(&cmd_sock, "server");

    // the daemon appears when the gate's window expires (fresh boot)
    let daemon_of = |pid: u32| -> bool { std::path::Path::new(&format!("/proc/{pid}/cmdline")).exists() };
    let find_daemon = || -> Option<u32> {
        let out = Command::new("pgrep")
            .arg("-f")
            .arg(format!("{}.*{}", fake.display(), mnt.display()))
            .output()
            .expect("pgrep");
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .find(|&pid| daemon_of(pid))
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let before = loop {
        if let Some(pid) = find_daemon() {
            break pid;
        }
        assert!(std::time::Instant::now() < deadline, "daemon never spawned");
        std::thread::sleep(std::time::Duration::from_millis(100));
    };

    let state = serde_json::json!({
        "version": VERSION,
        "server_pid": server.id(),
        "server_binary": env!("CARGO_BIN_EXE_fuse-server"),
        "mount_point": mnt.to_string_lossy(),
        "socket": cmd_sock.to_string_lossy(),
        "log_level": "info",
        "pending_timeout": 10,
        "runtime_wrapper": null,
        "oracle_socket": oracle_sock.to_string_lossy(),
        "secrets": [],
    });
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();

    let state_os: std::ffi::OsString = dir.path().join("state.json").to_string_lossy().into_owned().into();
    let _guard = STATE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset = EnvReset::new(fuse_protocol::ENV_STATE_FILE, Some(&state_os));
    let (stdout, stderr, code) = run_client(&cmd_sock, &["restart"]);
    assert_eq!(code, 0, "restart failed: {stderr}\n{stdout}");

    // THE assertion: same daemon, still alive, no second one.
    std::thread::sleep(std::time::Duration::from_secs(4));
    let after = find_daemon();
    assert_eq!(
        after,
        Some(before),
        "the restart must ADOPT the surviving daemon (pid {before}); \
         found {after:?} — new process spawned instead: {stderr}"
    );

    // cleanup: the respawned server (pid from stdout) + leftovers
    if let Some(pid) = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Spawned pid ").and_then(|p| p.parse::<i32>().ok()))
    {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    if let Some(pid) = after {
        let _ = Command::new("kill").arg(pid.to_string()).output();
    }
    let _ = server.kill();
    let _ = server.wait();
}

/// DIAG (probe build only — always fails): establish what a renamed
/// copy of /usr/bin/sleep does on THIS runner. The e2e regression
/// fails only when the bystander is an ELF copy of sleep; a wrapper
/// script passes. Print: sleep --version, file metadata, and the
/// bounded exec of a copied-and-renamed sleep.
#[test]
fn diag_renamed_sleep_copy() {
    if let Ok(out) = std::process::Command::new("/usr/bin/sleep").arg("--version").output() {
        eprintln!(
            "DIAG sleep --version: rc={} out={:?} err={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if let Ok(md) = std::fs::symlink_metadata("/usr/bin/sleep") {
        eprintln!("DIAG sleep metadata: {md:?}");
    }
    for (label, name) in [("renamed", "fuse-server"), ("unrenamed", "sleep")] {
        let dir = test_tempdir();
        let path = dir.path().join(name);
        std::fs::copy("/usr/bin/sleep", &path).expect("copy sleep");
        let mut child = Command::new(&path)
            .arg("120")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn copy");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while child.try_wait().expect("poll copy").is_none()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let still_running = child.try_wait().expect("re-poll copy").is_none();
        if still_running {
            let _ = child.kill();
        }
        let out = child.wait_with_output().expect("collect copy output");
        eprintln!(
            "DIAG {label} copy: still_running_after_3s={still_running} status={:?} \
             stdout={:?} stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(false, "DIAG intentional failure — read the output above");
}
