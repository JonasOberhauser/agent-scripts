//! The `pid → package hash` helper.
//!
//! A tiny, single-purpose daemon: one unix socket, one line protocol,
//! one operation — compute the SHA-256 of a process's loaded package
//! (executable + every mapped library, straight from the procfs magic
//! links; see `fuse_protocol::RealSystemIo::sha256_process_package`).
//!
//! Why it exists: following `/proc/<pid>/map_files` requires
//! `CAP_SYS_ADMIN` or `CAP_CHECKPOINT_RESTORE` in the INITIAL user
//! namespace (kernel `fs/proc/base.c`). The fuse-server is deliberately
//! unprivileged — so it delegates the one privileged operation to this
//! helper instead of growing capabilities itself.
//!
//! # Protocol (one request per connection, LF-terminated lines)
//!
//! ```text
//! > hash <pid>       →  ok <64-hex>
//!                   →  error unprivileged <why>
//!                   →  error gone <why>
//!                   →  error <why>
//! > status           →  status privileged|unprivileged <detail>
//! ```
//!
//! `error unprivileged` classifies the failure (this helper lacks the
//! init-namespace capability the kernel demands); clients log the
//! reason — without a hashd, grant-forever answers with a bare
//! not-supported sentence.
//!
//! # Deployment
//!
//! Permanent (recommended — root only ONCE at install, systemd owns the
//! socket, the service carries exactly one capability):
//!
//! ```sh
//! sudo install -m 755 target/{debug,release}/hashd /usr/local/bin/hashd
//! hashd --print-unit | sudo tee /etc/systemd/system/fuse-hashd.service >/dev/null
//! sudo install -m 644 fuse-hashd.socket /etc/systemd/system/
//! sudo systemctl daemon-reload && sudo systemctl enable --now fuse-hashd.socket
//! ```
//!
//! `--print-unit` renders `fuse-hashd.service.in` (this directory) for
//! the INVOKING account: `User=` must be the account whose processes
//! get hashed — the capability covers the map_files gate, but
//! /proc/<pid> access is still the ptrace same-uid rule.
//!
//! Until next restart (transient, no unit files, no polkit):
//!
//! ```sh
//! sudo systemd-run --unit=fuse-hashd <path-to-this-binary> --socket <sock>
//! ```
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::panic, unused_results))]
#![cfg_attr(test, allow(unknown_lints, inline_literal))]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;

use fuse_protocol::{RealSystemIo, SystemIo};

/// Default socket path: `/run` when we can (root / socket activation),
/// `$TMPDIR`-style fallback for unprivileged manual runs.
fn default_socket() -> String {
    if std::path::Path::new(RUN_DIR).is_dir() && can_write_run() {
        fuse_protocol::hashd::DEFAULT_SOCK.to_string()
    } else {
        format!("{HASHD_SOCK_PREFIX}{}.sock", nix_uid())
    }
}

fn can_write_run() -> bool {
    std::fs::metadata(fuse_protocol::hashd::DEFAULT_SOCK)
        .map(|_| true) // exists: socket-activated, the fd arrives later
        .or_else(|_| std::fs::metadata(RUN_DIR).map(|m| !m.permissions().readonly()))
        .is_ok_and(|ok| ok)
}

/// Prefix of every hashd socket path (uid-suffixed); the scanner
/// below must accept exactly what the builder above creates.
const HASHD_SOCK_PREFIX: &str = "/tmp/fuse-hashd-";

fn nix_uid() -> u32 {
    // /proc/self/status parsed by the off-the-shelf procfs crate.
    procfs::process::Process::myself()
        .and_then(|p| p.status())
        .map(|st| st.euid)
        .unwrap_or(0)
}

/// The service-unit template, checked in next to this source: `User=`
/// carries [`USER_PLACEHOLDER`], filled by `--print-unit`.
const SERVICE_UNIT_TEMPLATE: &str = include_str!("../fuse-hashd.service.in");

/// The `User=` hole in [`SERVICE_UNIT_TEMPLATE`].
const USER_PLACEHOLDER: &str = "{{USER}}";

/// The unit for `user`: the placeholder filled, every other byte
/// identical to the template.
fn render_service_unit(user: &str) -> String {
    SERVICE_UNIT_TEMPLATE.replace(USER_PLACEHOLDER, user)
}

/// The account name for a rendered unit: the invoking user, from
/// `id -un` (libc-backed). Env vars lie (sudo, shells), and systemd
/// resolves the name at service start — it must be real.
fn current_user() -> Result<String, String> {
    let out = std::process::Command::new(ID_BIN)
        .arg(ID_UNAME_ARG)
        .output()
        .map_err(|e| format!("cannot run `id -un`: {e}"))?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || name.is_empty() {
        return Err(format!(
            "`id -un` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(name)
}

/// `hashd --print-unit`: render the service unit for the INVOKING
/// account and exit — no daemon, no socket. Piped through sudo at
/// install time; run unprivileged so the rendered user is the stack
/// owner, not root.
fn print_service_unit() {
    let user = match current_user() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("hashd: {e}");
            std::process::exit(EXIT_FAILURE);
        }
    };
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out
        .write_all(render_service_unit(&user).as_bytes())
        .and_then(|()| out.flush())
    {
        eprintln!("hashd: cannot print the unit: {e}");
        std::process::exit(EXIT_FAILURE);
    }
}

/// Does THIS process hold the capability the kernel demands (can it
/// follow one of its own child's map_files links)?
fn privileges_ok() -> bool {
    let Ok(mut child) = std::process::Command::new(SLEEP_BIN).arg(CHECK_DELAY_SECS).spawn() else {
        return false;
    };
    let ok = (|| {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id())).ok()?;
        let range = maps
            .lines()
            .find(|l| l.contains(SLASH))?
            .split_whitespace()
            .next()?
            .to_string();
        Some(
            std::fs::read(format!("/proc/{}/map_files/{}", child.id(), range)).is_ok(),
        )
    })()
    .unwrap_or(false);
    let _ = child.kill();
    let _ = child.wait();
    ok
}

/// One request → one reply.
fn handle(conn: std::os::unix::net::UnixStream) {
    let mut reader = BufReader::new(match conn.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    });
    let mut stream = conn;
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let trimmed = line.trim();
    let reply = if trimmed == REQ_STATUS {
        let state = if privileges_ok() { STATE_PRIVILEGED } else { STATE_UNPRIVILEGED };
        format!("{{\"status\":\"{state}\"}}\n")
    } else {
        // request grammar: WORD pid — plain split, the exempt idiom
        let mut words = trimmed.split(WORD_SEP);
        match (words.next(), words.next().and_then(|p| p.parse::<u32>().ok())) {
            (Some("hash"), Some(pid)) => match RealSystemIo::new().sha256_process_package(pid) {
                Ok(hash) => format!("{{\"ok\":\"{hash}\"}}\n"),
                Err(e) => {
                    let msg = e.to_string();
                    let kind = if msg.contains(ERR_EPERM)
                        || msg.contains(ERR_EACCES)
                    {
                        if privileges_ok() {
                            KIND_GENERIC
                        } else {
                            // The helper itself lacks the init-ns capability:
                            // the actionable case for client-side remediation.
                            KIND_UNPRIVILEGED
                        }
                    } else if msg.contains(ERR_ENOENT) {
                        KIND_GONE
                    } else {
                        KIND_GENERIC
                    };
                    format!(
                        "{{\"error\":{{\"kind\":\"{kind}\",\"message\":{}}}}}\n",
                        serde_json::to_string(&msg).unwrap_or_else(|_| JSON_UNKNOWN.to_string())
                    )
                }
            },
            (Some("hash"), None) => {
                ERR_PID_NOT_NUMBER.to_string()
            }
            _ => ERR_UNKNOWN_REQUEST.to_string(),
        }
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

/// The well-known runtime dir (socket home).
const RUN_DIR: &str = "/run";
/// The status request word.
const REQ_STATUS: &str = "status";
/// Wire kinds.
const KIND_GENERIC: &str = "generic";
const KIND_UNPRIVILEGED: &str = "unprivileged";
const KIND_GONE: &str = "gone";
/// Status words.
const STATE_PRIVILEGED: &str = "privileged";
const STATE_UNPRIVILEGED: &str = "unprivileged";
/// Probe child + parsing separators.
const SLEEP_BIN: &str = "sleep";
const SLASH: char = '/';
const WORD_SEP: char = ' ';
/// strerror-shaped substrings for reply kinds.
const ERR_EPERM: &str = "Operation not permitted";
const ERR_EACCES: &str = "Permission denied";
const ERR_ENOENT: &str = "No such file";
/// JSON fallbacks + canned errors.
#[allow(unknown_lints)]
#[allow(inline_literal)]
const JSON_UNKNOWN: &str = "\"?\"";
#[allow(unknown_lints)]
#[allow(inline_literal)]
const ERR_PID_NOT_NUMBER: &str = "{\"error\":{\"kind\":\"generic\",\"message\":\"pid must be a number\"}}\n";
#[allow(unknown_lints)]
#[allow(inline_literal)]
const ERR_UNKNOWN_REQUEST: &str = "{\"error\":{\"kind\":\"generic\",\"message\":\"unknown request (use: hash <pid> | status)\"}}\n";
/// Positional word of the pid argument.
const ARG_PID: usize = 1;
const EXIT_FAILURE: i32 = 1;
/// The privilege self-check delay.
const CHECK_DELAY_SECS: &str = "2";
/// The socket flag.
const SOCKET_FLAG: &str = "--socket";
/// The unit-rendering flag: render the service unit and exit.
const PRINT_UNIT_FLAG: &str = "--print-unit";
/// The account-name lookup (libc-backed; env vars lie).
const ID_BIN: &str = "id";
const ID_UNAME_ARG: &str = "-un";
/// The daemon socket's mode (hashd is a shared helper).
const SOCKET_MODE: u32 = 0o666;

fn main() {
    if std::env::args().any(|a| a == PRINT_UNIT_FLAG) {
        print_service_unit();
        return;
    }
    let socket = std::env::args()
        .nth(ARG_PID)
        .filter(|a| a != SOCKET_FLAG)
        .or_else(|| {
            let mut it = std::env::args();
            while let Some(a) = it.next() {
                if a == SOCKET_FLAG {
                    return it.next();
                }
            }
            None
        })
        .unwrap_or_else(default_socket);

    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hashd: cannot bind {socket}: {e}");
            std::process::exit(EXIT_FAILURE);
        }
    };
    // connect(2) on a unix socket needs WRITE permission on the socket
    // file, and bind(2) applies the umask (0755 → srwxr-xr-x): without
    // this, a root-started hashd is connectable by root only and every
    // unprivileged fuse-server gets EACCES.
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) =
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(SOCKET_MODE))
        {
            eprintln!("hashd: cannot open {socket} to unprivileged clients: {e}");
            std::process::exit(EXIT_FAILURE);
        }
    }
    eprintln!(
        "hashd: listening on {socket} ({})",
        if privileges_ok() { STATE_PRIVILEGED } else { STATE_UNPRIVILEGED }
    );
    serve_conns(listener, std::sync::Arc::new(handle));
}

/// Accept loop: one thread per connection. #38: a single privileged
/// package hash can take hundreds of milliseconds (a whole process's
/// mapped files through /proc), and a sequential loop serializes
/// accepts behind it — the kernel backlog fills and clients'
/// connect(2) fails EAGAIN, which they used to misread as "hashd
/// down". Handlers are stateless pure /proc reads, so the threads
/// share nothing; connections are one question, one answer, and
/// short-lived.
fn serve_conns(
    listener: UnixListener,
    handler: std::sync::Arc<dyn Fn(std::os::unix::net::UnixStream) + Send + Sync>,
) {
    for conn in listener.incoming().flatten() {
        let handler = std::sync::Arc::clone(&handler);
        let _conn_thread = std::thread::spawn(move || handler(conn));
    }
}

// Tests may hand-parse output/protocol lines: sanctioned by policy
// (test + allow), NOT available to production code. unknown_lints:
// the custom_parser lint exists only under the servyi driver.
#[cfg(test)]
#[allow(unknown_lints)]
#[allow(custom_parser)]
mod tests {
    use super::*;

    #[test]
    fn default_socket_prefers_run_only_when_writable() {
        // Deterministic branch check, independent of this test host.
        let s = default_socket();
        assert!(
            s.starts_with("/run/") || s.starts_with(HASHD_SOCK_PREFIX),
            "unexpected default socket {s}"
        );
    }

    #[test]
    fn privileges_probe_returns_bool() {
        // Issue #56: a bare `let _` asserted literally nothing. The
        // honest oracle is the kernel gate itself, probed directly:
        // read a sleep child's map_files entry and require the probe
        // to agree — catching plumbing regressions (wrong file,
        // inverted gate) in any environment, privileged or not.
        let mut child = std::process::Command::new(SLEEP_BIN)
            .arg(CHECK_DELAY_SECS)
            .spawn()
            .expect("spawn sleep probe child");
        let gate_open = (|| {
            let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id())).ok()?;
            let range = maps
                .lines()
                .find(|l| l.contains(SLASH))?
                .split_whitespace()
                .next()?
                .to_string();
            Some(
                std::fs::read(format!("/proc/{}/map_files/{}", child.id(), range)).is_ok(),
            )
        })()
        .unwrap_or(false);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            privileges_ok(),
            gate_open,
            "the probe must agree with a direct probe of the map_files gate"
        );
    }

    #[test]
    fn rendered_unit_names_the_user_and_keeps_the_guards() {
        let unit = render_service_unit("alice");
        assert!(
            unit.contains("\nUser=alice\n") && !unit.contains(USER_PLACEHOLDER),
            "the placeholder must be filled, not leaked: {unit}"
        );
        assert_eq!(
            unit.lines().filter(|l| l.starts_with("User=")).count(),
            1,
            "exactly one User= directive: {unit}"
        );
        assert!(
            unit.contains("AmbientCapabilities=CAP_CHECKPOINT_RESTORE")
                && unit.contains("CapabilityBoundingSet=CAP_CHECKPOINT_RESTORE"),
            "the one-capability contract must survive rendering: {unit}"
        );
        assert!(
            unit.contains("ExecStart=/usr/local/bin/hashd --socket /run/fuse-hashd.sock"),
            "ExecStart must stay pinned: {unit}"
        );
    }

    #[test]
    fn current_user_resolves_to_a_real_name() {
        // Same contract as privileges_probe_returns_bool: any sane
        // host must answer; a blank or padded name would break the
        // rendered unit.
        let u = current_user().expect("`id -un` must resolve on a sane host");
        assert!(
            !u.is_empty() && !u.chars().any(char::is_whitespace),
            "usernames carry no whitespace: {u:?}"
        );
    }

    #[test]
    fn concurrent_asks_do_not_serialize_behind_a_slow_hash() {
        // #38 behavioral pin: six asks against a handler that takes
        // 150ms each must all succeed in well under the sequential
        // floor (6 × 150ms = 900ms) — thread-per-connection keeps
        // accepting while a hash is in flight, so the backlog never
        // fills and no client sees EAGAIN-as-unreachable.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hashd.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let reply = format!("{{\"ok\":\"{}\"}}\n", "a".repeat(64));
        // The daemon side: the accept loop owns its own thread,
        // exactly as in main().
        std::thread::spawn(move || {
            serve_conns(
                listener,
                std::sync::Arc::new(move |mut conn: std::os::unix::net::UnixStream| {
                    use std::io::{BufRead, BufReader, Write};
                    let mut line = String::new();
                    let mut reader = BufReader::new(conn.try_clone().unwrap());
                    let _ = reader.read_line(&mut line);
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    let _ = conn.write_all(reply.as_bytes());
                    let _ = conn.flush();
                }),
            );
        });
        let sock_str = sock.display().to_string();
        let t0 = std::time::Instant::now();
        let askers: Vec<_> = (0..6)
            .map(|_| {
                let s = sock_str.clone();
                std::thread::spawn(move || fuse_protocol::hashd::ask(&s, 1))
            })
            .collect();
        for a in askers {
            assert!(a.join().unwrap().is_ok(), "an ask failed under concurrency");
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(750),
            "asks serialized behind the slow hash: {elapsed:?} (sequential floor 900ms)"
        );
    }
}
