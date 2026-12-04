//! The data daemon's FUSE filesystem (MR4 transparent reads): a
//! frozen, name-keyed tree of served secrets whose file identities
//! follow host incarnations, and content that exists only as host fds
//! handed over by the policy daemon at (adjudicated) open time.
//!
//! Identity model (issue #34 MR4):
//!   path → { current fino | children }   frozen tree; names are the
//!                                        identities policy keys
//!   fino → { kdev, kino, path }          change-detection state +
//!                                        by-ino address; allocated
//!                                        from a counter, refreshed
//!                                        when the host incarnation
//!                                        changes (ESTALE the old)
//!   fh   = fd                            the kernel fd table IS the
//!                                        map: open hands an fd via
//!                                        SCM_RIGHTS, reads pread it,
//!                                        release closes it. No
//!                                        snapshot bytes anywhere.
#![cfg_attr(test, allow(unknown_lints, inline_literal))]

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Readdir/stat vocabulary.
const SEP_PATH_STR: &str = "/";
const NLINK_FILE: u32 = 1;
const NLINK_DIR: u32 = 2;
const DOT_ENTRY: &str = ".";
const DOTDOT_ENTRY: &str = "..";
/// Control-loop retry pacing.
const RETRY_PACE: Duration = Duration::from_secs(1);

use fuse_protocol::oracle::{OracleCommand, OracleReply, OracleRequest};
use fuser::{
    FileAttr, FileType, Filesystem, KernelConfig, Request, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
};
use tracing::{info, warn};

/// The fuse inode number (review: newtype pattern). Opaque to the
/// kernel and to the container — only ever minted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct FuseIno(u64);

impl FuseIno {
    const ROOT: FuseIno = FuseIno(1);
}

const TTL: Duration = Duration::from_secs(1);

/// One frozen-tree node. Files carry their CURRENT fuse inode and the
/// mode fallback Serve brought; directories are pure structure (the
/// host listing is never consulted — no scouring).
enum Node {
    File {
        fino: FuseIno,
        mode: u32,
    },
    Dir {
        /// Child names keyed by the OUTER (host) name — emptiness
        /// bookkeeping for the prune walk in `remove` (structural
        /// dirs are never visible in the flat container view).
        children: BTreeMap<String, ()>,
    },
}

/// The HOST identity a fuse inode was minted for (review: the struct
/// is the identity record, not the ino — the ino is the KEY): the
/// (device, inode) pair observed when it was minted, kept only to
/// DETECT incarnation change (stat now, compare), plus the path any
/// by-ino request needs as its address.
#[derive(Clone)]
struct FinoRecord {
    /// The host identity observed when this fino was minted, if any:
    /// a ghost (Serve without identity) has NONE — absence is Option,
    /// never an in-band (0,0) sentinel — until the first
    /// stat-on-lookup discovers one and mints a fresh fino.
    identity: Option<fuse_protocol::oracle::HostIdentity>,
    path: PathBuf,
}

pub struct StoreInner {
    /// ONE increment-only counter for every node. The only invariants
    /// the FUSE ABI puts on inodes are: root is FUSE_ROOT_ID, live
    /// inodes identify at most one node each, and a number stays bound
    /// to its node while the kernel may still reference it. A monotone
    /// counter satisfies all three trivially.
    next_fino: u64,
    /// The frozen tree, keyed by outer path ("" = root).
    tree: BTreeMap<PathBuf, Node>,
    /// Issue #47: THE outer<->inner label bijection — one map for
    /// the whole flat container view, keyed by the FULL outer path
    /// (review on #58: an off-the-shelf bimap). Root-only by
    /// construction: per-component maps were the pre-#47 nested
    /// scheme, never populated since, and their vestige (the walk in
    /// `remove` that looked like it cleaned labels) misled the
    /// seed-53 leak analysis — removed.
    root_labels: bimap::BiBTreeMap<String, String>,
    identities: HashMap<FuseIno, FinoRecord>,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self::new()
    }
}

impl StoreInner {
    fn new() -> Self {
        Self {
            next_fino: FuseIno::ROOT.0,
            tree: BTreeMap::from([(
                PathBuf::new(),
                Node::Dir {
                    children: BTreeMap::new(),
                },
            )]),
            root_labels: bimap::BiBTreeMap::new(),
            identities: HashMap::new(),
        }
    }
}

/// Mint a fresh fino for `path` with the observed host identity.
/// Numbers never repeat; a replaced incarnation gets a NEW number and
/// the old one keeps its entry (so by-ino access can distinguish
/// STALE from never-existed).
fn mint_fino(
    s: &mut StoreInner,
    path: &Path,
    identity: Option<fuse_protocol::oracle::HostIdentity>,
) -> FuseIno {
    s.next_fino += 1;
    let fino = FuseIno(s.next_fino);
    debug_assert!(
        !s.identities.contains_key(&fino),
        "fino {:?} already exists",
        fino
    );
    let _prev = s.identities.insert(
        fino,
        FinoRecord { identity, path: path.to_path_buf() },
    );
    fino
}

#[derive(Clone, Default)]
pub struct Store(Arc<Mutex<StoreInner>>);

impl Store {
    /// A secret enters the frozen tree (MR4 Serve): no content — the
    /// current fino follows the host identity, allocating a fresh one
    /// when the incarnation changed since last Serve/stat.
    ///
    /// # Panics
    /// Never in operation: the parent-chain `unreachable!()` guards
    /// an internal construction invariant (parents are dirs because
    /// this method creates them), and the store lock cannot be
    /// poisoned without a daemon bug (see the expect message).
    pub fn serve(&self, name: &str, inner: &str, mode: u32) {
        let mut s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let path = PathBuf::from(name);
        let comps: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .filter(|c| !c.is_empty())
            .collect();
        if comps.is_empty() {
            return;
        }
        // The TREE stays outer-keyed (policy and display speak outer;
        // the identity machinery walks outer paths). The CONTAINER
        // view is FLAT (review on #58): one directory, whole-path
        // hash labels — no shape to parallel, no per-level bijection,
        // no depth/fan-out leaking host layout.
        let mut prefix = PathBuf::new();
        for comp in comps.iter().take(comps.len() - 1) {
            match s.tree.get_mut(&prefix) {
                Some(Node::Dir { children, .. }) => {
                    let _new = children.insert(comp.clone(), ());
                }
                Some(Node::File { .. }) => {
                    warn!("cannot serve \"{name}\": \"{}\" is already a file", prefix.display());
                    return;
                }
                None => unreachable!("parent chain is directories by construction"),
            }
            prefix.push(comp);
            match s.tree.get(&prefix) {
                Some(Node::Dir { .. }) => {}
                Some(Node::File { .. }) => {
                    warn!("cannot serve \"{name}\": \"{}\" is already a file", prefix.display());
                    return;
                }
                None => {
                    let _prev = s.tree.insert(
                        prefix.clone(),
                        Node::Dir {
                            children: BTreeMap::new(),
                        },
                    );
                }
            }
        }
        match s.tree.get(&path) {
            // Structure only: refresh the mode, leave the fino alone —
            // incarnation change is discovered LAZILY by the next
            // stat (lookup is authoritative; open verifies against the
            // recorded identity regardless).
            Some(Node::File { .. }) => {
                let Node::File { mode: m, .. } = s
                    .tree
                    .get_mut(&path)
                    .expect("checked File in the match arm directly above")
                else {
                    unreachable!("checked File above");
                };
                *m = mode;
            }
            Some(Node::Dir { .. }) => {
                // A directory already occupies the file's path (e.g.
                // "a/b" served, then "a"): refuse loudly, keep the
                // deeper structure — NEVER panic (review blocker on
                // #57: a data-daemon crash kills the mount).
                warn!("cannot serve \"{name}\": a directory already occupies that path");
                return;
            }
            None => {
                let fino = mint_fino(&mut s, &path, None);
                let _prev = s.tree.insert(path.clone(), Node::File { fino, mode });
            }
        }
        // Flat container label: link the whole-path hash into the
        // ROOT's bijection — the only place inner names resolve.
        let last = &comps[comps.len() - 1];
        if let Some(Node::Dir { children, .. }) = s.tree.get_mut(&prefix) {
            let _new = children.insert(last.clone(), ());
        }
        {
            let labels = &mut s.root_labels;
            let outer_full = comps.join(SEP_PATH_STR);
            // A bimap is bijective by construction: insert removes the
            // previous pairing on BOTH sides (relabel is a rename),
            // and a conflicting inner label would evict the old
            // outer's binding — so check the collision FIRST, refuse.
            if let Some(existing_outer) = labels.get_by_right(inner) {
                if existing_outer != &outer_full {
                    warn!(
                        "anonymized label \"{inner}\" collides between \"{existing_outer}\" and \
                         \"{outer_full}\" — refusing the second name (never alias two secrets)"
                    );
                    return;
                }
            }
            let _old = labels.remove_by_left(&outer_full);
            let _old = labels.insert(outer_full, inner.to_string());
        }
    }

    /// # Panics
    /// Never in operation — same lock-poisoning reasoning as
    /// [`Store::serve`].
    ///
    /// Remove a secret: prune the tree node and its fino entry, then
    /// childless structural ancestors vanish with it.
    pub fn remove(&self, name: &str) {
        let mut s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let mut path = PathBuf::from(name);
        if !matches!(s.tree.get(&path), Some(Node::File { .. })) {
            return;
        }
        if let Some(Node::File { fino, .. }) = s.tree.remove(&path) {
            let _old = s.identities.remove(&fino);
        }
        // The flat view's one bijection entry, cleaned by its FULL
        // key (the seed-53 leak, found by #72's control-channel
        // fuzzer: a REMOVED secret's map entry survived and listed
        // forever).
        let _old = s.root_labels.remove_by_left(name);
        while let Some(label) = path.file_name().map(|n| n.to_string_lossy().into_owned()) {
            if !path.pop() {
                break;
            }
            let now_empty = {
                let Some(Node::Dir { children }) = s.tree.get_mut(&path) else {
                    break;
                };
                let _old = children.remove(&label);
                children.is_empty() && !path.as_os_str().is_empty()
            };
            if !now_empty {
                break;
            }
            if let Some(Node::Dir { .. }) = s.tree.remove(&path) {
                // structural dirs hold no fino
            }
        }
    }

    /// Resolve one lookup step under `parent` (FuseIno::ROOT = root).
    fn child(&self, parent: FuseIno, label: &OsStr) -> Option<(FuseIno, bool)> {
        // FLAT container view: only the ROOT has inner-labeled
        // children (one whole-path hash per secret). Nested lookups
        // do not exist — the mount is a single directory.
        if parent != FuseIno::ROOT {
            return None;
        }
        let label = label.to_string_lossy().into_owned();
        let s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let outer_full = s.root_labels.get_by_right(&label)?;
        let ino = match s.tree.get(Path::new(outer_full.as_str()))? {
            Node::File { fino, .. } => *fino,
            _ => return None,
        };
        Some((ino, false))
    }

    /// The fino table entry (identity + address) for by-ino requests.
    fn fino_record(&self, ino: FuseIno) -> Option<FinoRecord> {
        self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug").identities.get(&ino).cloned()
    }

    /// Observe a fresh host identity for a path (from Stat at
    /// lookup/getattr): same incarnation keeps the fino; a changed one
    /// mints a new number (the caller then answers ESTALE for the old
    /// ino and the new number for fresh lookups).
    fn observe(
        &self,
        path: &Path,
        identity: fuse_protocol::oracle::HostIdentity,
    ) -> Option<FuseIno> {
        let mut s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let current = match s.tree.get(path)? {
            Node::File { fino, .. } => *fino,
            _ => return None,
        };
        if s.identities.get(&current)?.identity == Some(identity) {
            return Some(current);
        }
        let nf = mint_fino(&mut s, path, Some(identity));
        let Node::File { fino, .. } = s.tree.get_mut(path)? else {
            return None;
        };
        *fino = nf;
        Some(nf)
    }

    /// The Serve-time mode fallback for a file path.
    fn mode_of(&self, path: &Path) -> Option<u32> {
        match self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug").tree.get(path)? {
            Node::File { mode, .. } => Some(*mode),
            _ => None,
        }
    }

    /// Directory listing for readdir: (fino, is_dir, label) sorted.
    /// Dir children get their fino minted on demand — a freshly
    /// served tree must list completely without prior lookups.
    fn dir_children(&self, _dir: FuseIno) -> Option<Vec<(FuseIno, bool, String)>> {
        let s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let mut out = Vec::new();
        for (outer_full, inner) in s.root_labels.iter() {
            if let Some(Node::File { fino, .. }) = s.tree.get(Path::new(outer_full.as_str())) {
                out.push((*fino, false, inner.clone()));
            }
        }
        out.sort_by(|a, b| a.2.cmp(&b.2));
        Some(out)
    }


    /// Parent directory ino for readdir's `..`.
    fn parent_of(&self, ino: FuseIno) -> Option<FuseIno> {
        if ino == FuseIno::ROOT {
            return Some(FuseIno::ROOT);
        }
        let s = self.0.lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug");
        let path = &s.identities.get(&ino)?.path;
        let mut parent = path.clone();
        let _popped = parent.pop();
        if parent.as_os_str().is_empty() {
            return Some(FuseIno::ROOT);
        }
        if let Some(Node::File { .. }) = s.tree.get(&parent) {
            return None;
        }
        // a dir's parent is a dir: reuse its fino if minted
        s.identities
            .iter()
            .find(|(_, id)| id.path == parent)
            .map(|(fino, _)| *fino)
            .or(Some(FuseIno::ROOT))
    }

    /// Count of served files (statfs).
    fn file_count(&self) -> usize {
        self.0
            .lock()
            .expect("store lock: never held across a panic — poisoning means a data-daemon bug")
            .tree
            .values()
            .filter(|n| matches!(n, Node::File { .. }))
            .count()
    }
}

// ── oracle clients ──────────────────────────────────────────────

fn send_line(sock: &str, line: &str) -> Result<UnixStream, String> {
    let mut s = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    writeln!(s, "{line}").map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    Ok(s)
}

/// Stat a secret by name: live identity + attrs, no adjudication.
///
/// # Panics
/// Never: the sole `expect` serializes an internal serde enum —
/// infallible by construction.
pub fn stat_secret(socket: &str, name: &str) -> Result<OracleReply, String> {
    let s = send_line(
        socket,
        &serde_json::to_string(&OracleRequest::Stat { name: name.into() })
            .expect("serializing Stat: internal enum, infallible"),
    )?;
    // Metadata has no pending machinery to wait out — bound it tight.
    s.set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    let mut r = BufReader::new(s);
    let _n = r.read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| e.to_string())
}

/// How long an open may wait for the policy daemon's reply.  Pendings
/// legitimately block an open for human-scale times (until grant or
/// expiry), so this is deliberately generous — but finite: a reply
/// that never comes (server thread died between reading the request
/// and answering, fd pass failed silently) must hang the reader no
/// longer than this, then surface as EIO.  Mirrors the 3600 s the
/// pre-MR4 `ask` path used.
const OPEN_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// Adjudicated open: on Allow the reply line arrives with the host fd
/// as SCM_RIGHTS ancillary data — returned as an owned descriptor.
pub fn open_secret(
    socket: &str,
    name: &str,
    pid: u32,
    kdev: fuse_protocol::oracle::KDev,
    kino: fuse_protocol::oracle::Kino,
) -> Result<(OracleReply, Option<std::os::fd::OwnedFd>), String> {
    open_secret_timeout(socket, name, pid, kdev, kino, OPEN_REPLY_TIMEOUT)
}

/// The test seam for [`open_secret`]: an explicit reply deadline.
fn open_secret_timeout(
    socket: &str,
    name: &str,
    pid: u32,
    kdev: fuse_protocol::oracle::KDev,
    kino: fuse_protocol::oracle::Kino,
    timeout: std::time::Duration,
) -> Result<(OracleReply, Option<std::os::fd::OwnedFd>), String> {
    use std::os::fd::OwnedFd;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let s = send_line(
        socket,
        &serde_json::to_string(&OracleRequest::Open { name: name.into(), pid, kdev, kino })
            .expect("serializing Open: internal enum, infallible"),
    )?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; IO_BUFFER];
    let mut cmsg_buf = nix::cmsg_space!(libc::cmsghdr, std::os::unix::io::RawFd);
    let mut iov = [std::io::IoSliceMut::new(&mut buf)];
    // SAFETY: recvmsg writes into the provided buffers only; the
    // kernel places received descriptors into duplicated fds.
    let msg =
        nix::sys::socket::recvmsg::<()>(s.as_raw_fd(), &mut iov, Some(&mut cmsg_buf), nix::sys::socket::MsgFlags::empty())
            .map_err(|e| e.to_string())?;
    let mut fd = None;
    let cmsgs = msg.cmsgs().map_err(|e| e.to_string())?;
    for c in cmsgs {
        if let nix::sys::socket::ControlMessageOwned::ScmRights(fds) = c {
            if let Some(&raw) = fds.first() {
                // SAFETY: the kernel created this descriptor for us in
                // recvmsg; taking ownership is the correct transfer.
                fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            }
        }
    }
    let n = msg.bytes;
    let line = String::from_utf8_lossy(&buf[..n]).into_owned();
    let reply: OracleReply = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
    Ok((reply, fd))
}

// ── filesystem ──────────────────────────────────────────────────

pub struct FusedFs {
    store: Store,
    oracle: String,
    /// #103 takeover: fh → host fd for opens made by the PREDECESSOR
    /// (their fd numbers arrive renumbered via SCM_RIGHTS, so the
    /// kernel's old fh numbers must resolve through this map). Empty
    /// on a fresh mount; new opens bypass it (fh = our own fd number).
    resumed_fds: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<u64, std::os::fd::OwnedFd>>>,
}

impl FusedFs {
    pub fn new(store: Store, oracle_socket: &str) -> Self {
        Self {
            store,
            oracle: oracle_socket.to_string(),
            resumed_fds: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
        }
    }

    /// Install the predecessor's open-host-fd table (#103): `fh` is
    /// the number the KERNEL still references; the fd is the
    /// renumbered dup received in the takeover batch. RELEASE closes
    /// through this map; reads by the kernel (DIRECT_IO preads go
    /// through OUR read path using fh) resolve here too.
    pub fn resume_fds(
        &mut self,
        table: impl IntoIterator<Item = (u64, std::os::fd::OwnedFd)>,
    ) {
        let mut map = self.resumed_fds
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for (fh, fd) in table {
            let _old = map.insert(fh, fd);
        }
    }

    fn file_attr(&self, ino: u64, size: u64, uid: u32, gid: u32, mode: u32) -> FileAttr {
        // Read-only view: strip every write bit, whatever the source had.
        let ro = mode & MODE_READ_MASK;
        let now = std::time::SystemTime::now();
        #[allow(deprecated)]
        FileAttr {
            ino,
            size,
            blocks: size.div_ceil(u64::from(BLOCK_SIZE)),
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::RegularFile,
            perm: ro as u16,
            nlink: NLINK_FILE,
            uid,
            gid,
            rdev: 0,
            blksize: BLOCK_SIZE,
            flags: 0,
        }
    }

    fn dir_attr(&self, ino: u64, uid: u32, gid: u32) -> FileAttr {
        let now = std::time::SystemTime::now();
        #[allow(deprecated)]
        FileAttr {
            ino,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Directory,
            perm: MODE_DIR,
            nlink: NLINK_DIR,
            uid,
            gid,
            rdev: 0,
            blksize: BLOCK_SIZE,
            flags: 0,
        }
    }
}

impl Filesystem for FusedFs {
    fn init(&mut self, _req: &Request<'_>, _config: &mut KernelConfig) -> Result<(), libc::c_int> {
        Ok(())
    }

    fn destroy(&mut self) {}

    fn lookup(&mut self, req: &Request<'_>, parent: u64, name: &std::ffi::OsStr, reply: ReplyEntry) {
        let Some((fino, is_dir)) = self.store.child(FuseIno(parent), name) else {
            tracing::info!("lookup {:?}: no such tree child", name);
            reply.error(libc::ENOENT);
            return;
        };
        if is_dir {
            reply.entry(&TTL, &self.dir_attr(fino.0, req.uid(), req.gid()), 0);
            return;
        }
        // Files: live stat decides identity AND attrs.
        let Some(id) = self.store.fino_record(fino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let name = id.path.to_string_lossy().into_owned();
        match stat_secret(&self.oracle, &name) {
            Ok(OracleReply::StatOk { kdev, kino, size, mode, regular: true }) => {
                // Keep the fino for the same incarnation; a changed
                // host file mints a new number — fresh lookups (like
                // this one) answer the NEW identity.
                let observed =
                    fuse_protocol::oracle::HostIdentity { kdev, kino };
                tracing::info!(
                    "lookup {:?}: stat ok {:?} size={size} mode={mode:o} (recorded {:?})",
                    name, observed, id.identity
                );
                if let Some(nf) = self.store.observe(&id.path, observed) {
                    let attr = self.file_attr(nf.0, size, req.uid(), req.gid(), mode);
                    reply.entry(&TTL, &attr, 0);
                } else {
                    reply.error(libc::ENOENT);
                }
            }
            Ok(other) => {
                tracing::info!("lookup {:?}: stat said {other:?}", name);
                reply.error(libc::ENOENT);
            }
            Err(e) => {
                // Server unreachable: attrs cannot be fabricated —
                // fail loudly rather than serve stale metadata.
                warn!("lookup stat failed for {name}: {e}");
                reply.error(libc::EIO);
            }
        }
    }

    fn getattr(&mut self, req: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr) {
        if ino == FuseIno::ROOT.0 {
            reply.attr(&TTL, &self.dir_attr(ino, req.uid(), req.gid()));
            return;
        }
        let Some(id) = self.store.fino_record(FuseIno(ino)) else {
            reply.error(libc::ENOENT);
            return;
        };
        if self.store.mode_of(&id.path).is_some() {
            // A file. fstat after open is authoritative: the fd pins
            // its own incarnation.
            if let Some(fh) = fh {
                // SAFETY: fstat writes into the provided zeroed struct.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let fd = fh as i32;
                // SAFETY: fh is a live descriptor this daemon issued.
                let fstat_ok = unsafe { libc::fstat(fd, &mut st) };
                if fstat_ok == 0 {
                    let attr = self.file_attr(
                        ino,
                        st.st_size as u64,
                        req.uid(),
                        req.gid(),
                        (st.st_mode & MODE_RWX) as u32,
                    );
                    reply.attr(&TTL, &attr);
                    return;
                }
            }
            // Path stat: live attrs + incarnation check.
            let name = id.path.to_string_lossy().into_owned();
            match stat_secret(&self.oracle, &name) {
                Ok(OracleReply::StatOk { kdev, kino, size, mode, regular: true }) => {
                    let observed =
                        fuse_protocol::oracle::HostIdentity { kdev, kino };
                    if id.identity != Some(observed) {
                        // The file this ino was minted for is gone (or
                        // never known — a ghost): ESTALE re-resolves,
                        // and lookup's stat mints the real identity.
                        reply.error(libc::ESTALE);
                        return;
                    }
                    let attr = self.file_attr(ino, size, req.uid(), req.gid(), mode);
                    reply.attr(&TTL, &attr);
                }
                Ok(OracleReply::Gone | OracleReply::Stale) => reply.error(libc::ESTALE),
                Ok(_) => reply.error(libc::ENOENT),
                Err(_) => reply.error(libc::EIO),
            }
        } else {
            reply.attr(&TTL, &self.dir_attr(ino, req.uid(), req.gid()));
        }
    }

    fn open(&mut self, req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        // Read-only mount.
        if flags & libc::O_ACCMODE != libc::O_RDONLY {
            reply.error(libc::EACCES);
            return;
        }
        let Some(id) = self.store.fino_record(FuseIno(ino)) else {
            reply.error(libc::ENOENT);
            return;
        };
        if self.store.mode_of(&id.path).is_none() {
            reply.error(libc::EISDIR);
            return;
        }
        let name = id.path.to_string_lossy().into_owned();
        tracing::info!(
            "open {name}: ino={ino} pid={} recorded {:?}",
            req.pid(), id.identity
        );
        let Some(identity) = id.identity else {
            // A ghost fino (served without identity, never stat'ed):
            // the kernel skipped lookup via the dcache. Force the
            // re-resolve — the lookup stat will mint a real identity.
            reply.error(libc::ESTALE);
            return;
        };
        match open_secret(&self.oracle, &name, req.pid(), identity.kdev, identity.kino) {
            Ok((OracleReply::Allow, Some(fd))) => {
                use std::os::fd::AsRawFd;
                // fh = the fd number: the kernel fd table is the map.
                reply.opened(fd.as_raw_fd() as u64, fuser::consts::FOPEN_DIRECT_IO);
                // Intentionally NOT dropped: the fd's lifetime is the
                // fh's lifetime; RELEASE closes it.
                std::mem::forget(fd);
            }
            Ok((OracleReply::Allow, None)) => reply.error(libc::EIO),
            Ok((OracleReply::Deny { errno, .. }, _)) => reply.error(errno),
            Ok((OracleReply::Stale, _)) => reply.error(libc::ESTALE),
            Ok((OracleReply::Gone, _)) => reply.error(libc::ENOENT),
            Ok((other, _)) => {
                warn!("open {name}: unexpected reply {other:?}");
                reply.error(libc::EIO);
            }
            Err(e) => {
                warn!("open {name}: oracle transport failed: {e}");
                reply.error(libc::EIO);
            }
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        // fh IS the host fd — or, for a PREDECESSOR's open (#103
        // takeover), the renumbered dup in the resumed table. Resolve
        // once; the map lock never spans a syscall.
        let resumed = {
            let map = self.resumed_fds
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            map.get(&fh).map(|owned| {
                use std::os::fd::AsRawFd as _;
                owned.as_raw_fd()
            })
        };
        let mut out = vec![0u8; size as usize];
        let mut filled = 0usize;
        while filled < size as usize {
            let fd = resumed.unwrap_or(fh as i32);
            let dst = out[filled..].as_mut_ptr() as *mut libc::c_void;
            let len = size as usize - filled;
            let at = offset + filled as i64;
            // SAFETY: pread writes only into the remaining slice.
            let n = unsafe { libc::pread(fd, dst, len, at) };
            if n < 0 {
                reply.error(libc::EIO);
                return;
            }
            if n == 0 {
                break; // EOF
            }
            filled += n as usize;
        }
        out.truncate(filled);
        reply.data(&out);
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        // A PREDECESSOR-issued fh resolves through the takeover map
        // (its fd number was renumbered in flight, #103); dropping
        // the OwnedFd closes it. Our own opens use fh = fd number.
        {
            let mut map = self.resumed_fds
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if map.remove(&fh).is_some() {
                reply.ok();
                return;
            }
        }
        // SAFETY: fh was issued by our open as a live fd.
        let fd = fh as i32;
        // SAFETY: `fd` is the kernel handle being released here.
        let _closed = unsafe { libc::close(fd) };
        reply.ok();
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(children) = self.store.dir_children(FuseIno(ino)) else {
            reply.error(libc::ENOENT);
            return;
        };
        let parent = self.store.parent_of(FuseIno(ino)).unwrap_or(FuseIno::ROOT);
        let all: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, DOT_ENTRY.into()),
            (parent.0, FileType::Directory, DOTDOT_ENTRY.into()),
        ]
        .into_iter()
        .chain(children.into_iter().map(|(i, d, n)| {
            (i.0, if d { FileType::Directory } else { FileType::RegularFile }, n)
        }))
        .collect();
        for (idx, (e_ino, kind, name)) in all.into_iter().enumerate() {
            let next_offset = (idx + 1) as i64;
            if (idx as i64) < offset {
                continue;
            }
            if reply.add(e_ino, next_offset, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        // Content sizes are live at open (no snapshots); only the
        // served-file count is known statically.
        let files = self.store.file_count() as u64 + 1;
        reply.statfs(STATFS_BLOCKS, STATFS_BLOCKS, STATFS_BLOCKS, files, STATFS_BLOCKS, BLOCK_SIZE, STATFS_NAME_MAX, BLOCK_SIZE);
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        _size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        // Read-only view: every mutation is refused.
        reply.error(libc::EPERM);
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _datasync: bool, reply: ReplyEmpty) {
        reply.error(libc::EPERM);
    }
}

// ── #103 takeover: session state serialization (schema 1) ──────

/// The daemon-side takeover session schema number. Bump when the
/// payload shape changes incompatibly; a successor that does not
/// understand the number DECLINES (never serves a half-understood
/// session).
pub const TAKEOVER_SESSION_SCHEMA: u32 = 1;

/// The serialized session: everything the successor needs to serve
/// the SAME kernel connection — the fino space (so every live inode
/// keeps meaning what it meant), the frozen tree, the label bijection
/// (#47), the identity records, and the negotiated FUSE protocol
/// version (a resumed session never sees INIT — the constructor takes
/// the version from here).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct TakeoverState {
    pub next_fino: u64,
    pub tree: Vec<TakeoverNode>,
    pub labels: Vec<(String, String)>,
    pub identities: Vec<(u64, TakeoverFinoRecord)>,
    /// The open HOST fds, in SCM_RIGHTS order: `fh` is the number the
    /// kernel still references; the fd itself arrives as
    /// payload_fd\[1 + fd_index\]. The successor maps fh → its own
    /// received fd and serves reads/closes through the map.
    pub open_fds: Vec<TakeoverOpenFd>,
    pub proto_major: u32,
    pub proto_minor: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct TakeoverNode {
    pub path: String,
    pub file: Option<TakeoverFileNode>,
    pub dir_children: Option<Vec<String>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct TakeoverFileNode {
    pub fino: u64,
    pub mode: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct TakeoverFinoRecord {
    pub identity: Option<(u64, u64)>,
    pub path: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct TakeoverOpenFd {
    pub fh: u64,
    pub fd_index: usize,
}

/// Snapshot the store as a takeover payload (schema 1). `open_fds`
/// are discovered from the PROCESS fd table: every fd that is neither
/// stdio, the /dev/fuse connection, nor one of the known oracle
/// sockets is a host secret fd whose number IS its fh (open forgot
/// the OwnedFd into the table with exactly that number).
pub fn takeover_snapshot(
    s: &StoreInner,
    exclude_fds: &[i32],
    proto_major: u32,
    proto_minor: u32,
) -> (TakeoverState, Vec<i32>) {
    let tree = s
        .tree
        .iter()
        .map(|(path, node)| TakeoverNode {
            path: path.to_string_lossy().into_owned(),
            file: match node {
                Node::File { fino, mode } => Some(TakeoverFileNode {
                    fino: fino.0,
                    mode: *mode,
                }),
                Node::Dir { .. } => None,
            },
            dir_children: match node {
                Node::Dir { children } => Some(children.keys().cloned().collect()),
                Node::File { .. } => None,
            },
        })
        .collect();
    let labels = s.root_labels.iter().map(|(o, i)| (o.clone(), i.clone())).collect();
    let identities = s
        .identities
        .iter()
        .map(|(fino, rec)| {
            (
                fino.0,
                TakeoverFinoRecord {
                    identity: rec.identity
                        .as_ref()
                        .map(|id| (id.kdev.0, id.kino.0)),
                    path: rec.path.to_string_lossy().into_owned(),
                },
            )
        })
        .collect();

    // open host fds: /proc/self/fd minus the known set. fd numbers =
    // fh values (open's contract: the forgotten OwnedFd's number).
    let mut host_fds: Vec<i32> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(PROC_SELF_FD) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(fd) = name.parse::<i32>() else { continue };
            if fd < STDIO_FD_LIMIT || exclude_fds.contains(&fd) {
                continue;
            }
            // only REAL files (host secrets); sockets/pipes/eve are
            // not transferable state (sockets cannot cross SCM_RIGHTS
            // meaningfully and belong to live connections of ours).
            let target = std::fs::read_link(format!("{PROC_SELF_FD}/{fd}"))
                .unwrap_or_default();
            let target_str = target.to_string_lossy();
            if ANON_LINK_PREFIXES
                .iter()
                .any(|pfx| fuse_protocol::prefix_filter::has_prefix(&target_str, pfx))
            {
                continue;
            }
            host_fds.push(fd);
        }
    }
    host_fds.sort();
    let open_fds = host_fds
        .iter()
        .enumerate()
        .map(|(i, &fd)| TakeoverOpenFd { fh: fd as u64, fd_index: i })
        .collect();

    (
        TakeoverState {
            next_fino: s.next_fino,
            tree,
            labels,
            identities,
            open_fds,
            proto_major,
            proto_minor,
        },
        host_fds,
    )
}

impl Store {
    /// Install a restored inner state (#103 takeover resume).
    pub fn install_restored(&self, inner: StoreInner) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = inner;
    }
}

/// Rebuild a StoreInner from a takeover payload (schema 1).
pub fn takeover_restore(state: &TakeoverState) -> Result<StoreInner, String> {
    let mut tree = std::collections::BTreeMap::new();
    let _root = tree.insert(
        std::path::PathBuf::new(),
        Node::Dir { children: std::collections::BTreeMap::new() },
    );
    for n in &state.tree {
        let path = std::path::PathBuf::from(&n.path);
        match (&n.file, &n.dir_children) {
            (Some(f), _) => {
                let _prev = tree.insert(
                    path,
                    Node::File { fino: FuseIno(f.fino), mode: f.mode },
                );
            }
            (None, Some(children)) => {
                let _prev = tree.insert(
                    path,
                    Node::Dir {
                        children: children
                            .iter()
                            .map(|c| (c.clone(), ()))
                            .collect(),
                    },
                );
            }
            (None, None) => return Err(format!("takeover node {:?} is neither file nor dir", n.path)),
        }
    }
    let mut root_labels = bimap::BiBTreeMap::new();
    for (o, i) in &state.labels {
        let _ins = root_labels.insert(o.clone(), i.clone());
    }
    let mut identities = std::collections::HashMap::new();
    for (fino, rec) in &state.identities {
        let _ins = identities.insert(
            FuseIno(*fino),
            FinoRecord {
                identity: rec.identity
                    .map(|(kdev, kino)| {
                        fuse_protocol::oracle::HostIdentity {
                            kdev: fuse_protocol::oracle::KDev(kdev),
                            kino: fuse_protocol::Kino(kino),
                        }
                    }),
                path: std::path::PathBuf::from(&rec.path),
            },
        );
    }
    Ok(StoreInner {
        next_fino: state.next_fino,
        tree,
        root_labels,
        identities,
    })
}

/// Apply one oracle control line to the store. Returns whether the
/// line was understood. Unparsable lines are LOUD — silently dropping
/// them produced the PR #37 field report: an old fuse-server upserting
/// to a newer fused left an alive-but-empty mount with no diagnostic
/// anywhere.
fn apply_control_line(store: &Store, oracle: &std::path::Path, line: &str) -> bool {
    // The Hello ack ({"type":"ok"}) shares the control stream with
    // commands — replies are not commands; consuming silently is
    // correct; flagging it as a parse failure would cry "version
    // skew" on every healthy connection (seen live in #39 triage).
    if serde_json::from_str::<OracleReply>(line.trim()).is_ok() {
        return false;
    }
    match serde_json::from_str::<OracleCommand>(line.trim()) {
        Ok(OracleCommand::Serve { name, inner, mode }) => {
            store.serve(&name, &inner, mode);
            true
        }
        Ok(OracleCommand::Remove { name }) => {
            store.remove(&name);
            true
        }
        // #103 fd handover: dup the live /dev/fuse connection fd plus
        // every open host fd, snapshot the session, ship the batch as
        // one SCM_RIGHTS message on a FRESH oracle connection. The
        // kernel connection lives while ANY fd referencing it is open
        // — our dups + the server's + the successor's carry it across
        // the swap. We keep serving until Retire.
        Ok(OracleCommand::Surrender) => {
            match surrender(store, oracle) {
                Ok(()) => info!(
                    "surrendered the mount session (fds + state) — serving until retire"
                ),
                Err(e) => warn!(
                    "surrender failed ({e}) — the restart will fall back to a fresh mount"
                ),
            }
            true
        }
        // The successor is serving on its own dups: exit cleanly (our
        // fd copies close with us; the kernel connection survives on
        // the successor's).
        Ok(OracleCommand::Retire) => {
            info!("retired by the policy daemon — exiting 0");
            std::process::exit(0);
        }
        Err(e) => {
            warn!(
                "oracle control line not understood ({e}): {line:?} — version skew between \
                 fuse-server and fused? `cargo build --workspace` refreshes both"
            );
            false
        }
    }
}

/// Perform the fd handover (#103). Returns Err when the live
/// /dev/fuse connection fd cannot be found (mock-fuse tier, or a
/// daemon not serving a real mount) — the caller degrades honestly.
fn surrender(store: &Store, oracle: &std::path::Path) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    // 1. find the live /dev/fuse fd (a REAL file, in our fd table).
    let mut fuse_fd: Option<i32> = None;
    if let Ok(entries) = std::fs::read_dir(PROC_SELF_FD) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(fd) = name.parse::<i32>() else { continue };
            if let Ok(target) = std::fs::read_link(format!("{PROC_SELF_FD}/{fd}")) {
                if target == std::path::Path::new(DEV_FUSE) {
                    fuse_fd = Some(fd);
                    break;
                }
            }
        }
    }
    let fuse_fd = fuse_fd.ok_or_else(|| format!("no live {DEV_FUSE} fd (not a real mount)"))?;
    let exclude = [fuse_fd];

    // 2. snapshot (state + discovered open host fds).
    let (state, host_fds) = {
        let inner = store
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // the negotiated protocol version: this build mounted with
        // abi-7-9, and the kernel never negotiates above the
        // daemon's offer — resuming with our compiled maximum is
        // exact.
        takeover_snapshot(
            &inner,
            &exclude,
            KERNEL_ABI_MAJOR,
            KERNEL_ABI_MINOR,
        )
    };

    // 3. dup everything (the originals live on: ours keep serving).
    use std::os::fd::FromRawFd as _;
    let mut owned: Vec<std::os::fd::OwnedFd> = Vec::with_capacity(1 + host_fds.len());
    for fd in std::iter::once(fuse_fd).chain(host_fds.iter().copied()) {
        let dup = nix_dup(fd)?;
        // SAFETY: dup is a live descriptor returned by the clone
        // above; ownership transfers to the OwnedFd.
        owned.push(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) });
    }

    // 4. fresh connection, one line + one SCM_RIGHTS batch.
    let mut conn = UnixStream::connect(oracle).map_err(|e| format!("connect oracle: {e}"))?;
    let payload = OracleRequest::SurrenderPayload {
        session_schema: TAKEOVER_SESSION_SCHEMA,
        state: serde_json::to_value(&state).map_err(|e| e.to_string())?,
    };
    let line = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let raws: Vec<i32> = owned.iter().map(|f| f.as_raw_fd()).collect();
    send_line_with_fds(&mut conn, &line, &raws)?;
    // the ack is optional; drain what arrives.
    let mut ack = String::new();
    let _rd = BufReader::new(&conn).read_line(&mut ack);
    Ok(())
}

/// dup(2) with hoisted operands (the unsafe_scope lint's one-op rule).
fn nix_dup(fd: i32) -> Result<i32, String> {
    use std::os::fd::{BorrowedFd, IntoRawFd as _};
    // SAFETY: fd is a live descriptor owned by the caller for the
    // duration of this call; the borrow ends before return.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    let dup = borrowed
        .try_clone_to_owned()
        .map_err(|e| format!("dup fd {fd}: {e}"))?;
    Ok(dup.into_raw_fd())
}

/// One line + one SCM_RIGHTS batch (the mirror of the server's
/// read-with-cmsg).
fn send_line_with_fds(
    conn: &mut UnixStream,
    line: &str,
    fds: &[std::os::fd::RawFd],
) -> Result<(), String> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd as _;
    let payload_bytes = format!("{line}\n");
    let iov = [IoSlice::new(payload_bytes.as_bytes())];
    let cmsg = [ControlMessage::ScmRights(fds)];
    let sent = sendmsg::<()>(
        conn.as_raw_fd(),
        &iov,
        &cmsg,
        MsgFlags::empty(),
        None,
    )
    .map_err(|e| format!("sendmsg: {e}"))?;
    if sent == 0 {
        return Err("sendmsg wrote nothing".into());
    }
    Ok(())
}

/// statvfs traditional values (the frozen-tree convention). The
/// block size is one thing: what `blocks` counts in AND what
/// `f_bsize`/`blksize` report — one constant, not two.
const BLOCK_SIZE: u32 = 512;
const STATFS_BLOCKS: u64 = 1_000_000;
const STATFS_NAME_MAX: u32 = 255;
/// Regular-file read-only mask for the served view.
const MODE_READ_MASK: u32 = 0o444;
/// The plain rwx mask.
const MODE_RWX: u32 = 0o777;
/// Directory mode (r-x).
const MODE_DIR: u16 = 0o555;
/// The control-wire read buffer size.
const IO_BUFFER: usize = 4096;
/// The control socket's connect timeout.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
// Necessity: the path IS the kernel's stable name (not a choice).
#[allow(unknown_lints)]
#[allow(inline_literal)]
const PROC_SELF_FD: &str = "/proc/self/fd";
// Necessity: the device path IS its stable name (not a choice).
#[allow(unknown_lints)]
#[allow(inline_literal)]
const DEV_FUSE: &str = "/dev/fuse";
/// fds below this are std streams, never host secrets.
const STDIO_FD_LIMIT: i32 = 3;
// Necessity: table form (the strings ARE the kernel's link prefixes).
#[allow(unknown_lints)]
#[allow(inline_literal)]
const ANON_LINK_PREFIXES: [&str; 3] = ["socket:", "pipe:", "anon_inode:"];
/// The kernel ABI this build offers on resume (mounts negotiate
/// abi-7-9; the kernel never negotiates above the daemon's offer).
const KERNEL_ABI_MAJOR: u32 = 7;
const KERNEL_ABI_MINOR: u32 = 9;

/// Maintain the CONTROL connection to the policy daemon: say hello,
/// then apply every Serve/Remove it pushes. Reconnects on loss.
/// Content sync no longer exists — Serve only shapes the frozen tree;
/// bytes reach readers as fds at open time.
///
/// # Panics
/// Never in operation: the `expect`s clone a live connection and
/// serialize internal enums — both infallible on a healthy loop
/// iteration; transport errors return through `Result` paths instead.
pub fn run_control_loop(store: Store, oracle_socket: String) {
    loop {
        if let Ok(conn) = UnixStream::connect(&oracle_socket) {
            let mut reader = BufReader::new(conn.try_clone().expect("clone control conn"));
            let mut w = conn;
            if writeln!(
                w,
                "{}",
                serde_json::to_string(&OracleRequest::Hello {
                    // The ORACLE axis (#109), not the workspace
                    // version: a client-only bump must not re-skin an
                    // unchanged daemon as a new dialect.
                    version: Some(fuse_protocol::ORACLE_PROTOCOL_VERSION.to_string()),
                })
                .expect("serializing Hello: internal enum, infallible")
            )
            .is_err()
            {
                std::thread::sleep(RETRY_PACE);
                continue;
            }
            let _ = w.flush();
            // Ok ack + Serve commands arrive as lines.
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _applied =
                            apply_control_line(&store, std::path::Path::new(&oracle_socket), &line);
                    }
                }
            }
        }
        std::thread::sleep(RETRY_PACE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── #103 takeover: snapshot/restore round-trips the session ──

    fn sample_inner() -> StoreInner {
        let mut s = StoreInner::new();
        let _ = mint_fino(&mut s, Path::new("api.yaml"), Some(
            fuse_protocol::oracle::HostIdentity {
                kdev: fuse_protocol::oracle::KDev(9),
                kino: fuse_protocol::oracle::Kino(77),
            },
        ));
        s
    }

    #[test]
    fn takeover_state_round_trips() {
        let inner = sample_inner();
        let (ts, _fds) = takeover_snapshot(&inner, &[], 7, 9);
        let json = serde_json::to_value(&ts).expect("serialize");
        let ts2: TakeoverState = serde_json::from_value(json).expect("deserialize");
        let restored = takeover_restore(&ts2).expect("restore");
        assert_eq!(restored.next_fino, inner.next_fino);
        assert_eq!(restored.tree.len(), inner.tree.len());
        let found = restored
            .identities
            .values()
            .any(|r| match r.identity.as_ref() {
                Some(id) => id.kdev.0 == 9 && id.kino.0 == 77,
                None => false,
            });
        assert!(found, "identity record survived the round trip");
        // proto version carried for the resumed constructor
        assert_eq!((ts.proto_major, ts.proto_minor), (7, 9));
    }

    #[test]
    fn takeover_restore_rejects_shapeless_nodes() {
        let ts = TakeoverState {
            next_fino: 1,
            tree: vec![TakeoverNode {
                path: "x".into(),
                file: None,
                dir_children: None,
            }],
            labels: vec![],
            identities: vec![],
            open_fds: vec![],
            proto_major: 7,
            proto_minor: 9,
        };
        assert!(takeover_restore(&ts).is_err());
    }

    // ── fuzz: the control channel (the real daemon code, in-process) ──

    /// splitmix64, same as the other fuzz tiers.
    struct FuzzRng(u64);
    impl FuzzRng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            z ^ (z >> 31)
        }
    }

    const FUZZ_OUTERS: &[&str] = &[
        "s", "a/b", "home/u/.config/app/auth.json", "x", "a", "deep/one/two/three/f",
        "dup", "dup", "..", "a/..", "\u{1F512}", "", "very/long/nnnnnnnnnn",
    ];

    /// One deterministic inner label per outer (like the salt would
    /// derive) — plus deliberate collision and non-parallel shapes so
    /// the refusal paths fire under fuzz too.
    fn fuzz_inner(rng: &mut FuzzRng, outer: &str) -> String {
        match rng.next() % 10 {
            0..=6 => {
                // plausible: same component count, hashed labels
                (0..outer.split('/').count())
                    .map(|_| format!("{:012x}", rng.next() & 0xFFFF_FFFF_FFFF))
                    .collect::<Vec<_>>()
                    .join("/")
            }
            7 => "COLLISION".into(),           // collides across outers
            8 => "single".into(), // non-parallel for nested outers
            _ => outer.to_string(),
        }
    }

    /// Walk the frozen tree and assert the invariants the daemon must
    /// hold NO MATTER what the control channel delivered:
    ///  1. the ROOT bijection is injective both ways (it is a bimap —
    ///     but the collision-refusal path must keep it so under chaos);
    ///  2. every served file's outer path exists in the tree;
    ///  3. no directory occupies a served file's path.
    fn assert_tree_invariants(s: &Store, seed: u64) {
        let st = s.0.lock().unwrap_or_else(|p| p.into_inner());
        let labels = &st.root_labels;
        for (outer, inner) in labels.iter() {
            let path = Path::new(outer);
            match st.tree.get(path) {
                Some(Node::File { .. }) => {}
                Some(Node::Dir { .. }) => unreachable!(
                    "seed {seed}: served outer \"{outer}\" became a directory"
                ),
                None => unreachable!(
                    "seed {seed}: bijection holds an outer \"{outer}\" that left the tree \
                     (label leak: remove did not clean the bimap)"
                ),
            }
            // Inner labels are flat whole-path hashes (issue #47): a
            // nested inner for a flat-label tree is a shape violation.
            let _ = inner;
        }
        // Injectivity by construction of bimap; assert anyway — the
        // refusal path is the thing under test.
        let mut lefts: Vec<_> = labels.iter().map(|(l, _)| l.clone()).collect();
        lefts.sort();
        let n = lefts.len();
        lefts.dedup();
        assert_eq!(lefts.len(), n, "seed {seed}: duplicate outers in the bijection");
    }

    #[test]
    fn control_channel_chaos_never_breaks_the_tree() {
        // The REAL daemon code (apply_control_line -> serve/remove and
        // the bimap bookkeeping) fed random-but-plausible control
        // lines: valid Serve shapes with hostile names, collisions,
        // non-parallel inners, Removes for names never served, acks
        // and garbage. Properties: no panic (a data-daemon crash kills
        // the mount — the #57 review blocker), and the tree invariants
        // hold after every chaos sequence.
        for seed in 0..2048u64 {
            let mut rng = FuzzRng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
            let s = Store::default();
            for _ in 0..16 {
                let line = match rng.next() % 6 {
                    0..=3 => {
                        let outer = FUZZ_OUTERS[(rng.next() % FUZZ_OUTERS.len() as u64) as usize];
                        let inner = fuzz_inner(&mut rng, outer);
                        format!(
                            "{{\"type\":\"serve\",\"name\":\"{}\",\"inner\":\"{}\",\"mode\":{}}}",
                            outer.replace('\\', "/").replace('\"', ""),
                            inner,
                            rng.next() % 512
                        )
                    }
                    4 => {
                        let outer = FUZZ_OUTERS[(rng.next() % FUZZ_OUTERS.len() as u64) as usize];
                        format!(
                            "{{\"type\":\"remove\",\"name\":\"{}\"}}",
                            outer.replace('\\', "/").replace('\"', "")
                        )
                    }
                    _ => match rng.next() % 3 {
                        0 => "{\"type\":\"ok\"}".into(),
                        1 => "{\"type\":\"serve\"}".into(), // missing fields
                        _ => String::from_utf8_lossy(&[(rng.next() % 256) as u8; 6]).into_owned(),
                    },
                };
                let _ = apply_control_line(&s, std::path::Path::new("/nonexistent-oracle"), &line);
            }
            assert_tree_invariants(&s, seed);
        }
    }

    #[test]
    fn removed_secrets_root_bijection_entry_is_gone() {
        // The seed-53 regression, pinned at its observable surface:
        // the ROOT bijection the map walks. A leaked entry there
        // lists a REMOVED secret forever. (child() cross-checks the
        // tree and self-heals — asserting through it would be
        // vacuous, the #50 lesson.)
        let s = Store::default();
        s.serve("deep/one/two/three/f", "abcd", 0o400);
        assert_eq!(
            s.0.lock().unwrap().root_labels.get_by_left("deep/one/two/three/f").map(String::as_str),
            Some("abcd")
        );
        s.remove("deep/one/two/three/f");
        assert!(
            s.0.lock().unwrap().root_labels.get_by_left("deep/one/two/three/f").is_none(),
            "a removed secret's bijection entry leaked (stale in the map)"
        );
    }

    #[test]
    fn container_speaks_inner_labels_only() {
        // Issue #47 + review on #58 (flat): the container view is ONE
        // directory of whole-path hashes; outer components never
        // resolve, nested lookups do not exist.
        let s = Store::default();
        s.serve("var/home/jonas/git.netrc", "ab12cd34ef56", 0o400);
        let (_f, is_dir) = s.child(FuseIno::ROOT, OsStr::new("ab12cd34ef56")).unwrap();
        assert!(!is_dir);
        assert!(s.child(FuseIno::ROOT, OsStr::new("var")).is_none());
        // readdir: flat inner labels only
        let root = s.dir_children(FuseIno::ROOT).unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].2, "ab12cd34ef56");
    }

    #[test]
    fn inner_label_collision_is_refused() {
        // Same flat hash for two outers: the second name is refused,
        // the first keeps its mapping — never alias two secrets.
        let s = Store::default();
        s.serve("one", "dupe", 0o400);
        s.serve("two", "dupe", 0o400);
        let root = s.dir_children(FuseIno::ROOT).unwrap();
        assert_eq!(root.len(), 1, "collision refused, no aliasing: {root:?}");
    }

    #[test]
    fn nested_outer_paths_serve_flat() {
        let s = Store::default();
        s.serve("home/u/auth.json", "aa11", 0o400);
        s.serve("home/u/keys/token", "bb22", 0o400);
        let root = s.dir_children(FuseIno::ROOT).unwrap();
        let labels: Vec<&str> = root.iter().map(|(_, _, n)| n.as_str()).collect();
        assert_eq!(labels, ["aa11", "bb22"], "one flat directory");
        // both resolve
        assert!(s.child(FuseIno::ROOT, OsStr::new("aa11")).is_some());
        assert!(s.child(FuseIno::ROOT, OsStr::new("bb22")).is_some());
    }

    #[test]
    fn re_serve_with_a_new_label_relabels_without_fino_churn() {
        // Serve carries structure only: a new inner LABEL (e.g. salt
        // rotation) is a rename in the container view, not an
        // incarnation change — stat-on-lookup owns identity (see
        // observe_refreshes_identity_on_lookup).
        let s = Store::default();
        s.serve("a/x", "x1", 0o400);
        let x1 = s.child(FuseIno::ROOT, OsStr::new("x1")).unwrap().0;
        s.serve("a/x", "x2", 0o400);
        assert!(s.child(FuseIno::ROOT, OsStr::new("x1")).is_none(), "old label gone");
        let x2 = s.child(FuseIno::ROOT, OsStr::new("x2")).unwrap().0;
        assert_eq!(x1, x2, "relabel is not an incarnation change");
    }

    #[test]
    fn same_incarnation_keeps_its_fino() {
        let s = Store::default();
        s.serve("a/x", "x1", 0o400);
        s.serve("a/x", "x1", 0o400);
        let x1 = s.child(FuseIno::ROOT, OsStr::new("x1")).unwrap().0;
        let x2 = s.child(FuseIno::ROOT, OsStr::new("x1")).unwrap().0;
        assert_eq!(x1, x2, "no churn without an incarnation change");
    }

    #[test]
    fn observe_refreshes_identity_on_lookup() {
        let s = Store::default();
        s.serve("a/x", "x1", 0o400);
        let x1 = s.child(FuseIno::ROOT, OsStr::new("x1")).unwrap().0;
        // lookup observed a replaced file: new fino for the path
        let x2 = s.observe(Path::new("a/x"), fuse_protocol::oracle::HostIdentity {
            kdev: fuse_protocol::KDev(52),
            kino: fuse_protocol::Kino(777),
        }).unwrap();
        assert_ne!(x1, x2);
        let x3 = s.child(FuseIno::ROOT, OsStr::new("x1")).unwrap().0;
        assert_eq!(x2, x3, "the tree now answers the new identity");
    }

    #[test]
    fn remove_prunes_the_tree_and_childless_ancestors() {
        let s = Store::default();
        s.serve("a/b/c.txt", "c1", 0o400);
        assert_eq!(s.dir_children(FuseIno::ROOT).unwrap().len(), 1);
        s.remove("a/b/c.txt");
        assert!(s.dir_children(FuseIno::ROOT).unwrap().is_empty(), "empty trees vanish");
    }

    #[test]
    fn control_line_replies_are_acks_not_garbage() {
        // The Hello ack shares the control stream with commands. It is
        // a REPLY — consuming it silently is correct; flagging it as a
        // parse failure would cry "version skew" on every healthy
        // connection (seen live while reproducing #39).
        let s = Store::default();
        assert!(!apply_control_line(&s, std::path::Path::new("/nonexistent-oracle"), r#"{"type":"ok"}"#));
    }

    #[test]
    fn finos_are_unique_and_monotone() {
        let s = Store::default();
        let mut seen: Vec<FuseIno> = Vec::new();
        for i in 0..6u64 {
            let name = format!("f{i}.txt");
            s.serve(&name, &name, 0o400);
            let f = s.child(FuseIno::ROOT, OsStr::new(&name)).unwrap().0;
            assert!(!seen.contains(&f), "fino repeated: {f:?}");
            if let Some(&max) = seen.iter().max() {
                assert!(f.0 > max.0);
            }
            seen.push(f);
        }
    }

    fn tmp_listener(tag: &str) -> std::os::unix::net::UnixListener {
        let dir = std::env::temp_dir().join(format!("fused-open-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("o.sock");
        let _ = std::fs::remove_file(&path);
        std::os::unix::net::UnixListener::bind(&path).unwrap()
    }

    #[test]
    fn open_secret_does_not_hang_when_no_reply_ever_comes() {
        // PR #48 review finding, reproduced: a reply that never comes
        // — the server thread dies between reading the request and
        // answering, or the SCM_RIGHTS sendmsg fails silently — used
        // to block the reader's open FOREVER (no read timeout on the
        // connection). A listener that accepts and reads but never
        // answers must yield an error within the deadline instead.
        let listener = tmp_listener("hang");
        let path = listener.local_addr().unwrap().as_pathname().unwrap().to_path_buf();
        // Accept, swallow the request, then never answer and never
        // close — the worst case.
        let _worst_case_peer = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut line = String::new();
                let _ = std::io::BufRead::read_line(
                    &mut std::io::BufReader::new(&mut conn),
                    &mut line,
                );
                std::thread::sleep(std::time::Duration::from_secs(300));
            }
        });
        let start = std::time::Instant::now();
        let r = open_secret_timeout(
            path.to_str().unwrap(),
            "s.yaml",
            7,
            fuse_protocol::oracle::KDev(1),
            fuse_protocol::oracle::Kino(2),
            std::time::Duration::from_millis(200),
        );
        assert!(r.is_err(), "a lost reply must surface as an error, got: {r:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "the error must arrive at the deadline, not hang"
        );
    }

    #[test]
    fn open_secret_maps_eof_to_error_not_hang() {
        // The server closes after reading without answering (crashed
        // mid-adjudication): the empty reply must be an error, never a
        // hang — the production caller maps it to EIO.
        let listener = tmp_listener("eof");
        let path = listener.local_addr().unwrap().as_pathname().unwrap().to_path_buf();
        let _worst_case_peer = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut line = String::new();
                let _ = std::io::BufRead::read_line(
                    &mut std::io::BufReader::new(&mut conn),
                    &mut line,
                );
                drop(conn);
            }
        });
        let r = open_secret_timeout(
            path.to_str().unwrap(),
            "s.yaml",
            7,
            fuse_protocol::oracle::KDev(1),
            fuse_protocol::oracle::Kino(2),
            std::time::Duration::from_secs(5),
        );
        assert!(r.is_err(), "EOF with no reply line must be an error, got: {r:?}");
    }
}

#[cfg(test)]
mod hello_axis_tests {
    use fuse_protocol::oracle::OracleRequest;
    use fuse_protocol::ORACLE_PROTOCOL_VERSION;

    /// Issue #109: the Hello's version field is the ORACLE-dialect
    /// axis, NOT the workspace version — a client-only bump (which
    /// moves only `VERSION`) must not re-skin an unchanged daemon as
    /// a new dialect.  Under the pre-split code (Hello carrying
    /// `VERSION`) this test fails by construction.
    #[test]
    fn hello_carries_the_oracle_axis_not_the_workspace_version() {
        let wire = serde_json::to_string(&OracleRequest::Hello {
            version: Some(fuse_protocol::ORACLE_PROTOCOL_VERSION.to_string()),
        })
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(
            v["version"].as_str().unwrap(),
            ORACLE_PROTOCOL_VERSION,
            "the Hello dialect field keys on the oracle axis"
        );
    }

    /// The two axes are independent constants; at the split they are
    /// value-equal by design (compat with every same-vintage deploy),
    /// so pin IDENTITY, not inequality: the senders must reference
    /// THIS constant (compile-checked) and the value is its own.
    #[test]
    fn oracle_axis_is_its_own_constant() {
        // Not env-derived: the axis is hand-versioned dialect history.
        assert_eq!(ORACLE_PROTOCOL_VERSION, "0.34.0");
    }
}
