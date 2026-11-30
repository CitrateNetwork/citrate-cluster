//! citrate-cluster daemon — the library.
//!
//! HUP-S8.4: one daemon process serves every group the device belongs to. Each group has its own
//! session, its own admission state and (on the libp2p path) its own swarm, built on demand by a
//! per-group transport factory; nothing a request does to one group touches another.
//!
//! Owns one [`cluster_core::ClusterSession`] per group (the admission gate + the transport), and maps
//! the loopback JSON IPC ([`ipc`]) onto it. The daemon never re-derives group membership — the client
//! feeds the roster (which comes from the comms daemon) via `SetRoster`, and the daemon reconciles
//! the mesh: it evicts newly-unauthorized peers and admits a peer only when the transport reports it
//! connected AND cluster-core admits it. The RBAC→network boundary is enforced HERE, on every
//! connection, by [`cluster_core`] — the transport can never mesh a peer the roster does not allow.

use std::collections::{BTreeSet, HashMap};

use cluster_core::device::{device_roster, effective_roster, DeviceRegistry};
use cluster_core::ClusterSession;

pub mod devices;
pub mod group_key;
pub mod ipc;
pub mod libp2p_transport;
pub mod pq_inner;
pub mod private_only;
pub mod relay_node;
pub mod server;
pub mod transport;

use devices::{
    describe_rejection, DeviceLinkWire, Eip191Verifier, MemberDevicesWire, RevocationWire,
};
use ipc::{MeshMessage, PeerView};
use transport::MeshTransport;

/// PBA-L6b-020: the most CIDs a group's co-pinned shared set holds. Past this, newly received co-pins
/// are dropped and a local `ShareFile` of a new CID is refused, so a flooding peer cannot grow the
/// daemon's memory (or the `Status` line) without bound. `SharedFiles` pages through the set.
pub const MAX_SHARED_FILES: usize = 4096;

/// PBA-L6b-020: the largest page `SharedFiles` returns in one response.
pub const MAX_SHARED_FILES_PAGE: usize = 1024;

/// HUP-S8.4: the most groups one daemon serves at once. On the libp2p path each group is a swarm
/// with its own listen port, so this bounds the sockets and tasks a client can make the daemon
/// open. PENDING OWNER SIGN-OFF.
pub const MAX_GROUPS: usize = 32;

/// HUP-S8.4: builds a group's transport. Takes the group id (the libp2p factory derives the topic,
/// Noise prologue and listen port from it) and may fail (a port, a runtime); the failure becomes the
/// request's error and no session is created.
pub type TransportFactory<T> = Box<dyn Fn(&str) -> Result<T, String> + Send>;

/// CL-B-007: refuse to read a secret file (the seed, the bearer) unless it is `0600` and owned by the
/// daemon's own uid. A packaging bug, a `umask 0` service manager, or a client that writes the file
/// before `chmod`-ing it otherwise leaves the 32-byte cluster identity secret (or the bearer)
/// readable by every local user while the daemon starts happily and reports healthy. Fails closed.
#[cfg(unix)]
pub fn assert_secure_file(path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path).map_err(|e| format!("stat secret file {path}: {e}"))?;
    let mode = md.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "secret file {path} is group/world-accessible (mode {mode:04o}); it must be 0600 — fail closed"
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err(format!(
            "secret file {path} is owned by uid {} not the daemon's uid {euid} — fail closed",
            md.uid()
        ));
    }
    Ok(())
}

/// Non-unix fallback: no POSIX mode/owner to check.
#[cfg(not(unix))]
pub fn assert_secure_file(_path: &str) -> Result<(), String> {
    Ok(())
}

/// Largest secret file (hex seed / bearer) the daemon will read. Both are well under 1 KiB.
pub const MAX_SECRET_FILE: u64 = 4096;

/// Read a secret file (the seed, the bearer) safely — the PBA-L6b-022 class applied here (R2 variant
/// sweep). `assert_secure_file` + `read_to_string` was stat-then-read by PATH: a symlink swapped in
/// after the stat, a FIFO (blocks forever / unbounded) or a huge file were all read. This opens once
/// with `O_NOFOLLOW | O_NONBLOCK`, checks the OPEN fd (regular file, 0600-or-stricter, owned by us)
/// and reads at most [`MAX_SECRET_FILE`] bytes. The contents are wiped on drop. Fails closed.
#[cfg(unix)]
pub fn read_secret_file(path: &str) -> Result<zeroize::Zeroizing<String>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open secret file {path}: {e} (symlinks are refused)"))?;
    let md = f
        .metadata()
        .map_err(|e| format!("stat secret file {path}: {e}"))?;
    if !md.file_type().is_file() {
        return Err(format!(
            "secret file {path} is not a regular file — fail closed"
        ));
    }
    let mode = md.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "secret file {path} is group/world-accessible (mode {mode:04o}); it must be 0600 — fail closed"
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err(format!(
            "secret file {path} is owned by uid {} not the daemon's uid {euid} — fail closed",
            md.uid()
        ));
    }
    read_capped(f, path)
}

/// Non-unix: no mode/owner/symlink semantics to check; the size cap still applies.
#[cfg(not(unix))]
pub fn read_secret_file(path: &str) -> Result<zeroize::Zeroizing<String>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("open secret file {path}: {e}"))?;
    read_capped(f, path)
}

fn read_capped(f: std::fs::File, path: &str) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read;
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    f.take(MAX_SECRET_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading secret file {path}: {e}"))?;
    if buf.len() as u64 > MAX_SECRET_FILE {
        return Err(format!(
            "secret file {path} exceeds {MAX_SECRET_FILE} bytes — fail closed"
        ));
    }
    let s = std::str::from_utf8(&buf).map_err(|_| format!("secret file {path} is not UTF-8"))?;
    Ok(zeroize::Zeroizing::new(s.to_string()))
}

/// The daemon: this node's address + a session per group.
pub struct ClusterDaemon<T: MeshTransport> {
    /// This node's canonical member address (its comms/cluster identity — the gossipsub sender).
    self_address: String,
    /// Factory for a fresh per-group transport (the libp2p impl opens a swarm per group topic).
    make_transport: TransportFactory<T>,
    /// CL-B-002: when `Some(g)`, this daemon is pinned to the single group `g` and REFUSES every
    /// other group id. Originally the libp2p factory carried no group id, so a second group would
    /// have built another swarm on the SAME topic, port and PeerId. HUP-S8.4 fixed the cause (the
    /// factory now receives the group id and derives topic, Noise prologue and port from it), so
    /// the pin is only the operator's choice (`CITRATE_CLUSTER_GROUP`). `None`: every group.
    single_group: Option<String>,
    groups: HashMap<String, ClusterSession<T>>,
    /// Per-group co-pinned shared file set: this node's `ShareFile` announcements plus every CID
    /// received from a peer over the mesh, sorted+deduped. The source of truth for
    /// `Status.sharedFiles`. Drained-into on `status()`/`poll()` (the daemon is request-driven).
    shared_files: HashMap<String, BTreeSet<String>>,
    /// HUP-S8.1: per-group member roster (as the client sent it) and the verified device links +
    /// sticky revocations. The session's allowed set is the EFFECTIVE roster derived from both.
    device_state: HashMap<String, GroupDevices>,
}

/// HUP-S8.1: a group's member roster plus its verified device links (see [`devices`]).
#[derive(Default)]
struct GroupDevices {
    roster: Vec<(String, String)>,
    registry: DeviceRegistry,
}

impl<T: MeshTransport> ClusterDaemon<T> {
    pub fn new(self_address: impl Into<String>, make_transport: fn() -> T) -> Self
    where
        T: 'static,
    {
        Self::with_factory(
            self_address,
            Box::new(move |_group: &str| Ok(make_transport())),
        )
    }

    /// HUP-S8.4: a daemon whose transport factory is told the group id and may fail. `main.rs` uses
    /// this with the libp2p factory, so one process serves every group (one swarm each).
    pub fn with_factory(
        self_address: impl Into<String>,
        make_transport: TransportFactory<T>,
    ) -> Self {
        ClusterDaemon {
            self_address: cluster_core::canonical_address(&self_address.into()).unwrap_or_default(),
            make_transport,
            single_group: None,
            groups: HashMap::new(),
            shared_files: HashMap::new(),
            device_state: HashMap::new(),
        }
    }

    /// Like [`new`](Self::new) but pins the daemon to a single group id (CL-B-002): every operation
    /// addressing a different group is refused with an explicit error, so the libp2p transport — whose
    /// `fn() -> T` factory carries no group id — can never silently build a second swarm on the same
    /// configured topic/port/PeerId. `main.rs` uses this for the libp2p path (`CITRATE_CLUSTER_GROUP`).
    pub fn new_single_group(
        self_address: impl Into<String>,
        make_transport: fn() -> T,
        group: impl Into<String>,
    ) -> Self
    where
        T: 'static,
    {
        ClusterDaemon {
            single_group: Some(group.into()),
            ..Self::new(self_address, make_transport)
        }
    }

    /// HUP-S8.4: [`with_factory`](Self::with_factory) pinned to one group (`CITRATE_CLUSTER_GROUP`
    /// set: the pre-HUP-S8.4 operator mode, unchanged).
    pub fn with_factory_single_group(
        self_address: impl Into<String>,
        make_transport: TransportFactory<T>,
        group: impl Into<String>,
    ) -> Self {
        ClusterDaemon {
            single_group: Some(group.into()),
            ..Self::with_factory(self_address, make_transport)
        }
    }

    /// The groups this daemon currently has a session for (sorted).
    pub fn groups(&self) -> Vec<String> {
        let mut g: Vec<String> = self.groups.keys().cloned().collect();
        g.sort();
        g
    }

    /// Fail closed if `group` is not the daemon's pinned single group (CL-B-002). A no-op when the
    /// daemon is not group-pinned (the in-process transport).
    fn ensure_group_allowed(&self, group: &str) -> Result<(), String> {
        match &self.single_group {
            Some(g) if g != group => Err(format!(
                "this daemon serves only group {g:?} (libp2p one-group-per-daemon, S1); refusing group {group:?}"
            )),
            _ => Ok(()),
        }
    }

    /// CL-B-005: reconcile a group's `admitted` set to what the transport has actually meshed, so the
    /// runtime admission predicates stay truthful on the libp2p path (where admission happens on the
    /// wire at `identify`, not through `ClusterSession::join`). Called before every read of a group's
    /// state. No-op for an unknown group.
    fn sync_admission(&mut self, group: &str) {
        if let Some(s) = self.groups.get_mut(group) {
            s.sync_admitted_from_wire();
        }
    }

    /// Drain the group's transport inbox into its co-pinned shared set (each received
    /// `MeshMessage.data` is a peer's shared CID), returning the raw messages. The daemon has no
    /// background loop, so this is called on `status()`/`poll()` — the only points a client reads
    /// the mesh. Unknown group → `[]`.
    fn drain_into_shared(&mut self, group: &str) -> Vec<MeshMessage> {
        let Some(s) = self.groups.get_mut(group) else {
            return Vec::new();
        };
        // PBA-L6b-037: only well-formed CIDs cross into the client (whatever the transport let in).
        let messages: Vec<MeshMessage> = s
            .transport_mut()
            .drain()
            .into_iter()
            .filter(|m| cluster_core::is_valid_cid(&m.data))
            .collect();
        if !messages.is_empty() {
            let set = self.shared_files.entry(group.to_string()).or_default();
            for m in &messages {
                // PBA-L6b-020: bounded — past the cap a new CID is dropped (known ones are no-ops).
                if set.len() < MAX_SHARED_FILES {
                    set.insert(m.data.clone());
                }
            }
        }
        messages
    }

    /// The group's session, creating it (and its transport) on first use. Fails, creating nothing,
    /// when the group id is empty, the daemon already serves [`MAX_GROUPS`] groups, or the transport
    /// cannot start.
    fn ensure_session(&mut self, group: &str) -> Result<&mut ClusterSession<T>, String> {
        if !self.groups.contains_key(group) {
            if group.trim().is_empty() {
                return Err("empty group id".to_string());
            }
            if self.groups.len() >= MAX_GROUPS {
                return Err(format!(
                    "this daemon already serves {MAX_GROUPS} groups; leave one first"
                ));
            }
            let transport = (self.make_transport)(group)
                .map_err(|e| format!("starting the mesh for group {group:?}: {e}"))?;
            self.groups
                .insert(group.to_string(), ClusterSession::new(&[], transport));
        }
        self.groups
            .get_mut(group)
            .ok_or_else(|| format!("group {group:?} has no session"))
    }

    /// Set/update a group's roster: reconcile the mesh (recompute the allowed set + evict every
    /// admitted peer no longer allowed, in one step), then AUTHORIZE every role-gated roster peer in
    /// the transport so its inbound connection is admitted at the identify handshake (the "authorize
    /// before connect" ordering — without this the mesh drops every peer as unauthorized). Authorize
    /// opens no socket and is a no-op for the single-node in-process transport. Returns the evicted.
    ///
    /// PBA-L6b-005: `reconcile` only evicts peers in `admitted`, and on the libp2p path a peer that is
    /// offline at revoke time is never in `admitted` — so it used to stay in the transport's
    /// authorized set and could reconnect, publish and read the topic. We therefore diff the allowed
    /// set before/after and DE-AUTHORIZE (transport `disconnect`) every address that left it, online
    /// or not, keeping the transport's authorized set equal to `allowed` (offboarding guarantee).
    pub fn set_roster(
        &mut self,
        group: &str,
        roster: &[(String, String)],
    ) -> Result<Vec<String>, String> {
        self.set_roster_with_devices(group, roster, &[], &[])
            .map(|(evicted, _)| evicted)
    }

    /// HUP-S8.1: [`set_roster`](Self::set_roster) plus the group's signed device links and member
    /// revocations, in ONE reconcile. Links are verified (member, device and wallet signatures, real
    /// secp256k1), revocations are recorded for good, and every allowed member's linked, unrevoked
    /// devices join the allowed set with the member's role (`cluster_core::device::effective_roster`).
    /// A device whose link is missing, forged, revoked or contested is not in the allowed set, so the
    /// existing gate de-authorizes and evicts it in this same call. The links sent here REPLACE the
    /// previous set (the client is the source of truth); revocations only ever accumulate. Returns
    /// `(evicted, rejected)`, where `rejected` holds one secret-free reason per refused item.
    pub fn set_roster_with_devices(
        &mut self,
        group: &str,
        roster: &[(String, String)],
        links: &[DeviceLinkWire],
        revocations: &[RevocationWire],
    ) -> Result<(Vec<String>, Vec<String>), String> {
        self.ensure_group_allowed(group)?;
        // Create the session (and its transport) first, so a refused group records no device state.
        self.ensure_session(group)?;
        let links: Vec<_> = links.iter().map(Into::into).collect();
        let revocations: Vec<_> = revocations.iter().map(Into::into).collect();
        let state = self.device_state.entry(group.to_string()).or_default();
        let rejected: Vec<String> = state
            .registry
            .update(&links, &revocations, &Eip191Verifier)
            .iter()
            .map(describe_rejection)
            .collect();
        state.roster = roster.to_vec();
        let effective = effective_roster(roster, &state.registry);
        self.apply_roster(group, &effective)
            .map(|evicted| (evicted, rejected))
    }

    /// Reconcile a group's session to an (already effective) roster: evict, de-authorize removed
    /// addresses, authorize the rest. The body `set_roster` always had.
    fn apply_roster(
        &mut self,
        group: &str,
        roster: &[(String, String)],
    ) -> Result<Vec<String>, String> {
        let session = self.ensure_session(group)?;
        let before: BTreeSet<String> = session.membership().allowed().into_iter().collect();
        let evicted = session.reconcile(roster);
        let allowed = session.membership().allowed();
        let after: BTreeSet<&String> = allowed.iter().collect();
        for removed in before.iter().filter(|a| !after.contains(a)) {
            session.transport_mut().disconnect(removed);
        }
        for addr in &allowed {
            session.transport_mut().authorize(addr);
        }
        Ok(evicted)
    }

    /// This node joins the group's mesh. The real transport begins listening + dialing peers here;
    /// for now it ensures the group's session exists so subsequent ops address it.
    pub fn join(&mut self, group: &str) -> Result<(), String> {
        self.ensure_group_allowed(group)?;
        self.ensure_session(group)?;
        Ok(())
    }

    /// HUP-S8.4: this node's group seed (link/QR text) for a joined group: the group id plus the
    /// addresses another machine can dial. Unknown group, or a transport with no network → `Err`.
    pub fn seed(&self, group: &str) -> Result<(String, Vec<String>), String> {
        let Some(s) = self.groups.get(group) else {
            return Err(format!("not in group {group}"));
        };
        let addrs = s.transport().seed_addrs()?;
        if addrs.is_empty() {
            return Err("no shareable listen address yet; try again in a moment".to_string());
        }
        let seed =
            cluster_core::seed::GroupSeed::new(group, addrs.clone()).map_err(|e| e.to_string())?;
        Ok((seed.encode(), addrs))
    }

    /// HUP-S8.4: dial the peers a group seed names. The seed must be for `group`, and the group must
    /// be joined. Returns how many addresses will be dialed. Admission is unchanged: each peer is let
    /// in only at identify, against this group's roster and DeviceLinks.
    pub fn add_seed(&mut self, group: &str, seed_text: &str) -> Result<usize, String> {
        let seed = cluster_core::seed::GroupSeed::decode(seed_text).map_err(|e| e.to_string())?;
        if seed.group != group {
            return Err("the seed is for a different group".to_string());
        }
        let Some(s) = self.groups.get_mut(group) else {
            return Err(format!("not in group {group}"));
        };
        s.transport_mut().add_peers(&seed.addrs)
    }

    /// L7-WP07: dial peers citrate-core matched to this member's linked machines (tailnet auto-fill).
    /// The group must be joined and every address must end in `/p2p/<peer id>`
    /// ([`libp2p_transport::require_p2p_suffix`]); nothing is dialed unless all of them do. Returns
    /// how many addresses will be dialed. Locations only: admission is unchanged, so a peer that is
    /// not on this group's roster or DeviceLinks is still refused at identify.
    pub fn add_peers(&mut self, group: &str, addrs: &[String]) -> Result<usize, String> {
        let Some(s) = self.groups.get_mut(group) else {
            return Err(format!("not in group {group}"));
        };
        libp2p_transport::require_p2p_suffix(addrs)?;
        s.transport_mut().add_peers(addrs)
    }

    /// L7-WP07: the addresses this group's swarm is listening on right now (the ports actually
    /// bound, an ephemeral fallback included), each ending in this node's peer id for the group.
    /// Empty while the listener is still coming up. Unknown group, or no network → `Err`.
    pub fn addrs(&self, group: &str) -> Result<Vec<String>, String> {
        let Some(s) = self.groups.get(group) else {
            return Err(format!("not in group {group}"));
        };
        s.transport().listen_addrs()
    }

    /// This node leaves the group's mesh (drop the session; the transport tears down on drop). Also
    /// forgets the group's co-pinned shared set so a later re-join starts clean.
    pub fn leave(&mut self, group: &str) {
        self.groups.remove(group);
        self.shared_files.remove(group);
        // Device links and revocations are NOT forgotten on leave: a revocation must outlive a
        // leave/re-join, and the next SetRoster replaces the link set anyway.
    }

    /// `(connected, authorized, sharedFiles)` for a group. Drains any newly-received mesh messages
    /// into the group's co-pinned set first (the daemon is request-driven), so a co-pin received
    /// since the last read shows up here. `sharedFiles` is sorted+deduped. Unknown group →
    /// `(0, 0, [])`.
    pub fn status(&mut self, group: &str) -> (usize, usize, Vec<String>) {
        self.sync_admission(group);
        self.drain_into_shared(group);
        match self.groups.get(group) {
            Some(s) => {
                let shared = self
                    .shared_files
                    .get(group)
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                (
                    s.transport().connected().len(),
                    s.membership().allowed().len(),
                    shared,
                )
            }
            None => (0, 0, Vec::new()),
        }
    }

    /// The group's authorized peers, each with its live connection state. Unknown group → `[]`.
    pub fn peers(&mut self, group: &str) -> Vec<PeerView> {
        self.sync_admission(group);
        let Some(s) = self.groups.get(group) else {
            return Vec::new();
        };
        let registry = self.device_state.get(group).map(|g| &g.registry);
        let connected: std::collections::BTreeSet<String> =
            s.transport().connected().into_iter().collect();
        s.membership()
            .allowed()
            .into_iter()
            .map(|address| {
                let online = connected.contains(&address);
                let member = registry
                    .and_then(|r| r.member_of(&address))
                    .map(str::to_string);
                let link = online
                    .then(|| s.transport().link(&address))
                    .flatten()
                    .map(str::to_string);
                let link_pq = online
                    .then(|| s.transport().link_pq(&address))
                    .flatten()
                    .map(str::to_string);
                PeerView {
                    address,
                    online,
                    member,
                    link,
                    link_pq,
                }
            })
            .collect()
    }

    /// HUP-S8.1: the group's allowed members, each with its linked devices and live state. Unknown
    /// group -> `[]`.
    pub fn devices(&mut self, group: &str) -> Vec<MemberDevicesWire> {
        self.sync_admission(group);
        let Some(state) = self.device_state.get(group) else {
            return Vec::new();
        };
        let connected: BTreeSet<String> = self
            .groups
            .get(group)
            .map(|s| s.transport().connected().into_iter().collect())
            .unwrap_or_default();
        device_roster(&state.roster, &state.registry)
            .into_iter()
            .map(|m| MemberDevicesWire::from_core(m, &connected))
            .collect()
    }

    /// Announce a shared file (co-pin) to the group over the mesh. Unknown group, a malformed CID
    /// (PBA-L6b-037) or a full shared set (PBA-L6b-020) → `Err`, and nothing is published.
    pub fn share_file(&mut self, group: &str, cid: &str) -> Result<(), String> {
        let from = self.self_address.clone();
        let Some(s) = self.groups.get_mut(group) else {
            return Err(format!("not in group {group}"));
        };
        if !cluster_core::is_valid_cid(cid) {
            return Err("not a well-formed CID".to_string());
        }
        let set = self.shared_files.entry(group.to_string()).or_default();
        if !set.contains(cid) && set.len() >= MAX_SHARED_FILES {
            return Err(format!(
                "shared file set for {group} is full ({MAX_SHARED_FILES} CIDs)"
            ));
        }
        s.transport_mut().publish(&from, cid);
        set.insert(cid.to_string());
        Ok(())
    }

    /// PBA-L6b-020: one page of a group's co-pinned shared set (sorted), plus the set's total size,
    /// so a client can walk a large set without one unbounded response. `limit` is clamped to
    /// [`MAX_SHARED_FILES_PAGE`]. Drains newly-received co-pins first, like `status()`.
    pub fn shared_files_page(
        &mut self,
        group: &str,
        offset: usize,
        limit: usize,
    ) -> (Vec<String>, usize) {
        self.drain_into_shared(group);
        let Some(set) = self.shared_files.get(group) else {
            return (Vec::new(), 0);
        };
        let page = set
            .iter()
            .skip(offset)
            .take(limit.min(MAX_SHARED_FILES_PAGE))
            .cloned()
            .collect();
        (page, set.len())
    }

    /// Drain received mesh messages for a group, accumulating each into the group's co-pinned set
    /// (so `Status.sharedFiles` sees them) while still returning the raw messages. Unknown group →
    /// `[]`.
    pub fn poll(&mut self, group: &str) -> Vec<MeshMessage> {
        self.sync_admission(group);
        self.drain_into_shared(group)
    }

    // ---- hooks the transport (libp2p) calls on connection events ----

    /// A peer connected (the transport dialed/accepted it). Admit IFF cluster-core allows it (in the
    /// role-gated roster). Returns whether admitted — the transport drops the connection on `false`.
    pub fn admit_peer(&mut self, group: &str, address: &str, role: &str) -> bool {
        if self.ensure_group_allowed(group).is_err() {
            return false;
        }
        match self.ensure_session(group) {
            Ok(s) => s.join(address, role),
            Err(_) => false,
        }
    }

    /// A peer disconnected.
    pub fn drop_peer(&mut self, group: &str, address: &str) {
        if let Some(s) = self.groups.get_mut(group) {
            s.leave(address);
        }
    }

    /// This node's canonical address.
    pub fn self_address(&self) -> &str {
        &self.self_address
    }
}

#[cfg(test)]
mod daemon_tests;
#[cfg(test)]
mod device_daemon_tests;
#[cfg(test)]
mod multigroup_tests;
