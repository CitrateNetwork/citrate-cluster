//! L9-WP16 part 2a: the PQ inner channel (`/citrate/pq-inner/1.0.0`, citrate-pqc `channel`) between
//! Noise and yamux on a direct mesh connection, so the bytes of a mesh link are protected by an
//! ephemeral X-Wing (ML-KEM-768 + X25519) exchange as well as by Noise.
//!
//! The layer is chosen by multistream-select INSIDE the Noise session, so a machine in the middle
//! cannot strip it (it cannot touch the negotiation). The modes (`CITRATE_CLUSTER_PQ_INNER`):
//! - `required`: the dialer offers only pq-inner and the listener accepts only pq-inner; a peer
//!   without it fails to connect. A member reached only over a relayed circuit (Noise only until
//!   part 2b) stays gated, with no gossip either way, until a direct pq-inner connection admits it,
//!   and a circuit to an admitted member is closed.
//! - `preferred` (the default during the mixed-version window): the dialer offers pq-inner, then
//!   yamux; the listener accepts either. Two current daemons always end up on pq-inner; a daemon
//!   that predates it negotiates yamux directly and the link reports `classical`. `preferred`
//!   also admits members over relayed circuits, which report `classical`.
//! - `off`: no pq-inner (a peer in `required` mode refuses this one).
//!
//! The binding: both Noise-authenticated PeerIds (the outer channel authenticated them, so
//! `LinkAuth::OuterChannel`) and the group id as the context. A connection to a relay hop and a
//! relayed circuit do not run it (part 2b covers circuits); they report `classical`.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use citrate_pqc::channel::{self, ChannelBinding, LinkAuth};
use libp2p::PeerId;

/// The libp2p protocol id of the layer (frozen in citrate-pqc).
pub const PROTOCOL: &str = channel::PROTOCOL;

/// The daemon env that sets the mode.
pub const PQ_INNER_ENV: &str = "CITRATE_CLUSTER_PQ_INNER";

/// How a node treats the PQ inner layer on its direct mesh connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqInnerMode {
    Required,
    /// The default during the mixed-version window (0.5.x daemons do not run pq-inner).
    #[default]
    Preferred,
    Off,
}

impl PqInnerMode {
    /// The value of [`PQ_INNER_ENV`]: unset or empty is `preferred`; anything else unknown is an
    /// error (a typo must not silently weaken the link).
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.map(str::trim) {
            None | Some("") | Some("preferred") => Ok(PqInnerMode::Preferred),
            Some("required") => Ok(PqInnerMode::Required),
            Some("off") => Ok(PqInnerMode::Off),
            Some(other) => Err(format!(
                "{PQ_INNER_ENV}={other:?} is not one of required, preferred, off"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PqInnerMode::Required => "required",
            PqInnerMode::Preferred => "preferred",
            PqInnerMode::Off => "off",
        }
    }
}

/// What the IPC reports per link (`linkPq` in a peer view): frozen values.
pub fn link_pq_str(hybrid: bool) -> &'static str {
    if hybrid {
        "hybrid"
    } else {
        "classical"
    }
}

/// The group id as a `'static` context, leaked at most once per distinct group id in a process
/// (`ChannelBinding.context` is `&'static [u8]` in the frozen API; a daemon serves a few groups).
pub fn group_context(group_id: &str) -> &'static [u8] {
    static GROUPS: OnceLock<Mutex<BTreeSet<&'static [u8]>>> = OnceLock::new();
    let set = GROUPS.get_or_init(|| Mutex::new(BTreeSet::new()));
    let mut set = match set.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(found) = set.get(group_id.as_bytes()) {
        return found;
    }
    let leaked: &'static [u8] = Box::leak(group_id.as_bytes().to_vec().into_boxed_slice());
    set.insert(leaked);
    leaked
}

/// The binding of one mesh connection.
pub fn binding(local: &PeerId, remote: &PeerId, context: &'static [u8]) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_bytes(),
        remote_id: remote.to_bytes(),
        context,
        auth: LinkAuth::OuterChannel,
    }
}

/// Which peers' current direct connection runs the PQ inner layer, written by the transport upgrade
/// (keyed by the Noise-authenticated PeerId: the last connection upgraded to that peer wins) and
/// read when the swarm reports its links.
#[derive(Debug, Clone, Default)]
pub struct PqLinks(Arc<Mutex<HashMap<PeerId, (bool, Instant)>>>);

/// How long a record outlives its peer's last connection, so an upgrade that finished but whose
/// connection the swarm has not registered yet is never pruned.
pub const RECORD_GRACE: Duration = Duration::from_secs(60);

impl PqLinks {
    pub fn record(&self, peer: PeerId, hybrid: bool) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(peer, (hybrid, Instant::now()));
        }
    }

    /// Forget peers with no live connection whose record is older than [`RECORD_GRACE`], so the
    /// map stays bounded by the live peers plus the last minute's handshakes.
    pub fn retain(&self, live: &BTreeSet<PeerId>) {
        if let Ok(mut m) = self.0.lock() {
            m.retain(|p, (_, at)| live.contains(p) || at.elapsed() < RECORD_GRACE);
        }
    }

    /// Whether `peer`'s direct connection runs pq-inner (false when unknown).
    pub fn is_hybrid(&self, peer: &PeerId) -> bool {
        self.0
            .lock()
            .map(|m| m.get(peer).is_some_and(|(h, _)| *h))
            .unwrap_or(false)
    }

    /// How many peers are recorded (tests).
    pub fn len(&self) -> usize {
        self.0.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
