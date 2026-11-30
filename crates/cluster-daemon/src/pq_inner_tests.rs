//! L9-WP16 part 2a: the PQ inner layer on direct mesh links (loopback swarms). Red first: these
//! were written before `pq_inner.rs` existed and the transport ran Noise then yamux only.

use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use super::*;
use crate::pq_inner::{group_context, link_pq_str, PqInnerMode, PQ_INNER_ENV};
use cluster_core::ClusterTransport;

const CID: &str = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

fn test_secret(seed: u8) -> [u8; 32] {
    let mut b = [seed; 32];
    b[0] = seed | 0x01;
    b
}

fn member(seed: u8, group: &str, mode: PqInnerMode) -> Libp2pTransport {
    member_via(seed, group, mode, vec![])
}

fn member_via(seed: u8, group: &str, mode: PqInnerMode, relays: Vec<Multiaddr>) -> Libp2pTransport {
    let rt = Arc::new(swarm_runtime().expect("runtime"));
    Libp2pTransport::new_with_links(
        Libp2pConfig {
            secret: test_secret(seed),
            listen: "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            group_id: group.to_string(),
            bootstrap: vec![],
            mdns: false,
            relays,
        },
        LinkSettings {
            pq_inner: mode,
            ..LinkSettings::default()
        },
        rt,
    )
    .expect("member transport starts")
}

fn wait_connected(t: &Libp2pTransport, addr: &str, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if t.connected().iter().any(|a| a == addr) {
            return true;
        }
        sleep(Duration::from_millis(50));
    }
    false
}

/// A and B authorize each other, A dials B's seed. Returns (a, b, addr_a, addr_b, meshed).
fn pair(
    sa: u8,
    sb: u8,
    group: &str,
    ma: PqInnerMode,
    mb: PqInnerMode,
    within: Duration,
) -> (Libp2pTransport, Libp2pTransport, String, String, bool) {
    let mut a = member(sa, group, ma);
    let mut b = member(sb, group, mb);
    let addr_a = a.self_address().to_string();
    let addr_b = b.self_address().to_string();
    a.authorize(&addr_b);
    b.authorize(&addr_a);
    let deadline = Instant::now() + Duration::from_secs(5);
    let seeds = loop {
        let s = b.seed_multiaddrs().expect("seed");
        if !s.is_empty() || Instant::now() > deadline {
            break s;
        }
        sleep(Duration::from_millis(20));
    };
    let seeds: Vec<String> = seeds.iter().map(|m| m.to_string()).collect();
    a.add_peers(&seeds).expect("seeded");
    let meshed = wait_connected(&a, &addr_b, within) && wait_connected(&b, &addr_a, within);
    (a, b, addr_a, addr_b, meshed)
}

fn gossip_reaches(a: &mut Libp2pTransport, b: &mut Libp2pTransport, from: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        a.publish(from, CID);
        sleep(Duration::from_millis(250));
        if b.drain().into_iter().any(|m| m.data == CID) {
            return true;
        }
    }
    false
}

#[test]
fn the_mode_parses_and_a_typo_is_refused() {
    assert_eq!(PqInnerMode::parse(None), Ok(PqInnerMode::Preferred));
    assert_eq!(PqInnerMode::parse(Some(" ")), Ok(PqInnerMode::Preferred));
    assert_eq!(
        PqInnerMode::parse(Some("required")),
        Ok(PqInnerMode::Required)
    );
    assert_eq!(PqInnerMode::parse(Some("off")), Ok(PqInnerMode::Off));
    let e = PqInnerMode::parse(Some("requird")).expect_err("typo refused");
    assert!(e.contains(PQ_INNER_ENV), "{e}");
    assert_eq!(PqInnerMode::default(), PqInnerMode::Preferred);
    assert_eq!(
        (link_pq_str(true), link_pq_str(false)),
        ("hybrid", "classical")
    );
}

#[test]
fn a_group_context_is_leaked_once_per_group() {
    let a = group_context("g-ctx-one");
    let b = group_context("g-ctx-one");
    assert!(std::ptr::eq(a, b), "same group, same allocation");
    assert_eq!(a, b"g-ctx-one");
    assert_ne!(group_context("g-ctx-two"), a);
}

#[test]
fn two_current_members_link_hybrid_and_gossip_flows() {
    const G: &str = "g-pq-hybrid";
    let (mut a, mut b, addr_a, addr_b, meshed) = pair(
        0x71,
        0x72,
        G,
        PqInnerMode::Preferred,
        PqInnerMode::Preferred,
        Duration::from_secs(15),
    );
    assert!(meshed, "A and B meshed");
    assert_eq!(a.link_pq(&addr_b), Some("hybrid"), "A sees B hybrid");
    assert_eq!(b.link_pq(&addr_a), Some("hybrid"), "B sees A hybrid");
    assert_eq!(a.link(&addr_b), Some("direct"));
    assert!(
        gossip_reaches(&mut a, &mut b, &addr_a),
        "gossip over pq-inner"
    );
}

#[test]
fn required_meets_required_hybrid() {
    const G: &str = "g-pq-required";
    let (a, b, addr_a, addr_b, meshed) = pair(
        0x73,
        0x74,
        G,
        PqInnerMode::Required,
        PqInnerMode::Required,
        Duration::from_secs(15),
    );
    assert!(meshed);
    assert_eq!(a.link_pq(&addr_b), Some("hybrid"));
    assert_eq!(b.link_pq(&addr_a), Some("hybrid"));
}

#[test]
fn a_preferred_member_falls_back_to_classical_with_an_older_peer() {
    // `off` stands in for a daemon that predates pq-inner: it offers and accepts yamux only.
    const G: &str = "g-pq-mixed";
    let (mut a, mut b, addr_a, addr_b, meshed) = pair(
        0x75,
        0x76,
        G,
        PqInnerMode::Preferred,
        PqInnerMode::Off,
        Duration::from_secs(15),
    );
    assert!(meshed, "the mixed-version mesh still forms");
    assert_eq!(
        a.link_pq(&addr_b),
        Some("classical"),
        "never reported hybrid"
    );
    assert_eq!(b.link_pq(&addr_a), Some("classical"));
    assert!(gossip_reaches(&mut a, &mut b, &addr_a));
}

#[test]
fn a_required_member_refuses_a_peer_without_pq_inner_both_ways() {
    const G: &str = "g-pq-refuse";
    // A (required) dials B (off).
    let (a, b, addr_a, addr_b, meshed) = pair(
        0x77,
        0x78,
        G,
        PqInnerMode::Required,
        PqInnerMode::Off,
        Duration::from_secs(6),
    );
    assert!(!meshed, "no classical link to a required member");
    assert!(!a.connected().contains(&addr_b) && !b.connected().contains(&addr_a));
    drop((a, b));
    // B (off) dials A (required).
    let (a, b, addr_a, addr_b, meshed) = pair(
        0x79,
        0x7a,
        G,
        PqInnerMode::Off,
        PqInnerMode::Required,
        Duration::from_secs(6),
    );
    assert!(!meshed, "no classical link into a required member");
    assert!(!a.connected().contains(&addr_b) && !b.connected().contains(&addr_a));
}

#[test]
fn a_peer_view_carries_link_pq_only_when_known() {
    let v = crate::ipc::PeerView {
        address: "ab".repeat(20),
        online: true,
        member: None,
        link: Some("direct".into()),
        link_pq: None,
    };
    assert!(!serde_json::to_string(&v).expect("json").contains("linkPq"));
    let v = crate::ipc::PeerView {
        link_pq: Some("hybrid".into()),
        ..v
    };
    assert!(serde_json::to_string(&v)
        .expect("json")
        .contains("\"linkPq\":\"hybrid\""));
    let old: crate::ipc::PeerView =
        serde_json::from_str(r#"{"address":"ab","online":true}"#).expect("older daemon");
    assert_eq!(old.link_pq, None);
}

/// A relay allowing the group swarms of `(device seed, group)` (as in libp2p_relay_tests).
fn relay(seed: u8, allowed: &[(u8, &str)]) -> (crate::relay_node::RelayNode, Multiaddr) {
    let allowed: Vec<PeerId> = allowed
        .iter()
        .map(|(s, g)| {
            crate::group_key::derive_group_keypair(&test_secret(*s), g)
                .expect("derive")
                .public()
                .to_peer_id()
        })
        .collect();
    let r = crate::relay_node::RelayNode::start(
        test_secret(seed),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
        &allowed,
    )
    .expect("relay starts");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(a) = r.listeners().expect("listeners").into_iter().next() {
            let id = r.peer_id();
            return (r, a.with(Protocol::P2p(id)));
        }
        sleep(Duration::from_millis(20));
    }
    panic!("relay listener never came up");
}

fn circuit_seed(t: &Libp2pTransport) -> Multiaddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(a) = t
            .seed_multiaddrs()
            .expect("seed")
            .into_iter()
            .find(|a| a.iter().any(|p| matches!(p, Protocol::P2pCircuit)))
        {
            return a;
        }
        sleep(Duration::from_millis(50));
    }
    panic!("no circuit reservation");
}

/// What A and B saw of each other while watched.
#[derive(Debug, Default)]
struct Seen {
    connected: bool,
    relayed: bool,
    /// A member was admitted over a relayed circuit that ran pq-inner (counted at admission by
    /// either side, so a punch that replaces the circuit within milliseconds cannot hide it).
    relayed_hybrid: bool,
    /// A member was admitted over a relayed circuit that did NOT run pq-inner.
    relayed_classical: bool,
    every_sample_hybrid: bool,
    any_sample_classical: bool,
}

/// A (mode `ma`) knows B (mode `mb`) only by B's relayed (circuit) address; both watched for
/// `within`.
fn through_relay(
    ma: PqInnerMode,
    mb: PqInnerMode,
    seeds: (u8, u8, u8),
    group: &str,
    within: Duration,
) -> Seen {
    let (sa, sb, sr) = seeds;
    let (_r, raddr) = relay(sr, &[(sa, group), (sb, group)]);
    let mut a = member_via(sa, group, ma, vec![raddr.clone()]);
    let mut b = member_via(sb, group, mb, vec![raddr]);
    let addr_a = a.self_address().to_string();
    let addr_b = b.self_address().to_string();
    a.authorize(&addr_b);
    b.authorize(&addr_a);
    let c = circuit_seed(&b);
    a.add_peers(&[c.to_string()]).expect("seeded");
    let mut seen = Seen {
        every_sample_hybrid: true,
        ..Seen::default()
    };
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        for (t, peer) in [(&a, &addr_b), (&b, &addr_a)] {
            if t.connected().contains(peer) {
                seen.connected = true;
                let relayed = t.link(peer) == Some("relayed");
                seen.relayed |= relayed;
                match t.link_pq(peer) {
                    Some("hybrid") => {}
                    Some("classical") => {
                        seen.any_sample_classical = true;
                        seen.every_sample_hybrid = false;
                    }
                    _ => seen.every_sample_hybrid = false,
                }
            }
        }
        sleep(Duration::from_millis(20));
    }
    for t in [&a, &b] {
        let n = t.nat_stats();
        seen.relayed_hybrid |= n.relayed_admissions_hybrid > 0;
        seen.relayed_classical |= n.relayed_admissions_classical > 0;
    }
    seen
}

#[test]
fn two_current_members_link_hybrid_through_a_relay() {
    // Part 2b: the circuit runs pq-inner too, so the link is hybrid from the first (relayed)
    // admission on, before any hole punch.
    let seen = through_relay(
        PqInnerMode::Preferred,
        PqInnerMode::Preferred,
        (0x81, 0x82, 0x80),
        "g-pq-relay-pref",
        Duration::from_secs(8),
    );
    assert!(seen.connected, "A and B meshed through the relay: {seen:?}");
    assert!(seen.every_sample_hybrid, "never classical: {seen:?}");
    // R4 nb1 on #32: prove the circuit itself was hybrid, not only a later direct connection.
    // Read from the admission counters, not from 20 ms samples: on a fast runner the punched
    // direct connection replaces the circuit within ~14 ms (CI, 2026-11-30), between samples.
    assert!(
        seen.relayed_hybrid && !seen.relayed_classical,
        "admitted over a hybrid circuit, never a classical one: {seen:?}"
    );
}

#[test]
fn required_refuses_a_relayed_classical_circuit() {
    // Reviewer R4 on cluster#31: `required` never admits (or gossips over) a member over a link
    // that did not run pq-inner. Since part 2b a circuit runs it, so required members mesh through
    // a relay hybrid.
    let seen = through_relay(
        PqInnerMode::Required,
        PqInnerMode::Required,
        (0x84, 0x85, 0x83),
        "g-pq-relay-req",
        Duration::from_secs(8),
    );
    assert!(
        seen.connected,
        "required members mesh through a relay: {seen:?}"
    );
    assert!(
        seen.every_sample_hybrid && !seen.relayed_classical,
        "a required member was admitted over a classical link: {seen:?}"
    );
}

#[test]
fn a_pre_pq_peer_still_meshes_through_a_relay_classical() {
    // Mixed-version window over a relay: a preferred member and a peer without pq-inner (`off`).
    let seen = through_relay(
        PqInnerMode::Preferred,
        PqInnerMode::Off,
        (0x87, 0x88, 0x86),
        "g-pq-relay-mixed",
        Duration::from_secs(8),
    );
    assert!(seen.connected, "{seen:?}");
    assert!(
        seen.any_sample_classical && !seen.every_sample_hybrid,
        "reported classical: {seen:?}"
    );
}

#[test]
fn a_required_member_refuses_a_pre_pq_peer_through_a_relay() {
    let seen = through_relay(
        PqInnerMode::Required,
        PqInnerMode::Off,
        (0x8a, 0x8b, 0x89),
        "g-pq-relay-refuse",
        Duration::from_secs(6),
    );
    assert!(!seen.connected, "{seen:?}");
}

#[test]
fn pq_records_survive_a_prune_while_fresh_or_live() {
    let l = crate::pq_inner::PqLinks::default();
    let p = PeerId::random();
    l.record(p, true);
    l.retain(&BTreeSet::new());
    assert!(
        l.is_hybrid(&p),
        "a fresh record survives a prune (its connection may not be registered yet)"
    );
    assert_eq!(l.len(), 1);
    let live: BTreeSet<PeerId> = [p].into_iter().collect();
    l.retain(&live);
    assert_eq!(l.len(), 1, "a live peer is kept");
}
