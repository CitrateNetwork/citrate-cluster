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
    let rt = Arc::new(swarm_runtime().expect("runtime"));
    Libp2pTransport::new_with_links(
        Libp2pConfig {
            secret: test_secret(seed),
            listen: "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            group_id: group.to_string(),
            bootstrap: vec![],
            mdns: false,
            relays: vec![],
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
