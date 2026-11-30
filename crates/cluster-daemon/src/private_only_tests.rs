//! Tests for `private_only` (L7-WP10 part 3): the listen list, the private-link classifier and the
//! transport filter.

use super::*;
use libp2p::core::transport::{DialOpts as TransportDialOpts, ListenerId, PortUse, TransportError};
use libp2p::core::Endpoint;
use std::net::IpAddr;

fn ma(s: &str) -> Multiaddr {
    s.parse().expect("multiaddr")
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// Two distinct, valid peer ids.
fn peers() -> (String, String) {
    (
        libp2p::PeerId::random().to_string(),
        libp2p::PeerId::random().to_string(),
    )
}

#[test]
fn private_link_ip_matches_the_pairing_ranges() {
    for yes in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.1.1",
        "fd7a:115c:a1e0::1",
        "fc00::1",
        "fe80::1",
    ] {
        assert!(private_link_ip(ip(yes)), "{yes} is a private-link address");
    }
    for no in [
        "8.8.8.8",
        "1.1.1.1",
        "100.128.0.1",
        "100.63.255.255",
        "172.32.0.1",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "2606:4700::1",
        "::ffff:10.0.0.1",
        "255.255.255.255",
    ] {
        assert!(
            !private_link_ip(ip(no)),
            "{no} is not a private-link address"
        );
    }
}

#[test]
fn listen_list_is_comma_separated_and_deduplicated() {
    let got = parse_listen_list(
        "/ip4/10.0.0.2/tcp/4211, /ip4/100.64.0.9/tcp/4211,/ip4/10.0.0.2/tcp/4211",
    )
    .expect("list");
    assert_eq!(
        got,
        vec![ma("/ip4/10.0.0.2/tcp/4211"), ma("/ip4/100.64.0.9/tcp/4211")]
    );
    // One address, as every operator setup writes it today, still parses.
    assert_eq!(
        parse_listen_list("/ip4/0.0.0.0/tcp/0").expect("one"),
        vec![ma("/ip4/0.0.0.0/tcp/0")]
    );
}

#[test]
fn listen_list_refuses_empty_bad_or_oversized_lists() {
    assert!(parse_listen_list("").is_err());
    assert!(parse_listen_list(" , ").is_err());
    let bad = parse_listen_list("/ip4/10.0.0.2/tcp/4211,not-a-multiaddr").unwrap_err();
    assert!(bad.contains("listen address 2"), "names the entry: {bad}");
    let many: Vec<String> = (1..=MAX_LISTEN_ADDRS + 1)
        .map(|i| format!("/ip4/10.0.0.{i}/tcp/4211"))
        .collect();
    assert!(parse_listen_list(&many.join(",")).is_err());
}

#[test]
fn private_only_flag_is_strict() {
    assert_eq!(parse_private_only(None), Ok(false));
    assert_eq!(parse_private_only(Some("")), Ok(false));
    assert_eq!(parse_private_only(Some("0")), Ok(false));
    assert_eq!(parse_private_only(Some("1")), Ok(true));
    assert_eq!(parse_private_only(Some(" on ")), Ok(true));
    let e = parse_private_only(Some("maybe")).unwrap_err();
    assert!(e.contains("CITRATE_CLUSTER_PRIVATE_ONLY"), "{e}");
}

#[test]
fn private_only_refuses_an_unspecified_listen() {
    for l in ["/ip4/0.0.0.0/tcp/4211", "/ip6/::/tcp/0"] {
        let e = check_private_only(&[ma(l)], &[], &[]).unwrap_err();
        assert!(e.contains("listen"), "{l}: {e}");
    }
    // One bad entry among good ones refuses the whole set.
    assert!(check_private_only(
        &[ma("/ip4/10.0.0.2/tcp/4211"), ma("/ip4/0.0.0.0/tcp/4211")],
        &[],
        &[]
    )
    .is_err());
}

#[test]
fn private_only_refuses_a_public_loopback_or_named_listen() {
    for l in [
        "/ip4/8.8.8.8/tcp/4211",
        "/ip4/127.0.0.1/tcp/4211",
        "/ip6/::1/tcp/4211",
        "/dns4/example.com/tcp/4211",
        "/ip4/10.0.0.2/udp/4211/quic-v1",
    ] {
        assert!(
            check_private_only(&[ma(l)], &[], &[]).is_err(),
            "{l} must be refused"
        );
    }
}

#[test]
fn private_only_accepts_private_listens() {
    let (a, _) = peers();
    check_private_only(
        &[
            ma("/ip4/10.0.0.2/tcp/4211"),
            ma("/ip4/100.64.0.9/tcp/0"),
            ma("/ip6/fd7a:115c:a1e0::5/tcp/4211"),
        ],
        &[ma(&format!("/ip4/192.168.1.20/tcp/4211/p2p/{a}"))],
        &[],
    )
    .expect("all private");
}

#[test]
fn private_only_refuses_relays() {
    let (a, _) = peers();
    let relay = ma(&format!("/ip4/10.0.0.9/tcp/4001/p2p/{a}"));
    let e = check_private_only(&[ma("/ip4/10.0.0.2/tcp/4211")], &[], &[relay]).unwrap_err();
    assert!(e.contains("relay"), "{e}");
}

#[test]
fn private_only_refuses_a_public_or_circuit_bootstrap() {
    let (a, b) = peers();
    let public = ma(&format!("/ip4/8.8.8.8/tcp/4211/p2p/{a}"));
    assert!(check_private_only(&[ma("/ip4/10.0.0.2/tcp/4211")], &[public], &[]).is_err());
    let circuit = ma(&format!(
        "/ip4/10.0.0.9/tcp/4001/p2p/{a}/p2p-circuit/p2p/{b}"
    ));
    assert!(check_private_only(&[ma("/ip4/10.0.0.2/tcp/4211")], &[circuit], &[]).is_err());
}

#[test]
fn dial_allowed_needs_a_private_ip_and_no_circuit() {
    let (a, b) = peers();
    assert!(dial_allowed(&ma(&format!(
        "/ip4/10.0.0.5/tcp/4211/p2p/{a}"
    ))));
    assert!(dial_allowed(&ma("/ip4/100.70.1.2/tcp/4211")));
    assert!(!dial_allowed(&ma("/ip4/8.8.8.8/tcp/4211")));
    assert!(!dial_allowed(&ma("/ip4/127.0.0.1/tcp/4211")));
    assert!(!dial_allowed(&ma("/dns4/peer.example/tcp/4211")));
    assert!(!dial_allowed(&ma(&format!(
        "/ip4/10.0.0.9/tcp/4001/p2p/{a}/p2p-circuit/p2p/{b}"
    ))));
    assert!(!dial_allowed(&ma(&format!("/p2p/{a}"))));
}

#[test]
fn dial_set_is_all_or_nothing_when_private_only() {
    let (a, _) = peers();
    let good = ma(&format!("/ip4/10.0.0.5/tcp/4211/p2p/{a}"));
    let bad = ma(&format!("/ip4/8.8.8.8/tcp/4211/p2p/{a}"));
    assert!(check_dial_set(true, std::slice::from_ref(&good)).is_ok());
    let e = check_dial_set(true, &[good.clone(), bad.clone()]).unwrap_err();
    assert!(e.contains("address 2"), "{e}");
    // Off: today's behaviour, every parsed address may be dialed.
    assert!(check_dial_set(false, &[good, bad]).is_ok());
}

#[test]
fn group_listens_offset_every_address_by_the_same_port() {
    let base = vec![ma("/ip4/10.0.0.2/tcp/4211"), ma("/ip4/100.64.0.9/tcp/4211")];
    let one = crate::libp2p_transport::group_listen(&base[0], "g1");
    let got = group_listens(&base, "g1");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0], one);
    let port = |m: &Multiaddr| {
        m.iter().find_map(|p| match p {
            Protocol::Tcp(p) => Some(p),
            _ => None,
        })
    };
    assert_eq!(port(&got[0]), port(&got[1]));
    assert_eq!(
        got[1].iter().next(),
        base[1].iter().next(),
        "the IP is kept"
    );
}

fn dial_opts() -> TransportDialOpts {
    TransportDialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    }
}

#[test]
fn transport_filter_refuses_public_unspecified_and_loopback_listens() {
    let mut t = PrivateOnly::new(libp2p::tcp::tokio::Transport::new(
        libp2p::tcp::Config::default(),
    ));
    for l in [
        "/ip4/0.0.0.0/tcp/0",
        "/ip6/::/tcp/0",
        "/ip4/127.0.0.1/tcp/0",
        "/ip4/8.8.8.8/tcp/4211",
    ] {
        match t.listen_on(ListenerId::next(), ma(l)) {
            Err(TransportError::MultiaddrNotSupported(a)) => assert_eq!(a, ma(l)),
            other => panic!("{l} must be refused, got {other:?}"),
        }
    }
}

#[test]
fn transport_filter_refuses_public_dials_before_any_socket() {
    let mut t = PrivateOnly::new(libp2p::tcp::tokio::Transport::new(
        libp2p::tcp::Config::default(),
    ));
    for d in [
        "/ip4/8.8.8.8/tcp/4211",
        "/ip4/127.0.0.1/tcp/4211",
        "/ip6/2606:4700::1/tcp/4211",
    ] {
        match t.dial(ma(d), dial_opts()) {
            Err(TransportError::MultiaddrNotSupported(a)) => assert_eq!(a, ma(d)),
            Err(other) => panic!("{d}: wrong refusal {other:?}"),
            Ok(_) => panic!("{d} must be refused"),
        }
    }
}

#[test]
fn incoming_from_a_public_address_is_dropped() {
    assert!(incoming_allowed(&ma("/ip4/10.0.0.7/tcp/50123")));
    assert!(incoming_allowed(&ma("/ip4/100.100.1.1/tcp/50123")));
    assert!(!incoming_allowed(&ma("/ip4/203.0.113.9/tcp/50123")));
    assert!(!incoming_allowed(&ma("/ip4/127.0.0.1/tcp/50123")));
}

fn swarm_cfg(listen: &str) -> crate::libp2p_transport::Libp2pConfig {
    crate::libp2p_transport::Libp2pConfig {
        secret: [0x5au8; 32],
        listen: ma(listen),
        group_id: "l7-wp10-test".to_string(),
        bootstrap: Vec::new(),
        mdns: false,
        relays: Vec::new(),
    }
}

#[test]
fn a_private_only_swarm_will_not_start_on_an_unspecified_or_relayed_setup() {
    use crate::libp2p_transport::{
        swarm_runtime, Libp2pTransport, LinkSettings, TransportError as MeshError,
    };
    let rt = std::sync::Arc::new(swarm_runtime().expect("runtime"));
    let private = LinkSettings {
        extra_listen: Vec::new(),
        private_only: true,
        ..LinkSettings::default()
    };
    let r = Libp2pTransport::new_with_links(
        swarm_cfg("/ip4/0.0.0.0/tcp/0"),
        private.clone(),
        std::sync::Arc::clone(&rt),
    );
    assert!(matches!(r, Err(MeshError::Build(_))), "unspecified refused");
    let mut relayed = swarm_cfg("/ip4/10.0.0.2/tcp/0");
    let (a, _) = peers();
    relayed.relays = vec![ma(&format!("/ip4/10.0.0.9/tcp/4001/p2p/{a}"))];
    let r = Libp2pTransport::new_with_links(relayed, private, rt);
    assert!(matches!(r, Err(MeshError::Build(_))), "relay refused");
}

#[test]
fn a_swarm_listens_on_every_address_of_the_list() {
    use crate::libp2p_transport::{swarm_runtime, Libp2pTransport, LinkSettings};
    let rt = std::sync::Arc::new(swarm_runtime().expect("runtime"));
    let t = Libp2pTransport::new_with_links(
        swarm_cfg("/ip4/127.0.0.1/tcp/0"),
        LinkSettings {
            extra_listen: vec![ma("/ip4/127.0.0.1/tcp/0"), ma("/ip4/0.0.0.0/tcp/0")],
            private_only: false,
            ..LinkSettings::default()
        },
        rt,
    )
    .expect("starts");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut n = 0;
    while std::time::Instant::now() < deadline {
        n = t.listeners().expect("listeners").len();
        if n >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(n >= 2, "two listeners (the duplicate is dropped), got {n}");
}

#[test]
fn a_private_listen_list_does_not_turn_private_only_on() {
    // Only CITRATE_CLUSTER_PRIVATE_ONLY turns the mode on; the addresses never imply it.
    let (listen, on) = link_settings(
        "/ip4/10.0.0.2/tcp/4211,/ip4/100.64.0.9/tcp/4211",
        None,
        &[],
        &[],
    )
    .expect("settings");
    assert_eq!(listen.len(), 2);
    assert!(!on, "private addresses alone leave private-only off");
    let (_, on) = link_settings("/ip4/10.0.0.2/tcp/4211", Some("0"), &[], &[]).expect("settings");
    assert!(!on);
}

#[test]
fn without_the_flag_nothing_is_filtered() {
    let (a, _) = peers();
    let relay = ma(&format!("/ip4/203.0.113.7/tcp/4001/p2p/{a}"));
    let (listen, on) = link_settings(
        "/ip4/0.0.0.0/tcp/4211",
        None,
        &[ma("/ip4/8.8.8.8/tcp/4211")],
        &[relay],
    )
    .expect("today's operator setups still start");
    assert_eq!(listen, vec![ma("/ip4/0.0.0.0/tcp/4211")]);
    assert!(!on);
}

#[test]
fn with_the_flag_the_start_up_checks_apply() {
    let (listen, on) = link_settings("/ip4/10.0.0.2/tcp/4211", Some("1"), &[], &[]).expect("ok");
    assert!(on);
    assert_eq!(listen, vec![ma("/ip4/10.0.0.2/tcp/4211")]);
    assert!(link_settings("/ip4/0.0.0.0/tcp/4211", Some("1"), &[], &[]).is_err());
    assert!(link_settings("/ip4/10.0.0.2/tcp/4211", Some("maybe"), &[], &[]).is_err());
}
