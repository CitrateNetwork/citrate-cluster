//! L7-WP10 (part 3): the daemon side of "private links only".
//!
//! With `CITRATE_CLUSTER_PRIVATE_ONLY=1` the daemon listens and dials only on private-link
//! addresses and never uses a circuit relay:
//!
//! * every listen address must be an IP address on a private link ([`private_link_ip`]: RFC 1918,
//!   CGNAT and tailnet 100.64.0.0/10, which also holds Cloudflare WARP, IPv4 link-local, IPv6
//!   unique-local and link-local), on TCP. An unspecified address (`0.0.0.0`, `::`), loopback, a
//!   public address or a DNS name is refused at start-up, so the daemon does not start;
//! * a relay list is refused at start-up, and so is a bootstrap peer that is not on a private
//!   link or is a circuit address;
//! * every TCP listen and dial goes through [`PrivateOnly`], which refuses anything else before a
//!   socket exists, and drops an inbound connection whose remote address is not on a private link;
//! * seeded peers (`AddPeers`) and requested dials are refused as a set if any address is not
//!   allowed ([`check_dial_set`]), the same all-or-nothing rule seeds already follow.
//!
//! The ranges are the same as citrate-core's pairing filter (`fleet::hint_ip_allowed`), so the
//! mesh never sits on an address a pairing link may not point at. Without the flag nothing changes.
//!
//! `CITRATE_CLUSTER_LISTEN` may now carry several comma-separated addresses (one per private-link
//! address of the machine); a single address, as operators write it today, still works.

use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;

/// The most listen addresses the daemon takes (citrate-core's pairing hint cap is lower).
pub const MAX_LISTEN_ADDRS: usize = 8;

/// The env flag that turns private-only on.
pub const PRIVATE_ONLY_ENV: &str = "CITRATE_CLUSTER_PRIVATE_ONLY";

/// Whether `ip` is on a private link: RFC 1918, 100.64.0.0/10 (tailnet, CGNAT, WARP), IPv4
/// link-local except the cloud metadata address, IPv6 unique-local (fc00::/7) and link-local
/// (fe80::/10). Never loopback, unspecified, broadcast, public or an IPv4-mapped IPv6 address.
pub fn private_link_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            if v == Ipv4Addr::new(169, 254, 169, 254) {
                return false;
            }
            let o = v.octets();
            v.is_private() || v.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            let seg = v.segments()[0];
            (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80
        }
    }
}

/// The IP an address starts with, if it starts with one.
fn leading_ip(addr: &Multiaddr) -> Option<IpAddr> {
    match addr.iter().next()? {
        Protocol::Ip4(v) => Some(IpAddr::V4(v)),
        Protocol::Ip6(v) => Some(IpAddr::V6(v)),
        _ => None,
    }
}

fn has_circuit(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

fn is_tcp_on_ip(addr: &Multiaddr) -> bool {
    matches!(addr.iter().nth(1), Some(Protocol::Tcp(_)))
}

/// Whether private-only mode may dial `addr`: a private-link IP, TCP, and no circuit hop.
pub fn dial_allowed(addr: &Multiaddr) -> bool {
    leading_ip(addr).is_some_and(private_link_ip) && is_tcp_on_ip(addr) && !has_circuit(addr)
}

/// Whether private-only mode may listen on `addr` (the same rule as a dial).
pub fn listen_allowed(addr: &Multiaddr) -> bool {
    dial_allowed(addr)
}

/// Whether private-only mode keeps an inbound connection from `send_back_addr`.
pub fn incoming_allowed(send_back_addr: &Multiaddr) -> bool {
    leading_ip(send_back_addr).is_some_and(private_link_ip)
}

/// Parse `CITRATE_CLUSTER_LISTEN`: one or more comma-separated multiaddrs, deduplicated in order,
/// at most [`MAX_LISTEN_ADDRS`]. Empty entries are skipped; an empty list is refused.
pub fn parse_listen_list(raw: &str) -> Result<Vec<Multiaddr>, String> {
    let mut out: Vec<Multiaddr> = Vec::new();
    let mut count = 0usize;
    for (i, entry) in raw.split(',').map(str::trim).enumerate() {
        if entry.is_empty() {
            continue;
        }
        count += 1;
        let ma: Multiaddr = entry
            .parse()
            .map_err(|e| format!("listen address {} is not a multiaddr: {e}", i + 1))?;
        if !out.contains(&ma) {
            out.push(ma);
        }
    }
    if out.is_empty() {
        return Err("CITRATE_CLUSTER_LISTEN has no address".into());
    }
    if count > MAX_LISTEN_ADDRS {
        return Err(format!(
            "CITRATE_CLUSTER_LISTEN has {count} addresses; at most {MAX_LISTEN_ADDRS}"
        ));
    }
    Ok(out)
}

/// Parse `CITRATE_CLUSTER_PRIVATE_ONLY`: unset, empty, `0`, `false` or `off` is off; `1`, `true` or
/// `on` is on; anything else is refused.
pub fn parse_private_only(v: Option<&str>) -> Result<bool, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("0") | Some("false") | Some("off") => Ok(false),
        Some("1") | Some("true") | Some("on") => Ok(true),
        Some(other) => Err(format!("{PRIVATE_ONLY_ENV} must be 1 or 0, got {other:?}")),
    }
}

/// Start-up check for private-only mode: every listen address and bootstrap peer must be allowed,
/// and there must be no relay. The error names what is wrong, never the whole configuration.
pub fn check_private_only(
    listen: &[Multiaddr],
    bootstrap: &[Multiaddr],
    relays: &[Multiaddr],
) -> Result<(), String> {
    if !relays.is_empty() {
        return Err(format!(
            "{PRIVATE_ONLY_ENV}=1 refuses circuit relays; unset CITRATE_CLUSTER_RELAYS"
        ));
    }
    for (i, l) in listen.iter().enumerate() {
        if !listen_allowed(l) {
            return Err(format!(
                "{PRIVATE_ONLY_ENV}=1: listen address {} ({l}) is not a private-link TCP address",
                i + 1
            ));
        }
    }
    for (i, b) in bootstrap.iter().enumerate() {
        if !dial_allowed(b) {
            return Err(format!(
                "{PRIVATE_ONLY_ENV}=1: bootstrap peer {} is not on a private link",
                i + 1
            ));
        }
    }
    Ok(())
}

/// The daemon's link settings from its env values: the listen list
/// (`CITRATE_CLUSTER_LISTEN`) and whether private-only mode is on.
///
/// Private-only comes ONLY from `CITRATE_CLUSTER_PRIVATE_ONLY` (`private_only_env`). A list of
/// private addresses does not turn it on, and without the flag nothing is filtered or refused
/// here, so today's operator setups (`0.0.0.0`, public bootstrap peers, relays) start as before.
/// With the flag, [`check_private_only`] runs on the listen list, `bootstrap` and `relays`.
pub fn link_settings(
    listen_env: &str,
    private_only_env: Option<&str>,
    bootstrap: &[Multiaddr],
    relays: &[Multiaddr],
) -> Result<(Vec<Multiaddr>, bool), String> {
    let listen = parse_listen_list(listen_env)?;
    let private_only = parse_private_only(private_only_env)?;
    if private_only {
        check_private_only(&listen, bootstrap, relays)?;
    }
    Ok((listen, private_only))
}

/// Refuse a set of addresses to dial unless every one is allowed (private-only on). Off: allowed.
pub fn check_dial_set(private_only: bool, addrs: &[Multiaddr]) -> Result<(), String> {
    if !private_only {
        return Ok(());
    }
    match addrs.iter().position(|a| !dial_allowed(a)) {
        Some(i) => Err(format!(
            "private links only: address {} is not on a private link",
            i + 1
        )),
        None => Ok(()),
    }
}

/// Each base listen address moved to `group`'s port ([`crate::libp2p_transport::group_listen`]).
pub fn group_listens(base: &[Multiaddr], group: &str) -> Vec<Multiaddr> {
    base.iter()
        .map(|b| crate::libp2p_transport::group_listen(b, group))
        .collect()
}

/// A transport that only listens on and dials private-link addresses, and drops inbound
/// connections from anywhere else. Wraps the mesh's TCP transport when private-only is on.
#[derive(Debug)]
pub struct PrivateOnly<T> {
    inner: T,
}

impl<T> PrivateOnly<T> {
    pub fn new(inner: T) -> Self {
        PrivateOnly { inner }
    }
}

impl<T> Transport for PrivateOnly<T>
where
    T: Transport + Unpin,
{
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        if !listen_allowed(&addr) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !dial_allowed(&addr) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        loop {
            match Pin::new(&mut this.inner).poll(cx) {
                // Dropping the upgrade closes the socket before any handshake.
                Poll::Ready(TransportEvent::Incoming { send_back_addr, .. })
                    if !incoming_allowed(&send_back_addr) =>
                {
                    continue
                }
                other => return other,
            }
        }
    }
}

#[cfg(test)]
#[path = "private_only_tests.rs"]
mod tests;
