//! End-to-end UDS server test: a real socket, the bearer handshake, and a request round-trip; plus a
//! wrong-bearer rejection. A short socket path is used (UDS paths must be < SUN_LEN ~104).

use super::*;
use crate::transport::InProcessTransport;
use interprocess::local_socket::Stream;
use interprocess::TryClone;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const A: &str = "00000000000000000000000000000000000000aa";

/// Connect to the server through the SAME endpoint rule the daemon binds with (issue #1) — on Unix
/// this is the Unix-domain socket at `sock`; the citrate-core client applies the identical rule.
fn connect(sock: &Path) -> std::io::Result<Stream> {
    let s = sock
        .to_str()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "sock path utf-8"))?;
    // The socket FILE appears at bind(), a moment before listen(); `spawn_server` only waits for the
    // file, so on a loaded machine the first connect can land in that gap (ECONNREFUSED). Retry that
    // one error briefly — every other error, and a refusal that persists, still fails the test.
    let mut tries = 0;
    loop {
        match Stream::connect(endpoint_name(s)?) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

fn short_sock(tag: &str) -> PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 100_000_000)
        .unwrap_or(0);
    // Unix: /tmp keeps the path under SUN_LEN. Windows: the endpoint is a named pipe, but its
    // per-install nonce file (`<sock>.pipe-nonce`, PBA-L7b-004) sits beside the socket path, so the
    // directory must exist there; /tmp does not on Windows.
    #[cfg(unix)]
    let dir = PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let dir = std::env::temp_dir();
    dir.join(format!("ctzc-{tag}-{n}.sock"))
}

fn spawn_server(sock: &Path, bearer: &str) {
    let sock_owned = sock.to_path_buf();
    let bearer_owned = bearer.to_string();
    std::thread::spawn(move || {
        let daemon = ClusterDaemon::new(
            "0x1111111111111111111111111111111111111111",
            InProcessTransport::new,
        );
        let _ = serve(daemon, &sock_owned, &bearer_owned);
    });
    for _ in 0..100 {
        if sock.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn server_authenticates_and_serves_the_contract() {
    let sock = short_sock("srv");
    let _ = std::fs::remove_file(&sock);
    let bearer = "b".repeat(64);
    spawn_server(&sock, &bearer);

    let stream = connect(&sock).expect("connect");
    let mut w = stream.try_clone().unwrap();
    let mut r = BufReader::new(stream);

    writeln!(w, "{{\"token\":\"{bearer}\"}}").unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("ready"), "handshake: {line}");

    // SetRoster (roster is [[address, role]]).
    writeln!(
        w,
        "{{\"op\":\"setRoster\",\"group\":\"g1\",\"roster\":[[\"{A}\",\"member\"]]}}"
    )
    .unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("reconciled"), "setRoster: {line}");

    // Status → total 1 authorized.
    writeln!(w, "{{\"op\":\"status\",\"group\":\"g1\"}}").unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("\"total\":1"), "status: {line}");
}

// CL-B-003: a silent unauthenticated connection must NOT wedge the control surface — a second client
// must still complete the handshake promptly (the old serial accept loop + un-timed pre-auth read
// blocked head-of-line for the full timeout).
#[test]
fn a_silent_connection_does_not_wedge_the_control_surface() {
    let sock = short_sock("dos");
    let _ = std::fs::remove_file(&sock);
    let bearer = "b".repeat(64);
    spawn_server(&sock, &bearer);

    // Attacker opens a connection and sends NOTHING (held open for the whole test).
    let _silent = connect(&sock).expect("attacker connects");

    // A legitimate client must still complete the handshake well under a second. A bounded read
    // timeout makes the buggy (serial, head-of-line-blocking) case fail cleanly instead of hanging.
    let start = std::time::Instant::now();
    let stream = connect(&sock).expect("victim connects");
    let mut w = stream.try_clone().unwrap();
    writeln!(w, "{{\"token\":\"{bearer}\"}}").unwrap();
    // The read is bounded by a channel timeout rather than a socket read timeout: Windows named
    // pipes do not support I/O timeouts (interprocess: "named pipes do not support I/O timeouts").
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .unwrap_or_default();
    assert!(
        line.contains("ready"),
        "a second client must handshake despite a silent connection (head-of-line): got {line:?}"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "a silent connection must not delay a second client (head-of-line blocking) — took {:?}",
        start.elapsed()
    );
}

// CL-B-003: an over-long line (no newline) must be capped and the connection dropped, never grown
// into an unbounded String.
#[test]
fn an_over_long_handshake_line_is_rejected_not_grown_unbounded() {
    let sock = short_sock("big");
    let _ = std::fs::remove_file(&sock);
    let bearer = "b".repeat(64);
    spawn_server(&sock, &bearer);

    let stream = connect(&sock).expect("connect");
    let mut w = stream.try_clone().unwrap();
    let mut r = BufReader::new(stream);
    // Just over MAX_LINE (64 KiB) with no newline → the server caps the read and drops the connection.
    let flood = "x".repeat(64 * 1024 + 16);
    let _ = w.write_all(flood.as_bytes());
    let _ = w.flush();
    let mut line = String::new();
    let _ = r.read_line(&mut line); // EOF after the server drops the connection
    assert!(
        !line.contains("ready"),
        "an over-long handshake must never authenticate: {line}"
    );
}

// The pre-auth read is time-bounded: a connection that never sends a handshake is closed by the
// server (EOF to the client) shortly after AUTH_TIMEOUT, rather than holding an fd forever.
// Unix only: the client-side receive timeout this test relies on is unsupported on Windows
// named pipes ("named pipes do not support I/O timeouts").
#[cfg(unix)]
#[test]
fn a_silent_pre_auth_connection_is_reaped_after_the_auth_timeout() {
    let sock = short_sock("reap");
    let _ = std::fs::remove_file(&sock);
    let bearer = "b".repeat(64);
    spawn_server(&sock, &bearer);

    let stream = connect(&sock).expect("connect");
    let bound = AUTH_TIMEOUT + std::time::Duration::from_secs(15);
    stream.set_recv_timeout(Some(bound)).unwrap();
    let mut r = BufReader::new(stream);
    let start = std::time::Instant::now();
    let mut line = String::new();
    let res = r.read_line(&mut line);
    assert!(
        matches!(res, Ok(0)),
        "the server must close a silent pre-auth connection (EOF), got {res:?} after {:?}",
        start.elapsed()
    );
    assert!(
        start.elapsed() < bound,
        "closed only after {:?}",
        start.elapsed()
    );
}

// After authentication each request line is still capped: an over-long request with no newline
// gets an explicit "request too large" reply instead of the server buffering it while it waits.
// Unix only: the client-side receive timeout this test relies on is unsupported on Windows
// named pipes ("named pipes do not support I/O timeouts").
#[cfg(unix)]
#[test]
fn an_over_long_request_after_auth_is_refused_not_buffered() {
    let sock = short_sock("bigreq");
    let _ = std::fs::remove_file(&sock);
    let bearer = "b".repeat(64);
    spawn_server(&sock, &bearer);

    let stream = connect(&sock).expect("connect");
    stream
        .set_recv_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let mut w = stream.try_clone().unwrap();
    let mut r = BufReader::new(stream);
    writeln!(w, "{{\"token\":\"{bearer}\"}}").unwrap();
    let mut line = String::new();
    r.read_line(&mut line).expect("ready line");
    assert!(line.contains("ready"), "handshake: {line}");

    let flood = "x".repeat(64 * 1024 + 16);
    let _ = w.write_all(flood.as_bytes());
    let _ = w.flush();
    line.clear();
    let res = r.read_line(&mut line);
    assert!(
        res.is_ok() && line.contains("request too large"),
        "an over-long request must be refused explicitly, got {res:?} / {line:?}"
    );
}

// CL-B-006: the control socket is created 0600 (no world-connectable window before harden).
#[cfg(unix)]
#[test]
fn the_control_socket_is_created_0600() {
    use std::os::unix::fs::PermissionsExt;
    let sock = short_sock("mode");
    let _ = std::fs::remove_file(&sock);
    spawn_server(&sock, &"b".repeat(64));
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "control socket must be 0600");
}

#[test]
fn a_wrong_bearer_is_rejected_with_no_ready() {
    let sock = short_sock("bad");
    let _ = std::fs::remove_file(&sock);
    spawn_server(&sock, &"b".repeat(64));

    let stream = connect(&sock).expect("connect");
    let mut w = stream.try_clone().unwrap();
    let mut r = BufReader::new(stream);
    writeln!(w, "{{\"token\":\"{}\"}}", "w".repeat(64)).unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(
        line.contains("unauthorized") && !line.contains("ready"),
        "got: {line}"
    );
}

/// Run `serve` on `sock` in a thread and report whether it RETURNED an error within `wait` (a healthy
/// `serve` never returns — it blocks accepting).
#[cfg(unix)]
fn serve_error_within(sock: &Path, wait: std::time::Duration) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let sock_owned = sock.to_path_buf();
    std::thread::spawn(move || {
        let daemon = ClusterDaemon::new(
            "0x1111111111111111111111111111111111111111",
            InProcessTransport::new,
        );
        let r = serve(daemon, &sock_owned, &"b".repeat(64));
        let _ = tx.send(r.err().map(|e| e.to_string()));
    });
    rx.recv_timeout(wait).ok().flatten()
}

// PBA-L6b-038: the control socket must not be bound in a directory another local user can write to
// (they could swap the socket path for their own listener or pre-create it). A group/world-writable
// parent without the sticky bit is refused, fail closed.
#[cfg(unix)]
#[test]
fn pba_l6b_038_a_world_writable_socket_dir_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(format!("/tmp/ctzc-ww-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = serve_error_within(&dir.join("c.sock"), std::time::Duration::from_secs(2));
    assert!(
        !dir.join("c.sock").exists(),
        "PBA-L6b-038: nothing may be bound in a world-writable dir"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let err = err.expect("PBA-L6b-038: serve must refuse a world-writable socket dir");
    assert!(err.contains("writable"), "explicit reason: {err}");
}

// No-regression: a private (0700) dir and a sticky world-writable dir (/tmp) are both accepted.
#[cfg(unix)]
#[test]
fn pba_l6b_038_private_and_sticky_socket_dirs_are_accepted() {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(format!("/tmp/ctzc-pv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        serve_error_within(&dir.join("c.sock"), std::time::Duration::from_millis(500)),
        None,
        "a private socket dir is served"
    );
    assert!(dir.join("c.sock").exists());
    let sticky = short_sock("sticky");
    let _ = std::fs::remove_file(&sticky);
    assert_eq!(
        serve_error_within(&sticky, std::time::Duration::from_millis(500)),
        None,
        "a root-owned sticky dir (/tmp) is served"
    );
}

// PBA-L6b-038: if the peer's credentials cannot be read, the connection is refused (fail closed),
// not waved through to the bearer check.
#[cfg(unix)]
#[test]
fn pba_l6b_038_peer_uid_check_fails_closed_on_error() {
    let me = unsafe { libc::geteuid() };
    assert!(
        peer_uid_decision(0, me, me),
        "same uid, credentials read → allowed"
    );
    assert!(
        !peer_uid_decision(0, me.wrapping_add(1), me),
        "different uid → refused"
    );
    assert!(
        !peer_uid_decision(-1, me, me),
        "PBA-L6b-038: credentials unreadable → refused (fail closed)"
    );
}

// PBA-L6b-038: a socket dir owned by another (non-root) user is refused; ours and root's are not.
#[cfg(unix)]
#[test]
fn pba_l6b_038_a_socket_dir_owned_by_another_user_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(format!("/tmp/ctzc-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let me = unsafe { libc::geteuid() };
    let sock = dir.join("c.sock");
    assert!(
        check_socket_dir_for(&sock, me).is_ok(),
        "our own private dir is fine"
    );
    let other = if me == 0 { 4242 } else { me + 1 };
    // Run as root (a build host), the dir is root's, and a root-owned dir is accepted for any
    // caller, so give it to another user first; as anyone else, ask as another user.
    let err = if me == 0 {
        std::os::unix::fs::chown(&dir, Some(other), None).unwrap();
        check_socket_dir_for(&sock, me)
    } else {
        check_socket_dir_for(&sock, other)
    }
    .expect_err("a dir owned by someone else is refused");
    assert!(err.to_string().contains("owned by uid"), "{err}");
    // A bare relative socket name is checked against the current dir (ours in tests), not "".
    assert!(
        check_socket_dir_for(Path::new("c.sock"), me).is_ok(),
        "relative name → cwd"
    );
    // Root-owned (e.g. `/`, not group/world-writable) is accepted for any caller.
    assert!(check_socket_dir_for(Path::new("/c.sock"), other).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// L7-WP07: `addPeers` (tailnet auto-fill dials a linked machine's addresses) and `addrs` (the
// ports this daemon actually bound, incl. the ephemeral fallback). Real libp2p swarms on loopback
// behind the real socket server, so the request travels the same path citrate-core uses.
// ---------------------------------------------------------------------------------------------

use crate::libp2p_transport::{
    group_listen, Libp2pConfig, Libp2pFactory, Libp2pTransport, NodeConfig,
};
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// A deterministic, valid secp256k1 secret from a seed byte (never a production path).
fn wp07_secret(seed: u8) -> [u8; 32] {
    let mut b = [seed; 32];
    b[0] = seed | 0x01;
    b
}

/// `(member address, PeerId)` for a test secret.
fn wp07_identity(seed: u8) -> (String, String) {
    Libp2pTransport::identity_from_secret(wp07_secret(seed)).expect("identity")
}

fn wp07_loopback() -> Multiaddr {
    "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr")
}

/// A daemon whose groups each get a real libp2p swarm on an ephemeral loopback port.
fn wp07_libp2p_daemon(seed: u8) -> ClusterDaemon<Libp2pTransport> {
    let (address, _) = wp07_identity(seed);
    ClusterDaemon::with_factory(
        address,
        Box::new(move |g: &str| {
            Libp2pTransport::new(Libp2pConfig {
                secret: wp07_secret(seed),
                listen: wp07_loopback(),
                group_id: g.to_string(),
                bootstrap: vec![],
                mdns: false,
                relays: vec![],
            })
            .map_err(|e| e.to_string())
        }),
    )
}

/// Serve `daemon` on a fresh short socket and return the path once the file exists.
fn wp07_spawn<T: MeshTransport + Send + 'static>(
    tag: &str,
    daemon: ClusterDaemon<T>,
    bearer: &str,
) -> PathBuf {
    let sock = short_sock(tag);
    let _ = std::fs::remove_file(&sock);
    let sock_owned = sock.clone();
    let bearer_owned = bearer.to_string();
    std::thread::spawn(move || {
        let _ = serve(daemon, &sock_owned, &bearer_owned);
    });
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    sock
}

/// An authenticated JSON-per-line client.
struct Wp07Client {
    w: Stream,
    r: BufReader<Stream>,
}

impl Wp07Client {
    fn open(sock: &Path, bearer: &str) -> Self {
        let stream = connect(sock).expect("connect");
        let mut w = stream.try_clone().expect("clone");
        let mut r = BufReader::new(stream);
        writeln!(w, "{}", json!({ "token": bearer })).expect("auth");
        let mut line = String::new();
        r.read_line(&mut line).expect("ready");
        assert!(line.contains("ready"), "handshake: {line}");
        Wp07Client { w, r }
    }

    fn call(&mut self, req: Value) -> Value {
        writeln!(self.w, "{req}").expect("send");
        let mut line = String::new();
        self.r.read_line(&mut line).expect("reply");
        serde_json::from_str(line.trim()).expect("reply is json")
    }

    fn add_peers(&mut self, group: &str, addrs: &[String]) -> Value {
        self.call(json!({ "op": "addPeers", "group": group, "addrs": addrs }))
    }

    fn addrs(&mut self, group: &str) -> Value {
        self.call(json!({ "op": "addrs", "group": group }))
    }
}

fn error_text(v: &Value) -> String {
    assert_eq!(v["type"], "error", "expected an error, got {v}");
    v["message"].as_str().unwrap_or_default().to_string()
}

fn tcp_port(addr: &str) -> u16 {
    let ma: Multiaddr = addr.parse().expect("reported addr is a multiaddr");
    ma.iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("reported addr has a tcp port")
}

/// Poll `addrs` until the swarm reports its listeners (they come up asynchronously).
fn wait_addrs(c: &mut Wp07Client, group: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let v = c.addrs(group);
        assert_eq!(v["type"], "addrs", "addrs answer: {v}");
        let list: Vec<String> = v["addrs"]
            .as_array()
            .expect("addrs array")
            .iter()
            .filter_map(|a| a.as_str().map(str::to_string))
            .collect();
        if !list.is_empty() {
            return list;
        }
        assert!(
            Instant::now() < deadline,
            "the swarm never reported a listener"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn add_peers_requires_a_p2p_suffix() {
    const G: &str = "wp07-suffix";
    let bearer = "b".repeat(64);
    let sock = wp07_spawn("p2p", wp07_libp2p_daemon(0x41), &bearer);
    let mut c = Wp07Client::open(&sock, &bearer);
    let (_, own_peer) = wp07_identity(0x41);
    let (_, other_peer) = wp07_identity(0x42);
    let good = format!("/ip4/127.0.0.1/tcp/4999/p2p/{other_peer}");

    // Not joined: refused before anything is dialed.
    assert!(error_text(&c.add_peers(G, std::slice::from_ref(&good))).contains("not in group"));
    assert_eq!(c.call(json!({"op": "join", "group": G}))["type"], "ok");

    // No peer id at all.
    let bare = "/ip4/127.0.0.1/tcp/4999".to_string();
    assert!(error_text(&c.add_peers(G, &[bare])).contains("/p2p/"));
    // A peer id that is not the LAST component (the address does not end in /p2p/<id>).
    let mid = format!("/ip4/127.0.0.1/tcp/4999/p2p/{other_peer}/tcp/5000");
    assert!(error_text(&c.add_peers(G, &[mid])).contains("/p2p/"));
    // All or nothing: one bad address refuses the whole request.
    let mixed = vec![good.clone(), "/ip4/127.0.0.1/tcp/5001".to_string()];
    assert!(error_text(&c.add_peers(G, &mixed)).contains("/p2p/"));
    // Not a multiaddr, an empty list, and this node's own id are refused too.
    assert!(!error_text(&c.add_peers(G, &["100.64.0.2:4211".to_string()])).is_empty());
    assert!(!error_text(&c.add_peers(G, &[])).is_empty());
    let own = format!("/ip4/127.0.0.1/tcp/4999/p2p/{own_peer}");
    assert!(error_text(&c.add_peers(G, &[own])).contains("this node"));

    // A well-formed address is accepted and dialed (locations only; admission is separate).
    assert_eq!(
        c.add_peers(G, &[good]),
        json!({"type": "seeded", "dialing": 1})
    );
}

#[test]
fn add_peers_grants_no_admission() {
    const G: &str = "wp07-admission";
    let bearer = "b".repeat(64);
    let (a_addr, _) = wp07_identity(0x51);
    let sock = wp07_spawn("adm", wp07_libp2p_daemon(0x51), &bearer);
    let mut c = Wp07Client::open(&sock, &bearer);
    assert_eq!(c.call(json!({"op": "join", "group": G}))["type"], "ok");
    // A's roster names nobody but A: B is not linked under any member of the group.
    let r = c.call(json!({"op": "setRoster", "group": G, "roster": [[a_addr, "member"]]}));
    assert_eq!(r["type"], "reconciled", "{r}");

    // B is a real swarm on the same group that WOULD accept A (B authorizes A).
    let mut b = Libp2pTransport::new(Libp2pConfig {
        secret: wp07_secret(0x52),
        listen: wp07_loopback(),
        group_id: G.to_string(),
        bootstrap: vec![],
        mdns: false,
        relays: vec![],
    })
    .expect("B starts");
    b.authorize(&a_addr);
    let b_addr = b.self_address().to_string();
    let b_seed = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(v) = b.seed_addrs() {
                if let Some(first) = v.into_iter().next() {
                    break first;
                }
            }
            assert!(Instant::now() < deadline, "B never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    // A dials B through addPeers. The dial happens, but identify refuses B: not on A's roster.
    assert_eq!(
        c.add_peers(G, std::slice::from_ref(&b_seed)),
        json!({"type": "seeded", "dialing": 1})
    );
    let refused_until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < refused_until {
        let s = c.call(json!({"op": "status", "group": G}));
        assert_eq!(
            s["online"], 0,
            "an unlinked peer dialed via addPeers was admitted: {s}"
        );
        let p = c.call(json!({"op": "peers", "group": G}));
        let peers = p["peers"].as_array().cloned().unwrap_or_default();
        assert!(
            !peers.iter().any(|v| v["address"] == b_addr.as_str()),
            "an unlinked peer must not even be listed: {p}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Control: once B is on the roster, the same addPeers connects, so the refusal above was the
    // admission gate and not a dead dial.
    let r = c.call(json!({
        "op": "setRoster", "group": G, "roster": [[a_addr, "member"], [b_addr, "member"]]
    }));
    assert_eq!(r["type"], "reconciled", "{r}");
    assert_eq!(c.add_peers(G, &[b_seed])["type"], "seeded");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let s = c.call(json!({"op": "status", "group": G}));
        if s["online"] == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a rostered peer never connected: {s}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn addrs_reports_the_actual_bound_ports_incl_fallback() {
    const TAKEN: &str = "wp07-port-taken";
    const FREE: &str = "wp07-port-free";
    let bearer = "b".repeat(64);
    let (address, peer) = wp07_identity(0x61);

    // Pick a base so TAKEN's derived port is one we already hold: the swarm must fall back.
    let holder = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let held = holder.local_addr().expect("held addr").port();
    let probe: Multiaddr = "/ip4/127.0.0.1/tcp/1".parse().expect("probe");
    let off = tcp_port(&group_listen(&probe, TAKEN).to_string()) - 1;
    assert!(held > off + 1024, "ephemeral range unexpectedly low");
    let base: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", held - off)
        .parse()
        .expect("base");
    let derived_taken = tcp_port(&group_listen(&base, TAKEN).to_string());
    assert_eq!(derived_taken, held);
    let derived_free = tcp_port(&group_listen(&base, FREE).to_string());

    let factory =
        Libp2pFactory::new(NodeConfig::for_tests(wp07_secret(0x61), base)).expect("factory");
    let daemon: ClusterDaemon<Libp2pTransport> =
        ClusterDaemon::with_factory(address, Box::new(move |g: &str| factory.transport_for(g)));
    let sock = wp07_spawn("addrs", daemon, &bearer);
    let mut c = Wp07Client::open(&sock, &bearer);

    // Not joined: an honest error, never an invented address.
    assert!(error_text(&c.addrs(TAKEN)).contains("not in group"));

    // TAKEN fell back to an ephemeral port: addrs reports that port, not the derived one.
    assert_eq!(c.call(json!({"op": "join", "group": TAKEN}))["type"], "ok");
    let taken = wait_addrs(&mut c, TAKEN);
    for a in &taken {
        assert!(
            a.ends_with(&format!("/p2p/{peer}")),
            "{a} must end in our PeerId"
        );
        let port = tcp_port(a);
        // Windows: libp2p-tcp sets SO_REUSEADDR, which there lets a second socket bind a port a
        // std listener holds (no SO_EXCLUSIVEADDRUSE), so the fallback is not forced on Windows.
        #[cfg(not(windows))]
        assert_ne!(
            port, derived_taken,
            "the derived port is held by someone else"
        );
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "{a}: the reported port is not actually listening"
        );
    }

    // FREE kept its derived port (when nothing else holds it) and says so.
    let free_now = std::net::TcpListener::bind(("127.0.0.1", derived_free)).is_ok();
    assert_eq!(c.call(json!({"op": "join", "group": FREE}))["type"], "ok");
    let free = wait_addrs(&mut c, FREE);
    if free_now {
        assert!(
            free.iter().all(|a| tcp_port(a) == derived_free),
            "{free:?} should report the derived port {derived_free}"
        );
    }
    drop(holder);
}

#[test]
fn add_peers_and_addrs_are_honest_without_a_mesh() {
    let bearer = "b".repeat(64);
    let daemon = ClusterDaemon::new(
        "0x1111111111111111111111111111111111111111",
        InProcessTransport::new,
    );
    let sock = wp07_spawn("nomesh", daemon, &bearer);
    let mut c = Wp07Client::open(&sock, &bearer);
    assert_eq!(c.call(json!({"op": "join", "group": "g1"}))["type"], "ok");
    let (_, peer) = wp07_identity(0x71);
    let addr = format!("/ip4/100.64.0.2/tcp/4211/p2p/{peer}");
    let no_mesh = crate::transport::NO_MESH;
    assert_eq!(error_text(&c.add_peers("g1", &[addr])), no_mesh);
    assert_eq!(error_text(&c.addrs("g1")), no_mesh);
}
