//! ADR-018 M2a: per-sandbox transparent egress proxy (`boxlet __proxy`).
//!
//! Runs inside the `boxlet0` netns (entered via `setns`). One process per
//! mediated sandbox; crash = that sandbox loses egress only (fail-closed).
//!
//! Listeners:
//! - TCP `0.0.0.0:<port>` with `IP_TRANSPARENT` — receives nftables-tproxied
//!   flows; original destination recovered via `SO_ORIGINAL_DST`.
//! - UDP `<bind-ip>:53` — DNS bridge; resolves only allowlisted names.
//! - TCP `<bind-ip>:8790` — credential broker (`GET /v1/creds/<name>`).
//!
//! Every deny appends a JSON line to `--egress-log` for later audit ingestion.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::error::{BoxletError, Result};
use crate::netproxy::{
    credential_headers_for, decide_tcp, decide_udp, parse_http_host, parse_tls_sni, EgressDecision,
};
use crate::policy::EgressPolicy;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

const PEEK_CAP: usize = 16 * 1024;
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_BUF: usize = 64 * 1024;
const CRED_BROKER_PORT: u16 = 8790;
const DNS_PORT: u16 = 53;

/// Runtime arguments for `boxlet __proxy` (parsed in `main`).
#[derive(Debug)]
pub struct ProxyArgs {
    /// Transparent-proxy TCP port (tproxy target).
    pub port: u16,
    /// Path to the per-sandbox `EgressPolicy` JSON (0600).
    pub policy: PathBuf,
    /// Sandbox gateway IP inside boxlet0 (bind for DNS/broker listeners).
    pub bind_ip: IpAddr,
    /// JSONL file receiving `egress_denied` observations.
    pub egress_log: PathBuf,
    /// JSONL file receiving `ingress_accepted` observations (ADR-018 §6).
    pub ingress_log: PathBuf,
    /// Guest IPv4 address inside the sandbox netns (ingress relay target).
    pub guest_ip: IpAddr,
    /// Address inside boxlet0 that host-side forwarders connect to
    /// (the uplink address `10.201.0.2`).
    pub ingress_bind: IpAddr,
    /// Named netns to enter (`boxlet0`).
    pub netns: String,
    /// Container id for log context.
    pub container_id: String,
}

struct DenyLog {
    path: PathBuf,
    container_id: String,
}

impl DenyLog {
    fn record(&self, destination: &str, reason: &str) {
        let line = serde_json::json!({
            "schema": "boxlet-egress-denied/v1",
            "container_id": self.container_id,
            "destination": destination,
            "reason": reason,
            "timestamp_unix_ms": crate::receipt::unix_ms_now(),
        });
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Appends `ingress_accepted` observations for audit ingestion (ADR-018 §6).
struct IngressLog {
    path: PathBuf,
    container_id: String,
}

impl IngressLog {
    fn record(&self, host_port: u16, guest_port: u16, peer: &str) {
        let line = serde_json::json!({
            "schema": "boxlet-ingress-accepted/v1",
            "container_id": self.container_id,
            "host_port": host_port,
            "guest_port": guest_port,
            "peer": peer,
            "timestamp_unix_ms": crate::receipt::unix_ms_now(),
        });
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// ADR-018 §6: one ingress listener per rule inside boxlet0. Host-side
/// forwarders connect to `<ingress_bind>:<host_port>`; each accepted
/// connection is relayed to `<guest_ip>:<guest_port>` and audited.
fn run_ingress_listener(
    bind: IpAddr,
    host_port: u16,
    guest_port: u16,
    guest_ip: IpAddr,
    log: Arc<IngressLog>,
) -> Result<()> {
    let listener = TcpListener::bind((bind, host_port)).map_err(|e| BoxletError::Runtime {
        subsystem: "netproxy",
        message: format!("ingress bind {bind}:{host_port} failed: {e}"),
    })?;
    let guest = SocketAddr::new(guest_ip, guest_port);
    for client in listener.incoming() {
        let Ok(client) = client else { continue };
        let peer = client
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        log.record(host_port, guest_port, &peer);
        let log_c = log.clone();
        std::thread::spawn(move || match TcpStream::connect(guest) {
            Ok(upstream) => relay(client, upstream),
            Err(e) => {
                let line = serde_json::json!({
                    "schema": "boxlet-ingress-error/v1",
                    "container_id": log_c.container_id,
                    "host_port": host_port,
                    "guest_port": guest_port,
                    "peer": peer,
                    "error": e.to_string(),
                    "timestamp_unix_ms": crate::receipt::unix_ms_now(),
                });
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_c.path)
                {
                    let _ = writeln!(f, "{line}");
                }
            }
        });
    }
    Ok(())
}

/// Enters `netns` via setns on `/run/netns/<name>` (or `/var/run/netns`).
fn enter_netns(name: &str) -> Result<()> {
    for base in ["/run/netns", "/var/run/netns"] {
        let path = format!("{base}/{name}");
        if let Ok(fd) = std::fs::OpenOptions::new().read(true).open(&path) {
            // SAFETY: setns on a netns fd we own; failure is reported, not UB.
            let rc = unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    Err(BoxletError::Runtime {
        subsystem: "netproxy",
        message: format!("cannot enter netns '{name}' (setns failed)"),
    })
}

fn setsockopt_int(fd: i32, level: i32, opt: i32, val: i32) -> Result<()> {
    // SAFETY: standard setsockopt with a valid int pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(BoxletError::Runtime {
            subsystem: "netproxy",
            message: format!(
                "setsockopt({level},{opt}) failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

/// Binds the IP_TRANSPARENT tproxy listener on `0.0.0.0:port`.
fn bind_tproxy(port: u16) -> Result<TcpListener> {
    let listener =
        TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).map_err(|e| BoxletError::Runtime {
            subsystem: "netproxy",
            message: format!("tproxy bind 0.0.0.0:{port} failed: {e}"),
        })?;
    setsockopt_int(
        listener.as_raw_fd(),
        libc::IPPROTO_IP,
        libc::IP_TRANSPARENT,
        1,
    )?;
    listener
        .set_nonblocking(false)
        .map_err(|e| runtime_err(format!("listener config: {e}")))?;
    Ok(listener)
}

fn runtime_err(msg: impl Into<String>) -> BoxletError {
    BoxletError::Runtime {
        subsystem: "netproxy",
        message: msg.into(),
    }
}

/// Recovers the original destination of a tproxied socket.
fn original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: getsockopt writes into our sockaddr_in buffer of the given len.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(runtime_err(format!(
            "SO_ORIGINAL_DST failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(addr.sin_port)))
}

/// Peeks at the first bytes of a client flow to classify TLS SNI / HTTP Host.
fn classify_domain(stream: &TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(PEEK_TIMEOUT)).ok()?;
    let mut buf = vec![0u8; PEEK_CAP];
    // MSG_PEEK so bytes stay in the stream for upstream relay.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::MSG_PEEK,
        )
    };
    if n <= 0 {
        return None;
    }
    let peeked = &buf[..n as usize];
    if peeked.first() == Some(&0x16) {
        return parse_tls_sni(peeked);
    }
    // HTTP: printable method prefix.
    if peeked.len() >= 4
        && peeked[..4].iter().all(|b| b.is_ascii_uppercase())
        && peeked.windows(5).any(|w| w == b"HTTP/")
    {
        return parse_http_host(peeked);
    }
    None
}

/// Relays bytes bidirectionally until EOF/error on either side.
fn relay(client: TcpStream, upstream: TcpStream) {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let mut c_reader = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_reader = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut up_write = upstream;
    let mut cli_write = client;

    let t = std::thread::spawn(move || {
        let mut buf = vec![0u8; RELAY_BUF];
        loop {
            match u_reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if cli_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cli_write.shutdown(std::net::Shutdown::Both);
    });

    let mut buf = vec![0u8; RELAY_BUF];
    loop {
        match c_reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if up_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = up_write.shutdown(std::net::Shutdown::Both);
    let _ = t.join();
}

/// Handles one tproxied TCP flow.
fn handle_tcp(client: TcpStream, egress: &EgressPolicy, log: &DenyLog) {
    let dst = match original_dst(&client) {
        Ok(a) => a,
        Err(e) => {
            log.record("unknown", &format!("original_dst: {e}"));
            return;
        }
    };
    let domain = classify_domain(&client);
    match decide_tcp(egress, &dst.ip(), dst.port(), domain.as_deref()) {
        EgressDecision::Allow => {
            match TcpStream::connect(dst) {
                Ok(upstream) => {
                    // HTTP credential injection on port 80 for matching domains.
                    if dst.port() == 80 {
                        if let Some(ref d) = domain {
                            let headers = credential_headers_for(egress, d);
                            if !headers.is_empty() {
                                inject_http_credentials(&client, &upstream, &headers);
                            }
                        }
                    }
                    relay(client, upstream);
                }
                Err(e) => {
                    log.record(&dst.to_string(), &format!("upstream connect: {e}"));
                }
            }
        }
        EgressDecision::Deny {
            destination,
            reason,
        } => {
            log.record(&destination, &reason);
        }
    }
}

/// For plain-HTTP flows, injects credential headers into the request head
/// before relaying. Reads the head once, rewrites, forwards remainder raw.
fn inject_http_credentials(client: &TcpStream, upstream: &TcpStream, headers: &[(&str, &str)]) {
    // This runs before relay(); both sockets are blocking with default timeouts.
    let mut c = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut head = Vec::with_capacity(PEEK_CAP);
    let mut byte = [0u8; 1];
    // Read until end of headers (bounded).
    while head.len() < PEEK_CAP {
        match c.read(&mut byte) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    if !head.ends_with(b"\r\n\r\n") {
        // Malformed/oversized head — forward what we read untouched.
        let _ = u.write_all(&head);
        return;
    }
    let insert_at = head.len() - 4;
    let mut out = Vec::with_capacity(head.len() + 128);
    out.extend_from_slice(&head[..insert_at]);
    for (k, v) in headers {
        let prefix = format!("{k}:");
        let already = head
            .windows(prefix.len())
            .any(|w| w.eq_ignore_ascii_case(prefix.as_bytes()));
        if !already {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(&head[insert_at..]);
    let _ = u.write_all(&out);
    // Remaining client bytes flow through relay() on the original sockets —
    // the clones share the same fd, so the originals resume post-head.
}

/// Binds the IP_TRANSPARENT UDP tproxy socket on `0.0.0.0:port` with
/// `IP_RECVORIGDSTADDR` so each datagram carries its original destination.
fn bind_tproxy_udp(port: u16) -> Result<UdpSocket> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
        .map_err(|e| runtime_err(format!("udp tproxy bind 0.0.0.0:{port} failed: {e}")))?;
    setsockopt_int(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TRANSPARENT, 1)?;
    setsockopt_int(
        sock.as_raw_fd(),
        libc::IPPROTO_IP,
        libc::IP_RECVORIGDSTADDR,
        1,
    )?;
    Ok(sock)
}

const IP_ORIGDSTADDR: i32 = 20;

/// Receives one datagram plus its original destination (tproxy) and source.
/// Returns `(payload, orig_dst, guest_addr)`.
fn recv_udp_tproxy(sock: &UdpSocket, buf: &mut [u8]) -> Option<(usize, SocketAddr, SocketAddr)> {
    // SAFETY: recvmsg into caller-provided buffers; all pointers valid for the call.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut name: libc::sockaddr_in = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut name as *mut libc::sockaddr_in as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut cbuf = [0u8; 64];
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cbuf.len();

        let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
        if n <= 0 {
            return None;
        }
        let guest = sockaddr_in_to_addr(&name)?;

        // Walk the control buffer for IP_ORIGDSTADDR (type 20, level IPPROTO_IP).
        let mut orig: Option<SocketAddr> = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            if hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                orig = sockaddr_in_to_addr(&*data);
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        orig.map(|o| (n as usize, o, guest))
    }
}

fn sockaddr_in_to_addr(addr: &libc::sockaddr_in) -> Option<SocketAddr> {
    if addr.sin_family != libc::AF_INET as libc::sa_family_t {
        return None;
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(addr.sin_port)))
}

/// Per-(orig-dst, guest) UDP flow: upstream socket (connected to the real
/// destination) plus a transparent reply socket bound to the original
/// destination so guests see replies from the expected source address.
struct UdpFlow {
    upstream: Arc<UdpSocket>,
    reply: Arc<UdpSocket>,
    guest: SocketAddr,
}

type UdpFlowMap = HashMap<(SocketAddr, SocketAddr), Arc<UdpFlow>>;

static UDP_FLOWS: Mutex<Option<UdpFlowMap>> = Mutex::new(None);
static UDP_DENIED: Mutex<Option<HashSet<SocketAddr>>> = Mutex::new(None);

fn udp_flows() -> std::sync::MutexGuard<'static, Option<UdpFlowMap>> {
    UDP_FLOWS.lock().unwrap_or_else(|p| p.into_inner())
}

fn udp_denied() -> std::sync::MutexGuard<'static, Option<HashSet<SocketAddr>>> {
    UDP_DENIED.lock().unwrap_or_else(|p| p.into_inner())
}

/// Creates the upstream + transparent reply socket pair for one UDP flow.
fn make_udp_flow(orig_dst: SocketAddr, guest: SocketAddr) -> Result<Arc<UdpFlow>> {
    let upstream = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| runtime_err(format!("udp upstream bind failed: {e}")))?;
    upstream
        .connect(orig_dst)
        .map_err(|e| runtime_err(format!("udp upstream connect {orig_dst} failed: {e}")))?;

    // Reply socket spoofs the original destination as its source address.
    // IP_TRANSPARENT must be set before bind() so the nonlocal addr is allowed —
    // std UdpSocket can't setsockopt pre-bind, so build it via libc.
    let reply_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if reply_fd < 0 {
        return Err(runtime_err(format!(
            "udp reply socket() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let one: libc::c_int = 1;
    // SAFETY: valid fd, standard setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            reply_fd,
            libc::IPPROTO_IP,
            libc::IP_TRANSPARENT,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        unsafe { libc::close(reply_fd) };
        return Err(runtime_err(format!(
            "udp reply IP_TRANSPARENT failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let IpAddr::V4(v4) = orig_dst.ip() else {
        unsafe { libc::close(reply_fd) };
        return Err(runtime_err("udp relay is ipv4-only in v1"));
    };
    let mut bind_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    bind_addr.sin_family = libc::AF_INET as libc::sa_family_t;
    bind_addr.sin_addr.s_addr = u32::from_be(v4.to_bits()).to_be();
    bind_addr.sin_port = orig_dst.port().to_be();
    // SAFETY: bind_addr is a valid sockaddr_in for its family/len.
    let rc = unsafe {
        libc::bind(
            reply_fd,
            &bind_addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        unsafe { libc::close(reply_fd) };
        return Err(runtime_err(format!(
            "udp reply transparent bind {orig_dst} failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: reply_fd is a valid owned socket fd.
    let reply = unsafe { UdpSocket::from_raw_fd(reply_fd) };

    Ok(Arc::new(UdpFlow {
        upstream: Arc::new(upstream),
        reply: Arc::new(reply),
        guest,
    }))
}

/// Handles one inbound tproxied UDP datagram.
fn handle_udp_packet(sock: &UdpSocket, egress: &EgressPolicy, log: &Arc<DenyLog>, buf: &mut [u8]) {
    let Some((n, orig_dst, guest)) = recv_udp_tproxy(sock, buf) else {
        return;
    };
    let payload = &buf[..n];
    let ip = orig_dst.ip();
    match decide_udp(egress, &ip, orig_dst.port()) {
        EgressDecision::Allow => {
            let key = (orig_dst, guest);
            let flow = {
                let mut flows = udp_flows();
                let map = flows.get_or_insert_with(HashMap::new);
                match map.get(&key) {
                    Some(f) => f.clone(),
                    None => match make_udp_flow(orig_dst, guest) {
                        Ok(f) => {
                            map.insert(key, f.clone());
                            spawn_udp_reply_thread(f.clone(), log.clone());
                            f
                        }
                        Err(e) => {
                            log.record(&orig_dst.to_string(), &format!("flow setup: {e}"));
                            return;
                        }
                    },
                }
            };
            let _ = flow.upstream.send(payload);
        }
        EgressDecision::Deny {
            destination,
            reason,
        } => {
            // Log each denied destination once per proxy lifetime.
            let mut denied = udp_denied();
            let set = denied.get_or_insert_with(HashSet::new);
            if set.insert(orig_dst) {
                log.record(&destination, &reason);
            }
        }
    }
}

/// Relays upstream replies back to the guest via the transparent reply socket.
fn spawn_udp_reply_thread(flow: Arc<UdpFlow>, _log: Arc<DenyLog>) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 65535];
        loop {
            match flow.upstream.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => {
                    if flow.reply.send_to(&buf[..n], flow.guest).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

/// ADR-018 M2b: UDP endpoint relay loop (tproxy UDP → decide_udp → relay).
fn run_udp_relay(port: u16, egress: EgressPolicy, log: Arc<DenyLog>) -> Result<()> {
    let sock = bind_tproxy_udp(port)?;
    let mut buf = vec![0u8; 65535];
    loop {
        handle_udp_packet(&sock, &egress, &log, &mut buf);
    }
}

/// Minimal DNS question-name extractor (returns lowercase qname without root dot).
fn dns_query_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            return None; // compression pointer in query — bail
        }
        if pos + len > packet.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&packet[pos..pos + len]));
        pos += len;
    }
    Some(name.to_ascii_lowercase())
}

/// DNS bridge: forwards allowlisted queries to the host resolver, drops the
/// rest (fail-closed = query timeout for the guest).
fn run_dns_bridge(bind_ip: IpAddr, egress: EgressPolicy, upstream: SocketAddr, log: Arc<DenyLog>) {
    let sock = match UdpSocket::bind((bind_ip, DNS_PORT)) {
        Ok(s) => s,
        Err(e) => {
            log.record("dns", &format!("bind :{DNS_PORT} failed: {e}"));
            return;
        }
    };
    let mut buf = [0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let packet = &buf[..n];
        let Some(qname) = dns_query_name(packet) else {
            continue;
        };
        if !egress.domain_allowed(&qname) {
            log.record(&qname, "dns query for non-allowlisted domain");
            continue;
        }
        // Forward to upstream resolver and relay the response.
        if sock.send_to(packet, upstream).is_ok() {
            if let Ok((rn, _)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&buf[..rn], peer);
            }
        }
    }
}

/// Credential broker: `GET /v1/creds/<name>` → JSON header map (HTTP/1.0).
fn run_cred_broker(bind_ip: IpAddr, egress: EgressPolicy, port: u16) -> Result<()> {
    let listener = TcpListener::bind((bind_ip, port))
        .map_err(|e| runtime_err(format!("cred broker bind {bind_ip}:{port} failed: {e}")))?;
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let egress = egress.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let Ok(n) = s.read(&mut buf) else { return };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let name = path
                .strip_prefix("/v1/creds/")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("");
            let cred = egress.credentials.iter().find(|c| c.name == name);
            let body = match cred {
                Some(c) => {
                    let headers: serde_json::Map<String, serde_json::Value> = c
                        .headers
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect();
                    serde_json::json!({"name": c.name, "domain": c.domain, "headers": headers})
                        .to_string()
                }
                None => serde_json::json!({"error": "unknown credential"}).to_string(),
            };
            let status = if cred.is_some() {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let resp = format!(
                "HTTP/1.0 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        });
    }
    Ok(())
}

/// Reads the first upstream nameserver from a resolv.conf-formatted file.
fn upstream_resolver(path: &Path) -> Option<SocketAddr> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Ok(addr) = rest.trim().parse::<SocketAddr>() {
                return Some(addr);
            }
            // Bare IP without port → :53.
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                return Some(SocketAddr::new(ip, 53));
            }
        }
    }
    None
}

/// Entry point for `boxlet __proxy`.
pub fn proxy_main(args: ProxyArgs) -> Result<()> {
    // Load policy BEFORE entering the netns (paths are host-absolute anyway).
    let policy_text = std::fs::read_to_string(&args.policy)
        .map_err(|e| runtime_err(format!("read policy {}: {e}", args.policy.display())))?;
    let egress: EgressPolicy = serde_json::from_str(&policy_text)?;
    // Snapshot host resolver before setns (boxlet0 has no resolv.conf).
    let upstream = upstream_resolver(Path::new("/etc/resolv.conf"))
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));

    enter_netns(&args.netns)?;

    let log = Arc::new(DenyLog {
        path: args.egress_log.clone(),
        container_id: args.container_id.clone(),
    });

    // DNS bridge + cred broker on the sandbox gateway IP.
    {
        let egress_dns = egress.clone();
        let log_dns = log.clone();
        let bind = args.bind_ip;
        std::thread::spawn(move || run_dns_bridge(bind, egress_dns, upstream, log_dns));
    }
    {
        let egress_cred = egress.clone();
        let bind = args.bind_ip;
        std::thread::spawn(move || {
            let _ = run_cred_broker(bind, egress_cred, CRED_BROKER_PORT);
        });
    }

    // ADR-018 M2b: UDP endpoint relay on the same tproxy port.
    {
        let egress_udp = egress.clone();
        let log_udp = log.clone();
        let port = args.port;
        std::thread::spawn(move || {
            let _ = run_udp_relay(port, egress_udp, log_udp);
        });
    }

    // ADR-018 §6/M2d: serve-managed ingress relays (host_port → guest_port).
    if !egress.ingress.is_empty() {
        let ingress_log = Arc::new(IngressLog {
            path: args.ingress_log.clone(),
            container_id: args.container_id.clone(),
        });
        for rule in &egress.ingress {
            let log_i = ingress_log.clone();
            let (bind, guest_ip) = (args.ingress_bind, args.guest_ip);
            let (host_port, guest_port) = (rule.host_port, rule.guest_port);
            std::thread::spawn(move || {
                let _ = run_ingress_listener(bind, host_port, guest_port, guest_ip, log_i);
            });
        }
    }

    let listener = bind_tproxy(args.port)?;
    for stream in listener.incoming() {
        let Ok(client) = stream else { continue };
        let egress_c = egress.clone();
        let log_c = log.clone();
        std::thread::spawn(move || handle_tcp(client, &egress_c, &log_c));
    }
    Ok(())
}
