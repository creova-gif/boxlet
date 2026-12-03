//! ADR-018 M2a: mediated networking plumbing for `LinuxBackend`.
//!
//! Privileged-path implementation: requires `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`
//! in the init network namespace (i.e. boxlet running as root or with net
//! admin). The rootless shared-userns path is a documented follow-up; when
//! the required capability or binaries are missing, mediated runs fail
//! closed — never silently unmediated.
//!
//! Layout:
//! ```text
//! guest netns (pid1)          boxlet0 netns (named, via `ip netns`)
//!   10.200.<b>.<c+2>/30  <──veth──►  10.200.<b>.<c+1>/30  (per-sandbox)
//!        default via .1              tproxy :<port> → `boxlet __proxy`
//!                                     uplink veth 10.201.0.2/30 → host 10.201.0.1
//! ```
//!
//! Runtime deps (checked fail-closed): `ip`, `nft`, `nsenter`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{BoxletError, Result};
use crate::policy::{EgressPolicy, NetworkMode};

const PROXY_NS: &str = "boxlet0";
const UPLINK_HOST_IP: &str = "10.201.0.1/30";
const UPLINK_NS_IP: &str = "10.201.0.2/30";
/// Bare uplink address inside boxlet0 — ingress forwarders connect here.
const UPLINK_NS_ADDR: &str = "10.201.0.2";
const UPLINK_HOST_DEV: &str = "vbox0";
const UPLINK_NS_DEV: &str = "vbox0h";
const FW_MARK: u32 = 0x626f78; // "box"
const PROXY_PORT_BASE: u32 = 40000;
const PROXY_PORT_SPAN: u32 = 20000;

/// Per-sandbox attachment record for teardown.
struct Attachment {
    veth_host: String,
    nft_table: String,
    proxy_pid: Option<u32>,
    ingress_stop: Option<Arc<AtomicBool>>,
}

static ATTACHMENTS: Mutex<Option<HashMap<String, Attachment>>> = Mutex::new(None);
static INFRA_READY: Mutex<bool> = Mutex::new(false);

fn attachments() -> std::sync::MutexGuard<'static, Option<HashMap<String, Attachment>>> {
    ATTACHMENTS.lock().unwrap_or_else(|p| p.into_inner())
}

fn runtime_err(msg: impl Into<String>) -> BoxletError {
    BoxletError::Runtime {
        subsystem: "netmediated",
        message: msg.into(),
    }
}

/// Fails closed when the mediated-networking prerequisites are absent.
pub fn check_prerequisites() -> Result<()> {
    for bin in ["ip", "nft", "nsenter"] {
        let found = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {bin}"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !found {
            return Err(BoxletError::UnsupportedExecution {
                backend: "linux-cgroup-v2",
                reason: format!(
                    "mediated networking requires the '{bin}' binary (iproute2/nftables)"
                ),
            });
        }
    }
    Ok(())
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| runtime_err(format!("failed to spawn '{program}': {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(runtime_err(format!(
            "'{program} {}' failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs a command inside `boxlet0` (`ip netns exec`).
fn ns_exec(args: &[&str]) -> Result<String> {
    let mut full = vec!["netns", "exec", PROXY_NS];
    full.extend_from_slice(args);
    run_cmd("ip", &full)
}

/// Runs a command inside the sandbox netns of `pid` (`nsenter -t <pid> -n`).
fn guest_exec(pid: u32, args: &[&str]) -> Result<String> {
    let pid_s = pid.to_string();
    let mut full = vec!["-t", pid_s.as_str(), "-n"];
    full.extend_from_slice(args);
    run_cmd("nsenter", &full)
}

/// Idempotent best-effort command (ignores failure).
fn try_cmd(program: &str, args: &[&str]) {
    let _ = Command::new(program).args(args).output();
}

/// Creates `boxlet0`, its uplink to the host, forwarding/NAT, and the fwmark
/// local-delivery rule — once per boxlet process. All steps are idempotent.
fn ensure_infra() -> Result<()> {
    {
        let ready = INFRA_READY.lock().unwrap_or_else(|p| p.into_inner());
        if *ready {
            return Ok(());
        }
    }

    // Named netns (requires mount/CAP_SYS_ADMIN — privileged path).
    let _ = run_cmd("ip", &["netns", "add", PROXY_NS]); // "File exists" is fine
    ns_exec(&["ip", "link", "set", "lo", "up"])?;

    // Uplink leg: host vbox0 <-> boxlet0 vbox0h on 10.201.0.0/30.
    let _ = run_cmd(
        "ip",
        &[
            "link",
            "add",
            UPLINK_HOST_DEV,
            "type",
            "veth",
            "peer",
            "name",
            UPLINK_NS_DEV,
        ],
    );
    try_cmd("ip", &["link", "set", UPLINK_NS_DEV, "netns", PROXY_NS]);
    let _ = run_cmd(
        "ip",
        &["addr", "replace", UPLINK_HOST_IP, "dev", UPLINK_HOST_DEV],
    );
    let _ = run_cmd("ip", &["link", "set", UPLINK_HOST_DEV, "up"]);
    ns_exec(&["ip", "addr", "replace", UPLINK_NS_IP, "dev", UPLINK_NS_DEV])?;
    ns_exec(&["ip", "link", "set", UPLINK_NS_DEV, "up"])?;
    ns_exec(&["ip", "route", "replace", "default", "via", "10.201.0.1"])?;

    // Host forwarding + masquerade for proxy-originated upstream traffic.
    let _ = run_cmd("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
    let _ = run_cmd("nft", &["add", "table", "ip", "boxlet_masq"]);
    let _ = run_cmd(
        "nft",
        &[
            "add",
            "chain",
            "ip",
            "boxlet_masq",
            "postrouting",
            "{",
            "type",
            "nat",
            "hook",
            "postrouting",
            "priority",
            "100",
            ";",
            "}",
        ],
    );
    let _ = run_cmd(
        "nft",
        &[
            "add",
            "rule",
            "ip",
            "boxlet_masq",
            "postrouting",
            "ip",
            "saddr",
            "10.201.0.2",
            "masquerade",
        ],
    );

    // fwmark → local delivery so tproxy'd packets reach the transparent socket.
    ns_exec(&[
        "ip",
        "rule",
        "add",
        "fwmark",
        &format!("0x{FW_MARK:x}"),
        "lookup",
        "100",
    ])?;
    ns_exec(&[
        "ip", "route", "replace", "local", "0.0.0.0", "dev", "lo", "table", "100",
    ])?;

    *INFRA_READY.lock().unwrap_or_else(|p| p.into_inner()) = true;
    Ok(())
}

/// Stable per-sandbox network identity derived from `container_id`.
struct SandboxNet {
    proxy_port: u32,
    veth_host: String,
    veth_guest: String,
    proxy_ip: String,
    guest_ip: String,
    nft_table: String,
}

fn sandbox_net(container_id: &str) -> SandboxNet {
    // FNV-1a → index; collisions surface as honest `ip`/`nft` errors on attach.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in container_id.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let idx = (h % 16000) as u32;
    let third = 2 + idx / 64;
    let fourth = (idx % 64) * 4;
    SandboxNet {
        proxy_port: PROXY_PORT_BASE + (idx % PROXY_PORT_SPAN),
        veth_host: format!("vbh{idx}"),
        veth_guest: format!("vbg{idx}"),
        proxy_ip: format!("10.200.{third}.{}", fourth + 1),
        guest_ip: format!("10.200.{third}.{}", fourth + 2),
        nft_table: format!("bt_{idx}"),
    }
}

/// Attaches mediated networking to container PID 1's netns.
///
/// `state_dir` receives the per-run egress policy JSON (0600) consumed by the
/// spawned `boxlet __proxy` process.
pub fn attach(
    container_id: &str,
    pid1: u32,
    egress: &EgressPolicy,
    state_dir: &Path,
) -> Result<()> {
    check_prerequisites()?;
    ensure_infra()?;

    let net = sandbox_net(container_id);

    // Policy file consumed by `__proxy` (contains credential material — 0600).
    let policy_dir = state_dir.join("mediated");
    std::fs::create_dir_all(&policy_dir)
        .map_err(|e| runtime_err(format!("mkdir mediated: {e}")))?;
    let policy_path = policy_dir.join(format!("{container_id}.json"));
    let policy_json = serde_json::to_vec_pretty(egress)?;
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&policy_path)
            .map_err(|e| runtime_err(format!("open policy file: {e}")))?;
        f.write_all(&policy_json)
            .map_err(|e| runtime_err(format!("write policy file: {e}")))?;
    }

    // ADR-018 §6/M2d: host-side ingress forwarders. Listeners bind
    // 127.0.0.1:<host_port> (never 0.0.0.0) and relay to the __proxy
    // ingress listener inside boxlet0, which forwards to the guest.
    // Bound BEFORE any netns side effects so a conflict aborts the run
    // at admission with `port_in_use`.
    let mut ingress_listeners = Vec::with_capacity(egress.ingress.len());
    for rule in &egress.ingress {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, rule.host_port)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                BoxletError::PortInUse {
                    port: rule.host_port,
                }
            } else {
                runtime_err(format!(
                    "ingress bind 127.0.0.1:{} failed: {e}",
                    rule.host_port
                ))
            }
        })?;
        ingress_listeners.push((listener, rule.host_port));
    }

    // veth pair: one end → boxlet0, peer → guest pid1 netns.
    run_cmd(
        "ip",
        &[
            "link",
            "add",
            &net.veth_host,
            "type",
            "veth",
            "peer",
            "name",
            &net.veth_guest,
        ],
    )?;
    run_cmd(
        "ip",
        &["link", "set", &net.veth_guest, "netns", &pid1.to_string()],
    )?;
    run_cmd("ip", &["link", "set", &net.veth_host, "netns", PROXY_NS])?;

    ns_exec(&[
        "ip",
        "addr",
        "replace",
        &format!("{}/30", net.proxy_ip),
        "dev",
        &net.veth_host,
    ])?;
    ns_exec(&["ip", "link", "set", &net.veth_host, "up"])?;

    // Guest side: address, link up, default route via the sandbox gateway.
    guest_exec(
        pid1,
        &[
            "ip",
            "addr",
            "replace",
            &format!("{}/30", net.guest_ip),
            "dev",
            &net.veth_guest,
        ],
    )?;
    guest_exec(pid1, &["ip", "link", "set", &net.veth_guest, "up"])?;
    guest_exec(
        pid1,
        &[
            "ip",
            "route",
            "replace",
            "default",
            "via",
            net.proxy_ip.as_str(),
        ],
    )?;

    // Per-sandbox nft table in boxlet0: TCP arriving on this veth is tproxied
    // to the sandbox's dedicated `__proxy` port (original dst via SO_ORIGINAL_DST).
    // Traffic to the gateway IP itself (DNS bridge, cred broker) is excluded.
    ns_exec(&["nft", "add", "table", "ip", &net.nft_table])?;
    ns_exec(&[
        "nft",
        "add",
        "chain",
        "ip",
        &net.nft_table,
        "prerouting",
        "{",
        "type",
        "filter",
        "hook",
        "prerouting",
        "priority",
        "mangle",
        ";",
        "}",
    ])?;
    ns_exec(&[
        "nft",
        "add",
        "rule",
        "ip",
        &net.nft_table,
        "prerouting",
        "iifname",
        &net.veth_host,
        "ip",
        "protocol",
        "tcp",
        "ip",
        "daddr",
        "!=",
        net.proxy_ip.as_str(),
        "tproxy",
        "to",
        &format!(":{}", net.proxy_port),
        "meta",
        "mark",
        "set",
        &format!("0x{FW_MARK:x}"),
    ])?;
    // M2b: UDP flows are tproxied to the same port; the proxy relays only
    // literal allow_endpoints entries (decide_udp) — everything else drops.
    ns_exec(&[
        "nft",
        "add",
        "rule",
        "ip",
        &net.nft_table,
        "prerouting",
        "iifname",
        &net.veth_host,
        "ip",
        "protocol",
        "udp",
        "ip",
        "daddr",
        "!=",
        net.proxy_ip.as_str(),
        "tproxy",
        "to",
        &format!(":{}", net.proxy_port),
        "meta",
        "mark",
        "set",
        &format!("0x{FW_MARK:x}"),
    ])?;

    // Spawn the per-sandbox transparent proxy inside boxlet0.
    let current_exe =
        std::env::current_exe().map_err(|e| runtime_err(format!("resolve current_exe: {e}")))?;
    let egress_log = policy_dir.join(format!("{container_id}.egress.jsonl"));
    let ingress_log = policy_dir.join(format!("{container_id}.ingress.jsonl"));
    let child = Command::new(current_exe)
        .arg("__proxy")
        .arg("--port")
        .arg(net.proxy_port.to_string())
        .arg("--policy")
        .arg(&policy_path)
        .arg("--bind-ip")
        .arg(net.proxy_ip.as_str())
        .arg("--egress-log")
        .arg(&egress_log)
        .arg("--ingress-log")
        .arg(&ingress_log)
        .arg("--guest-ip")
        .arg(&net.guest_ip)
        .arg("--ingress-bind")
        .arg(UPLINK_NS_ADDR)
        .arg("--netns")
        .arg(PROXY_NS)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| runtime_err(format!("spawn __proxy: {e}")))?;

    // Spawn host-side ingress accept loops (127.0.0.1 → boxlet0 uplink).
    let ingress_stop = Arc::new(AtomicBool::new(false));
    for (listener, host_port) in ingress_listeners {
        let _ = listener.set_nonblocking(true);
        let stop = Arc::clone(&ingress_stop);
        std::thread::spawn(move || ingress_accept_loop(listener, host_port, stop));
    }

    attachments().get_or_insert_with(HashMap::new).insert(
        container_id.to_string(),
        Attachment {
            veth_host: net.veth_host,
            nft_table: net.nft_table,
            proxy_pid: Some(child.id()),
            ingress_stop: if egress.ingress.is_empty() {
                None
            } else {
                Some(ingress_stop)
            },
        },
    );
    Ok(())
}

/// Accept loop for one host-side ingress forwarder: `127.0.0.1:host_port`
/// → `<uplink>:host_port` inside boxlet0 (the `__proxy` ingress listener).
fn ingress_accept_loop(listener: TcpListener, host_port: u16, stop: Arc<AtomicBool>) {
    let upstream_addr: std::net::SocketAddr = match format!("{UPLINK_NS_ADDR}:{host_port}").parse()
    {
        Ok(a) => a,
        Err(_) => return,
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match listener.accept() {
            Ok((client, _)) => {
                std::thread::spawn(move || {
                    if let Ok(upstream) = TcpStream::connect(upstream_addr) {
                        relay_streams(client, upstream);
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Bidirectional byte relay until EOF/error on either side.
fn relay_streams(client: TcpStream, upstream: TcpStream) {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let Ok(mut c_reader) = client.try_clone() else {
        return;
    };
    let Ok(mut u_reader) = upstream.try_clone() else {
        return;
    };
    let mut up_write = upstream;
    let mut cli_write = client;
    let t = std::thread::spawn(move || {
        let mut buf = [0u8; 64 * 1024];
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
    let mut buf = [0u8; 64 * 1024];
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

/// Tears down mediated networking for `container_id` (veth, nft table, proxy).
pub fn detach(container_id: &str) {
    let att = attachments().as_mut().and_then(|m| m.remove(container_id));
    let Some(att) = att else { return };

    if let Some(pid) = att.proxy_pid {
        try_cmd("kill", &[&pid.to_string()]);
    }
    if let Some(stop) = att.ingress_stop {
        stop.store(true, Ordering::Relaxed);
    }
    // Per-sandbox nft table makes rule cleanup atomic.
    try_cmd(
        "ip",
        &[
            "netns",
            "exec",
            PROXY_NS,
            "nft",
            "delete",
            "table",
            "ip",
            &att.nft_table,
        ],
    );
    // Deleting either veth end removes the pair.
    try_cmd("ip", &["link", "del", &att.veth_host]);
}

/// The per-sandbox proxy IP — also the guest's DNS server and credential
/// broker address (`nameserver <proxy_ip>` in the guest resolv.conf).
pub fn guest_dns_addr(container_id: &str) -> std::net::IpAddr {
    let net = sandbox_net(container_id);
    net.proxy_ip
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// True when `network` requests mediation on this backend.
pub fn is_mediated(network: Option<NetworkMode>) -> bool {
    matches!(network, Some(NetworkMode::Mediated))
}
