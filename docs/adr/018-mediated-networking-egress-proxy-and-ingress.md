# ADR-018: Mediated Networking — Per-Sandbox Netns, Egress Proxy, Credential Injection, Ingress

- **Status:** Accepted (M2a, M2b, M2d implemented; M2c pending)
- **Owner:** Justin Mafie
- **Depends on:** ADR-009 (rootless namespaces), ADR-014 (guest agent contract), ADR-015 (serve control API), ADR-017 (receipts bind network policy), design doc `docs/designs/boxlet-v11-platform.md` (V11-M2)

## Context

`NetworkMode` today is binary: `none` (CLONE_NEWNET, loopback only) or
`host` (no isolation). V11-M2 requires **fail-closed mediated networking**:

- Per-sandbox network namespace on `LinuxBackend`; tap device on
  `MicroVmBackend`.
- Egress through a local policy proxy enforcing domain allow/deny and
  `IP:port` allowlists — no raw bridged/veth path to the internet.
- Credential injection **at the proxy**: secrets terminate at the proxy and
  never appear in guest env vars or filesystem.
- Controlled ingress for serve-managed apps only, through policy.
- HTTP/S via SNI/domain allow-deny plus TCP/UDP `IP:port` allowlists.

This ADR pins the architecture, protocol scope, credential model, and
phasing. It is deliberately implementable in slices; each slice lands with
tests and honest failure modes.

## Decisions

### 1. Policy surface — `EgressPolicy` on `ExecutionPolicy`

`network: Option<NetworkMode>` gains a third variant:

```rust
pub enum NetworkMode {
    None,
    Host,
    Mediated,           // netns + veth/tap → policy proxy; fail-closed
}
```

A new optional `ExecutionPolicy.egress: Option<EgressPolicy>` carries the
allow rules (ignored unless `network == Mediated`):

```rust
pub struct EgressPolicy {
    /// Domain suffix allowlist, e.g. ["api.github.com", ".pypi.org"].
    /// Empty = deny all egress (loopback + proxy control channel only).
    pub allow_domains: Vec<String>,
    /// Raw `IP:port` allowlist for non-HTTP protocols, e.g. ["1.1.1.1:443"].
    /// TCP and UDP are matched independently by port/proto.
    pub allow_endpoints: Vec<EgressEndpoint>, // {addr, proto: Tcp|Udp|Both}
    /// Credential material injected by the proxy per upstream domain.
    pub credentials: Vec<CredentialRule>,    // {name, domain, inject}
    /// Serve-managed ingress port mappings (only honored via `boxlet serve`).
    pub ingress: Vec<IngressRule>,           // {host_port, guest_port}
}
```

Validation is fail-closed at `ExecutionPolicy::validate()`: domain entries
must be lowercase hostnames or `.suffix` forms; endpoints must be literal
IP:port (no DNS names — DNS itself is mediated, see §4); `credentials`
require a matching `allow_domains` entry; `ingress` requires `serve`.

### 2. Architecture — one proxy, per-sandbox attachment

A single `boxlet-proxy` subsystem (threads inside the boxlet process for
v1; a standalone daemon is a later extraction) owns a persistent
**proxy netns** (`boxlet0`) on the host:

```
guest netns                proxy netns (boxlet0)              upstream
┌──────────────┐   veth   ┌───────────────────────┐   NAT/route   ┌────────┐
│ sandbox app  │◄────────►│ boxlet-proxy listener │──────────────►│ internet│
│  (no route)  │ 10.200.x │  - domain policy      │               └────────┘
└──────────────┘          │  - cred injection     │
                          │  - cred broker (veth) │
                          └───────────────────────┘
```

- **LinuxBackend:** the existing `CLONE_NEWNET` path is kept; after
  `unshare`, `__init` creates the sandbox veth pair (`10.200.<seq>.2/30`
  guest side), moves the peer into `boxlet0`, and installs **only** a
  link-local route to the proxy address. The guest has *no default route* —
  raw egress is impossible by construction; every byte must enter the proxy.
- **Transparent interception:** inside the guest netns, nftables
  `redirect`/`tproxy` rules (we own the netns, so `CAP_NET_ADMIN` inside it
  suffices under the userns mapping) steer outbound TCP to the local proxy
  listener. UDP has no cheap transparent equivalent in v1 — UDP egress is
  permitted **only** for `allow_endpoints` entries and is relayed by an
  explicit UDP forwarder bound in `boxlet0`; all other UDP is dropped.
- **MicroVmBackend:** Firecracker gets a tap device on a per-VM subnet in
  `boxlet0`; the guest agent (ADR-014 vsock channel) carries the same
  metadata the namespace backend gets via the cred broker. VM guest
  networking config (static IP, no gateway) is generated into the guest
  rootfs at `prepare_guest_rootfs` time.

### 3. Protocol scope (v1, enumerated)

| Protocol | Mechanism | Policy applied |
|---|---|---|
| HTTP (port 80) | Transparent TCP → proxy parses `Host` header | domain allowlist; credential injection headers |
| HTTPS (port 443) | Transparent TCP → proxy reads TLS ClientHello SNI (no termination) | domain allowlist; **no** credential injection (§5) |
| Raw TCP `IP:port` | `allow_endpoints` match → direct relay, bytes untouched | endpoint allowlist only |
| UDP `IP:port` | `allow_endpoints` match → UDP relay in proxy netns | endpoint allowlist only |
| DNS | Guest has **no resolver route**; apps must use IP literals or the proxy's DNS bridge | — |
| Everything else | Drop + audit event `egress_denied` | deny-by-default |

**Deferred (documented, not silently absent):**
- TLS MITM / credential injection into HTTPS requests (requires guest CA —
  a trust-model decision for a later ADR).
- QUIC/HTTP3 (UDP/443) — falls under UDP allowlist rules only.
- SCTP, ICMP, raw sockets — denied.
- DNS-over-HTTPS to non-allowlisted domains — denied like any egress.

### 4. DNS

Guests receive **no working resolver** in mediated mode (loopback only).
Two sanctioned paths, both mediated:

1. `allow_domains` entries implicitly allow DNS for those names — the
   proxy exposes a minimal DNS forwarder on the link-local proxy address
   (`10.200.x.1:53`) that resolves *only* allowlisted names and refuses
   everything else (serve-managed apps may instead use `host_port` ingress
   and resolve on the host side).
2. Apps using literal IPs skip DNS entirely.

### 5. Credential injection model

Secrets live **only** in the proxy's memory (sourced from the run's
`EgressPolicy`, itself never written to the guest fs/env):

- **HTTP upstreams:** proxy injects configured headers
  (`Authorization`, custom `X-Boxlet-Cred-*`) on matching-domain requests.
- **On-demand broker:** the proxy serves `GET http://<proxy-addr>/v1/creds/<name>`
  inside the sandbox netns (link-local, no auth beyond netns membership —
  the netns *is* the trust boundary). Guest fetches a credential only when
  needed; it transits guest memory but is never persisted to env/fs.
  This is the same semantic the VM backend gets over vsock.
- **HTTPS upstreams:** no injection in v1 (see §3 deferral). Credential
  rules targeting HTTPS-only domains are rejected at validate() with an
  actionable error rather than silently not injecting.

### 6. Ingress contract

- `ingress` rules map `host_port → guest_port` and are honored **only** for
  runs submitted through `boxlet serve` (the run record carries the policy;
  direct `boxlet run` rejects `ingress` rules at validate-time unless a
  flag opts in — v1: rejected).
- Implementation: the proxy binds `127.0.0.1:<host_port>` (never `0.0.0.0`
  in v1 — LAN exposure is an explicit later decision) and relays to
  `guest_ip:guest_port` over the veth/tap. Port conflicts fail the run at
  admission with `port_in_use`.
- Audit: each accepted ingress connection emits an audit event with
  `{host_port, guest_port, peer}` — no payload logging.

### 7. Failure modes (fail-closed, asserted in tests)

- Proxy process/thread dies → veth has no listener → all egress fails;
  run is marked failed with `backend_unavailable`, never silently open.
- nftables rules fail to install → run aborts before exec (never runs
  unmediated).
- `boxlet0` netns missing (e.g. fresh boot) → `boxlet serve`/`run`
  lazily creates it; creation failure → `backend_unavailable`.
- Denied egress → connection refused/timeout **and** an
  `AuditEvent::EgressDenied { domain_or_endpoint, reason }` record.
- Malformed ClientHello/Host → treated as deny, logged, connection closed.

### 8. Phasing

- **M2a (this milestone):** `NetworkMode::Mediated` + `EgressPolicy` on
  LinuxBackend — netns/veth plumbing, nftables redirect, transparent TCP
  proxy with SNI/Host domain policy, `allow_endpoints` TCP relay, deny-all
  default, `egress_denied` audit events, cred broker endpoint, unit +
  integration tests on Linux CI.
- **M2b:** UDP `allow_endpoints` relay + DNS bridge forwarder.
- **M2c:** MicroVmBackend tap wiring + vsock metadata/cred channel.
- **M2d:** serve ingress port mappings + audit.

Each phase is independently shippable; `Mediated` without its phase's
features fails closed (e.g. M2a ignores UDP entirely = deny).

### Implementation status (M2a)

- `src/policy.rs`: `NetworkMode::Mediated`, `EgressPolicy`/`EgressEndpoint`/
  `CredentialRule`/`IngressRule`, suffix-safe `domain_allowed`, validation.
- `src/netproxy.rs`: platform-independent decision core — `decide_tcp`,
  `decide_udp`, bounded TLS-SNI and HTTP-Host parsers, credential selection.
- `src/linux/netmediated.rs`: `boxlet0` proxy netns + host uplink (NAT),
  per-sandbox veth pair + /30 addressing, per-sandbox nftables tproxy table,
  per-sandbox `boxlet __proxy` process; attach before PID 1 exec, detach at
  teardown. Requires `ip`/`nft`/`nsenter` + `CAP_NET_ADMIN` (privileged path;
  rootless userns variant is follow-up work).
- `src/linux/tproxy.rs`: `IP_TRANSPARENT` listener, `SO_ORIGINAL_DST`
  recovery, SNI/Host classification, allow→relay / deny→JSONL log, HTTP
  credential injection on port 80, per-sandbox DNS bridge on
  `<proxy_ip>:53` (allowlisted names only), credential broker on
  `<proxy_ip>:8790` (`GET /v1/creds/<name>`).
- Guest `/etc/resolv.conf` is written by `__init` to the sandbox gateway
  (`dns_servers` in `InitConfig`).
- `RuntimeBackend::take_egress_denials` drains the proxy's deny log into
  `AuditEvent::EgressDenied` records post-run.
- CLI: `boxlet run --network mediated --allow-domain … --allow-endpoint
  IP:port[:tcp|udp|both] --egress-policy policy.json`.
- Deferred within M2a: serve ingress (M2d), VM backend (M2c).

### Implementation status (M2b — UDP endpoint relay)

- Per-sandbox nftables table gained a UDP tproxy rule mirroring TCP
  (`src/linux/netmediated.rs`).
- `src/linux/tproxy.rs`: `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` UDP socket
  recovers each datagram's original destination via `recvmsg` cmsg;
  `decide_udp` enforces literal `allow_endpoints` only (denies logged once
  per destination). Allowed flows get a connected upstream socket plus an
  `IP_TRANSPARENT` reply socket bound to the original `ip:port`, so guest
  replies appear from the expected source — connected UDP sockets work.
  IPv4 only in v1; flows are per `(orig_dst, guest)` pair.
- DNS bridge shipped early in M2a (`<proxy_ip>:53`, allowlisted names only).

### Implementation status (M2d — serve ingress)

- Two-hop userspace relay (no host routing changes): host-side forwarders
  in `netmediated::attach` bind `127.0.0.1:<host_port>` (never `0.0.0.0`)
  and relay to `10.201.0.2:<host_port>` — the `__proxy` ingress listener
  inside boxlet0 — which relays to `<guest_ip>:<guest_port>`.
- Listeners bind before any netns side effects; `AddrInUse` fails the run
  at admission with `BoxletError::PortInUse` → `port_in_use`.
- Serve-managed only: `boxlet run --egress-policy` rejects `ingress` rules;
  `boxlet serve` rejects `ingress` unless `network=mediated`.
- Audit: `__proxy` appends `boxlet-ingress-accepted/v1` JSONL per accepted
  connection (`{host_port, guest_port, peer}`); drained post-run into
  `AuditEvent::IngressAccepted` via `take_ingress_events`.
- Teardown: `detach` signals accept loops to stop; proxy death fails
  closed (guest egress dies with it).

### Rootless variant (design pinned — implementation pending Linux validation)

The shipped plumbing is the **privileged path**: `ip netns add`,
`ip link add veth`, host `sysctl net.ipv4.ip_forward`, host nft
masquerade, and `nsenter -t <pid1> -n` all operate on the **init network
namespace** and require real `CAP_NET_ADMIN`/`CAP_SYS_ADMIN` on the host —
not merely caps inside a container userns. The earlier note that
`CAP_NET_ADMIN` is "already held per ADR-009" applies only to
namespaces the boxlet process itself creates; it does not extend to
init-netns objects. Correction: on unprivileged hosts `Mediated` fails
closed at `check_prerequisites`/first `ip` call — never silently
unmediated.

Rootless design (to implement + validate on a Linux/KVM host):

1. A supervisor helper (`boxlet __mediated-rootless`) `unshare`s
   `CLONE_NEWUSER|CLONE_NEWNET`, writes its own `uid_map`/`gid_map`, and
   holds all caps inside userns **U_b**. `__init` for mediated runs is
   spawned *inside* U_b so the guest userns U_g is a **descendant** of U_b;
   by the ancestor-userns capability rule the supervisor retains
   `CAP_SYS_ADMIN`/`CAP_NET_ADMIN` over U_g-owned netns (the same
   mechanism rootless Podman uses to configure sandbox netns).
2. All per-sandbox machinery — veth pairs, nft tproxy tables, `__proxy`,
   DNS bridge, cred broker, ingress listeners — runs **unchanged inside
   U_b**, where boxlet legitimately holds `CAP_NET_ADMIN`.
3. The **uplink is the hard part**: U_b's netns has no route to the real
   network. v1 delegates to a userspace NAT (`pasta` or `slirp4netns`,
   checked fail-closed like `ip`/`nft`/`nsenter`) attached to the proxy
   netns, replacing the veth+masquerade leg. The proxy's own outbound
   flows traverse slirp/pasta; guest traffic still cannot (it has no
   route except via tproxy). An in-tree slirp (smoltcp-based) is the
   M3 escape hatch if binary deps prove unacceptable.
4. Ingress host-port forwarders cannot bind `127.0.0.1` inside U_b and
   reach the host — rootless ingress v1 is **rejected at validate time**
   (fail closed, honest error) until a brokered channel exists.

Status: design pinned; no code shipped. Everything above requires a
privileged-or-userns-capable Linux host to validate — same blocker as
M2c and the live `linux-integration` path.

## Alternatives Considered

- **Slirp/passt user-mode NAT + nftables allow rules** — simpler plumbing
  but cannot do SNI/domain policy or credential injection without being the
  endpoint anyway; rejected as the *enforcement* point, though the veth
  plumbing resembles it.
- **Explicit HTTP_PROXY env injection** — trivially bypassed by direct
  connect; acceptable only as a convenience hint, never the enforcement
  boundary. Rejected as sole mechanism (kept as optional env hint).
- **Per-sandbox proxy process** — stronger isolation but N processes and N
  listeners; a single threaded proxy with per-sandbox policy tables is
  sufficient for v1 and keeps the blast radius in one audited component.
- **TLS-terminating MITM with local CA** — the only way to inject into
  HTTPS and inspect HTTP/2; deferred because it changes the guest trust
  model and needs a CA-distribution story. Documented as the M2+ escape
  hatch.

## Consequences & Failure Modes

- New audit event type (`egress_denied`, `ingress_accepted`) — additive to
  the v2 chain; v1 ledgers unaffected.
- `ExecutionPolicy`/`NetworkMode` serde changes are additive (`Mediated`
  variant, `egress` field `skip_serializing_if`); old policies parse
  unchanged.
- Rootless constraint (corrected): the privileged path operates on the
  init netns and needs host `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`; the
  userns-scoped variant is designed above but unimplemented. On hosts
  without the capability, `Mediated` fails closed with a precise reason —
  never silently unmediated.
- Performance: all mediated traffic hairpins through the proxy — fine for
  agent workloads; bulk-transfer workloads should use `allow_endpoints`
  raw relay or `host` mode with eyes open.
- The proxy is a new attack surface: it parses untrusted ClientHello/HTTP
  — parsers must be bounded (size caps, timeouts) and panic-free; a proxy
  crash kills only that run's connectivity (fail-closed).
