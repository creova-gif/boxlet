//! Mediated-networking egress policy engine (ADR-018).
//!
//! Pure, platform-independent decision logic and protocol parsers used by the
//! Linux transparent proxy (`linux::netmediated`) and unit-tested on every
//! platform. No socket I/O lives here — only classification.

use std::net::IpAddr;

use crate::policy::{EgressEndpoint, EgressPolicy, EgressProto};

/// Outcome of evaluating one intercepted flow against an [`EgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// Flow may proceed to the requested destination.
    Allow,
    /// Flow is denied; carries the destination token for audit records.
    Deny { destination: String, reason: String },
}

impl EgressDecision {
    fn deny(destination: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Deny {
            destination: destination.into(),
            reason: reason.into(),
        }
    }
}

/// Decides whether a TCP flow to `ip:port` is permitted, given the domain the
/// proxy observed (TLS SNI or HTTP Host) when available.
///
/// Precedence (ADR-018 §3):
/// 1. `allow_endpoints` literal `IP:port` match → allow (raw relay, no inspection).
/// 2. Domain observed and in `allow_domains` → allow.
/// 3. Port 80/443 with a domain that fails the allowlist → deny.
/// 4. Anything else → deny (fail-closed).
pub fn decide_tcp(
    egress: &EgressPolicy,
    dst_ip: &IpAddr,
    dst_port: u16,
    observed_domain: Option<&str>,
) -> EgressDecision {
    if egress.endpoint_allowed(dst_ip, dst_port, EgressProto::Tcp) {
        return EgressDecision::Allow;
    }
    if let Some(domain) = observed_domain {
        let host = domain.split(':').next().unwrap_or(domain);
        if egress.domain_allowed(host) {
            return EgressDecision::Allow;
        }
        return EgressDecision::deny(
            format!("{domain}:{dst_port}"),
            format!("domain '{host}' is not in allow_domains"),
        );
    }
    // No domain observed: only literal endpoint rules can allow.
    EgressDecision::deny(
        format!("{dst_ip}:{dst_port}"),
        "no domain observed and no matching allow_endpoints entry",
    )
}

/// Decides whether a UDP flow to `ip:port` is permitted. UDP has no domain
/// signal in v1 — only literal `allow_endpoints` entries can allow it.
pub fn decide_udp(egress: &EgressPolicy, dst_ip: &IpAddr, dst_port: u16) -> EgressDecision {
    if egress.endpoint_allowed(dst_ip, dst_port, EgressProto::Udp) {
        return EgressDecision::Allow;
    }
    EgressDecision::deny(
        format!("{dst_ip}:{dst_port}"),
        "udp egress requires a literal allow_endpoints entry",
    )
}

/// Selects credential header injections for an allowed HTTP upstream domain.
/// Returns `(header_name, value)` pairs from every matching credential rule.
pub fn credential_headers_for<'a>(
    egress: &'a EgressPolicy,
    domain: &str,
) -> Vec<(&'a str, &'a str)> {
    let host = domain.split(':').next().unwrap_or(domain);
    egress
        .credentials
        .iter()
        .filter(|c| {
            // Credential domain patterns reuse the allowlist matcher semantics.
            let pat = c.domain.trim().to_ascii_lowercase();
            let host_l = host.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix('.') {
                let suffix = suffix.trim_start_matches('.');
                host_l == suffix || host_l.ends_with(&format!(".{suffix}"))
            } else {
                host_l == pat
            }
        })
        .flat_map(|c| c.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .collect()
}

/// Whether an [`EgressEndpoint`] rule matches a concrete flow.
pub fn endpoint_matches(ep: &EgressEndpoint, ip: &IpAddr, port: u16, proto: EgressProto) -> bool {
    let proto_match = match (ep.proto, proto) {
        (EgressProto::Both, _) => true,
        (a, b) => a == b,
    };
    proto_match && ep.port == port && ep.addr.parse::<IpAddr>().ok().as_ref() == Some(ip)
}

// ---------------------------------------------------------------------------
// Protocol parsers (bounded, panic-free — ADR-018 §Consequences)
// ---------------------------------------------------------------------------

const MAX_PARSE_BYTES: usize = 64 * 1024;

/// Extracts the server name from a TLS ClientHello record prefix.
///
/// Parses: TLS record header → handshake header → client_version/random/
/// session_id/cipher_suites/compression → extensions → `server_name` (0x0000).
/// Returns the hostname (without trailing dot) or `None` when absent/malformed.
pub fn parse_tls_sni(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 5 || bytes.len() > MAX_PARSE_BYTES {
        return None;
    }
    // TLS record: type 0x16 (handshake), version, length.
    if bytes[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    if record_len == 0 || 5 + record_len > bytes.len() {
        return None;
    }
    let body = &bytes[5..5 + record_len];
    // Handshake: type 0x01 (client_hello), 3-byte length.
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
    if hs_len == 0 || 4 + hs_len > body.len() {
        return None;
    }
    let hello = &body[4..4 + hs_len];
    // client_version(2) + random(32)
    if hello.len() < 34 {
        return None;
    }
    let mut pos = 34;
    // session_id
    let sid_len = *hello.get(pos)? as usize;
    pos += 1 + sid_len;
    // cipher_suites
    let cs_len = read_u16(hello, pos)? as usize;
    pos += 2 + cs_len;
    // compression_methods
    let comp_len = *hello.get(pos)? as usize;
    pos += 1 + comp_len;
    // extensions
    let ext_total = read_u16(hello, pos)? as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(hello.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            return parse_sni_extension(&hello[pos..pos + ext_len]);
        }
        pos += ext_len;
    }
    None
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    // server_name_list: u16 total len, then entries {type(1), len(2), name}.
    if ext.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if list_len == 0 || 2 + list_len > ext.len() {
        return None;
    }
    let mut pos = 2;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0 {
            let name = std::str::from_utf8(&ext[pos..pos + name_len]).ok()?;
            let name = name.trim_end_matches('.');
            if name.is_empty() || name.len() > 253 {
                return None;
            }
            return Some(name.to_ascii_lowercase());
        }
        pos += name_len;
    }
    None
}

fn read_u16(buf: &[u8], pos: usize) -> Option<u16> {
    let bytes = buf.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Extracts the `Host` header from an HTTP/1.x request head.
/// Returns the host portion (no port, lowercased) or `None`.
pub fn parse_http_host(head: &[u8]) -> Option<String> {
    if head.len() > MAX_PARSE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    // Only inspect the request line + headers (up to first blank line).
    let head_end = text.find("\r\n\r\n").unwrap_or(text.len());
    let headers = &text[..head_end];
    for line in headers.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("host") {
            let host = value.trim();
            // Strip optional :port and IPv6 brackets.
            let host = if let Some(rest) = host.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                host.split(':').next().unwrap_or("")
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || host.len() > 253 {
                return None;
            }
            return Some(host);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::EgressEndpoint;

    fn policy() -> EgressPolicy {
        EgressPolicy {
            allow_domains: vec!["api.github.com".into(), ".pypi.org".into()],
            allow_endpoints: vec![
                EgressEndpoint {
                    addr: "1.1.1.1".into(),
                    port: 443,
                    proto: EgressProto::Tcp,
                },
                EgressEndpoint {
                    addr: "8.8.8.8".into(),
                    port: 53,
                    proto: EgressProto::Udp,
                },
            ],
            credentials: vec![crate::policy::CredentialRule {
                name: "gh".into(),
                domain: "api.github.com".into(),
                headers: vec![("Authorization".into(), "Bearer tok".into())],
            }],
            ingress: vec![],
        }
    }

    #[test]
    fn domain_allowlist_exact_and_suffix() {
        let p = policy();
        assert!(p.domain_allowed("api.github.com"));
        assert!(!p.domain_allowed("github.com"));
        assert!(!p.domain_allowed("evilgithub.com"));
        assert!(!p.domain_allowed("files.pythonhosted.org"));
        assert!(p.domain_allowed("pypi.org"));
        assert!(p.domain_allowed("files.pypi.org"));
        assert!(!p.domain_allowed("notpypi.org"));
        assert!(!p.domain_allowed("pypi.org.evil.com"));
    }

    #[test]
    fn decide_tcp_endpoint_short_circuits() {
        let p = policy();
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(
            decide_tcp(&p, &ip, 443, Some("unrelated.example")),
            EgressDecision::Allow
        );
    }

    #[test]
    fn decide_tcp_domain_rules() {
        let p = policy();
        let ip: IpAddr = "140.82.112.6".parse().unwrap();
        assert_eq!(
            decide_tcp(&p, &ip, 443, Some("api.github.com")),
            EgressDecision::Allow
        );
        match decide_tcp(&p, &ip, 443, Some("evil.com")) {
            EgressDecision::Deny { destination, .. } => {
                assert!(destination.contains("evil.com"))
            }
            other => panic!("expected deny, got {other:?}"),
        }
        // No domain observed → deny unless endpoint rule matches.
        assert!(matches!(
            decide_tcp(&p, &ip, 443, None),
            EgressDecision::Deny { .. }
        ));
    }

    #[test]
    fn decide_udp_requires_endpoint() {
        let p = policy();
        let dns: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(decide_udp(&p, &dns, 53), EgressDecision::Allow);
        assert!(matches!(
            decide_udp(&p, &dns, 443),
            EgressDecision::Deny { .. }
        ));
    }

    #[test]
    fn credential_headers_match_domain() {
        let p = policy();
        let headers = credential_headers_for(&p, "api.github.com");
        assert_eq!(headers, vec![("Authorization", "Bearer tok")]);
        assert!(credential_headers_for(&p, "other.com").is_empty());
    }

    #[test]
    fn sni_parser_extracts_hostname() {
        // Hand-built ClientHello: SNI = "api.github.com"
        let name = b"api.github.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes()); // list len
        sni_ext.push(0); // host_name type
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // client_version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session_id len
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher_suites len=2 + TLS_AES_128_GCM_SHA256
        hello.extend_from_slice(&[1, 0]); // compression: len=1, null
                                          // extensions: just SNI
        hello.extend_from_slice(&((sni_ext.len() + 4) as u16).to_be_bytes());
        hello.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type server_name
        hello.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&sni_ext);

        let mut hs = vec![0x01u8];
        let hs_len = (hello.len() + 2) as u32; // version(2)+body... actually hs body = version(2)? no:
                                               // ClientHello body = client_version(2)+random(32)+... we built `hello` starting at client_version.
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        // handshake body begins with client_version — our `hello` already starts there.
        // hs_len should equal hello.len()
        hs.clear();
        hs.push(0x01);
        let l = hello.len() as u32;
        hs.extend_from_slice(&l.to_be_bytes()[1..]);
        hs.extend_from_slice(&hello);

        let mut rec = vec![0x16u8, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(parse_tls_sni(&rec).as_deref(), Some("api.github.com"));
    }

    #[test]
    fn sni_parser_rejects_garbage() {
        assert_eq!(parse_tls_sni(b""), None);
        assert_eq!(parse_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_tls_sni(&[0x16, 0x03, 0x01, 0x00]), None);
        // Truncated record claiming huge length.
        assert_eq!(parse_tls_sni(&[0x16, 0x03, 0x01, 0xff, 0xff, 0x01]), None);
    }

    #[test]
    fn http_host_parser() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("example.com"));
        let req2 = b"POST /x HTTP/1.1\r\nuser-agent: curl\r\nHOST: api.github.com\r\n\r\n";
        assert_eq!(parse_http_host(req2).as_deref(), Some("api.github.com"));
        assert_eq!(parse_http_host(b"garbage"), None);
    }
}
