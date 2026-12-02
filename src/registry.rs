//! OCI Distribution pull client: resolves image references, authenticates via
//! docker-config credentials or the Bearer token flow, downloads manifests and
//! blobs with SHA-256 verification, and writes a Boxlet OCI Image Layout.
//!
//! Only `linux/amd64` images are supported in V1; index manifests are resolved by
//! platform match and anything else fails closed.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{BoxletError, Result};
use crate::image::{sha256_hex, write_oci_index, OciLayerDescriptor, OCI_LAYER_TAR_MEDIA_TYPE};

const DOCKER_IO_REGISTRY: &str = "index.docker.io";
const DEFAULT_TAG: &str = "latest";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// A parsed container image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// Registry host (with optional port), e.g. `index.docker.io` or `registry.local:5000`.
    pub registry: String,
    /// Repository path within the registry, e.g. `library/alpine`.
    pub repository: String,
    /// Tag or `sha256:<hex>` digest selector.
    pub tag_or_digest: String,
    /// True when the reference used an explicit `@sha256:` digest.
    pub is_digest: bool,
}

impl ImageRef {
    /// Canonical `registry/repository:tag` (or `@digest`) string.
    pub fn display(&self) -> String {
        if self.is_digest {
            format!(
                "{}/{}@{}",
                self.registry, self.repository, self.tag_or_digest
            )
        } else {
            format!(
                "{}/{}:{}",
                self.registry, self.repository, self.tag_or_digest
            )
        }
    }

    /// Registry API base URL (`http` for loopback registries, `https` otherwise).
    fn api_base(&self) -> String {
        let scheme = if is_loopback_registry(&self.registry) {
            "http"
        } else {
            "https"
        };
        format!("{}://{}/v2", scheme, self.registry)
    }
}

fn is_loopback_registry(registry: &str) -> bool {
    let host = registry.split(':').next().unwrap_or(registry);
    host == "localhost" || host == "127.0.0.1" || host == "::1" || host.ends_with(".local")
}

/// Parses `[registry/][namespace/]repo[:tag|@sha256:digest]` into an [`ImageRef`].
///
/// Follows Docker reference rules: a leading path component containing `.` or `:`
/// (or equal to `localhost`) is the registry; unqualified single-name repositories
/// on Docker Hub are prefixed with `library/`; the default tag is `latest`.
pub fn parse_image_ref(input: &str) -> Result<ImageRef> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(BoxletError::Registry {
            reason: "image reference must not be empty".to_string(),
        });
    }

    let (without_digest, digest) = match trimmed.split_once('@') {
        Some((repo, dg)) => {
            if !dg.starts_with("sha256:") || dg.len() != "sha256:".len() + 64 {
                return Err(BoxletError::Registry {
                    reason: format!("unsupported image digest '{dg}' (expected sha256:<64-hex>)"),
                });
            }
            (repo, Some(dg.to_string()))
        }
        None => (trimmed, None),
    };

    let last_slash = without_digest.rfind('/');
    let last_colon = without_digest.rfind(':');
    let (name_part, tag) = match (last_slash, last_colon) {
        (Some(slash), Some(colon)) if colon > slash => (
            &without_digest[..colon],
            Some(without_digest[colon + 1..].to_string()),
        ),
        (_, Some(colon)) if last_slash.is_none_or(|s| colon > s) => (
            &without_digest[..colon],
            Some(without_digest[colon + 1..].to_string()),
        ),
        _ => (without_digest, None),
    };

    if name_part.is_empty() {
        return Err(BoxletError::Registry {
            reason: format!("invalid image reference '{input}'"),
        });
    }

    let first_seg = name_part.split('/').next().unwrap_or("");
    let (registry, mut repository) =
        if first_seg.contains('.') || first_seg.contains(':') || first_seg == "localhost" {
            let rest = name_part
                .strip_prefix(first_seg)
                .and_then(|s| s.strip_prefix('/'))
                .unwrap_or("");
            if rest.is_empty() {
                return Err(BoxletError::Registry {
                    reason: format!("image reference '{input}' has registry but no repository"),
                });
            }
            (first_seg.to_string(), rest.to_string())
        } else {
            (DOCKER_IO_REGISTRY.to_string(), name_part.to_string())
        };

    if repository.contains("..") || repository.starts_with('/') || repository.ends_with('/') {
        return Err(BoxletError::Registry {
            reason: format!("invalid repository path '{repository}'"),
        });
    }
    if registry == DOCKER_IO_REGISTRY && !repository.contains('/') {
        repository = format!("library/{repository}");
    }

    let tag_or_digest = match digest {
        Some(d) => {
            return Ok(ImageRef {
                registry,
                repository,
                tag_or_digest: d,
                is_digest: true,
            })
        }
        None => tag.unwrap_or_else(|| DEFAULT_TAG.to_string()),
    };
    if tag_or_digest.is_empty()
        || !tag_or_digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b':'))
    {
        return Err(BoxletError::Registry {
            reason: format!("invalid tag '{tag_or_digest}' in image reference '{input}'"),
        });
    }

    Ok(ImageRef {
        registry,
        repository,
        tag_or_digest,
        is_digest: false,
    })
}

/// Summary returned by [`pull_image`].
#[derive(Debug, Clone, Serialize)]
pub struct PullReport {
    /// Canonical image reference that was pulled.
    pub image: String,
    /// OCI Image Layout directory written.
    pub layout_dir: PathBuf,
    /// `sha256:<hex>` digest of the resolved image manifest.
    pub manifest_digest: String,
    /// `sha256:<hex>` digest of the image config blob.
    pub config_digest: String,
    /// Image OS from the config blob (always `linux` in V1).
    pub os: String,
    /// Image architecture from the config blob.
    pub architecture: String,
    /// Number of layers stored.
    pub layer_count: usize,
    /// Total stored (uncompressed tar) layer bytes.
    pub total_bytes: u64,
    /// Layer descriptors in application order.
    pub layers: Vec<OciLayerDescriptor>,
}

#[derive(Debug, Deserialize)]
struct DockerConfig {
    #[serde(default)]
    auths: HashMap<String, DockerAuth>,
}

#[derive(Debug, Deserialize)]
struct DockerAuth {
    /// Base64-encoded `username:password`, sent verbatim as a Basic credential.
    #[serde(default)]
    auth: Option<String>,
}

/// Loads docker-style registry credentials for `registry` from
/// `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`.
/// Returns the raw base64 `auth` payload for the `Authorization: Basic` header.
fn docker_basic_auth(registry: &str) -> Option<String> {
    let config_path = std::env::var_os("DOCKER_CONFIG")
        .map(PathBuf::from)
        .map(|d| d.join("config.json"))
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".docker/config.json")))?;
    let raw = fs::read_to_string(config_path).ok()?;
    let config: DockerConfig = serde_json::from_str(&raw).ok()?;
    let candidates = [
        registry.to_string(),
        format!("https://{registry}/v1/"),
        format!("http://{registry}/v1/"),
    ];
    if registry == DOCKER_IO_REGISTRY {
        candidates
            .iter()
            .chain(std::iter::once(&"https://index.docker.io/v1/".to_string()))
            .find_map(|key| config.auths.get(key).and_then(|a| a.auth.clone()))
    } else {
        candidates
            .iter()
            .find_map(|key| config.auths.get(key).and_then(|a| a.auth.clone()))
    }
}

struct RegistryClient {
    agent: ureq::Agent,
    basic_auth: Option<String>,
}

impl RegistryClient {
    fn new(registry: &str) -> Self {
        Self {
            agent: ureq::AgentBuilder::new().timeout(REQUEST_TIMEOUT).build(),
            basic_auth: docker_basic_auth(registry),
        }
    }

    /// GET `url`, following the Bearer challenge once if the registry demands auth.
    /// Returns `(status, body_bytes)` for 2xx responses.
    fn get(&self, url: &str, accept: Option<&str>) -> Result<(u16, Vec<u8>, Option<String>)> {
        let mut req = self.agent.get(url);
        if let Some(accept) = accept {
            req = req.set("Accept", accept);
        }
        if let Some(auth) = &self.basic_auth {
            req = req.set("Authorization", &format!("Basic {auth}"));
        }

        match req.call() {
            Ok(resp) => {
                let status = resp.status();
                let mut buf = Vec::new();
                resp.into_reader().read_to_end(&mut buf).map_err(|source| {
                    BoxletError::StateStore {
                        path: PathBuf::from(url),
                        source,
                    }
                })?;
                Ok((status, buf, None))
            }
            Err(ureq::Error::Status(status, resp)) => {
                if status == 401 {
                    let challenge = resp.header("www-authenticate").map(|s| s.to_string());
                    return Ok((status, Vec::new(), challenge));
                }
                let body = resp.into_string().unwrap_or_else(|_| String::new());
                Err(BoxletError::Registry {
                    reason: format!("registry GET {url} failed: HTTP {status}: {body}"),
                })
            }
            Err(ureq::Error::Transport(transport)) => Err(BoxletError::Registry {
                reason: format!("registry GET {url} transport error: {transport}"),
            }),
        }
    }

    /// Fetches `url` with Bearer token auth after a 401 challenge.
    fn get_authenticated(&self, url: &str, accept: Option<&str>) -> Result<Vec<u8>> {
        let (status, body, challenge) = self.get(url, accept)?;
        if status < 400 {
            return Ok(body);
        }
        let challenge = challenge.ok_or_else(|| BoxletError::Registry {
            reason: format!("registry GET {url} returned HTTP {status} without auth challenge"),
        })?;
        let params = parse_www_authenticate(&challenge)?;
        if params.scheme != "Bearer" {
            return Err(BoxletError::Registry {
                reason: format!(
                    "registry GET {url} requires unsupported auth scheme '{}'",
                    params.scheme
                ),
            });
        }
        let token = self.fetch_token(&params)?;
        let mut req = self
            .agent
            .get(url)
            .set("Authorization", &format!("Bearer {token}"));
        if let Some(accept) = accept {
            req = req.set("Accept", accept);
        }
        match req.call() {
            Ok(resp) => {
                let status = resp.status();
                if status >= 400 {
                    return Err(BoxletError::Registry {
                        reason: format!("registry GET {url} failed after auth: HTTP {status}"),
                    });
                }
                let mut buf = Vec::new();
                resp.into_reader().read_to_end(&mut buf).map_err(|source| {
                    BoxletError::StateStore {
                        path: PathBuf::from(url),
                        source,
                    }
                })?;
                Ok(buf)
            }
            Err(ureq::Error::Status(status, _)) => Err(BoxletError::Registry {
                reason: format!("registry GET {url} failed after auth: HTTP {status}"),
            }),
            Err(ureq::Error::Transport(t)) => Err(BoxletError::Registry {
                reason: format!("registry GET {url} transport error: {t}"),
            }),
        }
    }

    fn fetch_token(&self, challenge: &WwwAuthenticate) -> Result<String> {
        let mut url = format!(
            "{}?service={}",
            challenge.realm,
            urlencoding_minimal(&challenge.service)
        );
        if !challenge.scope.is_empty() {
            url.push_str(&format!("&scope={}", urlencoding_minimal(&challenge.scope)));
        }
        let mut req = self.agent.get(&url);
        if let Some(auth) = &self.basic_auth {
            req = req.set("Authorization", &format!("Basic {auth}"));
        }
        let resp = req.call().map_err(|e| match e {
            ureq::Error::Status(s, r) => BoxletError::Registry {
                reason: format!(
                    "registry token endpoint returned HTTP {s}: {}",
                    r.into_string().unwrap_or_default()
                ),
            },
            ureq::Error::Transport(t) => BoxletError::Registry {
                reason: format!("registry token endpoint transport error: {t}"),
            },
        })?;
        let body_text = resp.into_string().map_err(|source| BoxletError::Registry {
            reason: format!("token endpoint returned invalid JSON body: {source}"),
        })?;
        let body: serde_json::Value = serde_json::from_str(&body_text)
            .map_err(|source| BoxletError::Serialization { source })?;
        body.get("token")
            .or_else(|| body.get("access_token"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| BoxletError::Registry {
                reason: "registry token response missing 'token'/'access_token'".to_string(),
            })
    }
}

struct WwwAuthenticate {
    scheme: String,
    realm: String,
    service: String,
    scope: String,
}

/// Parses `Bearer realm="...",service="...",scope="..."` challenge headers.
fn parse_www_authenticate(header: &str) -> Result<WwwAuthenticate> {
    let (scheme, rest) = header
        .split_once(char::is_whitespace)
        .map(|(s, r)| (s.trim().to_string(), r))
        .unwrap_or_else(|| (header.trim().to_string(), ""));
    let mut params: HashMap<String, String> = HashMap::new();
    for part in rest.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            params.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let realm = params.get("realm").cloned().unwrap_or_default();
    if realm.is_empty() {
        return Err(BoxletError::Registry {
            reason: format!("malformed WWW-Authenticate header '{header}': missing realm"),
        });
    }
    Ok(WwwAuthenticate {
        scheme,
        realm,
        service: params.get("service").cloned().unwrap_or_default(),
        scope: params.get("scope").cloned().unwrap_or_default(),
    })
}

/// Percent-encodes the characters that appear in token-endpoint query values.
fn urlencoding_minimal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct ImageManifest {
    #[serde(rename = "mediaType")]
    #[allow(dead_code)]
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
struct IndexManifest {
    #[serde(rename = "mediaType")]
    #[allow(dead_code)]
    media_type: Option<String>,
    digest: String,
    #[serde(default)]
    platform: Option<IndexPlatform>,
}

#[derive(Debug, Deserialize)]
struct IndexPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Debug, Deserialize)]
struct ImageConfig {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

fn io_err(path: &Path, source: io::Error) -> BoxletError {
    BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    }
}

/// Pulls `reference` from its registry into `layout_dir` as an OCI Image Layout.
///
/// Verifies every blob against its manifest descriptor digest, canonicalizes
/// gzip layers to uncompressed tar (ADR-016), and requires `linux/amd64`.
pub fn pull_image(reference: &str, layout_dir: &Path) -> Result<PullReport> {
    let image_ref = parse_image_ref(reference)?;
    let client = RegistryClient::new(&image_ref.registry);
    let api = image_ref.api_base();
    let repo = &image_ref.repository;

    let manifest_url = format!("{api}/{repo}/manifests/{}", image_ref.tag_or_digest);
    let fetched = client.get_authenticated(&manifest_url, Some(MANIFEST_ACCEPT))?;

    // Index → pick linux/amd64 manifest descriptor, then re-fetch that manifest.
    let manifest_bytes = {
        let probe: serde_json::Value = serde_json::from_slice(&fetched)
            .map_err(|source| BoxletError::Serialization { source })?;
        if probe.get("manifests").is_some() {
            let manifests: Vec<IndexManifest> =
                serde_json::from_value(probe.get("manifests").cloned().unwrap_or_default())
                    .map_err(|source| BoxletError::Serialization { source })?;
            let chosen = manifests
                .iter()
                .find(|m| {
                    m.platform
                        .as_ref()
                        .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
                })
                .or_else(|| manifests.iter().find(|m| m.platform.is_none()))
                .ok_or_else(|| BoxletError::Registry {
                    reason: format!(
                        "image index for '{}' has no linux/amd64 manifest",
                        image_ref.display()
                    ),
                })?;
            let child_url = format!("{api}/{repo}/manifests/{}", chosen.digest);
            client.get_authenticated(&child_url, Some(MANIFEST_ACCEPT))?
        } else {
            fetched
        }
    };
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

    let manifest: ImageManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|source| BoxletError::Serialization { source })?;

    // Fetch + verify config blob.
    let config_hex = manifest
        .config
        .digest
        .strip_prefix("sha256:")
        .ok_or_else(|| BoxletError::Registry {
            reason: format!("unsupported config digest '{}'", manifest.config.digest),
        })?
        .to_string();
    let config_url = format!("{api}/{repo}/blobs/{}", manifest.config.digest);
    let config_bytes = client.get_authenticated(&config_url, None)?;
    if config_bytes.len() as u64 != manifest.config.size {
        return Err(BoxletError::Registry {
            reason: format!(
                "image config size mismatch for '{}': expected {} bytes, got {}",
                image_ref.display(),
                manifest.config.size,
                config_bytes.len()
            ),
        });
    }
    if sha256_hex(&config_bytes) != config_hex {
        return Err(BoxletError::Registry {
            reason: format!(
                "image config digest mismatch for '{}': expected {}, computed {}",
                image_ref.display(),
                manifest.config.digest,
                sha256_hex(&config_bytes)
            ),
        });
    }
    let image_config: ImageConfig = serde_json::from_slice(&config_bytes)
        .map_err(|source| BoxletError::Serialization { source })?;
    if image_config.os != "linux" {
        return Err(BoxletError::Registry {
            reason: format!(
                "image '{}' targets os '{}'; only linux images are supported",
                image_ref.display(),
                image_config.os
            ),
        });
    }
    if image_config.architecture != "amd64" {
        return Err(BoxletError::Registry {
            reason: format!(
                "image '{}' targets architecture '{}'; only amd64 is supported in V1",
                image_ref.display(),
                image_config.architecture
            ),
        });
    }

    fs::create_dir_all(layout_dir).map_err(|s| io_err(layout_dir, s))?;
    let blobs_dir = layout_dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs_dir).map_err(|s| io_err(&blobs_dir, s))?;

    // Store config blob (content-addressed, unreferenced by layer index).
    let config_dest = blobs_dir.join(&config_hex);
    if !config_dest.exists() {
        let stage = config_dest.with_extension("stage");
        fs::write(&stage, &config_bytes).map_err(|s| io_err(&config_dest, s))?;
        fs::rename(&stage, &config_dest).map_err(|s| io_err(&config_dest, s))?;
    }

    let mut layers = Vec::with_capacity(manifest.layers.len());
    let mut total_bytes: u64 = 0;
    for desc in &manifest.layers {
        let is_gzip = desc.media_type.ends_with("+gzip")
            || desc.media_type == "application/vnd.docker.image.rootfs.diff.tar.gzip";
        let is_tar = desc.media_type == OCI_LAYER_TAR_MEDIA_TYPE
            || desc.media_type == "application/vnd.docker.image.rootfs.diff.tar";
        if !is_gzip && !is_tar {
            return Err(BoxletError::Registry {
                reason: format!(
                    "unsupported layer mediaType '{}' for image '{}'",
                    desc.media_type,
                    image_ref.display()
                ),
            });
        }

        let expected_hex = desc
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| BoxletError::Registry {
                reason: format!("unsupported layer digest '{}'", desc.digest),
            })?
            .to_string();

        // Blob bodies are buffered in memory in V1; sizes are bounded by the
        // request timeout and typical layer magnitudes.
        let blob_bytes =
            client.get_authenticated(&format!("{api}/{repo}/blobs/{}", desc.digest), None)?;
        if blob_bytes.len() as u64 != desc.size {
            return Err(BoxletError::Registry {
                reason: format!(
                    "layer size mismatch for '{}': expected {} bytes, got {}",
                    image_ref.display(),
                    desc.size,
                    blob_bytes.len()
                ),
            });
        }
        if sha256_hex(&blob_bytes) != expected_hex {
            return Err(BoxletError::Registry {
                reason: format!(
                    "layer digest mismatch for '{}': expected {}, computed {}",
                    image_ref.display(),
                    desc.digest,
                    sha256_hex(&blob_bytes)
                ),
            });
        }

        let tar_bytes: Vec<u8> = if is_gzip {
            let mut decoder = GzDecoder::new(&blob_bytes[..]);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|s| io_err(&blobs_dir, s))?;
            out
        } else {
            blob_bytes
        };
        let stored_hex = sha256_hex(&tar_bytes);
        let dest = blobs_dir.join(&stored_hex);
        if !dest.exists() {
            let stage = dest.with_extension("stage");
            {
                let mut f = File::create(&stage).map_err(|s| io_err(&dest, s))?;
                f.write_all(&tar_bytes).map_err(|s| io_err(&dest, s))?;
            }
            fs::rename(&stage, &dest).map_err(|s| io_err(&dest, s))?;
        }

        layers.push(OciLayerDescriptor {
            media_type: OCI_LAYER_TAR_MEDIA_TYPE.to_string(),
            digest: format!("sha256:{stored_hex}"),
            size: tar_bytes.len() as u64,
            entry_count: None,
        });
        total_bytes = total_bytes.saturating_add(tar_bytes.len() as u64);
    }

    // Write index.json + oci-layout via the shared writer.
    write_oci_index(layout_dir, &image_ref.tag_or_digest, &layers)?;

    Ok(PullReport {
        image: image_ref.display(),
        layout_dir: layout_dir.to_path_buf(),
        manifest_digest,
        config_digest: format!("sha256:{config_hex}"),
        os: image_config.os,
        architecture: image_config.architecture,
        layer_count: layers.len(),
        total_bytes,
        layers,
    })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use flate2::write::GzEncoder;
    use flate2::Compression;

    use super::*;

    #[test]
    fn parse_docker_hub_short_name() {
        let r = parse_image_ref("alpine").unwrap();
        assert_eq!(r.registry, "index.docker.io");
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.tag_or_digest, "latest");
        assert!(!r.is_digest);
    }

    #[test]
    fn parse_tagged_and_digested() {
        let r = parse_image_ref("ghcr.io/acme/app:v1.2").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "acme/app");
        assert_eq!(r.tag_or_digest, "v1.2");

        let d = parse_image_ref(
            "alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert!(d.is_digest);
        assert_eq!(d.repository, "library/alpine");
    }

    #[test]
    fn parse_registry_with_port() {
        let r = parse_image_ref("127.0.0.1:5000/team/img:dev").unwrap();
        assert_eq!(r.registry, "127.0.0.1:5000");
        assert_eq!(r.repository, "team/img");
        assert_eq!(r.tag_or_digest, "dev");
        assert!(r.api_base().starts_with("http://"));
    }

    #[test]
    fn parse_rejects_empty_and_bad_digest() {
        assert!(parse_image_ref("").is_err());
        assert!(parse_image_ref("alpine@sha256:short").is_err());
        assert!(parse_image_ref("alpine@md5:deadbeef").is_err());
    }

    #[test]
    fn www_authenticate_parses_bearer_params() {
        let h = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
        let p = parse_www_authenticate(h).unwrap();
        assert_eq!(p.scheme, "Bearer");
        assert_eq!(p.realm, "https://auth.docker.io/token");
        assert_eq!(p.service, "registry.docker.io");
        assert_eq!(p.scope, "repository:library/alpine:pull");
    }

    /// Minimal mock registry over loopback HTTP: serves /v2/, a manifest with
    /// one gzip layer, the config blob, and the layer blob.
    #[test]
    fn pull_image_against_mock_registry() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|s| io_err(Path::new("tmp"), s))?;

        // Build a real tar via export_rootfs_tar, then gzip it.
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).map_err(|s| io_err(&rootfs, s))?;
        fs::write(rootfs.join("etc/motd"), b"hello\n").map_err(|s| io_err(&rootfs, s))?;
        let tar_path = tmp.path().join("layer.tar");
        crate::image::export_rootfs_tar(&rootfs, &tar_path)?;
        let tar_bytes = fs::read(&tar_path).map_err(|s| io_err(&tar_path, s))?;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar_bytes)
            .map_err(|s| io_err(&tar_path, s))?;
        let gz_bytes = enc.finish().map_err(|s| io_err(&tar_path, s))?;

        let config_bytes = br#"{"architecture":"amd64","os":"linux","config":{}}"#;
        let layer_digest = format!("sha256:{}", sha256_hex(&gz_bytes));
        let config_digest = format!("sha256:{}", sha256_hex(config_bytes));
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": gz_bytes.len(),
            }],
        });
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|s| io_err(Path::new("bind"), s))?;
        let port = listener
            .local_addr()
            .map_err(|s| io_err(Path::new("addr"), s))?
            .port();
        let manifest_body = manifest_bytes.clone();
        let config_body = config_bytes.to_vec();
        let layer_body = gz_bytes.clone();
        let cfg_dg = config_digest.clone();
        let lay_dg = layer_digest.clone();
        let man_dg = manifest_digest.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                let (status, ctype, body): (&str, &str, Vec<u8>) = if path == "/v2/" {
                    ("200 OK", "application/json", b"{}".to_vec())
                } else if path == "/v2/test/repo/manifests/latest"
                    || path == format!("/v2/test/repo/manifests/{man_dg}").as_str()
                {
                    (
                        "200 OK",
                        "application/vnd.oci.image.manifest.v1+json",
                        manifest_body.clone(),
                    )
                } else if path == format!("/v2/test/repo/blobs/{cfg_dg}") {
                    ("200 OK", "application/octet-stream", config_body.clone())
                } else if path == format!("/v2/test/repo/blobs/{lay_dg}") {
                    ("200 OK", "application/octet-stream", layer_body.clone())
                } else {
                    ("404 Not Found", "text/plain", b"not found".to_vec())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });

        let layout = tmp.path().join("layout");
        let report = pull_image(&format!("127.0.0.1:{port}/test/repo:latest"), &layout)?;
        assert_eq!(report.layer_count, 1);
        assert_eq!(report.manifest_digest, manifest_digest);
        assert_eq!(report.config_digest, config_digest);
        assert_eq!(report.os, "linux");
        assert_eq!(report.architecture, "amd64");
        // Stored blob must be the decompressed tar.
        let stored = layout.join("blobs").join("sha256").join(
            report.layers[0]
                .digest
                .strip_prefix("sha256:")
                .unwrap_or(""),
        );
        assert!(stored.is_file());
        assert_eq!(
            fs::metadata(&stored).map_err(|s| io_err(&stored, s))?.len(),
            tar_bytes.len() as u64
        );

        // And the layout must unpack cleanly.
        let rootfs_out = tmp.path().join("out");
        let unpack = crate::image::unpack_oci_image_layout(&layout, &rootfs_out)?;
        assert_eq!(unpack.layer_count, 1);
        assert_eq!(
            fs::read_to_string(rootfs_out.join("etc/motd")).map_err(|s| io_err(&rootfs_out, s))?,
            "hello\n"
        );
        Ok(())
    }
}
