# ADR-016: OCI Digest Scheme — SHA-256 for Content-Addressed Artifacts

- **Status:** Proposed
- **Owner:** justinmafie
- **Date:** 2026-12-02
- **Depends on:** ADR-011 (OCI image layout pack/unpack), design doc `docs/designs/boxlet-v11-platform.md` (M1: `boxlet pull`)

## Context

`src/image.rs` currently addresses OCI layer blobs and `index.json` with a custom
`fnv1a64:<16-hex>` digest and stores blobs under `blobs/fnv1a64/<hex>.tar`. This was
sufficient while Boxlet only produced and consumed its own layouts locally.

`boxlet pull` (M1) imports images from OCI registries. Registries only serve and
verify `sha256:` digests — manifest descriptors, blob mounts, and content negotiation
are all defined in terms of the digest algorithm. A registry pull cannot be verified
end-to-end without SHA-256, and layouts produced by `boxlet pull` must be readable by
standard OCI tooling (`skopeo`, `umoci`, `docker buildx`), which expects
`blobs/sha256/<hex>` and `sha256:` descriptor digests per the OCI Image Layout and
Distribution specifications.

Meanwhile, `fnv1a64` remains legitimately useful *inside* Boxlet for non-adversarial
change detection: `archive_fnv1a64` on `RootfsArchiveReport` and the audit-log hash
chain (`record_hash_fnv1a64`) are internal consistency checksums, not content
identity. They are not exposed to registries and carry no interop requirement.

## Decision

1. **SHA-256 is the sole digest algorithm for OCI content-addressed artifacts.**
   - Layer descriptors use `sha256:<64-hex>` digests.
   - Blobs are stored at `blobs/sha256/<hex>` (no file extension), matching the OCI
     Image Layout specification.
   - `index.json` identity (`OciImageLayoutReport::index_digest`) is
     `sha256:<64-hex>` over the serialized index bytes.
   - `boxlet pull` verifies every downloaded blob against its manifest descriptor
     digest *before* writing it to the layout.

2. **fnv1a64 is retained only for internal, non-interop checksums**
   (`RootfsArchiveReport::archive_fnv1a64`, audit `record_hash_fnv1a64`). These are
   never presented as OCI digests and are documented as change-detection, not
   integrity-against-adversary, mechanisms. The receipts milestone (SHA-256 v2 chain)
   supersedes the audit chain separately.

3. **Pulled gzip layers are canonicalized to uncompressed tar at rest.** A pull
   verifies `sha256(compressed blob) == manifest digest`, decompresses
   `+gzip` media types, and stores the resulting tar under
   `blobs/sha256/<sha256-of-tar>` with media type
   `application/vnd.oci.image.layer.v1.tar`. This keeps `unpack_oci_image_layout`
   single-format (plain USTAR tar) and makes the stored layout self-describing:
   every descriptor digest verifies against the bytes on disk.

4. **Layer `entry_count` becomes optional.** Registry manifests do not carry entry
   counts; `OciLayerDescriptor::entry_count` is `Option<usize>` and unpack skips the
   count check when absent. Locally packed layouts continue to populate it.

5. **Breaking change, accepted pre-1.0.** Existing `fnv1a64:` layouts are not
   readable after this change; unpack fails closed with a clear digest-prefix error.
   v0.1.0 is unreleased, so no migration path is provided.

## Alternatives Considered

- **Keep fnv1a64 and translate at the registry boundary.** Rejected: descriptor
  digests would not match blob content, breaking verification and every standard
  OCI tool. Translation would be a lie about content identity.
- **Full migration of every checksum to SHA-256 (audit chain, archive checksum).**
  Deferred: audit-chain hashing is an internal append-only log integrity mechanism
  with its own ADR scope (receipts milestone). Bundling it here would expand the
  blast radius without interop benefit.
- **Add a digest-algorithm field and support both.** Rejected: doubles the verify
  surface for zero user benefit pre-1.0; YAGNI until a second algorithm is actually
  needed.

## Consequences & Failure Modes

- **Cost:** one new dependency (`sha2`); hashing cost is negligible vs. tar I/O.
- **Interop:** `boxlet pull` output is verifiable by `skopeo inspect --raw` and
  unpackable by standard tooling; `image-pack` output remains Boxlet-flavored
  (flattened `index.json`) but uses spec digest format.
- **Failure mode — corrupt blob:** unpack re-hashes the stored blob and compares to
  the descriptor; mismatch fails closed before any rootfs mutation for that layer.
  Partial application across earlier layers is possible; callers must treat
  `target_rootfs` as untrusted on error (same as today).
- **Failure mode — truncated/foreign layout:** unknown digest prefixes and media
  types fail closed with `InvalidData` errors naming the offending descriptor.
