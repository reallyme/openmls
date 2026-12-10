# Post-Quantum MLS Ciphersuites

The ReallyMe provider implements five ciphersuites from
[draft-ietf-mls-pq-ciphersuites-08](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-08)
and the legacy upstream X-Wing ciphersuite. The `reallyme-slh-dsa` feature
adds a private-use hash-based signature suite.

## Ciphersuites

| Suite | MLS wire | KEM | KDF | AEAD / Hash | Signature |
|---|---:|---|---|---|---|
| `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` | `0x004d` | X-Wing (ML-KEM-768 + X25519) | HKDF-SHA256 | ChaCha20-Poly1305 / SHA-256 | Ed25519 |
| `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` | `0x0011` | ML-KEM-768 + X25519 | HKDF-SHA384 | AES-256-GCM / SHA-384 | Ed25519 |
| `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` | `0x0014` | ML-KEM-1024 + P-384 | HKDF-SHA384 | AES-256-GCM / SHA-384 | P-384 ECDSA |
| `MLS_192_MLKEM1024_AES256GCM_SHA384_P384` | `0x0017` | ML-KEM-1024 | HKDF-SHA384 | AES-256-GCM / SHA-384 | P-384 ECDSA |
| `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` | `0x0021` | ML-KEM-768 | HKDF-SHA384 | AES-256-GCM / SHA-384 | ML-DSA-65 |
| `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` | `0x0022` | ML-KEM-1024 | HKDF-SHA384 | AES-256-GCM / SHA-384 | ML-DSA-87 |
| `MLS_192_MLKEM768_AES256GCM_SHA384_SLHDSASHA2192S` | `0xf053` | ML-KEM-768 | HKDF-SHA384 | AES-256-GCM / SHA-384 | SLH-DSA-SHA2-192s |

## Draft Mapping

The fork uses all eleven MLS codepoints in draft-08. The
[provider matrix](book/src/traits/traits.md) lists the additional draft
suites supported by the upstream providers.

The relevant HPKE assignments are:

| Component | ID |
|---|---:|
| ML-KEM-768 | `0x0041` |
| ML-KEM-1024 | `0x0042` |
| ML-KEM-1024 + P-384 | `0x0051` |
| ML-KEM-768 + X25519 | `0x647a` |
| HKDF-SHA384 | `0x0002` |
| AES-256-GCM | `0x0002` |

Draft-05 used single-stage SHAKE256 KDFs for some mappings. Draft-08 uses HKDF
to provide the Extract and Expand operations required by MLS.

Groups created under earlier SHAKE KDF mappings or provisional MLS codepoints
must be recreated for draft-08.

## Wire Compatibility

Draft-08 proposes the five standards-track values in the table above. Peers
must agree on the draft revision until the assignments are finalized. The
legacy X-Wing combination keeps OpenMLS's historical `0x004d` identifier.

Independent MLS clients can use this suite with ReallyMe Messaging when they
implement the same private-use MLS mapping. The suite uses
`slhdsa_sha2_192s` (`0x0913`) from the
[IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme).
It passes serialized RFC 9420 `SignContent` to pure FIPS 205 SLH-DSA-SHA2-192s with an
empty FIPS 205 context. MLS supplies its domain separation through the
`SignContent` label. Verification uses a 48-byte public key and a 16,224-byte
signature. The large signatures affect application messages, KeyPackages,
Welcome processing, commits, and ratchet trees.

## ReallyMe Crypto

`openmls_reallyme_provider` uses `reallyme-crypto` for the cryptographic
operations required by these suites.

Required HPKE support:

- ML-KEM-768
- ML-KEM-1024
- ML-KEM-1024 + P-384
- ML-KEM-768 + X25519
- HKDF-SHA256 and HKDF-SHA384
- ChaCha20-Poly1305 and AES-256-GCM
- base-mode seal/open
- deterministic key derivation from IKM
- sender and receiver exporter APIs
- PSK-mode seal/open

Required MLS primitives:

- SHA-256 and SHA-384
- HMAC and HKDF
- ChaCha20-Poly1305 and AES-256-GCM
- Ed25519
- P-384 ECDSA with SHA-384
- ML-DSA-65
- ML-DSA-87

OpenMLS passes targeted-message authenticated data through the HPKE PSK-mode
seal/open boundary. The provider binds those bytes without transforming or
truncating them.

## Nonces and Test Vectors

AES-GCM nonces are derived by HPKE and MLS; the provider does not generate
random nonces for these operations.

Tests cover:

- 12-byte AES-GCM nonce derivation;
- randomized HPKE encapsulation;
- deterministic HPKE vectors with fixed KEM randomness;
- nonce uniqueness across application, handshake, and epoch transitions;
- rejection of modified encapsulated keys, AAD, info, ciphertext, and tags.

Deterministic test inputs are available only through development dependencies
and are not exposed by production builds.

## Deployment

Pin both this fork and `reallyme-crypto` to the revisions used to create the
group. When a draft changes the cryptographic mapping or provisional
ciphersuite identifier, treat it as an interoperability change rather than
silently changing existing groups.

Run the release checks in [RELEASE.md](RELEASE.md) before deploying a new
revision.
