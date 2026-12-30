# Cryptographic security and interoperability

[Protocol](PROTOCOL.md) · [Threat model](threat_model.md) · [Verification](verification.md)

The hybrid exchange aims to keep message keys secret if one component remains secure. This assumes authentic pairing (verify the QR and SAS), correct randomness, intact endpoints and a secure combiner. A KEM alone cannot identify a contact. The application is experimental. Use of a standardized algorithm does not establish FIPS module validation.

## Space budget

| Encoding | Public key (B) | Ciphertext (B) | Shared secret (B) |
|---|---:|---:|---:|
| ML-KEM-512 alone | 800 | 768 | 32 |
| ML-KEM-512 + X25519 | 832 | 800 | 32 after HKDF |
| ML-KEM-768 alone | 1184 | 1088 | 32 |
| ML-KEM-768 + X25519 (hypothetical) | 1216 | 1120 | 32 after HKDF |

[BEP 44](https://www.bittorrent.org/beps/bep_0044.html) limits the bencoded value to 1000 bytes. The fixed 900-byte value costs 904 bytes with its length prefix. Removing the 12-byte IV, 16-byte GCM tag and 13-byte header leaves 859 bytes. The handshake uses 800 + 24 + 32 = 856 bytes. Rekey offers use 832 + 4 = 836 bytes and confirmed responses use 800 + 4 + 40 = 844 bytes. Even the bare ML-KEM-768 ciphertext exceeds the transport limit. Selecting category 1 instead of category 3 preserves a single record. A larger suite would require a versioned redesign including fragmentation and recovery.

## Security dependencies

| Primitive and reference | Role in this implementation | Classical assumptions and post-quantum scope |
|---|---|---|
| [ML-KEM-512, FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) | Pairing and rekey via Bouncy Castle | Post-quantum component, NIST category 1. Secret-key disclosure defeats protection for the corresponding encapsulation. |
| [X25519, RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) | Classical ephemeral exchange, all-zero result rejected | No standalone PQ guarantee. The hybrid binds both public keys and ciphertext components. |
| [HKDF, RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), [HMAC, RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), [SHA-2, FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) | HKDF-SHA512 combines ML-KEM input with X25519 salt and a domain plus SHA-256 transcript digest. Directional chains derive message and slot keys. | Symmetric assumptions. Domain separation limits cross-use. A leaked current chain exposes derived future keys until fresh secret input arrives. |
| [AES-256, FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1), [GCM, SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) | Frame encryption binds routing context through AAD. Room encrypts sensitive fields with row and column binding. | Requires unique IVs per key and authentication before acceptance. The tag is 128 bits. Indexes and timing remain visible. |
| [Ed25519, RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), SHA-1, BEP 44 | Mutable-record signatures and 160-bit target derived from the public key and optional salt | Classical signatures. SHA-1 is a legacy locator with known collision weaknesses. Neither supplies PQ end-to-end authentication. |
| [SQIsign](https://sqisign.org/), [NIST additional signatures](https://csrc.nist.gov/projects/pqc-dig-sig) | Optional direct signatures and separate pinned recovery keys for hybrid revocation | Experimental Round 3 candidate. No standardized PQ signature guarantee. Require both signatures for hybrid revocation. |
| [Noise XX](https://github.com/libp2p/specs/blob/master/noise/README.md), [ChaCha20-Poly1305, RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) | libp2p channel uses X25519, ChaChaPoly and SHA-256 | Classical peer authentication and key exchange. Recorded sessions may expose transport metadata later. |
| [Tor circuit handshakes](https://spec.torproject.org/tor-spec/create-created-cells.html), [TLS, RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | Onion circuits and link protection | Classical ntor and classical TLS key exchange do not ensure long-term PQ confidentiality of routes. Actual exposure depends on negotiated suites and observation points. |
| [PBKDF2, RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) | HMAC-SHA256 PIN verification and HMAC-SHA512 identity backup derivation | Cost depends on password entropy and work factor. Short PINs remain guessable. |
| Android Keystore and SecureRandom | Local wrapping keys, IVs and secret inputs | Trust in OS, provider and device. Hardware isolation varies. JVM buffer erasure cannot remove all provider copies. |

## Boundaries and versioning

* **Availability.** A forged outer signature can allow replacement, suppression or a higher sequence number that blocks legitimate writes. A peer can also drop traffic without forging anything. Acceptance still requires the inner AEAD and protocol checks. A DHT write is never proof of delivery.
* **Rekey.** The hybrid domain is `Hybrid_X25519_MLKEM512_v3`. The rekey transcript hashes its own v1 domain, the big-endian 64-bit epoch representation, the offer key and the response ciphertext. Separate HKDF labels derive the secret and confirmation tag. A missing or invalid tag must leave the pending key available for a valid response. Changes to encoding or derivation require explicit versioning.
* **Signatures.** Bouncy Castle 1.87 uses the older Level III dimensions (public key/signature/private key 97/224/529 B). The 3.0 profile (129/306/417 B) requires matching provider support. The engine checks dimensions and rejects unavailable parameter sets. Hybrid revocation (0x0F v2) is disabled for production by HYBRID_REVOCATION_V2_PRODUCTION_ENABLED. Legacy Ed25519-only revocation has no PQ authenticity. A historical signature cannot establish support for 3.0. Recovery keys must already be bound to the contact.
* **Harvest now, decrypt later.** A recorder may retain addresses, timing and ciphertext across several links. Future loss of classical channel secrecy can expose additional identifiers and support correlation even if ML-KEM still protects the inner message. Tor cannot guarantee unlinkability against an observer of both ends.

## Reproducing known answers

Run `./gradlew testDebugUnitTest --tests '*AcvpVectorsAndKeyRevocationTest' --tests '*SqiSignKatAndRevocationV2Test' --tests '*ProtocolEngineTest'`. The public test inputs in `app/src/test/resources/kat.properties` are never production keys.

* [NIST ACVP samples](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) from `internalProjection.json` in ML-KEM-keyGen-FIPS203 group 1 case 1 and ML-KEM-encapDecap-FIPS203 group 1 case 1 and group 4 case 76. Check both serialized keys, encapsulation, decapsulation and the exact implicit rejection secret. Wrong lengths are a separate input error.
* RFC 7748 §§5.2 and 6.1 and RFC 8032 §7.1 test 1 supply X25519 and Ed25519 examples.
* RFC 5869 Appendix A uses SHA-256 and SHA-1. For the actual SHA-512 implementation, [Wycheproof case 23](https://github.com/C2SP/wycheproof/blob/e0df04e0c033f2d25c5051dd06230336c7822358/testvectors_v1/hkdf_sha512_test.json) covers empty salt and two expansion blocks.
