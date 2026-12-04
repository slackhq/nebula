# Post-quantum handshakes

Status: prototype. A hybrid certificate is a version 2 certificate on one of two new curves:
`Ed25519_MLKEM768_MLDSA65`, which pairs each of today's Curve25519 algorithms with its NIST
post-quantum counterpart, and `P384_MLKEM1024_MLDSA87`, whose algorithms are all in CNSA 1.0 or
2.0. A node on either makes
post-quantum handshakes, `ix_hybrid`, and nothing else, as a classical node makes classical ones:
curves never mix in a handshake, as P256 and Curve25519 do not today. The handshake messages are
far bigger than one packet and travel as fragments, see
[fragmented handshakes](fragmented-handshakes.md).

## Goals

1. **Confidentiality against harvest-now-decrypt-later.** Traffic recorded today must stay secret
   after a cryptographically relevant quantum computer exists, which needs a post-quantum key
   exchange now.
2. **Post-quantum authentication.** The CA's signature and the hosts' keys are post-quantum too,
   so a quantum attacker can neither forge a certificate nor impersonate a host.
3. **Published constructions.** Each pairing is one an IETF document specifies, so its layout and
   test vectors are someone else's to check: X25519MLKEM768 and SecP384r1MLKEM1024 of
   draft-ietf-tls-ecdhe-mlkem for host keys, and `id-MLDSA65-Ed25519-SHA512` and
   `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073 for CA signatures.
4. **Old nodes fail closed.** A node that does not know the curve can not verify a hybrid
   certificate, and treats it as it treats any certificate it can not verify.

Non-goals: identity hiding beyond what IX offers today, and signatures at handshake time. The only
signature in the system stays the CA's, inside the certificate.

## The hybrid curves

A certificate's curve already chooses its algorithms, and version 2 keeps the public key and the
signature opaque, so a new curve value needs no new certificate format. Version 1 certificates
can not carry either hybrid curve. The curve enum reserves 2 to 5 for classical curves (secp256k1,
P-384, Ed448, P-521); 6 is `Ed25519_MLKEM768_MLDSA65` and 7 is `P384_MLKEM1024_MLDSA87`.

Both curves hash with SHA-512, for the Noise hash and for fingerprints, and both sign with an RFC
10073 composite over the same message: `M' = "CompositeAlgorithmSignatures2025" || Label || 0 ||
SHA-512(M)`, where `M` is the v2 signing input (§3.2). ML-DSA signs `M'` with the label as its
context, so neither half can be lifted into another protocol, and both halves must verify (§3.3).

- **Fingerprints** of hybrid certificates are SHA-512, 128 hex characters, rather than SHA-256.
  A fingerprint is collision sensitive: the CA pool is keyed by it, a certificate names its issuer
  by it, and `ca_sha` firewall rules and `pki.blocklist` match on it. SHA-512 keeps that at 256
  bits (NIST SP 800-57 Part 1 r5, Table 3), where SHA-256's 128 would sit below the post-quantum
  algorithms beside it. `pki.blocklist` accepts both lengths.
- **Second signatures.** A certificate's fingerprint covers its signature, so a second valid
  signature over the same certificate would be a second fingerprint, one `pki.blocklist` does not
  name. RFC 10073 §9.2.2 says the composite is not strongly unforgeable in general: with two
  signatures of one message whose halves both differ, their halves recombine into a third. Each
  curve below says how it keeps its classical half to one form. As that section says, a quantum
  attacker who can break the classical half can still make a second one.

### Ed25519_MLKEM768_MLDSA65

| Use | Algorithm | Standard |
|---|---|---|
| Host key agreement | X25519 and ML-KEM-768, side by side | RFC 7748; FIPS 203 |
| CA signature | ML-DSA-65 and Ed25519, composite | FIPS 204; RFC 8032; RFC 10073 |
| Noise hash, fingerprints | SHA-512 | FIPS 180-4 |
| Cookies | HMAC-SHA-512, for every curve | FIPS 198-1 |
| Transport cipher | `cipher`: AES-256-GCM, or ChaCha20-Poly1305 | SP 800-38D; RFC 8439 |

- **Host keys** pair X25519 with ML-KEM-768 the way draft-ietf-tls-ecdhe-mlkem's
  `X25519MLKEM768` does (§4.1): the public key is the ML-KEM-768 encapsulation key (1184 bytes)
  followed by the X25519 key (32 bytes), ML-KEM first, which that document keeps "for historical
  reasons". The private key is the ML-KEM-768 seed (64 bytes) followed by the X25519 scalar (32
  bytes).
- **CA keys** sign with `id-MLDSA65-Ed25519-SHA512` of RFC 10073 (OID 1.3.6.1.5.5.7.6.48), with
  an empty context: the public key is the ML-DSA-65 key (1952 bytes) followed by the Ed25519 key
  (32 bytes) (§4.1), the signature the ML-DSA-65 signature (3309 bytes) followed by the Ed25519
  signature (64 bytes) (§4.3), and the private key the ML-DSA-65 seed (32 bytes) followed by the
  Ed25519 seed (32 bytes) (§4.2). The label is `COMPSIG-MLDSA65-Ed25519-SHA512`, and Ed25519 signs
  `M'` pure.
- **One form.** Ed25519 is deterministic, so every signature by one CA of one certificate shares
  its Ed25519 half and recombining yields nothing new, and `crypto/ed25519` refuses a
  non-canonical `s`, the twin an ECDSA half would have.
- The composite signature is checked against the `id-MLDSA65-Ed25519-SHA512` test vector of RFC
  10073 Appendix E in `cert/curve_ed25519_mlkem768_mldsa65_test.go`, the Ed25519 half byte for
  byte.

| PEM banner | Holds |
|---|---|
| `NEBULA X25519MLKEM768 PUBLIC KEY`, `PRIVATE KEY` | host keys |
| `NEBULA MLDSA65 ED25519 PUBLIC KEY`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY` | CA keys |

Sizes: a host certificate is about 4.7 KB, a CA certificate about 5.4 KB.

### P384_MLKEM1024_MLDSA87

| Use | Algorithm | Standard | CNSA |
|---|---|---|---|
| Host key agreement | P-384 ECDH and ML-KEM-1024, side by side | FIPS 186-5, SP 800-56A; FIPS 203 | 1.0; 2.0 |
| CA signature | ML-DSA-87 and ECDSA P-384, composite | FIPS 204; FIPS 186-5; RFC 10073 | 2.0; 1.0 |
| Noise hash, fingerprints | SHA-512 | FIPS 180-4 | 2.0 |
| Transport cipher | `cipher`: AES-256-GCM, or ChaCha20-Poly1305 | SP 800-38D | 2.0 for AES only |

- **Host keys** pair P-384 with ML-KEM-1024 the way draft-ietf-tls-ecdhe-mlkem's
  `SecP384r1MLKEM1024` does (§4.1): the public key is the uncompressed P-384 point (97 bytes)
  followed by the ML-KEM-1024 encapsulation key (1568 bytes). The private key is the P-384 scalar
  (48 bytes) followed by the ML-KEM-1024 seed (64 bytes).
- **CA keys** sign with `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073 (OID 1.3.6.1.5.5.7.6.49),
  with an empty context: the public key is the ML-DSA-87 key (2592 bytes) followed by the P-384
  point (97 bytes), the signature the ML-DSA-87 signature (4627 bytes) followed by the DER ECDSA
  signature. The label is `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, and ECDSA signs `SHA-384(M')`. The
  private key is the ML-DSA-87 seed (32 bytes) followed by the raw P-384 scalar (48 bytes),
  nebula's own form; RFC 10073 keeps the scalar in an RFC 5915 ECPrivateKey.
- **One form.** The ECDSA half must be low-s: its high-s twin is just as valid, and would give
  the certificate a second fingerprint. `cert.TBSCertificate.SignWith` normalizes what any signer
  returns, since RFC 10073 allows either and its own test vector is high-s. ECDSA is not
  deterministic here, so a CA that signs one certificate twice makes two whose ECDSA halves differ,
  as RFC 10073 §9.2.2 warns.
- The composite signature is checked against the `id-MLDSA87-ECDSA-P384-SHA512` test vector of RFC
  10073 Appendix E in `cert/curve_p384_mlkem1024_mldsa87_test.go`, normalized to low-s.

| PEM banner | Holds |
|---|---|
| `NEBULA P384 MLKEM1024 PUBLIC KEY`, `PRIVATE KEY` | host keys |
| `NEBULA MLDSA87 ECDSA P384 PUBLIC KEY`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY` | CA keys |

Sizes: a host certificate is about 6.5 KB, a CA certificate about 7.5 KB.

## A node on a hybrid curve

A node's certificates share one curve, as they always have: `pki.cert` holds a version 2
certificate on a hybrid curve, `pki.key` its key, and `pki.ca` the hybrid CA that signed it.
There is no version 1 certificate on the curve, and no classical certificate beside it.

- **Handshakes follow the curve.** The node initiates `ix_hybrid` and answers only `ix_hybrid`; a
  classical node initiates and answers `ix_psk0`. A msg1 for the other curve is dropped before any
  work is done for it and logged at Info, rate limited, since it is most likely a node left on the
  wrong curve in a migration. An old node, which does not know the subtype, drops a hybrid msg1
  unlogged. The two hybrid curves share `ix_hybrid` but not its keys: a msg1 from the other hybrid
  curve fails to read and is dropped as any unreadable msg1 is, so they never reach each other
  either.
- **CAs.** A CA signs certificates on its own curve only. `pki.ca` may list classical and hybrid
  CAs together. A build against the FIPS 140-3 Go Cryptographic Module v1.0.0, which has no
  ML-DSA, is compiled without the hybrid curves, so to it a hybrid CA is on an unknown curve and is
  skipped with a warning, as any such CA is; one bundle serves every node.
- **Fingerprints** of hybrid certificates are 128 hex characters. `pki.blocklist` and firewall
  `ca_sha` rules take them as they take SHA-256 ones.
- Changing a node's curve on reload needs a restart, as changing between classical curves does.
- PKCS#11 keys are classical only.
- FIPS 140-only mode (`GODEBUG=fips140=only`) refuses `Ed25519_MLKEM768_MLDSA65`, as it refuses
  Curve25519: `crypto/ecdh` will not run X25519 there. It allows `P384_MLKEM1024_MLDSA87`, whose
  algorithms are all FIPS approved.

`nebula-cert ca`, `keygen` and `sign` make hybrid CAs, keys and certificates with
`-curve Ed25519-MLKEM768-MLDSA65` or `-curve P384-MLKEM1024-MLDSA87`. A hybrid CA signs version 2
certificates only.

## Handshake

`ix_hybrid` (subtype 3, or 0x83 when a message travels as fragments) runs `HandshakeHybridIX` from
[github.com/DefinedNet/noise](https://github.com/DefinedNet/noise) (its `PQ_RESEARCH.md` gives the
design rationale and security argument), with the curve's DH function for the DH tokens, its
ML-KEM for the KEM tokens, SHA-512 as the hash and the operator's `cipher`:
`Noise_IXhybrid_25519+MLKEM768_AESGCM_SHA512` on `Ed25519_MLKEM768_MLDSA65`, and
`Noise_IXhybrid_P384+MLKEM1024_AESGCM_SHA512` on `P384_MLKEM1024_MLDSA87`.

```
-> e, s
<- ekem, skem, e, ee, se, s, es
-> skem
```

- `e` and `s` carry composite keys, the DH key followed by the ML-KEM key. DH tokens use the DH
  halves, `ekem` and `skem` encapsulate to the ML-KEM halves, and every secret goes into the one
  chaining key. On `Ed25519_MLKEM768_MLDSA65`, `s` is the certificate's public key with its halves
  swapped: the handshake puts them back in the certificate's order before comparing.
- **The responder's `e` is DH only.** It follows the responder's `ekem`, which already
  completed the ephemeral KEM exchange; a second one would be lost in the same cases as the first.
- The handshake form of the certificate leaves out its public key, as for any curve, since it
  travels in `s`.
- **KEM tokens first.** msg2 starts with `ekem, skem`, so the responder's static key and
  certificate are encrypted under keys that already include both KEM secrets. The initiator's
  certificate travels in msg1 in the clear, as in IX today.
- **Authentication.** The responder authenticates the initiator when msg3 decrypts, which depends
  on msg2's `skem` to the initiator's static key; the initiator authenticates the responder when
  the first packet under the new keys decrypts, which depends on msg3's `skem`. Knowing only a
  peer's DH private key gets an impersonator nowhere: as an initiator it can not read msg2, as
  a responder it can not read msg3.
- **Static ML-KEM keys and chosen ciphertexts.** msg2's `skem` ciphertext is encrypted under a key
  derived from the `ekem` secret, which whoever sent msg2 chose, so anyone who can address a
  pending initiator's index can have it decapsulate a ciphertext of their choosing. That is the
  IND-CCA setting ML-KEM is designed for, and `crypto/mlkem` is constant time. The responder
  decrypts msg3's `skem` ciphertext under the keys of a completed msg2 before decapsulating, so it
  only ever decapsulates ciphertexts the genuine initiator sealed.
- Hybrid certificates go with this subtype and nothing else: one on another subtype, or a classical
  certificate on this one, is a protocol error.

Message sizes, without the 16 byte header, and the data fragments each takes (at most 1160 bytes
each):

| Message | `Ed25519_MLKEM768_MLDSA65`, minimal | typical | `P384_MLKEM1024_MLDSA87`, minimal | typical |
|---|---|---|---|---|
| msg1 | 5934 B, k=6 | 6003 B, k=6 | 8188 B, k=8 | 8257 B, k=8 |
| msg2 | 6978 B, k=7 | 7047 B, k=7 | 9809 B, k=9 | 9878 B, k=9 |
| msg3 | 1120 B, k=1 | 1120 B, k=1 | 1600 B, k=2 | 1600 B, k=2 |

The minimal certificate has a 9 byte name, no groups and one IPv4 network; the typical one a 33
byte name, three groups (`prod`, `web`, `ssh-admins`) and an IPv4 and an IPv6 network.

Hybrid messages follow `handshakes.fragment` as classical ones do. Under `auto`, msg1 and msg2 are
too big for one packet and travel as fragments, and msg3 goes as fragments too because it answers
a fragmented msg2. Under `never` each message goes as one packet, as big as it is, relying on IP
fragmentation, and fragments from others are dropped. That works for `Ed25519_MLKEM768_MLDSA65`,
whose messages are 6 to 7 KB. `P384_MLKEM1024_MLDSA87` has a msg2 of about 9.8 KB, more than the
largest packet nebula reads, so a node on that curve refuses to start with `never`.

### Three messages in the manager

- **Responder.** After msg2 the responder keeps the handshake pending under its local index. A
  repeat of that msg1, from an initiator still waiting for msg2, gets msg2 resent with fresh
  symbols on the path the repeat came by, and starts no second handshake; so does a repeat that
  arrives after the tunnel is up, as a classical repeat does. msg3 names the responder's index, so
  its fragments reach the pending entry and never the pre-authentication table. Until msg3 verifies, data for
  that index is dropped quietly: a RecvError would tear down the initiator's new tunnel. On
  completing, the responder sends an empty `Test`/`TestReply` under the new keys so the initiator
  hears back without traffic. A pending responder expires after the handshake timeout.
- **Initiator.** Writing msg3 yields the transport keys, so the tunnel goes live at once, readable
  only by the real responder; msg3 goes out before any packets cached during the handshake. Until
  anything from the responder decrypts on the new tunnel, msg3 is resent with fresh symbols on a
  linear backoff, and if nothing has decrypted by the handshake timeout the tunnel is closed and
  the handshake counted as timed out.
- **Lost confirmation.** A responder that already completed the tunnel takes no more msg3s. The
  initiator follows each msg3 it resends with an empty `Test`/`TestRequest` over the new tunnel,
  which the responder answers as it does any test, so a lost confirmation is replaced.
- **Crossing handshakes.** When both nodes initiate at once, each answers the other's msg1 as a
  responder. The tunnel a node already holds is then one it initiated itself, so the tunnel msg3
  completes is taken over it, by the rule classical handshakes use.

### Pending hybrid responders

A hybrid responder that answered msg1 keeps a pending entry until msg3 arrives or the handshake
timeout passes. msg1 is cleartext and nothing covers `e` or `Time`, so from one captured msg1 an
attacker can mint distinct valid msg1s, each costing the responder the whole msg1 and a pending
entry. Accepted as is: the work is the same class as classical IX's pre-authentication cost, the
expiry bounds the state in time and the fragment table bounds the bytes in flight. If it needs
tightening, cap pending responders per certificate fingerprint and in total, and count them toward
the cookie threshold.

## Migrating a network

There is no setting to turn post-quantum handshakes on: a node on a hybrid curve makes them, and
nodes on different curves can not reach each other. A network moves to a hybrid curve as a whole:

1. Make a hybrid CA with `nebula-cert ca -curve Ed25519-MLKEM768-MLDSA65` (or
   `P384-MLKEM1024-MLDSA87`) and add it to every node's
   `pki.ca`, beside the classical CA. Nodes whose build can not run the curve leave it out.
2. Reissue each node on that curve and restart it. A node can only reach peers on its own
   curve, so move lighthouses and relays with the nodes they serve, or run the hybrid nodes as a
   second overlay, with their own lighthouses, until the last classical node is gone.
3. Drop the classical CA from `pki.ca`.

## CNSA 2.0

`P384_MLKEM1024_MLDSA87` was chosen against the NSA's "CNSA 2.0 and Quantum Computing FAQ",
version 2.2 of October 2026. What it asks for, and where nebula stands:

- **ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512** for every classification level, and
  SHA-256 nowhere, not even in a KDF. The curve uses ML-KEM-1024, ML-DSA-87 and SHA-512 throughout
  its handshake, keys and fingerprints; fragment cookies are HMAC-SHA-512 on every curve.
  `cipher: aes` is AES-256-GCM; `chachapoly` is not a CNSA algorithm.
- **CNSA 2.0 has no elliptic curves.** P-384 is CNSA 1.0, what the FAQ says devices should use
  today ("Curve P-384, RSA with at least a 3072-bit modulus, or an NSA-approved alternative"). It
  rides along with ML-KEM-1024 and ML-DSA-87 by choice, so the curve is no weaker than CNSA 1.0
  against classical attacks should a post-quantum algorithm fall, not because CNSA 2.0 asks for it.
- **Hybrids are not required, and self-designed ones are not compliant.** "NSA has confidence in
  CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified products", and
  "only the hybrid solution identified by NSA would be considered 'CNSA 2.0 compliant'". NSA has
  identified none for nebula; its one example is IKEv2.
- **"NSS systems using PKI should not use novel mechanisms to support multiple algorithms within a
  single certificate".** A composite signature is such a mechanism. The curve uses one anyway, so
  a hybrid CA has a single key and every hybrid certificate a single signature; dropping the ECDSA
  half would make the CA pure ML-DSA-87 at the cost of the classical fallback.
- **HashML-DSA is not allowed.** The composite signature uses pure ML-DSA-87 over `M'`.
- Compliance needs an NSA-approved manner of implementation, such as a NIAP protection profile;
  this prototype makes no such claim.

`Ed25519_MLKEM768_MLDSA65` makes no CNSA claim: X25519, Ed25519, ML-KEM-768 and ML-DSA-65 are all
outside CNSA 2.0.

## Open items

- Publish DefinedNet/noise and drop the `replace` in `go.mod`. The DH only responder `e` is on
  the local clone's `drop-responder-ekem-key` branch (b4a892b), not yet in DefinedNet/noise.
- DefinedNet/noise `ReadMessage` returns `ErrShortMessage` without rolling back the symmetric
  state ([DefinedNet/noise#2](https://github.com/DefinedNet/noise/issues/2)): one spoofed short
  packet to a pending initiator's index kills that attempt until it times out. Blocks publishing
  the module.
- Field test against the version 3 certificate design (#1974).
