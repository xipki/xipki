# XiPKI Gateway CMP: KEM Proof of Possession (`kemc`)

## Scope
Keys that cannot sign have no signature to prove their possession: ML-KEM-512/768/1024, composite
ML-KEM, and static DH keys (P-256, P-384, P-521, X25519, X448, SM2, brainpoolP256r1/384r1/512r1).
For them, the CMP gateway (`/cmp/`, alias `/.well-known/cmp/`) offers the KEM challenge `kemc`
of draft-ietf-ace-coap-est-oscore, the same mechanism as EST and REST (see `EST-API.md` and
`REST-API.md`):

1. The client sends its public key and gets a KEM challenge.
2. The client decapsulates the challenge and gets the shared secret K.
3. The client sends the certificate request with a reference to the key instead of the key, and
   with a MAC computed with K instead of a signature.
4. The gateway checks the MAC and requests the certificate for the KEM public key of the challenge.

CMP transports the challenge in a `genm`, and the proof either in a PKCS#10 request (`p10cr`) or
in a CRMF request (`ir`, `cr`, `kur`). The `genm` and the CRMF variant are XiPKI extensions:
draft-ietf-ace-coap-est-oscore defines only the PKCS#10 variant.

## One Mechanism in All Protocols
The gateway implements `kemc` once (`org.xipki.ca.gateway.KemPopHandler`) for all protocols.

Common to all protocols:
- The challenge `[keyId, serverId, encapsulation, lifetime]` (CBOR): `keyId` is the SHA-256 of
  the encoded public key of the request, `serverId` 32 random bytes of the gateway, generated at
  start, `encapsulation` the ciphertext c of K, `lifetime` 300 seconds.
- The MAC: `id-hmacWithSHA256`, `id-hmacWithSHA384` or `id-hmacWithSHA512` (RFC 8018) with key K
  over `MAC_Data = "KC_1_D" || keyId || serverId || nonce || c || Extra_P`, where the nonce consists of 32
  fresh random bytes of the client, and `Extra_P` is the protected part of the request.
- A challenge is used at most once: the first request that refers to it deletes it, whether the
  verification succeeds or not. At most 10 live challenges per requestor. A new challenge for the
  same key and requestor replaces the old one.
- The certificate is issued for the KEM public key of the challenge, not for the key reference.
- Not for the server key generation: there the CA generates the key pair.

Differences:

| Protocol | Challenge request | Key reference | Nonce | `Extra_P` |
|---|---|---|---|---|
| EST X.509 | `kemc`, `application/pkix-spki` | `id-alg-kemKeyRef` in `subjectPKInfo` | attribute `id-cmc-senderNonce` | `X509CertificationRequestInfo` (DER) |
| REST X.509 | `kemc`, `application/pkix-spki` | as EST X.509 | as EST X.509 | as EST X.509 |
| EST C509 | `kemc`, `application/cose-c509-pubkey+cbor` | public key algorithm `kemKeyRef` | attribute `KemPopNonce` | `TBSCertificationRequest` |
| REST C509 | `kemc`, `application/cose-c509-pubkey+cbor` | as EST C509 | as EST C509 | as EST C509 |
| CMP `p10cr` | `genm` `id-xipki-cmp-kemc` | as EST X.509 | as EST X.509 | as EST X.509 |
| CMP CRMF | `genm` `id-xipki-cmp-kemc` | `id-alg-kemKeyRef` in `CertTemplate.publicKey` | control `id-cmc-senderNonce` | `CertRequest` (DER) |

Each of EST X.509, EST C509, REST X.509, REST C509 and CMP keeps its challenges in a store of
its own: a challenge can only be used by the protocol and format that issued it.

## Challenge: `genm` with `id-xipki-cmp-kemc`
- Request: `genm` with one `InfoTypeAndValue`:
  - `infoType`: `id-xipki-cmp-kemc` (placeholder OID 1.3.6.1.4.1.45522.2.4, XiPKI arc)
  - `infoValue`: `OCTET STRING` containing the DER-encoded `SubjectPublicKeyInfo` of the key
- Certificate profile of the following enrollment: the `certProfile` (`id-it-certProfile`) in the
  `generalInfo` of the header, otherwise the HTTP parameter `certprofile`. Without a profile, the
  requestor must be permitted for all profiles of the CA.
- Authorization: the request must be protected by an authenticated requestor with the permission
  `ENROLL_CERT` or `REENROLL_CERT`, permitted for the CA and the profile.
- Response: `genp` with one `InfoTypeAndValue`:
  - `infoType`: `id-xipki-cmp-kemc`
  - `infoValue`: `OCTET STRING` containing the challenge
    `[keyId, serverId, encapsulation, lifetime]` (CBOR), as the response of the X.509 EST `kemc`
- Errors (`error` message with `PKIStatus` `rejection`):

  | Cause | `PKIFailureInfo` |
  |---|---|
  | no authenticated requestor, missing permission, profile not permitted | `notAuthorized` |
  | `kemc` not configured | `systemUnavail` |
  | `infoValue` is not an `OCTET STRING` | `badDataFormat` |
  | not a KEM or static DH key, invalid or non-DER encoding | `badRequest` |
  | KEM or EC key of an unsupported algorithm (e.g. FRP256v1) | `badAlg` |
  | too many live challenges of the requestor | `systemUnavail` |

## Proof in a PKCS#10 Request (`p10cr`)
The CSR is the same as for EST and REST:
- `subjectPKInfo`: algorithm `id-alg-kemKeyRef` (placeholder OID 1.3.6.1.4.1.45522.3.5, no
  parameters), `subjectPublicKey`: the `keyId` (32 bytes)
- attribute `id-cmc-senderNonce` (1.3.6.1.5.5.7.7.6): one `OCTET STRING` with the nonce (32 bytes)
- `signatureAlgorithm`: `id-hmacWithSHA256`, `id-hmacWithSHA384` or `id-hmacWithSHA512`,
  `signature`: the MAC with `Extra_P` = `X509CertificationRequestInfo` (DER)

The gateway passes the subject, the KEM public key of the challenge and the requested extensions
of the CSR to the CA.

## Proof in a CRMF Request (`ir`, `cr`, `kur`)
- `CertTemplate.publicKey`: algorithm `id-alg-kemKeyRef` (no parameters), `subjectPublicKey`:
  the `keyId` (32 bytes)
- `CertRequest.controls`: `id-cmc-senderNonce` (1.3.6.1.5.5.7.7.6) with an `OCTET STRING` of the
  nonce (32 bytes)
- `ProofOfPossession`: `signature` (`POPOSigningKey`)
  - `poposkInput`: absent
  - `algorithmIdentifier`: `id-hmacWithSHA256`, `id-hmacWithSHA384` or `id-hmacWithSHA512`
  - `signature`: the MAC with `Extra_P` = `CertRequest` (DER), i.e. the template including the key
    reference and the nonce

As for a signature POP without `poposkInput` (RFC 4211, section 4.1), the MAC covers the DER
encoding of `CertRequest`.

A request with an invalid MAC, an unknown, used or expired challenge, a challenge of another
requestor, without nonce, or with an unsupported MAC algorithm is answered with the
`PKIFailureInfo` `badPOP` for this request.

## Client Side with the XiPKI CLI
Keys in PKCS#12 keystores (`--kem-mac`: `hmacWithSHA256` (default), `hmacWithSHA384` or
`hmacWithSHA512`). The signer options of the CMP commands are left out.

```
export-pubkey-p12 --p12 key.p12 --password CHANGEIT --out key.pubkey

cmp-kemc --ca subca --profile tls --pubkey key.pubkey --out kemchall

## CRMF (ir)
cmp-enroll-p12 --kem-challenge kemchall --ca subca --profile tls \
  --p12 key.p12 --password CHANGEIT --subject "CN=kem.myorg.org,O=myorg,C=DE" --out cert.der

## or PKCS#10 (p10cr)
csr-p12 --p12 key.p12 --password CHANGEIT --kem-challenge kemchall \
  --subject "CN=kem.myorg.org,O=myorg,C=DE" --out key.csr

cmp-csr-enroll --csr key.csr --ca subca --profile tls --out cert.der

## update (kur), with a new challenge
cmp-kemc --ca subca --profile tls --pubkey key.pubkey --out kemchall2

cmp-update-p12 --kem-challenge kemchall2 --ca subca --p12 key.p12 --password CHANGEIT \
  --oldcert cert.der --out cert2.der
```

A challenge is used once: each request needs a new one. `cmp-enroll-p11` does not support
`kemc`.

## Values Not Yet Assigned
TODO: replace once assigned.

| Value | Placeholder |
|---|---|
| `id-alg-kemKeyRef` (draft-ietf-ace-coap-est-oscore, TBD-KEMREF-OID) | 1.3.6.1.4.1.45522.3.5 |
| `id-xipki-cmp-kemc` (XiPKI extension) | 1.3.6.1.4.1.45522.2.4 |

1.3.6.1.4.1.45522.2.3 (`id-xipki-cmp-kem-encapkey`) and 1.3.6.1.4.1.45522.3.3 (KEM-HMAC-SHA256)
belonged to the removed XiPKI KEM-HMAC proof of possession and are not reused.
