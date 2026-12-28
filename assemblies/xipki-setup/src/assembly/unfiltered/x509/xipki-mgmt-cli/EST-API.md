# XiPKI Gateway EST API

## Scope and Sources
This document is derived from:
- `gateway/src/main/java/org/xipki/ca/gateway/est/X509EstResponder.java`
- `gateway/src/main/java/org/xipki/ca/gateway/est/EstHttpServlet.java`
- `gateway/src/main/java/org/xipki/ca/gateway/est/EstProtocolConf.java`
- `gateway/src/main/java/org/xipki/ca/gateway/GatewayHttpFilter.java`
- `servlets/gateway-servlet/src/main/java/org/xipki/ca/gateway/servlet/GatewayServletFilter.java`
- `servlets/gateway-servlet/src/main/webapp/WEB-INF/web.xml`

## Base Path and Routing
- Servlet filter is mapped to `/*`.
- EST requests are routed when servlet path starts with `/est/`.
- Internal EST path is servlet path without `/est` prefix.

Supported EST path forms:
- `/est/{command}`
  - Uses alias `default` from EST `caProfiles` config.
- `/est/{alias}/{command}`
  - Alias resolves to configured `ca` + `certprofile`.
- `/est/{ca}/{profile}/{command}`
  - Direct CA/profile form.

Notes:
- `ca`, `profile`, and `command` are normalized to lowercase in the 3-token path form.
- Unknown alias/path/command returns `404`.

## HTTP Methods
- `GET` and `POST` are accepted by servlet.
- Other methods return `405 Method Not Allowed`.
- Enrollment/re-enrollment/keygen commands require request body (`application/pkcs10`), so `POST` is the practical method.
- `kemc` accepts only `POST`, other methods return `405 Method Not Allowed`.

## Authentication and Authorization
Public (no requestor authentication):
- `cacerts`
- `ucacerts`
- `ucacert`
- `ucrl`
- `csrattrs`
- `fullcmc` (known command but currently returns `404`)

Authenticated commands:
- `simpleenroll`
- `usimpleenroll`
- `simplereenroll`
- `usimplereenroll`
- `serverkeygen`
- `userverkeygen`
- `kemc`

Supported authentication mechanisms:
- `Authorization: Basic base64(user:password)`
- TLS client certificate

Additional authorization checks:
- Requestor must have permission `ENROLL_CERT`.
- For `kemc`, requestor must have permission `ENROLL_CERT` or `REENROLL_CERT`.
- Requestor must be permitted for the resolved `{ca, profile}`.

## Commands

### `cacerts`
- Returns CA certificates as CMS certs-only payload.
- Response:
  - Content-Type: `application/pkcs7-mime`
  - Encoding flag: base64

### `ucacerts` (XiPKI extension)
- Returns CA certificates in PEM.
- Response:
  - Content-Type: `application/x-pem-file`

### `ucacert` (XiPKI extension)
- Returns CA certificate as raw certificate bytes.
- Response:
  - Content-Type: `application/pkix-cert`
  - Encoding flag: base64

### `ucrl` (XiPKI extension)
- Returns current CRL as raw bytes.
- Response:
  - Content-Type: `application/pkix-crl`
  - Encoding flag: base64

### `csrattrs`
- Returns CSR attributes based on CA/profile metadata (`profileInfo`).
- Includes extension request OIDs and supported key algorithm hints.
- Response:
  - Content-Type: `application/csrattrs`
  - Encoding flag: base64

### `fullcmc`
- Recognized command, currently not implemented.
- Response:
  - `404 Not Found`

### `simpleenroll`
- Enroll certificate using PKCS#10 CSR.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response:
  - Content-Type: `application/pkcs7-mime;smime-type=certs-only`
  - Encoding flag: base64

### `usimpleenroll` (XiPKI extension)
- Same enrollment flow as `simpleenroll`, raw certificate response.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response:
  - Content-Type: `application/pkix-cert`
  - Encoding flag: base64

### `simplereenroll`
- Re-enroll certificate using PKCS#10 CSR.
- Old certificate is identified by subject + SAN from CSR (`OldCertInfo.BySubject`).
- Supports CMC `id-cmc-changeSubjectName` attribute to request subject/SAN change.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response:
  - Content-Type: `application/pkcs7-mime;smime-type=certs-only`
  - Encoding flag: base64

### `usimplereenroll` (XiPKI extension)
- Same reenrollment flow as `simplereenroll`, raw certificate response.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response:
  - Content-Type: `application/pkix-cert`
  - Encoding flag: base64

### `serverkeygen`
- CA/server generates key pair and certificate.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR (used for subject/extensions)
  - POP verification: skipped for this command
- Response:
  - Content-Type: `multipart/mixed;boundary=<generated>`
  - Part 1: private key (`application/pkcs8`, base64)
  - Part 2: certificate (`application/pkcs7-mime;smime-type=certs-only`, base64)

### `userverkeygen` (XiPKI extension)
- CA/server generates key pair and certificate.
- Request:
  - Content-Type: `application/pkcs10`
  - Body: PKCS#10 CSR
  - POP verification: performed by current implementation
- Response:
  - Content-Type: `application/x-pem-file`
  - Body: PEM `PRIVATE KEY` + PEM `CERTIFICATE`

### `kemc`
- KEM challenge of draft-ietf-ace-coap-est-oscore, for the proof of possession of keys that
  cannot sign: ML-KEM-512/768/1024, composite ML-KEM, and static DH keys (P-256, P-384, P-521,
  X25519, X448, SM2, brainpoolP256r1/384r1/512r1), which are used as public keys of the
  corresponding DHKEM (RFC 9180, and draft-liao-ace-est-c509 for SM2 and Brainpool).
  A point of an EC key must be on the curve and not the point at infinity.
- The same mechanism is used by EST, REST and CMP; `CMP-KEMC.md` describes the CMP variant and
  compares all protocols.
- Request:
  - Content-Type: `application/pkix-spki`
  - Body: the DER-encoded `SubjectPublicKeyInfo`
- Response: the KEM challenge `[keyId, serverId, encapsulation, lifetime]` (CBOR)
  - Content-Type: `application/kem-challenge+cbor`
  - Encoding flag: base64
  - `keyId`: SHA-256 of the request body; `serverId`: 32 random bytes of the gateway, generated
    at start; `encapsulation`: the ciphertext c of the shared secret K; `lifetime`: 300 seconds.
- The gateway keeps the challenge state (KEM public key, c, K, requestor, expiry) in memory, in
  a store of its own for X.509 EST (C509 EST, REST and CMP have their own stores). A new
  challenge for the same key and requestor replaces the old one. At most 10 live challenges per requestor. Expired challenges are deleted 60 seconds
  after the expiry, by a background task that runs every minute. A restart of the gateway
  deletes all challenges.
- Errors:
  - not a KEM or static DH public key, invalid or non-DER encoding: `400 Bad Request`
  - KEM or EC key of an unsupported algorithm (e.g. FRP256v1): `501 Not Implemented`
  - too many live challenges of the requestor: `429 Too Many Requests`
- Enrollment with the challenge (`simpleenroll`, `usimpleenroll`, `simplereenroll`,
  `usimplereenroll`; not `serverkeygen` and `userverkeygen`):
  - `subjectPKInfo`: algorithm `id-alg-kemKeyRef` without parameters, `subjectPublicKey`: the
    `keyId` (32 bytes)
  - attribute `id-cmc-senderNonce` (1.3.6.1.5.5.7.7.6): one OCTET STRING of 32 fresh random bytes
  - `signatureAlgorithm`: `id-hmacWithSHA256`, `id-hmacWithSHA384` or `id-hmacWithSHA512`
    (RFC 8018), `signature`: the HMAC with key K over
    `"KC_1_D" || keyId || serverId || nonce || c || CertificationRequestInfo (DER)`
  - The challenge is used at most once: it is deleted by the first request that refers to it,
    whether the verification succeeds or not. A request of another requestor, after the expiry,
    with a wrong MAC, or referring to a challenge of the C509 `kemc` is answered with
    `400 Bad Request`.
  - The certificate is issued for the KEM public key of the challenge.
- Client side with the XiPKI CLI (keys in PKCS#12 keystores):

  ```
  export-pubkey-p12 --p12 key.p12 --password CHANGEIT --out key.pubkey

  curl --base64 --header "Content-Type: application/pkix-spki" \
    --out kemchall.b64 --data-file key.pubkey "$BASE_URL/kemc"

  csr-p12 --p12 key.p12 --password CHANGEIT --kem-challenge kemchall.b64 \
    --subject "CN=kem.myorg.org,O=myorg,C=DE" --out key.csr

  curl --base64 --header "Content-Type: application/pkcs10" \
    --out cert.b64 --data-file key.csr "$BASE_URL/usimpleenroll"
  ```
- Values not yet assigned (TODO: replace once assigned):

  | Draft | Registry | Value |
  |---|---|---|
  | TBD-KEMREF-OID (`id-alg-kemKeyRef`) | OID | 1.3.6.1.4.1.45522.3.5 (XiPKI arc) |
  | TBD10 (DHKEM SM2) | HPKE KEM Identifiers | 0xFFFC |
  | TBD11 (DHKEM brainpoolP256r1) | HPKE KEM Identifiers | 0xFFFD |
  | TBD12 (DHKEM brainpoolP384r1) | HPKE KEM Identifiers | 0xFFFE |
  | TBD13 (DHKEM brainpoolP512r1) | HPKE KEM Identifiers | 0xFFFF |

## Request/Response Content Types
Request content types used:
- `application/pkcs10`
- `application/pkix-spki` (`kemc`)

Response content types used:
- `application/pkcs7-mime`
- `application/pkcs7-mime;smime-type=certs-only`
- `multipart/mixed;boundary=...`
- `application/pkix-cert`
- `application/pkix-crl`
- `application/pkcs8` (multipart part)
- `application/x-pem-file`
- `application/csrattrs`
- `application/kem-challenge+cbor` (`kemc`)

## Error Behavior
Primary HTTP status mappings:
- `400 Bad Request`:
  - `ALREADY_ISSUED`, `BAD_REQUEST`, `INVALID_EXTENSION`, `UNKNOWN_CERT_PROFILE`,
  - `CERT_UNREVOKED`, `BAD_CERT_TEMPLATE`, `UNKNOWN_CERT`, `BAD_POP`
- `401 Unauthorized`:
  - invalid/missing auth, `NOT_PERMITTED`, `UNAUTHORIZED`
- `404 Not Found`:
  - invalid path/alias/command, `PATH_NOT_FOUND`, unsupported `fullcmc`
- `409 Conflict`:
  - `CERT_REVOKED`
- `415 Unsupported Media Type`:
  - request content type is not `application/pkcs10` for authenticated enrollment flows, or not
    `application/pkix-spki` for `kemc`
- `429 Too Many Requests`:
  - `kemc`: too many live KEM challenges of the requestor
- `500 Internal Server Error`:
  - internal/system/database/CRL errors
- `501 Not Implemented`:
  - `kemc`: KEM or EC key of an unsupported algorithm
- `503 Service Unavailable`:
  - `SYSTEM_UNAVAILABLE`

## Configuration Notes
From `EstProtocolConf`:
- EST protocol config includes:
  - `authenticator` (required)
  - optional `caProfiles`
  - inherited `logReqResp`, `pop`, `sdkClient` or `caServers`
