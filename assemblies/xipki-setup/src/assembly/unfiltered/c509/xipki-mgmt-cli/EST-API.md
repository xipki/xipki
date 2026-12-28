# XiPKI C509 Gateway EST API

## Scope and Sources
This document is derived from:
- `gateway/src/main/java/org/xipki/ca/gateway/est/C509EstResponder.java`
- `gateway/src/main/java/org/xipki/ca/gateway/est/EstHttpServlet.java`
- `gateway/src/main/java/org/xipki/ca/gateway/est/EstProtocolConf.java`
- `gateway/src/main/java/org/xipki/ca/gateway/GatewayHttpFilter.java`
- `servlets/gateway-servlet/src/main/java/org/xipki/ca/gateway/servlet/GatewayServletFilter.java`
- `servlets/gateway-servlet/src/main/webapp/WEB-INF/web.xml`

## Base Path and Routing
- Servlet filter is mapped to `/*`.
- EST requests are routed when servlet path starts with `/est/`; `/.well-known/est/` is an alias
  of `/est/`.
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
- `GET`: `caps`, `cacerts`, `csrattrs`, `crli` and `crl`.
- `POST`: `simpleenroll`, `simplereenroll`, `serverkeygen` and `kemc`.
- Other methods return `405 Method Not Allowed`.

## Authentication and Authorization
All commands, including `caps` and `cacerts`, require a TLS client certificate. Hence they are
available only via HTTPS. HTTP basic authentication is not supported.

Additional authorization checks:
- The client certificate must be known to the configured authenticator for the protocol EST.
- For enrollment, requestor must have permission `ENROLL_CERT` (`simpleenroll`, `serverkeygen`)
  or `REENROLL_CERT` (`simplereenroll`).
- For `serverkeygen`, requestor must also have permission `GEN_KEYPAIR`.
- For `kemc`, requestor must have permission `ENROLL_CERT` or `REENROLL_CERT`.
- For enrollment and `kemc`, requestor must be permitted for the resolved `{ca, profile}`.

## Commands

All responses except that of `caps` are base64-encoded.

### `caps` (XiPKI extension)
- Returns the supported commands, one per line. Each line is terminated by CRLF.
- Response:
  - Content-Type: `text/plain;charset=utf-8`

### `cacerts`
- Returns the CA certificate or the CA certificate chain, depending on the `Accept` header of
  the request:
  - none or `application/cose-c509+cbor`: chain, answered with `application/cose-c509+cbor`
  - `application/cose-c509+cbor;usage=chain`: chain, answered with the same content type
  - `application/cose-c509-cert+cbor`: only the CA certificate, answered with the same content type
  - any other type: `406 Not Acceptable`
- Wildcards, lists and quality values are supported.

### `crli` (XiPKI extension)
- Returns information about a CRL: the CBOR structure `C509CRLInfo`.
- Optional query parameters: the same as for `crl`.
- Response:
  - Content-Type: `application/c509-crlinfo+cbor`

### `crl` (XiPKI extension)
- Returns the C509 CRL.
- Optional query parameters:
  - `crlnumber`: the CRL with this number. Default is the latest CRL.
  - `crldp`: the percent-encoded URI of the CRL distribution point, as contained in the
    certificates: one of the CRL URIs or delta CRL URIs of the CA.
- If there is no such CRL: `404 Not Found`.
- Response:
  - Content-Type: `application/c509-crl+cbor`

### `csrattrs`
- Returns a C509 certification request template based on CA/profile metadata (`profileInfo`).
- Contains the required and optional extensions and the supported key algorithms, if they have a
  C509 integer ID.
- Response:
  - Content-Type: `application/cose-c509-crtemplate+cbor`

### `simpleenroll`
- Enroll certificate using a C509 certification request.
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response: the certificate
  - Content-Type: `application/cose-c509-cert+cbor`

### `simplereenroll`
- Re-enroll certificate using a C509 certification request.
- Old certificate is identified by subject + SAN from the request (`OldCertInfo.BySubject`).
- Supports the attribute `changeSubjectName` to request subject/SAN change.
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request
  - POP verification: required: the signature, or the MAC of a KEM challenge (see `kemc`)
- Response: the certificate
  - Content-Type: `application/cose-c509-cert+cbor`

### `serverkeygen`
- CA/server generates key pair and certificate.
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request (used for subject and extensions)
  - POP verification: skipped for this command
  - If the public key algorithm is `serverKeyGen`, the public key is the algorithm of the key pair
    to be generated, or `null`. An algorithm which differs from the one generated by the
    certificate profile is answered with `400 Bad Request`. Any other public key is ignored.
- Response: C509 PEM structure (CBOR) containing the generated private key and the certificate
  - Content-Type: `application/cose-c509-pem+cbor`

### `kemc`
- KEM challenge of draft-liao-ace-est-c509, for the proof of possession of keys that
  cannot sign: ML-KEM-512/768/1024, composite ML-KEM, and static DH keys (P-256, P-384, P-521,
  X25519, X448, SM2, brainpoolP256r1/384r1/512r1), which are used as public keys of the
  corresponding DHKEM (RFC 9180, and the draft for SM2 and Brainpool).
  A point of an EC key must be on the curve and not the point at infinity.
- The same mechanism is used by EST and REST for C509, and by EST, REST and CMP for X.509;
  `x509/xipki-mgmt-cli/CMP-KEMC.md` of the setup compares all protocols.
- Request:
  - Content-Type: `application/cose-c509-pubkey+cbor`
  - Body: the `C509SubjectPublicKeyInfo` `[algorithm, publicKey]` in deterministic encoding
- Response: the `C509KemChall` `[keyId, serverId, encapsulation, lifetime]`
  - Content-Type: `application/c509-kemchall+cbor`
  - `keyId`: SHA-256 of the request body; `serverId`: 32 random bytes of the gateway, generated
    at start; `encapsulation`: the ciphertext c of the shared secret K; `lifetime`: 300 seconds.
- The gateway keeps the challenge state (KEM public key, c, K, requestor, expiry) in memory, in
  a store of its own for C509 EST (X.509 EST, REST and X.509 CMP have their own stores).
  A new challenge for the same key and requestor replaces the old one. At most 10 live challenges
  per requestor. Expired challenges are deleted 60 seconds after the expiry, by a background task
  that runs every minute. A restart of the gateway deletes all challenges.
- Errors:
  - not a KEM or static DH public key, invalid or non-deterministic encoding: `400 Bad Request`
  - KEM or EC key of an unsupported algorithm (e.g. FRP256v1): `501 Not Implemented`
  - too many live challenges of the requestor: `429 Too Many Requests`
- Enrollment with the challenge (`simpleenroll`, `simplereenroll`; not `serverkeygen`):
  - public key algorithm `kemKeyRef`, public key: the `keyId` (32 bytes)
  - attribute `KemPopNonce`: 32 fresh random bytes
  - signature algorithm `hmacWithSHA256`, `hmacWithSHA384` or `hmacWithSHA512`, signature value:
    the HMAC with key K over
    `"KC_1_D" || keyId || serverId || nonce || c || TBSCertificationRequest`
  - The challenge is used at most once: it is deleted by the first request that refers to it,
    whether the verification succeeds or not. A request of another requestor, after the expiry or
    with a wrong MAC or another MAC algorithm is answered with `400 Bad Request`.
  - The certificate is issued for the KEM public key of the challenge.
  - The attribute `KemPopNonce` in any other request is answered with `400 Bad Request`.
- Client side with the XiPKI CLI (keys in PKCS#12 keystores):

  ```
  export-pubkey-p12 --c509 --p12 key.p12 --password CHANGEIT --out key.pubkey

  curl --base64 --header "Content-Type: application/cose-c509-pubkey+cbor" \
    --out kemchall.b64 --data-file key.pubkey "$BASE_URL/kemc"

  csr-p12 --c509 --p12 key.p12 --password CHANGEIT --kem-challenge kemchall.b64 \
    --subject "CN=kem.myorg.org,O=myorg,C=DE" --out key.csr

  curl --base64 --header "Content-Type: application/cose-c509-pkcs10+cbor" \
    --out cert.b64 --data-file key.csr "$BASE_URL/simpleenroll"
  ```
- Values not yet assigned by IANA (TODO: replace once assigned):

  | Draft | Registry | Value |
  |---|---|---|
  | TBD9 (`kemKeyRef`) | C509 Public Key Algorithms | -32768 |
  | TBD4 (`hmacWithSHA256`) | C509 Signature Algorithms | -32768 |
  | TBD14 (`hmacWithSHA384`) | C509 Signature Algorithms | -32767 |
  | TBD15 (`hmacWithSHA512`) | C509 Signature Algorithms | -32766 |
  | TBD8 (`KemPopNonce`) | C509 CR Attributes | -32768 |
  | TBD10 (DHKEM SM2) | HPKE KEM Identifiers | 0xFFFC |
  | TBD11 (DHKEM brainpoolP256r1) | HPKE KEM Identifiers | 0xFFFD |
  | TBD12 (DHKEM brainpoolP384r1) | HPKE KEM Identifiers | 0xFFFE |
  | TBD13 (DHKEM brainpoolP512r1) | HPKE KEM Identifiers | 0xFFFF |

## Request/Response Content Types
Request content types used:
- `application/cose-c509-pkcs10+cbor`
- `application/cose-c509-pubkey+cbor`

Response content types used:
- `text/plain;charset=utf-8`
- `application/cose-c509-cert+cbor`
- `application/cose-c509+cbor`
- `application/cose-c509+cbor;usage=chain`
- `application/cose-c509-pem+cbor`
- `application/cose-c509-crtemplate+cbor`
- `application/c509-crl+cbor`
- `application/c509-crlinfo+cbor`
- `application/c509-kemchall+cbor`

## Error Behavior
Primary HTTP status mappings:
- `400 Bad Request`:
  - `ALREADY_ISSUED`, `BAD_REQUEST`, `INVALID_EXTENSION`, `UNKNOWN_CERT_PROFILE`,
  - `CERT_UNREVOKED`, `BAD_CERT_TEMPLATE`, `UNKNOWN_CERT`, `BAD_POP`
- `401 Unauthorized`:
  - missing or unknown client certificate, `NOT_PERMITTED`, `UNAUTHORIZED`
- `404 Not Found`:
  - invalid path/alias/command, `PATH_NOT_FOUND`,
  - no such CRL
- `405 Method Not Allowed`:
  - the method does not match the command
- `406 Not Acceptable`:
  - unsupported type in the `Accept` header of `cacerts`
- `409 Conflict`:
  - `CERT_REVOKED`
- `415 Unsupported Media Type`:
  - request content type is not `application/cose-c509-pkcs10+cbor` for authenticated enrollment flows,
    or not `application/cose-c509-pubkey+cbor` for `kemc`
- `429 Too Many Requests`:
  - too many live KEM challenges of the requestor (`kemc`)
- `500 Internal Server Error`:
  - internal/system/database/CRL errors
- `501 Not Implemented`:
  - unsupported KEM or EC key algorithm (`kemc`)
- `503 Service Unavailable`:
  - `SYSTEM_UNAVAILABLE`

## Configuration Notes
From `EstProtocolConf`:
- EST protocol config includes:
  - `authenticator` (required)
  - optional `caProfiles`
  - inherited `logReqResp`, `pop`, `sdkClient` or `caServers`
