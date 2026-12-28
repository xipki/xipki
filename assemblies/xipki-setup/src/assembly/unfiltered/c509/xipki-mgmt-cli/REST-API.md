# XiPKI C509 Gateway REST API

## Scope and Sources
This document is derived from:
- `gateway/src/main/java/org/xipki/ca/gateway/rest/C509RestResponder.java`
- `gateway/src/main/java/org/xipki/ca/gateway/rest/RestHttpServlet.java`
- `gateway/src/main/java/org/xipki/ca/gateway/rest/RestProtocolConf.java`
- `gateway/src/main/java/org/xipki/ca/gateway/GatewayHttpFilter.java`
- `servlets/gateway-servlet/src/main/java/org/xipki/ca/gateway/servlet/GatewayServletFilter.java`
- `servlets/gateway-servlet/src/main/webapp/WEB-INF/web.xml`

## Base Path and Routing
- Servlet filter is mapped to `/*`.
- REST requests are routed when servlet path starts with `/crest/`.
- Internal REST path is the servlet path without the `/crest` prefix.

Supported URI forms:
- `/crest/{command}`
  - Uses alias `default` from REST `caProfiles` config.
- `/crest/{aliasOrCa}/{command}`
  - If `{aliasOrCa}` is a configured alias, it resolves to mapped CA and certificate profile.
  - Otherwise `{aliasOrCa}` is treated as CA name, and `profile` can be supplied as a query parameter.

## HTTP Methods
- `GET` and `POST` are supported.
- Other methods return `405 Method Not Allowed`.

## Authentication and Authorization
Public commands (no requestor authentication required):
- `cacert`
- `cacerts`
- `crl`
- `dh-pop-certs`

Other commands require requestor authentication via one of:
- `Authorization: Basic base64(user:password)`
- TLS client certificate

Authorization checks are command-dependent and enforced via requestor permissions and allowed certificate profiles.

## Common Response Headers
Successful responses:
- `X-xipki-pkistatus: accepted`

Failure responses:
- `X-xipki-pkistatus: rejection`
- `X-xipki-fail-info: <failInfo>` (when available)

## Path and Query Parameters
Common query parameters used by commands:
- `profile`
- `not-before`
- `not-after`
- `ca-sha1`
- `serial-number`
- `oldcert-serial`
- `reason`
- `crl-number`

Time format for `not-before`, `not-after`:
- Parsed by `DateUtil.parseUtcTimeyyyyMMddhhmmss`.

## REST Commands

### 1) `cacert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/cacert`
- Methods: `GET`, `POST`
- Auth: Public
- Response: CA certificate (C509, CBOR)
  - Content-Type: `application/cose-c509-cert+cbor`

### 2) `cacerts`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/cacerts`
- Methods: `GET`, `POST`
- Auth: Public
- Response: CA certificate chain (COSE_C509, CBOR)
  - Content-Type: `application/cose-c509+cbor;usage=chain`

### 3) `crl`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/crl`
- Methods: `GET`, `POST`
- Auth: Public
- Query:
  - Optional `crl-number`
- Response: C509 CRL (CBOR)
  - Content-Type: `application/c509-crl+cbor`

### 4) `dh-pop-certs`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/dh-pop-certs`
- Methods: `GET`, `POST`
- Auth: Public
- Response: DH POP certificates (COSE_C509, CBOR)
  - Content-Type: `application/cose-c509+cbor`
  - `404 Not Found` if no DH POP key is configured

### 5) `enroll-cert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/enroll-cert`
- Methods: `POST` (request body required)
- Auth: Required
- Required profile: yes (via alias mapping or `profile` query)
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request (CBOR)
  - POP: the signature, or the MAC of a KEM challenge (see `kemc`)
- Query:
  - Optional `not-before`, `not-after`
- Response:
  - Issued certificate
  - Content-Type: `application/cose-c509-cert+cbor`

### 6) `rekey-cert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/rekey-cert`
- Methods: `POST`
- Auth: Required
- Required profile: no hard fail at dispatch, but profile checks apply when present
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request (CBOR)
  - POP: the signature, or the MAC of a KEM challenge (see `kemc`)
- Query:
  - Required `oldcert-serial`
  - Required `ca-sha1`
  - Optional `not-before`, `not-after`
- Response:
  - Reissued certificate
  - Content-Type: `application/cose-c509-cert+cbor`

### 7) `enroll-serverkeygen`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/enroll-serverkeygen`
- Methods: `POST`
- Auth: Required
- Required profile: yes
- Request:
  - Content-Type either:
    - `text/plain` with Java properties (`subject` key), or
    - `application/cose-c509-pkcs10+cbor` (subject/extensions transport only; POP not used)
- Query:
  - Optional `not-before`, `not-after`
- Response:
  - C509 PEM structure (CBOR) containing the generated private key and the certificate
  - Content-Type: `application/cose-c509-pem+cbor`

### 8) `rekey-serverkeygen`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/rekey-serverkeygen`
- Methods: `POST`
- Auth: Required
- Request:
  - Content-Type either:
    - `text/plain` (subject optional for rekey), or
    - `application/cose-c509-pkcs10+cbor`
- Query:
  - Required `oldcert-serial`
  - Required `ca-sha1`
  - Optional `not-before`, `not-after`
- Response:
  - C509 PEM structure (CBOR) containing the generated private key and the certificate
  - Content-Type: `application/cose-c509-pem+cbor`

### 9) `enroll-cert-twin`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/enroll-cert-twin`
- Methods: `POST`
- Auth: Required
- Required profile: yes
- Request:
  - Content-Type: `application/cose-c509-pkcs10+cbor`
  - Body: C509 certification request (CBOR)
  - POP: the signature, or the MAC of a KEM challenge (see `kemc`)
- Query:
  - Optional `not-before`, `not-after`
- Response:
  - PEM file with `C509 CERTIFICATE`, `C509 PRIVATE KEY`, `C509 CERTIFICATE`: the signature
    certificate, then the generated key and the certificate for encryption
  - Content-Type: `application/x-pem-file`
- Notes:
  - Encryption profile is derived as `{profile}-enc`.

### 10) `enroll-serverkeygen-twin`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/enroll-serverkeygen-twin`
- Methods: `POST`
- Auth: Required
- Required profile: yes
- Request:
  - Content-Type `text/plain` or `application/cose-c509-pkcs10+cbor` (same semantics as `enroll-serverkeygen`)
- Query:
  - Optional `not-before`, `not-after`
- Response:
  - PEM file with two pairs of `C509 PRIVATE KEY` and `C509 CERTIFICATE`
  - Content-Type: `application/x-pem-file`

### 11) `enroll-cross-cert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/enroll-cross-cert`
- Methods: `POST`
- Auth: Required
- Required profile: yes
- Request:
  - Content-Type: `application/x-pem-file`
  - Body: PEM containing exactly one `C509 CERTIFICATE REQUEST` and one `C509 CERTIFICATE`
- Query:
  - Optional `not-before`, `not-after`
- Behavior:
  - Verifies CSR POP.
  - Verifies CSR key matches target certificate.
  - Caps requested `not-after` to target certificate end date.
- Response:
  - Cross certificate
  - Content-Type: `application/cose-c509-cert+cbor`

### 12) `revoke-cert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/revoke-cert`
- Methods: `GET`, `POST`
- Auth: Required
- Query:
  - Required `ca-sha1`: SHA-1 fingerprint of the certificate of the CA of the path, otherwise
    the request is rejected
  - Required `serial-number`
  - Optional `reason` (default `UNSPECIFIED`, `REMOVE_FROM_CRL` rejected)
- The CA of the path must be in `revokeCas` of the requestor (default: the CAs of
  `caProfiles`), see `simple-requestors-template.json` of the gateway
- Response:
  - Empty body on success

### 13) `unsuspend-cert`
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/unsuspend-cert`
- Methods: `GET`, `POST`
- Auth: Required
- Query:
  - Required `ca-sha1`: SHA-1 fingerprint of the certificate of the CA of the path, otherwise
    the request is rejected
  - Required `serial-number`
- The CA of the path must be in `revokeCas` of the requestor (default: the CAs of
  `caProfiles`), see `simple-requestors-template.json` of the gateway
- Response:
  - Empty body on success

### 14) `kemc`
- KEM challenge of draft-liao-ace-est-c509, as the EST operation `kemc`, for the proof of
  possession of keys that cannot sign: ML-KEM-512/768/1024, composite ML-KEM, and static DH keys
  (P-256, P-384, P-521, X25519, X448, SM2, brainpoolP256r1/384r1/512r1).
- The same mechanism is used by EST and REST for C509, and by EST, REST and CMP for X.509;
  `x509/xipki-mgmt-cli/CMP-KEMC.md` of the setup compares all protocols.
- Path: `/crest/{command}` or `/crest/{aliasOrCa}/kemc`
- Methods: `POST`
- Auth: Required, permission `ENROLL_CERT` or `REENROLL_CERT`, and the profile (or all
  profiles, if no profile is given) must be permitted
- Request:
  - Content-Type: `application/cose-c509-pubkey+cbor`
  - Body: the `C509SubjectPublicKeyInfo` in deterministic encoding
- Response: the `C509KemChall` `[keyId, serverId, encapsulation, lifetime]`
  - Content-Type: `application/c509-kemchall+cbor`
- Use of the challenge in `enroll-cert`, `rekey-cert` and `enroll-cert-twin` (not in the
  `*-serverkeygen*` commands and `enroll-cross-cert`): public key algorithm `kemKeyRef` with the
  `keyId`, attribute `KemPopNonce` (32 random bytes), signature algorithm `hmacWithSHA256`,
  `hmacWithSHA384` or `hmacWithSHA512` with the HMAC with key K over
  `"KC_1_D" || keyId || serverId || nonce || c || TBSCertificationRequest`.
  The certificate is issued for the KEM public key of the challenge.
- The challenge is used at most once, also if the verification fails, and expires after 300
  seconds. At most 10 live challenges per requestor. The challenges of C509 REST are kept apart
  from those of X.509 REST, of EST and of X.509 CMP: a challenge can only be used by C509 REST.
- Errors: not a KEM or static DH key `400`, unsupported key algorithm `501`, too many live
  challenges `429`, invalid MAC or unknown, used or expired challenge `400`.
- Client side with the XiPKI CLI:

  ```
  export-pubkey-p12 --c509 --p12 key.p12 --password CHANGEIT --out key.pubkey

  curl --header "Content-Type: application/cose-c509-pubkey+cbor" \
    --out kemchall --data-file key.pubkey "$BASE_URL/kemc?profile=tls"

  csr-p12 --c509 --p12 key.p12 --password CHANGEIT --kem-challenge kemchall \
    --subject "CN=kem.myorg.org,O=myorg,C=DE" --out key.csr

  curl --header "Content-Type: application/cose-c509-pkcs10+cbor" \
    --out cert.cbor --data-file key.csr "$BASE_URL/enroll-cert?profile=tls"
  ```

## Error Behavior
Status and fail-info are mapped from internal errors. Key mappings:
- `400 Bad Request`: `badRequest`, `badCertTemplate`, `badCertId`, `badPOP`
- `401 Unauthorized`: `notAuthorized`
- `404 Not Found`: missing/invalid path or command
- `409 Conflict`: `certRevoked`
- `415 Unsupported Media Type`: unsupported request content type
- `429 Too Many Requests`: `kemc`, too many live KEM challenges of the requestor
- `500 Internal Server Error`: `systemFailure`
- `501 Not Implemented`: `kemc`, KEM or EC key of an unsupported algorithm
- `503 Service Unavailable`: `systemUnavail`

## Configuration Notes
From `RestProtocolConf`:
- REST protocol config includes:
  - `authenticator` (required)
  - optional `caProfiles`
  - inherited `logReqResp`, `pop`, `sdkClient` or `caServers`
