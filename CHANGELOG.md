# Change Log

See also <https://github.com/xipki/xipki/releases>

## 7.0.0
- Release date: 202y/mm/dd
- Add support of C509 PKI
- Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09) for X.509:
  - Merkle Tree CA: `ca-add` and `gen-rootca` with `--mtc-control`
    (`caid=<trust anchor ID>[,datasource=mtc][,batch.interval=1s][,max.cert.lifetime=7d][,landmark.interval=1h]`
    `[,max.serial=...]`). The CA certificate is not signed: its subject is the trust anchor ID
    (`trustAnchorID=<caid>`), its SubjectKeyIdentifier the binary trust anchor ID, and it has the critical extension
    `MTCCertificationAuthority`. The subtrees and checkpoints are cosigned with the CA key, any signature algorithm
    of the CA can be used. With `ca-up --mtc-control`, `caid` and `datasource` cannot be changed, `max.serial`
    cannot be increased, and the control cannot be added to or removed from a CA.
  - Trust anchor IDs as in draft-ietf-tls-trust-anchor-ids-08: always a relative OID under 1.3.6.1.4.1 with
    arbitrarily large arcs, 1 to 32 bytes without the DER tag and length. The text form is the dotted decimal, e.g.
    `32473.1`; as input `trustAnchorId=32473.1` is accepted too. The arcs of `caid` must fit in 63 bits.
  - The certificates are issued in batches: the serial number is `(log number << 48) | index`, the signature value
    the MTCProof. Landmarks are allocated every `landmark.interval`. Revocation via CRL and OCSP as for other CAs.
  - notAfter is capped at the issuance time plus `max.cert.lifetime`; a certificate profile without well-defined
    expiration date (`UNDEFINED`) cannot be used. A landmark expires not before the previous one and not before the
    notAfter of the certificates it covers, also after `max.cert.lifetime` has been decreased.
  - The issuance log is kept in a new database (`mtc-init.sql` for H2, DB2, HSQLDB, MariaDB/MySQL, Oracle and
    PostgreSQL; `mtc-db.properties`; data source `mtc` in `ca.json`, keys `mtc.*` in `conf.json` of the setup).
    The CA must save the certificates.
  - Only the CA instance in master mode writes the log; a lease in the MTC database ensures that only one instance
    writes it. The clocks of the CA instances must be synchronized. CA instances in slave mode reject the issuance of
    Merkle Tree Certificates.
  - Certificates whose entries are in the log but which are not delivered (errors, timeouts, crashes) are recorded as
    revoked with the reason cessationOfOperation. After a crash the certificates are rebuilt from the log entries at
    the next start of the CA, also for the cosigned part of former logs.
  - The CA fails to start if the log is not consistent with the latest checkpoint (PKI incident, section 12.2.1);
    `mtc-new-log` starts a new log. `mtc-info` shows the state of the log.
  - The hashes of the tree are stored as tiles (C2SP tlog-tiles, levels 1 and above) in the table `MTC_TILE`, in the
    same transaction as the entries: the CA keeps only the right edge of the tree and a small cache in memory, and
    reads only the right edge at the start. Missing tiles, or tiles not consistent with the latest checkpoint, are
    rebuilt from the leaf hashes at the start. `mtc-check <CA> [--repair]` checks the log completely (leaf hashes
    against the entries, the checkpoint and all tiles against the leaf hashes) and replaces wrong tiles if the leaf
    hashes are consistent.
  - ACME (`/acme/`): the certificate of a Merkle Tree CA is delivered as standalone certificate. With
    `Accept: application/pem-certificate-chain-with-properties` it is delivered with the trust anchor ID and the
    trust anchor group (draft-ietf-tls-trust-anchor-ids). The landmark-relative certificate is linked with
    `rel="acme-optional-alternate"` and returned with status 202 and `Retry-After` until the next landmark covers it.
    The gateway selects the CA by the key type of the CSR (`keyTypes` in `caProfiles` of `acme-gateway.json`).
    Both certificates can be used in the revocation request: the ACME database identifies a Merkle Tree Certificate by
    the hash of the TBSCertificate.
  - CLI: `acme-enroll --mtc-alternate <file> [--mtc-wait <seconds>]` saves the landmark-relative certificate.
  - PKI Admin: `mtcControl` in the CA configuration.
  - External cosigners (section 6.3, step 4): with `cosigners=<JSON file>[,cosigners.min=<n>]` in the MTC control the
    CA collects the subtree cosignatures of witnesses via C2SP tlog-witness v1.1.0 (`add-checkpoint`, then
    `sign-subtree` for each covering subtree; ML-DSA-44). The MTCProof contains the cosignatures of the CA and of the
    witnesses, sorted by cosigner ID. A batch with less than `cosigners.min` (default: all) cosignatures is retried.
    Once the minimum is reached, the other cosigners have one second to answer; then they continue in the background,
    e.g. a new mirror which is catching up, and the certificates are issued without their cosignatures.
    The witnesses are called without the lock of the log: certificates are reserved and submitted meanwhile, the
    batches run one after the other. The cosignatures are stored in the new column `MTC_SUBTREE.COSIGS`. `mtc-info`
    shows the cosigners.
  - Mirrors (C2SP tlog-mirror v0.1.0): a cosigner with `"type": "mirror"` in the cosigners file gets the checkpoint
    (`add-checkpoint`, not signed by the mirror), then the entries of the log with `add-entries` (packages of 256
    entries with their subtree consistency proofs, at most 32 packages per request, gzip-compressed; continued from the
    next entry of the mirror on 202 and 409), signs the checkpoint once it has stored all entries, and then cosigns
    the subtrees with `sign-subtree`. `cosigners.mirrors.min=<n>` (default 0, at most `cosigners.min`) is the minimum
    of mirror cosignatures per subtree.
  - New servlet `mtc-servlet` (webapp `mtc` in the dummy Tomcat of the QA, independent of the CA database used by the
    CRL download of the dummy webapp): two simulated witnesses (`/mtc/witness/witness1` and `witness2`, cosigner IDs
    32473.901 and 32473.902) and a simulated mirror (`/mtc/mirror/mirror1`, 32473.903, write side only, the entries
    are stored in `xipki/data/mirror/mirror1`), all with fixed keys; they trust the logs of the CA certificates in
    `xipki/etc/mtc/cas`. The QA uses witness1 and mirror1.
  - QA: `mtc-verify --cert --ca-cert [--cosigners <JSON file>] [--min <n>]` verifies a standalone certificate.
  - Published logs (C2SP tlog-tiles v1.0.0, profile mtc-tlog v0.2.0): the new web application `mtclog`
    (`mtclog-servlet`) serves the logs of X.509 and C509 Merkle Tree CAs read-only under
    `/mtclog/<CA ID>/<log number>/`: `checkpoint`, `tile/<L>/<N>[.p/<W>]`, `tile/entries/<N>[.p/<W>]` and `landmarks`.
    It reads the MTC database (SELECT rights are sufficient, no schema change), serves only the CAs whose
    certificates are listed in `etc/mtclog/mtclog.json`, and nothing beyond the latest checkpoint. It is the new
    optional component `xipki-mtclog` of the setup, for its own Tomcat or the one of the OCSP responder.
  - `tlog.prefix.urls=<URL>[ <URL>...]` in the MTC control adds the extension `mtcTlogPrefixURLs`
    (1.3.6.1.4.1.64829.2.2) to a new CA certificate, requires an ML-DSA-44 key. C509: extension ID 41, TBD32 in
    draft-liao-cose-c509-additions.
  - QA: `mtc-log-verify --url <CA prefix URL> --ca-cert [--log <n>] [--cert]` downloads and verifies a published log as a
    monitor does: checkpoint, all entries and tiles, landmarks, and that the certificate is in the log.
  - Not supported yet: the read API of the simulated mirror.
- Database tool: export and import of the MTC and ACME databases.
  - `export-mtc` / `import-mtc`: the issuance logs of the Merkle Tree CAs. The export refuses while a CA writes its log.
    The import verifies the logs (all entries, leaf hashes, latest checkpoint) and computes the tiles. `--new-log`: the
    CAs continue with a new log, required if certificates have been issued after the export.
  - `export-acme` / `import-acme`: accounts and orders of the X.509 or C509 ACME database.
  - Fix: `--resume` of `import-ca`, `import-ca-certstore`, `import-ocsp` and `import-ocspfromca` never worked: the folder
    with the progress was deleted after a failure. It is now kept after a failure (it contains the decrypted export)
    and deleted after success. Resuming also failed if the path of the folder contained `-`.
  - Fix: `import-ocsp` deleted all certificates imported before if the first certificates of a file could not be
    imported, `--resume` did not import them again.
  - Fix: the imports deleted the folder `--in-dir` at the end, also if it contained other files, e.g. if a wrong folder
    was specified. An import is now rejected if the folder is not empty (except with `--resume`).
  - Fix: `export-ocsp` to a folder starting with `~`: the encrypted export was empty, and the database was exported
    unencrypted to the home directory.
  - Fix: `export-ca`: the aliases of a CA were lost, the validity mode of a CA was always exported as `STRICT`, and a
    certificate profile without alias got the alias `null` in the CA.
- Merkle Tree Certificates as native C509 certificates (draft-liao-cose-c509-additions, draft-liao-acme-c509): a C509
  CA with an MTC control issues them as an X.509 CA does, with the same MTC control, database and cosigners.
  - The structures of X.509 MTC which are not ASN.1 are used unchanged: the MTCProof is the byte string in
    issuerSignatureValue, the CertificatePropertyList the byte string in the C509 certificate chain with properties.
    The entries of the log have the new type 2 (`c509_tbs_cert_entry`).
  - The value of the RDN attribute `trustAnchorID` is `~pen` (RFC 9090): a byte string with the relative OID without
    the DER tag and length (1 to 32 bytes), e.g. `h'81fd5901'` for 32473.1. Any other byte string is rejected.
  - The values not yet registered with IANA are the ones recommended in the draft: RDN attribute `trustAnchorID` 23,
    signature algorithm `mtcProof` 31, extension `mtcCertificationAuthority-SHA256` 40, log entry type 2.
  - Because a C509 certificate has a null issuer if it is equal to the subject, a request with the subject of the
    Merkle Tree CA is rejected.
  - CBOR ACME (`/cacme/`): standalone certificate, with
    `Accept: application/cose-c509-chain-with-properties+cbor` also with properties; landmark-relative certificate via
    the link `acme-optional-alternate`. Both certificates can be used in the revocation request. The database of CBOR
    ACME identifies a Merkle Tree Certificate by the hash of the certificate without issuerSignatureValue.
  - CLI: `acme-enroll --c509` with `--mtc-alternate` and `--mtc-wait`; `mtc-verify` and the simulated cosigners accept
    also C509 certificates.
- EST for C509 follows draft-liao-ace-est-c509-05:
  - All commands need a TLS client certificate, HTTP basic authentication is not supported.
  - `cacerts` uses the header `Accept` (not `Content-Type`) to select the format.
  - `crl` and `crli` support the parameters `crlnumber` and `crldp`.
  - `serverkeygen` supports the public key algorithm `serverKeyGen`.
  - `kemc` (KEM challenge) for ML-KEM, composite ML-KEM and static DH keys. The values the draft leaves TBD are
    placeholders (C509 IDs from -32768 upward, HPKE KEM IDs 0xFFFC-0xFFFF).
- EST for X.509: `kemc` (KEM challenge) of draft-ietf-ace-coap-est-oscore for ML-KEM, composite ML-KEM and static DH
  keys, used by `simpleenroll`, `simplereenroll`, `usimpleenroll` and `usimplereenroll`. The CSR refers to the key with
  `id-alg-kemKeyRef` (placeholder OID 1.3.6.1.4.1.45522.3.5 in the XiPKI arc) and is protected by an HMAC.
- REST for X.509 (`/rest/`) and C509 (`/crest/`): command `kemc` as in EST, used by `enroll-cert`, `rekey-cert` and
  `enroll-cert-twin`. Each combination of EST/REST and X.509/C509 keeps its KEM challenges in its own store.
- CMP: `kemc` for ML-KEM, composite ML-KEM and static DH keys. The client gets the KEM challenge with a `genm` of
  InfoType `id-xipki-cmp-kemc` (1.3.6.1.4.1.45522.2.4; infoValue: OCTET STRING with the DER SubjectPublicKeyInfo in
  the request, with the KEM challenge in the response; the certificate profile from the generalInfo `certProfile`).
  - `p10cr`: the CSR as in EST.
  - `ir`, `cr` and `kur`: the template carries the public key `id-alg-kemKeyRef` with the `keyId`, the control
    `id-cmc-senderNonce` the nonce, and the POPOSigningKey (without poposkInput) the MAC over the DER CertRequest.
  - CMP has its own store of KEM challenges.
  - Documented in `x509/xipki-mgmt-cli/CMP-KEMC.md` of the setup, with a comparison of `kemc` in EST, REST and CMP.
- Removed the XiPKI-specific proof of possession `KEM-HMAC-SHA256` of ML-KEM and composite ML-KEM keys, its KEM master
  key, the REST command `kem-encapkey` and the CMP `genm` `id-xipki-cmp-kem-encapkey`. Use `kemc` instead. The IDs
  1.3.6.1.4.1.45522.3.3 (KEM-HMAC-SHA256), 1.3.6.1.4.1.45522.2.3 (cmp-kem-encapkey) and the C509 signature algorithm
  32767 are retired. Migration: remove `"KEM-HMAC-SHA256"` from `pop.sigAlgos` and the block `pop.kem` in
  `gateway.json`, the block `kem` in `csr.json` and the keystore `kem-pop.jceks`. ML-KEM and composite ML-KEM keys cannot
  sign, signers for them are refused.
- The QA and setup scripts use `kemc` for EST, REST and CMP enrollments of X25519, X448, ML-KEM and composite ML-KEM
  keys. The QA command `check-cert` accepts a CSR with a KEM key reference: the SHA-256 hash of the public key in the
  certificate must equal the `keyId`.
- New CLI commands and options for the client side of `kemc`:
  - `export-pubkey-p12` saves the public key of a PKCS#12 keystore, the request body of `kemc` (DER
    SubjectPublicKeyInfo; `--c509`: C509SubjectPublicKeyInfo).
  - `csr-p12 [--c509] --kem-challenge <file>` builds the CSR with the KEM proof of possession from the answer of `kemc`
    (`--kem-mac`: hmacWithSHA256, hmacWithSHA384 or hmacWithSHA512).
  - `cut -d <delimiter> -f <fields> <text>` prints selected fields of a text, as the Unix `cut`.
  - `cmp-kemc --pubkey <file> [--profile <name>] --out <file>` gets a KEM challenge via CMP.
  - `cmp-enroll-p12` and `cmp-update-p12`: `--kem-challenge <file>` (and `--kem-mac`) build the CRMF request with the
    KEM proof of possession.
- The CA answers a request for a CRL that does not exist with `PATH_NOT_FOUND` (EST and REST: 404, formerly 500).
- The OCSP responder answers X.509 and C509 OCSP requests. The type of the response depends on the content type of the
  request. If there is no content type, e.g. for a GET request, requests starting with the byte 0x30 are X.509 OCSP
  requests, the others are C509 OCSP requests. C509 OCSP requests are also answered for X.509 certificates.
- The OCSP responder reads the certificate format of a database from the entry `CERTFORMAT` of the table `DBSCHEMA`
  (absent or `X509`: X.509, `C509`: C509).
- OCSP: the option `includeRevReason` of the responder also applies to C509 OCSP responses. If it is `false`, the reason
  is `unspecified`, since the reason is a mandatory field there; X.509 OCSP responses omit it as before.
- CA API: own publishers and certificate profiles get the certificate format of the CA. The new signatures are
  `CertPublisher.initialize(CertFormat, String, DataSourceMap)` and `Certprofile.initialize(CertFormat, String)`. A
  publisher must reject a target with another format: the OCSP publisher checks the entry `CERTFORMAT` of its database.
- The validity period of a certificate includes notBefore and notAfter (RFC 5280, 4.1.2.5): notAfter is now
  notBefore + validity - 1 second (formerly notBefore + validity), e.g. a profile with `7d` issues CA/Browser Forum
  short-lived certificates (604800 seconds). Applies to issued, self-signed and generated (`GenerateCerts`)
  certificates; the QA check of the validity accepts it.
- CMS EnvelopedData: the decryption with a wrong RSA key always throws `PkixException` (formerly a `RuntimeException` of
  the crypto provider if the encrypted key is not less than the modulus).
- MTC: the notAfter of a Merkle Tree Certificate is at most min(notBefore, now) + `max.cert.lifetime` - 1 second.
- The maximal certificate size of a profile (`maxSize`) is checked before the certificate is signed, and before the
  precertificate is sent to the CT logs: the certificate is built with a zero-filled signature of the maximal size
  for the CA key (ML-DSA, EdDSA, RSA, ECDSA/SM2 DER in X.509 and r || s in C509, composite ML-DSA; formerly only
  after signing and after the CT logs). The check of the real size remains. Since the bound covers the longest
  possible signature, an X.509 certificate with an ECDSA CA key may be rejected if it is up to 2 bytes below
  `maxSize`. For a Merkle Tree CA the MTCProof estimation uses the same bound until the first signature of a new
  log (formerly without the CA signature, so the size was checked only after the entry had been logged).
- CA/Browser Forum: the profile validator limits the validity of subscriber certificates to the maximum of ballot
  SC-081 at the time of the check (200 days, from 2027-03-15 100 days, from 2029-03-15 47 days; formerly fixed 397
  days). The CA/B QA subscriber profiles use `199d` (formerly `397d`); they must be shortened before 2027-03-15.
- Setup: the H2 database of the OCSP response cache is file-based (`jdbc:h2:~/.xipki/db/h2/ocspcache;AUTO_SERVER=TRUE`)
  and needs no H2 server. The QA uses it for all database types.
- Bugfix (security): gateway: a requestor could revoke, suspend and unsuspend certificates of any CA of the gateway
  with CMP and REST, also of CAs outside its `caProfiles`, and through the URL of another CA (REST `ca-sha1`, CMP
  issuer). New optional element `revokeCas` of the requestors (`simple-requestors.json`): the CAs whose
  certificates the requestor may revoke and unsuspend (`ALL` for all CAs, an empty list for none), default the CAs
  of `caProfiles`. `ALL` is case-insensitive in all elements of the requestors. The target CA must be the CA
  of the URL. A requestor that revokes at CAs outside its `caProfiles` needs `revokeCas`. With CMP, the request to
  the CA contains the SHA-1 fingerprint of the CA certificate, so that no other CA with the same subject revokes the
  certificates. Thanks to Kate Gray for reporting this issue.
- SDK: new command `cacert_hash` (hash value of the CA certificate), `SdkClient.getHash(HashAlgo, caName)`. With a CA
  server that does not support it, the client gets the CA certificate instead.
- Bugfix: the OCSP client set the connect timeout too late for POST requests.
- Bugfix: a delta CRL with 1000 or more certificates revoked since the base CRL could contain certificates twice.
- Bugfix: the certificate of a CA without issued certificates could not be changed (`ca-up --cert`), if the caconf is
  in its own database: the table `CERT` was searched there. The certificate is now changed in both databases.
  If the change in the CA database fails, the CA takes the certificate of the caconf at its start, as long as it
  has no issued certificates (before: the CA did not start, "the certificate differs").
- Bugfix: audit `file-mac` and `database-mac`: an error while storing an audit entry let the audited operation fail
  after it had been executed (e.g. a certificate was issued, but an error returned). The error is now logged, the
  operation succeeds, and the CA reports unhealthy until an entry is stored again. The MAC chain stays consistent.
  New option `fail-on-store-error=true` for the former behaviour.
- Bugfix: audit `database-mac` did not start with a database created with 6.7.1 or older: 6.7.2 had renamed
  `INTEGRITY.ID` to `INTEGRITY.SHARD_ID`. The column is `ID` again, its value the shard id; the integrity row of 6.7.1
  (`ID=1`) is taken over by its shard. Databases created with 6.7.2 must rename `INTEGRITY.SHARD_ID` back to `ID`.
- Upgrade from 6.7.1 or older with audit `database-mac`: change `AUDIT.TIME` to `CHAR(24)` (time with the ending `Z`
  since 6.7.2); otherwise the audit service does not start.
- Bugfix: after the change of the CA certificate, the column `CA.SUBJECT` contained the issuer of the new certificate.
- Bugfix: a C509 OCSP request with an invalid extension value was answered with HTTP 500 instead of `malformedRequest`.
- Bugfix: gateway: the X.509 ACME responder was not closed at the shutdown, and the connections to the ACME database
  were not closed (X.509 and C509).
- Bugfix: ACME: the orders list of an account could contain an order twice.
- Bugfix: ACME: the certificate could not be downloaded any more after a restart of the gateway, or once the order was
  no longer in the cache.
- Bugfix: ACME: the validation of a single challenge (`http-01`, `tls-alpn-01`) could block all others for a long time,
  if the host has many addresses or sends its TLS handshake very slowly. The time is now limited to 30 seconds in total,
  without the DNS queries.
- ACME: the challenges are validated in parallel, with limits for each account: new options `challengeValidatorThreads`
  (default 10) and `maxProcessingChallengesPerAccount` (default 100). Above the latter, the client gets the error
  `rateLimited` (HTTP 429) with `Retry-After`; a single order may exceed it if no other order of the account is under
  validation.
- ACME: an order has at most `maxIdentifiersPerOrder` (new option, default 100) identifiers, and an account at most 10
  contacts.
- Bugfix: ACME: an order with several DNS names (more than about 2 with all challenge types), or an account with much
  data (e.g. a large RSA key and an external account binding), could not be written to the database. The columns
  `ORDER2.AUTHZS` and `ACCOUNT.DATA` have now the same type as `ORDER2.CSR` (`TEXT`, `LONGTEXT` or `CLOB`) instead of
  `VARCHAR(2000)`.
- Upgrade of existing ACME databases (X.509 and C509), because of the changed columns and the new indexes
  `IDX_ORDER_STATUS` and, for PostgreSQL, Oracle and DB2, `IDX_ORDER_ACCOUNT_STATUS`: stop the gateway, export the
  database with `export-acme`, create a new one with the current SQL script, and import it with `import-acme`. The
  gateway logs a warning at the start if the columns are too short, and `import-acme` rejects such a database.
- Bugfix: ACME: challenges were not validated, if they were not in the cache and the database had more than 1000 pending
  orders.
- Bugfix: ACME: an account or order which could not be written to the database prevented others from being written, also
  at the shutdown of the gateway.
- Bugfix: ACME: an older copy of an order could replace the cached one if the order was read by several threads, or
  while it was removed from the cache, so that e.g. the result of a validation was lost.
- Bugfix: ACME: the CA and the certificate profile of an order with notBefore or notAfter could be missing in the
  database.
- Bugfix: CA: the removal of expired certificates did not end if a certificate could not be removed, e.g. since a
  publisher was not available. Such a certificate is now tried again by the next daily run.
- Bugfix: CA: re-enrollment takes over keyUsage, extendedKeyUsage, subjectAltName (only if the subject is unchanged),
  qcStatements, biometricInfo and subjectInfoAccess from the old certificate, if they are not in the request. Formerly
  exactly these were left out, and all others were taken over.
- Bugfix: CA: the re-enrollment of an X.509 certificate without extensions failed with an internal error.
- Bugfix: gateway: a request with DH-based proof of possession (`dhPop`) was answered with an internal error instead of
  a bad proof of possession, if the subject key is e.g. an RSA key, or if the issuer and serial number of the DH
  certificate are missing.
- Bugfix: ACME: the URL of the orders list without account ID was answered with HTTP 500 instead of 404.
- Gateway: a DNS query over UDP without response is sent again after 1 and 3 seconds (within the timeout of 5 seconds
  per server), so that a lost packet does not make an ACME challenge invalid.
- Bugfix: if `curl.json` is missing, only the first SCEP command of a shell failed, the others ignored it.
- Bugfix: the configuration `includeCrlId` of an OCSP store had no effect. X.509 OCSP responses now contain the
  extension CRL ID, if the status is good or revoked and comes from a CRL.
- Bugfix: the CRL import of the OCSP responder did not find the URL of the CRL in the files `crl.url` and `crl.download`
  of the CRL folder.
- Bugfix: a cached OCSP response is returned only for requests with the same hash algorithm. Responses cached by former
  versions are not used any more.
- The OCSP store `ejbca-db` supports `includeInvalidityDate`, if the EJBCA database contains the invalidity date.
- Make the crypto backend plugable. Five backends have been implemented in https://github.com/xipki/xicrypto:
  - jdk (requires JDK 25+)
  - bc: bouncycastle LTS (bcprov-lts8on required) or standard (bcprov-jdk8on required)
  - bc-fips: bouncycastle FIPS (bc-fips and bcpqc-fips required)
  - openssl (requires JDK 25+ and openssl in non-FIPS mode)
  - openssl-fips (requires JDK 25+ and openssl in FIPS mode)
- The crypto modules moved to https://github.com/xipki/xicrypto and use the groupId `org.xipki.crypto`.
- The ASN.1 structures are in the new module `pkix-asn1` (package `org.xipki.asn1`), built on the `crypto-codec` module of
  xicrypto instead of BouncyCastle. The PKIX API is in the module `pkix`. Both use the groupId `org.xipki.pki`.
- OIDs: `org.xipki.codec.x509.OIDs` (`crypto-codec`) defines the OIDs used by xicrypto and `pkix-cbor`, and all
  PQC OIDs. The OID classes of `org.xipki.asn1.x509.id` (`AlgorithmOIDs`, `ExtensionOIDs`, ...) are in
  `pkix-asn1` and reference the
  constants of `OIDs` under the same name; `PkixOIDs` registers their names in `OIDs`. Renamed constants:
  `GmOIDs.sm3` → `id_sm3`, `X9OIDs.prime192v1`/`prime256v1` → `secp192r1`/`secp256r1`, `PkcsOIDs.rsaEncryption` →
  `id_rsaEncryption`, `PkcsOIDs.des_EDE3_CBC` → `id_DES_EDE3_CBC`, `OiwOIDs.idSHA1` and `CryptoOIDs.idSHA1` →
  `id_sha1`, `CurveOIDs.id_ED25519`/`id_ED448` → `id_Ed25519`/`id_Ed448`, `NistOIDs.id_aes{128,192,256}_GMAC` →
  `AES{128,192,256}_GMAC`.
- All modules use the groupId `org.xipki.pki` or `org.xipki.pki.*`.
- The module `gateway` contains a DNS resolver and DNSSEC validator (`org.xipki.dns`).
- `DatabaseMacAuditService` moved to `org.xipki.datasource`. The audit types `db-mac` and
  `database-mac` are unchanged, but need the module `datasource`.
- The package `org.xipki.shell.ca.mgmt` of the module `ca-mgmt-shell` is renamed to `org.xipki.ca.mgmt.shell`.
- The ACME server of the gateway:
  - `X509AcmeResponder` (formerly `AcmeResponder`) takes a `X509CsrVerifier` (see `GatewayUtil.csrVerifier`) instead
    of the `SecurityFactory` and the `PopControl`.
  - The ACME messages for X.509 (`org.xipki.ca.gateway.acme.msg`) and `Identifier` moved to
    `org.xipki.pkix.acme.x509` in `pkix-protocol`, shared by the server and `X509AcmeClient`; new
    `KeyChangeInnerPayload`. `Identifier.toAcmeIdentifier()` is removed. The status types used for X.509 and C509
    (`AccountStatus`, `AuthzStatus`, `ChallengeStatus`, `OrderStatus` of `org.xipki.ca.gateway.acme.type`) moved to
    `org.xipki.pkix.acme`.
  - The classes of the ACME server for X.509 moved to `org.xipki.ca.gateway.acme.x509` and got the prefix `X509`:
    `X509AcmeResponder`, `X509AcmeHttpServlet`, `X509CertEnroller`, `X509AcmeCertUtil`, `X509AcmeCert`, `X509AcmeCsr`
    and `X509CsrVerifier`. Those for C509 are in `org.xipki.ca.gateway.acme.c509` with the prefix `C509`:
    `C509AcmeResponder`, `C509AcmeHttpServlet`, `C509CertEnroller`, `C509AcmeCertUtil`, `C509AcmeCert`, `C509AcmeCsr`
    and `C509CsrVerifier`. `org.xipki.ca.gateway.acme` keeps the state shared by both.
- CBOR ACME for C509 (draft-liao-acme-c509): ACME (RFC 8555) with CBOR maps, requests as COSE_Sign1 CWTs, COSE_Key
  account keys (RFC 9679 thumbprints), Concise Problem Details (RFC 9290), natively signed C509 CSRs and certificates,
  and COSE_C509 certificate chains. The values the draft leaves TBD are the suggested ones (claims `acme_nonce` 22 and
  `acme_payload` 23, problem detail `acme-error` 23).
  - Gateway: URL prefix `/cacme/` with the C509 CA server, configuration `etc/c509-acme-gateway.json`, protocol switch
    `c509acme` in `gateway.json`, its own ACME database with the certificate format C509. Challenges `dns-01` and
    `http-01`; `tls-alpn-01` is not supported. JSON ACME (`/acme/`) is unchanged.
  - Client: `org.xipki.acme.client.C509AcmeClient` in `pki-client`.
  - COSE (`org.xipki.pkix.cose`: COSE_Key, COSE_Sign1, COSE_Mac0) and the CBOR ACME messages
    (`org.xipki.pkix.acme.c509`) in `pkix-protocol`, named as those for X.509 in `org.xipki.pkix.acme.x509`
    with the prefixes `C509` and `X509` (`C509AccountResponse` / `X509AccountResponse`, `C509NewOrderPayload` /
    `X509NewOrderPayload`, ...).
  - The scripts `acme-init.*.sql` moved from `x509/xipki-mgmt-cli` to `shared/xipki-mgmt-cli` of the setup.
- Gateway: the protocols are enabled per certificate format in `protocols` of `gateway.json`: `acme`, `cmp`, `est`,
  `rest` and `scep` for X.509, `c509acme`, `c509est` and `c509rest` for C509. `est` and `rest` no longer enable C509.
  Migration of a C509 gateway: replace `est` and `rest` by `c509est` and `c509rest`.
- ACME client commands of xipki-cli for X.509 and C509: `acme-enroll`, `acme-revoke`, `acme-key-change` and
  `acme-account-deactivate`. Without option JSON ACME (RFC 8555) with X.509 certificates, with `--c509` CBOR ACME with
  C509 certificates. The JSON ACME client is `org.xipki.acme.client.X509AcmeClient` in `pki-client`; both clients
  implement `org.xipki.acme.client.AcmeClient`. External account binding: `acme-enroll` options `--eab-kid` and
  `--eab-key` (base64url MAC key), `AcmeClient.setExternalAccountKey(kid, macKey)` (HMAC with SHA-256).
- `acme-enroll --dns-server <host:port>` (with `--challenge dns-01`): the command starts a DNS server (UDP) at this
  address that answers the TXT records of the challenges, and does not wait for the user. The ACME server must use it
  as resolver (`dnsResolvers`), e.g. in tests and closed environments.
- QA (xipki-qa): the lifecycle tests ACME (`qa/acme.script`, X.509 at `/acme/`, C509 with CBOR ACME at `/cacme/`):
  enrollment with dns-01 via `acme-enroll --dns-server`, revocation with the account key and with the key of the
  certificate, key change and account deactivation. The QA gateway has ACME enabled (dns-01 only, resolver
  `127.0.0.1:15353`, setting `acme.dns.port`), and the ACME database is initialized in `qa/qa.d/initdb.script`.
- Bugfix: setup: the ACME database configurations (`etc/acme/database/*/acme-db.properties`, and for C509
  `etc/c509-acme/database/*/acme-db.properties`) had `readOnly = true`, although the ACME gateway writes to this
  database; with drivers that apply it (e.g. MySQL), writes may fail. Removed; existing installations should remove it.
- Bugfix: ACME clients: over HTTP(S), the problem document of a 401 response (e.g. `unauthorized`,
  `externalAccountRequired`) was lost, the error showed only the HTTP status (`HttpURLConnection` in streaming mode).
- xipki-cli: the command `c509-ocsp-status` is merged into `ocsp-status`: C509 OCSP with the option `--c509`.
- Bugfix: ACME: POST-as-GET of the account URL (RFC 8555, Section 7.3) was answered with `malformed` instead of the
  account.
- Bugfix: ACME: a request with a wrong Content-Type is answered with 415 (Unsupported Media Type) instead of 400
  (RFC 8555, Section 6.2), and the media type is compared without parameters and case-insensitively, so that
  `application/jose+json;charset=utf-8` is accepted (JSON and CBOR ACME).
- CBOR ACME: a COSE_Key with a compressed EC point, an unknown curve or an unknown key type (in `kccs`, in the EAB CWT
  or in `oldKey`) is rejected with `badPublicKey` instead of `malformed`; only uncompressed EC points are accepted
  (draft-liao-acme-c509, RFC 9679 Section 4.2).
- CBOR ACME: the field `status` has the key 1 in all objects (draft-liao-acme-c509): Authorization `status` 1 and
  `identifier` 2 (swapped), Challenge `status` 1, `type` 2, `url` 3 (were 3, 1, 2). Not compatible with earlier builds.
- CBOR ACME: status values renumbered (draft-liao-acme-c509): `valid` 0, `pending` 1, `ready` 2, `processing` 3
  (were 3, 0, 1, 2); `invalid` 4 to `expired` 7 unchanged. Not compatible with earlier builds.
- Bugfix: ACME: after a key change, the old key still found the account until the next database sync, and a database
  lookup could replace the cached account by its older database copy. JSON and CBOR ACME.
- Bugfix: the ACME orders list of an account (`orders/<id>`) failed with HTTP 500 (wrong column in the SQL query).
- ACME, checked against RFC 8555 (JSON ACME) and draft-liao-acme-c509 (CBOR ACME), both formats unless noted:
  - External account binding (Section 7.3.4): new options `externalAccountRequired` and `eabKeys` (kid and base64url
    MAC key) in the ACME configuration. With `eabKeys` the binding is verified (MAC algorithm, kid, url/aud, MAC,
    account key), else it is ignored and no longer stored unverified. A missing binding is answered with 403
    `externalAccountRequired` if required, an invalid binding with 403 `unauthorized`; the directory has the
    configured `externalAccountRequired`.
    One account per kid: a binding whose kid is already bound to another account is rejected with 403
    `unauthorized`.
    The kid is stored in the new column `ACCOUNT.EAB_KID` (with index `IDX_ACCOUNT_EAB_KID`) of the ACME database;
    an ACME database created with an earlier 7.0.0 build must be re-created.
  - Bugfix: JSON ACME: the order, finalize, certificate, authorization and challenge resources of another account
    were accessible; they are answered with 404 as in CBOR ACME.
  - Bugfix: JSON ACME: POST-as-GET to a challenge started its validation (Section 7.5.1). In both formats a
    challenge of an authorization that is not pending is no longer started.
  - Bugfix: JSON ACME: error responses had no `Replay-Nonce` (Section 6.5).
  - Bugfix: a `url` (JSON) or `aud` (CBOR) that differs from the request URL, and a kid that differs from the account
    URL, are rejected with 403 `unauthorized` instead of 400 `malformed` (Section 6.4).
  - Bugfix: `badSignatureAlgorithm` includes the field `algorithms` (Section 6.2).
  - Bugfix: the authorization of a wildcard name has the identifier without `*.` and `wildcard` true (Sections 7.1.3
    and 7.1.4).
  - Bugfix: an account that holds valid authorizations for all DNS names of a certificate may revoke it, not only the
    account that issued it (Section 7.6).
  - Bugfix: 404 and 405 responses have a problem document (`malformed`) and a `Replay-Nonce`, e.g. GET to a resource
    other than the directory and newNonce (Sections 6.3 and 6.7).
  - Bugfix: POST-as-GET to the directory and newNonce is accepted (Section 6.3).
  - Bugfix: finalizing an invalid order is answered with `orderNotReady` instead of `unauthorized` (Section 7.4).
  - Bugfix: a CSR with the DNS identifier only in the commonName (no subjectAltName) is accepted (Section 7.4); the
    gateway adds the extension subjectAltName with this name to the certificate request.
  - Authorization deactivation (Section 7.5.2): POST `{"status": "deactivated"}` (CBOR: `{1: 6}`) to a pending or
    valid authorization; the order of a deactivated authorization becomes invalid unless it is already processing
    or valid. Other payloads are rejected with `malformed` instead of being ignored.
  - Bugfix: without terms of service, `termsOfServiceAgreed` false is accepted (Section 7.3); `termsOfServiceAgreed`
    is stored only if true.
  - Bugfix: terms of service not agreed is answered with 403 `userActionRequired` (was 401) and a header field
    `Link: <terms of service>;rel="terms-of-service"` (Section 7.3.3).
  - HTTP status of `unauthorized`: 403 instead of 401 for an account update asking for the status revoked, 403
    instead of 400 for a revocation signed with a key that does not match the certificate and for a certificate not
    issued through this ACME server (Section 7.6). Only a request of a deactivated or revoked account is answered
    with 401 (Section 7.3.6): HTTP clients and proxies may handle a 401 themselves and drop the problem document.
- The assemblies `xipki-setup` and `xipki-qa` contain the folders `x509`, `c509` and `shared`. Calling `prepare.sh` in
  `x509` or `c509` copies the files in `shared` to this folder, which then contains the complete installation.
- Protocol gateway
  - The gateway supports X.509 and C509. REST uses the URL prefix `/rest/` for X.509 and `/crest/` for C509.
    For EST, the URL determines the CA, and the CA determines the format.
    With an X.509 and a C509 CA server, configure `caServers` instead of `sdkClient` in `gateway.json`.
  - The gateway is deployed as `ROOT.war` (formerly `gw.war`) and serves the URLs
    `/acme/`, `/cmp/`, `/crest/`, `/est/`, `/rest/` and `/scep/` directly; `/.well-known/est/` and `/.well-known/cmp/` are aliases of `/est/` and `/cmp/`.
    The URLs with the prefix `/gw/` are no longer available.
  - The `RewriteValve` and `rewrite.config` of Tomcat are removed, so no configuration of the
    servlet container is needed.
- Base directory
  - `XipkiBaseDir` is removed, and the system property `XIPKI_BASE` is no longer used. No global base
    directory is put in front of relative paths any more.
  - The servlets take their base directory from the context parameter `xipki.basedir`. The
    default, `xipki`, is set in the `web.xml` of each web application. A relative value is
    resolved against the base directory of the servlet container: Tomcat, TomEE
    (`CATALINA_BASE`), Jetty (`JETTY_BASE`), WildFly, JBoss EAP (`jboss.server.base.dir`),
    GlassFish, Payara (`com.sun.aas.instanceRoot`); in other containers it must be absolute.
    It can be overridden in the container, e.g. in Tomcat's `conf/context.xml`:
    `<Parameter name="xipki.basedir" value="/path/to/xipki" override="false"/>`.
  - `setenv.sh` no longer sets `-DXIPKI_BASE`, and `server.xml` uses the relative keystore paths
    `xipki/keycerts/...`. With a separate `CATALINA_BASE`, the folder `xipki` must be under
    `CATALINA_BASE`.
  - A relative path in a configuration is resolved against the base directory only; the working
    directory is no longer tried first. This applies also to the file `.nonces` of the ACME gateway,
    to `etc/csr.json`, and to the path of an embedded H2 or HSQLDB database in a JDBC URL.
  - API: `FileOrBinary.readContent(String basedir)`, `FileOrValue.readContent(String basedir)`;
    `IoUtil.resolvePath(String basedir, String path)` (in `org.xipki.codec.util`) replaces
    `expandFilepath(String, boolean)` and `detectPath(String)`. `XipkiIoUtil` is removed, its methods
    are in `IoUtil`. `BatchReplace` moved from `org.xipki.util.io` to `org.xipki.util.misc`. `AuditService.init(ConfPairs, String basedir)` and
    `RequestorAuthenticator.init(String, String basedir)` take the base directory, so custom
    implementations must be adapted. `ServletFilter.initFilter(FilterConfig, String basedir)`.
- ACME gateway
  - dns-01 challenge: dnsjava replaced by a built-in stub resolver and DNSSEC validator
    (packages `org.xipki.dns` and `org.xipki.dns.dnssec`). The DNSSEC validation runs in the gateway as before, against the configured
    trust anchors, for positive answers only. Answers expanded from DNS wildcards or DNAME are
    rejected; DNSSEC algorithms 8, 10, 13, 14, 15 and 16 are supported.
  - If `dnsResolvers` is not set, the name servers of `/etc/resolv.conf` are used.
  - http-01 and tls-alpn-01: the host is resolved (A and AAAA) with the same DNS resolvers
    instead of the system resolver, so `/etc/hosts` is no longer used.
  - The file `dnssecTrustAnchorsFile` is reloaded when it has been changed (checked every
    minute), no restart is required.
- PKCS#11: fixed the check of HMAC signers, which rejected the mechanisms supported by the token and accepted
  the unsupported ones.
- OCSP client: the default length of the nonce is changed from 8 to 32 bytes. Use `--nonce-len`
  for a responder that does not accept this length, e.g. an older XiPKI responder with `maxLen` 32.
- OCSP responder
  - The configured `nonce.minLen` and `nonce.maxLen` now limit the length of the nonce itself.
    Previously the 2-byte header of its OCTET STRING was counted, so that e.g. with `maxLen` 32
    a nonce of 32 bytes was rejected. A value that is not one OCTET STRING is rejected as
    `malformedRequest`.
  - Malformed unsigned requests are rejected as `malformedRequest`: negative serial numbers,
    wrong tags, unexpected fields, children exceeding their parent and trailing data.
- SCEP: DES3 (DESede) is no longer supported. The gateway no longer offers the capability
  `DES3` and rejects requests encrypted with DES-EDE3-CBC (`badAlg`); the SCEP client uses AES
  only and fails if the CA does not support AES.
- Encrypted private keys exported as PEM (`ENCRYPTED PRIVATE KEY`) use PBES2 with
  PBKDF2-HMAC-SHA256 and AES-256-CBC instead of pbeWithSHAAnd3-KeyTripleDES-CBC.
- CA revocation
  - The audit event types of a CA are `revoke_ca`, `suspend_ca` (revocation with reason
    `certificateHold`) and `unsuspend_ca` (unrevocation). Previously a suspension was audited as
    `revoke_ca` and an unrevocation as `unrevoke_ca`.
  - The revocation of a CA is audited for every CA, not only for self-signed ones, with the
    status of the publication. Previously the revocation of a self-signed CA was audited as
    `FAILED` and logged the warning that the certificate does not exist, since the CA
    certificate is not in the table `CERT`.
- CMP client: a configuration without `ssl` works (defaults of the JDK); previously the client
  could not be initialized. `sendRequestorCert` defaults to `true` also when parsed, as the
  field and the shipped configurations.
- SCEP gateway: with one RA certificate for signature and encryption (no decryptor), GetCACert
  returns the RA certificate once; previously twice, so that the XiPKI SCEP client could not
  select it.
- Keypool (`fill-keypool`): the private keys were also stored in clear text in the column
  PUKDATA instead of the public keys, and the keypool generator could not use the keys.
  **Keypools filled with an earlier version contain the clear private keys: empty and refill
  them.** Also fixed a leaked database connection.
- CA system status: with `noLock`, a failed start is reported as `ERROR` instead of
  `LOCK_FAILED`.
- CA SDK: a re-enrollment with a CSR did not check the old certificate: unknown, revoked
  certificates and those of another issuer were renewed, and a requestor with only the
  permission to re-enroll could get new certificates for any CSR. The CMP, EST and REST
  gateways were not affected (no CSR for re-enrollment).
- `SdkClient`: `enrollCert`, `reenrollCert` and the variants with key generated by the CA pass
  on the error code and message of the CA instead of `SYSTEM_FAILURE`.
- `diff-digest`: comparing a CA database with an OCSP database failed in both directions (hash
  algorithm SHA1 instead of the `CERTHASH_ALGO` of the OCSP database, NullPointerException
  with the OCSP database as reference, padded `HASH` values).
- `diff-digest`: a difference of a certificate (revocation status, reason, time, hash) was not
  reported; the comparison of the CA stopped with "not of the same serialNumber".
- `diff-digest`: an error while reading the reference database could end the comparison without
  any message. If only revoked certificates are compared, the good certificates were reported as
  missing in the target database.
- `diff-digest`: the option `--ca-cert` had no effect, always all CAs were compared.
- Database import: the decrypted ZIP file remained in the parent folder of `--in-dir`, if it
  could not be unpacked, and an import from a folder whose path contains `..` or `.` failed.
- Password-based encrypted passwords (`PBE:`) with non-ASCII characters were decrypted to a
  wrong password.
- Audit type `embed`: entries could be lost if several threads logged at the same time.
- CA certificate profile: a profile with the extension STIR-TNAuthList could not be loaded, if
  `inRequest` is `optional`.
- CA configuration files: the conversion to a ZIP file failed with a NullPointerException, if
  the certificate of a signer is in a file. With several configuration files, the entries of
  `dbSchemas` that are not in the first file were ignored.
- CA with Oracle database: integers of the type NUMBER could not be read.
- OCSP store `ejbca-db`: after an error of the database, the store did not work again until the
  restart of the OCSP responder or a change of the CAs.
- OCSP store `ejbca-db`: `includes` and `excludes` of `caCerts` never matched a CA: with
  `includes`, the store had no CA, and `excludes` had no effect.
- Audit type `file-mac`: the service could not be started if the latest log file was empty, i.e.
  after a start without any audit entry on that day.
- Certificate profiles of the CA/Browser Forum: public domains which only end with the text of a
  domain for special use, e.g. `myexample.com`, were rejected, and the reverse domains
  (`in-addr.arpa`, `ip6.arpa`) were accepted.
- EST `serverkeygen`: the boundary of the multipart response could contain `/`, which is only
  allowed in a quoted parameter.
- `diff-digest`: if the comparison failed, the thread reading the reference database could remain,
  so that the command did not end.
- ACME client: a server that does not answer blocked the client forever. It now uses the default
  timeouts of the other HTTP clients.
- ACME with X.509 and C509 in one gateway: both saved their unused nonces in the file `.nonces`,
  the one closed last overwrote those of the other. The C509 ACME service now uses
  `.nonces-c509`.
- OCSP store with CRLs: a C509 CRL whose authority or certificate issuer is an X.509 name is
  rejected with a clear message instead of a NullPointerException.
- Simulated witness and mirror of Merkle Tree CAs: a CA that is created again with the same ID and
  a new key is accepted without restart, once its new certificate is in the directory. The state
  of its previous logs must be deleted.
- Simulated mirror: after an interrupted write (e.g. disk full), the entries added later could not
  be read any more. The incomplete entries are now removed.
- PKI Admin: if the owner of a new certificate cannot be saved, the certificate is revoked and
  the error contains its serial number. Formerly the certificate remained valid, but the user
  could not find it.
- PKI Admin: with a limit of less than 5 certificates per page, the list of the own certificates
  skipped certificates.
- PKI Admin: the enrollment of a CA certificate that was rejected by the parent CA stayed in the
  state `RESULT_UNKNOWN` forever. It can now be cancelled, after the administrator has confirmed
  that no certificate was issued.
- CA management: removing a CA with certificates or CRLs is rejected with a clear message
  (deactivate the CA instead) instead of a database error. Error messages of the management
  servlet are sent without line breaks (control characters replaced), at most 1000 characters.
- OCSP: an HTTP GET request with an invalid percent escape is answered with 400 instead of 500
  (and an error log entry with stack trace).
- CA SDK interface: the client certificate is checked before the request is decoded and the CA
  is looked up; an unauthenticated client gets 401 without information about the CAs.
- ACME: the method check of the servlet is removed (it was ineffective); the responder checks the
  method per command, HEAD for newNonce (RFC 8555 7.2) is kept.
- CMP: a request that is not a PKIMessage is logged as warning instead of error.
- CA management: every change of a CA, profile, requestor, signer, keypair generation or
  publisher (`ca-up`, `profile-up`, ..., management client, REST) kept a connection of the CA
  configuration database; when the pool was exhausted, all management operations failed after
  a timeout until restart.
- CA management shell
  - `enroll-cert`: the keystore / key file is saved next to the certificate (`--out` without
    its extension); previously the path was cut at its last dot (a dot in a directory name
    gave a wrong file, `--out` without dot failed after the certificate was issued).
  - `list-cert` (and the other date options): yyyyMMdd is accepted as documented.
  - `ca-up --ocsp-uri null` (and the other URI options with `null`) removes the URIs; previously
    they stayed unchanged. Via the management client / REST: the list `["null"]` removes them.
  - `convert-profile` removed: it only copied the file since the support of v1 profiles was
    removed.
- PKI client shell
  - `ocsp-status` prints `status=good` and `reason=<name>`; previously the debug text of the
    status / reason.
  - CMP enroll / update with PKCS#12 and the SCEP commands read the keystore once: without
    `--password` the password is asked once (was twice).
  - `cmp-update-p12` / `cmp-update-p11` certify the key of the keystore / token by default
    (`--embeds-publickey` defaults to true); previously the CA certified the key of the old
    certificate. `--no-embeds-publickey` keeps the old key. With PKCS#11 the option failed.
- QA shell: `ca-check` checks only the given URI lists and fails for a different certificate
  chain length; `publisher-check` checks only the given type / conf; `careq-check` compares the
  profiles as a set; `init-caqa` fails (exit code 1) if the initialization fails.
- Shells (xiutil): saving a file that exists fails if the question "replace?" is not answered
  (e.g. end of the input in a script); previously the content was saved to `tmp-<random>` in
  the current directory and the command reported success. A failed save no longer falls back to
  `tmp-<random>` either.
- HTTP client of the shells (`curl.json`, xiutil `DefaultCurl`): `hostConfs` is optional; an
  invalid configuration is reported with the file name, and for every request: previously the
  following requests were sent without the configured TLS settings. A TLS configuration of a
  host that cannot be initialized (e.g. missing trust anchor file) is an error; previously it
  was logged, and the requests to that host used the default TLS settings of the JDK.
- Security shell
  - `import-cert` into an existing keystore: a certificate whose common name equals that of an
    existing entry (aliases are case-insensitive) replaced that entry; it is added with the
    alias `<CN>-<n>`.
  - `secretkey-p12 --password <password>` is accepted; previously the option took no value and
    the command could only be used interactively.
  - `cert-info --subject` / `--issuer` and `crl-info --issuer` print the DN (e.g.
    `CN=a,O=b,C=DE`) instead of a multi-line debug text.
  - Several lines from a redirected standard input (password parts with `-k`, the repeated
    confirmations of `delete-key-p11`, `delete-objects-p11`, `delete-all-objects-p11`) are read
    one after the other; previously only the first line was read (NullPointerException, or
    nothing deleted).
  - The CLIs read the password configuration `xipki/security/password.cfg` (master password of
    `PBE:` passwords, `pbe-enc`, `pbe-dec`); previously it was ignored and the master password
    was asked in a dialog. The unused `password` block is removed from `xipki/etc/security.json`.
- OCSP store `ejbca-db`: a revoked CA whose revocation date is null in the CA data (`CAData`)
  is revoked at the time the store reads it; previously a `<long>` of a following key (e.g. the
  expiration time) was taken as revocation time.
- Certificate Transparency: the embedded SCT list was wrapped twice in an OCTET STRING, so that
  the SCTs of the certificates could not be read (RFC 6962 3.3). Certificates with SCTs issued
  with an earlier 7.0.0 snapshot have an unreadable SCT extension.
- Certificate Transparency: SCTs must be verifiable. An SCT of a CT log whose public key is not in
  `ctLog.keydir` is rejected (before: embedded unverified with a warning), and a CA with CT
  enabled does not start without public keys of CT logs. **Deployments using CT must put the
  public keys of their CT logs into the directory `ctLog.keydir`.**
- QA: the public keys of the dummy CT logs are copied to the CA (`prepare.sh`); the CT log URLs
  of the `qa.d` CAs point to the dummy logs (`ctlogrsa`, `ctlogec`).
- CA management
  - `listCertificates` without subject pattern, and `getDbSchemas`, failed with HTTP 500.
  - `getCert` returns the revocation information and the certificate profile; previously every
    certificate looked unrevoked to the management client and the mgmt shell.
  - A revoked CA can be read by the management client (`getCa`): the revocation information of
    the CA was written as JSON object but parsed as text.
  - `diff-digest-db` works on H2 and PostgreSQL: it ran SQL texts on a prepared statement.
  - The database tools no longer support CA databases with a schema version below 7 (xipki before
    6.0.0).
  - A missing DBSCHEMA entry `X500NAME_MAXLEN` is 350 also in the OCSP publisher and the database
    tools; previously the publisher was not loaded and export / import failed.
  - The type of the names in a requested extension SubjectInfoAccess must be allowed by the profile. Previously only
    the access method was checked.
  - A request without SubjectAlternativeName for a CABForumBR profile is rejected with `BAD_CERT_TEMPLATE`
    instead of `SYSTEM_FAILURE`.
- Certificate profiles
  - A requested notBefore is used if it is not in the past (with `notBeforeTime` as offset, e.g.
    `current`). Previously the current time was used.
  - The order of `signatureAlgorithms` is kept: the CA signs with the first algorithm it
    supports. Previously the order was lost.
  - CA/B Forum (`certDomain` `CABForumBR`) CA certificates require organization and country in
    the subject, as intended. Previously only the commonName was checked.
  - An RDN with `toSAN` requires the extension SubjectAlternativeName (clear error message);
    with SubjectAlternativeName but without `modes`, all modes are allowed. Previously both
    cases failed with a NullPointerException.
  - Own extensions in subclasses of `XijsonCertprofile`: the protected methods
    `initExtraExtension` and `getExtraExtensions` are called for the extensions the xijson
    profile cannot process. The QA profile `certprofile-extended.json` (extension `1.2.3.4.1`) needs
    such a subclass; the test class `ExtendedCertprofile` is an example.
- CMP (CA, gateway and client)
  - Fixed #405: with confirmCert=true, confirmed certificates were revoked if not signed
    with SHA-1, because certHash was always compared with SHA-1.
    The certHash is now verified as specified in RFC 9810, section 5.3.18: with the
    hash algorithm in the field hashAlg of CertStatus, otherwise with the hash algorithm
    of the certificate signature (SHA-512 for Ed25519, SHAKE256 for Ed448). For ML-DSA
    and composite ML-DSA, the field hashAlg is required.
  - certConf with a certHash that does not match is answered with an error.
  - The CMP client computes certHash in the same way. For ML-DSA (SHAKE256) and composite
    ML-DSA (SHA-512), the field hashAlg is set.
- Certificate profiles (#404): the values of the extensions SubjectKeyIdentifier,
  AuthorityKeyIdentifier, IssuerAltName, AuthorityInfoAccess, CRLDistributionPoints, FreshestCRL
  and SignedCertificateTimestampList are computed by the CA; values in the request are ignored. A
  certprofile defining a constant value for one of these extensions, or for BasicConstraints,
  KeyUsage, ExtendedKeyUsage, OCSP NoCheck and CertificatePolicies, is rejected.
- IssuerAltName (#404), X.509 and C509, e.g. for the IACA (root CA without SubjectAltName) and the Document Signer
  certificates of ISO/IEC 18013-5:
  - The SubjectAltName of a CA can be configured with the key `SAN` in the extraControl of the CA, as GeneralName
    entries in the form [tag]value separated by `|`, e.g. `SAN=[uri]https://iaca.example.org|[rfc822]pki@example.org`.
    It overrides the extension SubjectAltName of the CA certificate and is used as the IssuerAltName of the
    certificates issued by the CA (not of the root CA certificate). Invalid values are rejected when the CA is added,
    changed or generated.
  - Root CA generation (`gen-rootca --san`, `genSelfIssued.subjectAltNames` of `load-conf`): the entries go to the
    extensions SubjectAltName and IssuerAltName of the root CA certificate, if present in the certprofile; with
    IssuerAltName but without SubjectAltName in the certprofile (IACA) only to IssuerAltName.
  - A required IssuerAltName that cannot be added (the CA has no SubjectAltName) fails the enrollment. Previously the
    extension was omitted.
  - QA: the expected SubjectAltName of an issuer can be configured with the field `subjectAltNames`. Bugfix: an
    optional IssuerAltName was expected if the checked certificate had a SubjectAltName, instead of the issuer.
- KeyUsage
  - Fixed #406: ML-KEM and composite ML-KEM certificates may have only keyEncipherment
    (RFC 9935, draft-ietf-lamps-pq-composite-kem), X25519 and X448 certificates only
    keyAgreement, encipherOnly and decipherOnly (RFC 8410). Other key usages are removed
    if optional; if required, the enrollment is rejected. Applies to X.509 and C509.
  - certprofiles: corrected the key usages for ML-KEM, composite ML-KEM, X25519 and X448
    keys, also in the shipped certprofile-tls.json, certprofile-tls-c.json and
    certprofile-smime.json.
- QCStatements (X.509)
  - Added support of the QCStatement QcPSB (0.4.0.194126.1.3, ETSI TS 119 412-6 V1.2.1),
    configured with statementValue.qcPsb (countryOfLegislation, authSourceIdentification,
    legislationIdentification) or a constant, or taken from the request if no value is
    configured. countryOfLegislation must be an ISO 3166 alpha-2 country code or 'EU'.
  - QcPSB in the request is validated before issuing, also if the extension
    QCStatements is copied from the request.
- Dependencies
  - dnsjava: removed
  - bouncycastle (bcutil, bcpkix, bcprov): removed
  - postgresql: removed
  - jline: 4.4.1   -> 4.4.8
  - h2:    2.4.240 -> 2.5.252
  - slf4j: 2.0.18  -> 2.0.20

## 6.7.1
- Release date: 2026/09/07
- All components
  - bouncycastle: use only the lts8on jars, remove the fips jars.
- xipki-ca
  - Added native support of RFC 5280 extensions
    - Subject Directory Properties (2.5.29.9)
  - Added native support of otherName types in the SubjectAltNames extension
    - RFC 4108
      - id-on-hardwareModuleName (1.3.6.1.5.5.7.8.4)
    - RFC 9598
      - id-on-SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9)
    - I-D.ietf-lamps-macaddress-on-07
      - id-on-MACAddress (1.3.6.1.5.5.7.8.12)
  - Added native support of Microsoft proprietary extensions
    - Certificate Template Name (1.3.1.6.1.311.20.2)
    - Certificate Template Information (1.3.1.6.1.311.21.7)
    - Security Identifier (SID, 1.3.1.6.1.311.25.2)
  - Added native support of China GM/T 0015-2023 extensions
    - Resident Identity Card Number (1.2.156.10260.4.1.1.1)
    - Passport Number (1.2.156.10260.4.1.1.2)
    - Social Insurance Number (1.2.156.10260.4.1.2)
    - Unified Social Credit Code  (1.2.156.10260.4.4)
  - Added native support of SPDM extensions and key purposes
    - OtherName Types
      - DMTF-device-info (1.3.6.1.4.1.412.274.1)
    - Extensions
      - SPDM-Extension (1.3.6.1.4.1.412.274.6)
    - Key Purposes (in the extension Extended Key Usage)
      - DMTF-eku-responder-auth (1.3.6.1.4.1.412.274.3)
      - DMTF-eku-requestor-auth (1.3.6.1.4.1.412.274.4)
  - Added native support of Qualified Certificates Profile (RFC 3739)
    - Subject Directory Attributes
      - dateOfBirth  (1.3.6.1.5.5.7.9.1)
      - placeOfBirth (1.3.6.1.5.5.7.9.2)
      - gender       (1.3.6.1.5.5.7.9.3)
      - countryOfCitizenship (1.3.6.1.5.5.7.9.4)
      - countryOfResidence   (1.3.6.1.5.5.7.9.5)
  - Added native support of RPKI (RFC 3779) extensions
    - IPAddrBlocks    (1.3.6.1.5.5.7.1.7)
    - IPAddrBlocksV2  (1.3.6.1.5.5.7.1.28)
    - ASIdentifiers   (1.3.6.1.5.5.7.1.8)
    - ASIdentifiersV2 (1.3.6.1.5.5.7.1.29)
  - Added native support of STIR (RFC 8226) extensions
    - TNAuthList          (1.3.6.1.5.5.7.1.26)
    - JWTClaimConstraints (1.3.6.1.5.5.7.1.27)
  - Added native support of RFC 9608 extensions
    - noRevAvail (2.5.29.56)
  - Added native support of BRSKI (RFC 8995) extensions
    - MASA-URL (1.3.6.1.5.5.7.1.32)
  - Added native support of TCG DICE / Caliptra extensions and key purposes
    - Extensions
      - dice-ueid (2.23.133.5.4.4)
    - Key Purposes (in the extension Extended Key Usage)
      - tcg-dice-kp-identityInit (2.23.133.5.4.100.6)
      - tcg-dice-kp-identityLoc  (2.23.133.5.4.100.7)
      - tcg-dice-kp-attestInit   (2.23.133.5.4.100.8)
      - tcg-dice-kp-attestLoc    (2.23.133.5.4.100.9)
      - tcg-dice-kp-assertInit   (2.23.133.5.4.100.10)
      - tcg-dice-kp-assertLoc    (2.23.133.5.4.100.11)
      - tcg-dice-kp-eca          (2.23.133.5.4.100.12)
  - Added native support of TCG Platform Certificate Profile
    - OtherName Types
      - TCG-platformIdentifier (2.23.133.5.1.8)
    - Subject Directory Attributes
      - TCG-PlatformSpecification        (2.23.133.2.17)
      - TCG-CredentialSpecification      (2.23.133.2.23)
      - TCG-CredentialType               (2.23.133.2.25)
      - TCG-PreviousPlatformCertificates (2.23.133.2.26)
      - TCG-TbbSecurityAssertions-v3     (2.23.133.2.27)
      - TCG-CryptographicAnchors         (2.23.133.2.28)
      - TCG-PlatformOwnership            (2.23.133.2.29)
      - TCG-ManufacturingAssertions      (2.23.133.2.30)
      - TCG-PlatformConfiguration-v3     (2.23.133.5.1.7.3)
      - TCG-PlatformConfigUri-v3         (2.23.133.5.1.7.4)
  - Added native support of CSA Matter RDN attributes
    - matter-node-id   (1.3.6.1.4.1.37244.1.1)
    - matter-firmware-signing-id (1.3.6.1.4.1.37244.1.2)
    - matter-icac-id   (1.3.6.1.4.1.37244.1.3)
    - matter-rcac-id   (1.3.6.1.4.1.37244.1.4)
    - matter-fabric-id (1.3.6.1.4.1.37244.1.5)
    - matter-noc-cat   (1.3.6.1.4.1.37244.1.6)
    - matter-vvs-id    (1.3.6.1.4.1.37244.1.7)
    - matter-oid-vid   (1.3.6.1.4.1.37244.2.1)
    - matter-oid-pid   (1.3.6.1.4.1.37244.2.2)
  - Added native support of Car Connectivity Consortium Digital Key Extensions
    - CCC-K-VehicleCert       (1.3.6.1.4.1.41577.5.1)
    - CCC-F-ExternalCACert    (1.3.6.1.4.1.41577.5.2)
    - CCC-E-InstanceCACert    (1.3.6.1.4.1.41577.5.3)
    - CCC-H-EndpointCert      (1.3.6.1.4.1.41577.5.4)
    - CCC-P-VehicleOEMEncCert (1.3.6.1.4.1.41577.5.5)
    - CCC-Q-VehicleOEMSigCert (1.3.6.1.4.1.41577.5.6)
    - CCC-DeviceEncCert       (1.3.6.1.4.1.41577.5.7)
    - CCC-VehicleIntermediateCert     (1.3.6.1.4.1.41577.5.8)
    - CCC-J-VehicleOEMCACert          (1.3.6.1.4.1.41577.5.9)
    - CCC-M-VehicleOEMCACert          (1.3.6.1.4.1.41577.5.10)
    - CCC-R-CertificationBodyCert     (1.3.6.1.4.1.41577.5.14)
    - CCC-S-SBxDKisIntermediateCACert (1.3.6.1.4.1.41577.5.15)
    - CCC-T-SBxDKisIntermediateCACert (1.3.6.1.4.1.41577.5.16)
    - CCC-U-SBxDKisRootCACert         (1.3.6.1.4.1.41577.5.17)
- Dependencies
  - bcprov-lts8on:    2.73.10 -> 2.73.12.1
  - bcutil-lts8on:    2.73.10 -> 2.73.12
  - bcpkix-lts8on:    2.73.10 -> 2.73.12
  - dnsjava:          3.6.4   -> 3.6.5
  - hikaricp:         7.0.2   -> 7.1.0
  - jline:            4.0.9   -> 4.4.1
  - mariadb jdbc:     3.5.7   -> 3.5.10
  - postgres jdbc:    42.7.10 -> 42.7.13

## 6.7.0
- Release date: 2026/03/28
- xipki-gateway
  - Harden ACME
- xipki-cli and xipki-mgmt-cli
  - Replaced karaf with picocli + jline
- Dependencies
  - bc-fips: 2.0.1 -> 2.1.2
  - bcutil-fips: 2.0.5 -> 2.1.5
  - bcpkix-fips: 2.0.10 -> 2.1.10
  - karaf: removed
  - jline: 4.0.9 (new)
  - picocli: 4.7.7 (new)

## 6.6.0
- Release date: 2026/03/15
- All components:
  - Added support of issuing certificate with ML-DSA signature.
  - Added support of issuing certificate with composite ML-DSA signature
    (specified in draft-ietf-lamps-pq-composite-sigs).
  - Added support of issuing certificate with ML-DSA, and ML-KEM public keys
  - Added support of issuing certificate with composite MLDSA public keys
    (specified in draft-ietf-lamps-pq-composite-sigs)
  - Added support of issuing certificate with composite MLKEM public keys
    (specified in draft-ietf-lamps-pq-composite-kem)
  - Changed (simplified) the format of certificate profiles (v2). The old
    certificate profiles (v1) can still be used.
  - Use own JSON and CBOR parser and writer
  - Use own PKCS#11 JNI library.
  - Update servlet from 3.1.0 to 5.0:
    - remove support of tomcat 8 and tomcat 9
  - Dependencies Update
    - OSGi blueprint: removed
    - ipkcs11wrapper: removed
    - zip4j:          removed
    - jackson:        removed
    - log4j:          removed
    - hikaricp:       4.0.3 -> 7.0.2
    - karaf:          4.4.4 -> 4.4.8
    - dnsjava:        3.5.3 -> 3.6.4
    - slf4j:          1.7.3 -> 2.0.17
    - jdbc drivers
      - mariadb:      3.3.0   -> 3.5.7
      - postgresql:   42.7.0  -> 42.7.9
      - h2:           2.2.224 -> 2.4.240
    - bouncycastle:  1.77 -> 2.73.10-lts and v2.0.x-fips

## 6.5.3
- Release date: 2024/01/01
- Gateway
  - Bugfix: fixed bug "Cannot update an existing certificate over CMP"
  - Add new REST APIs to re-key certificates.
- MGMT-CLI (Management Client)
  - Check whether database for caconf is empty before importing.

## 6.5.2
- Release date: 2023/12/13
- All Components
  - Add script to customize host and port of tomcat instances, passwords, etc.
  - Audit: use Map<String, String> instead String to configure audit.
- Gateway
  - Merge gateway wars to gateway.war.
- MGMT-CLI (Management Client)
  - Add demo scripts.
  - Command ca:ca-info: prints also the associated publishers, profiles and requestors.
- Dependencies
  - dnsjava: 3.5.2 -> 3.5.3

## 6.5.1
- Release date: 2023/12/02
- CA, OCSP, Gateway, HSM Proxy
  - Add script to copy files automatically.

## 6.5.0
- Release date: 2023/11/26
- All Components
  - No demo keys and certificates will be delivered.
  - Simplified password configuration.
- CA
  - Change the location of file 'calock'.
  - Add configuration of reverseProxyMode.
  - Add support of file-based CA configuration.
  - Unified message format of CA configuration in CA management API and Database Ex-/Import.
  - Remove support of database with DBSCHEMA.VERSION <= 8 (XiPKI v6.3.0 and less).  
    Use MGMT-CLI to export-then-import databases.
- OCSP
  - Add configuration of reverseProxyMode.
  - Remove the management interface (not necessary)
- Gateway
  - Add configuration of reverseProxyMode.
- HSM Proxy
  - New component introduced in this version.
- Dependencies
  - xipki ipkics11wrapper:  1.0.7   -> 1.0.8
  - xipki commons:          6.3.1   -> 6.3.2
  - bouncycastle:           1.76    -> 1.77
  - jdbc driver postgresql: 42.6.0  -> 42.7.0
  - jdbc driver mariadb:    3.2.0   -> 3.3.0
  - jdbc driver h2:         2.2.220 -> 2.2.224

## 6.4.0
- Release date: 2023/10/15
- CA
  - Feature: encode the requests and responses between gateway and ca-server in CBOR format (was JSON).
  - Feature: extend Properties to use the place-holder ${env:name} for environment and ${sys:name} for system property.
  - Feature: add limitation to the name of CA, publisher, requestor, cert profile, signer, and alias of CA.
  - Feature: add support of constant value of types PrintableString, UTF8String, INTEGER, BIT STRING and OCTET STRING.
  - Feature: add limitation to the name of CAs, signers, publishers, requestors, and certificate profiles.
  - Feature: allow the use of aliases for certificate profiles in a CA.
  - Add support of tomcat 10+
- OCSP
  - Feature: extend Properties to use the place-holder ${env:name} for environment and ${sys:name} for system property.
  - Add support of tomcat 10+
- Gateway
  - Feature: add support of ACME with challenge types dns-01, http-01 and tls-alpn-01
  - Feature: encode the requests and responses between gateway and ca-server in CBOR format (was JSON).
  - Feature: extend Properties to use the place-holder ${env:name} for environment and ${sys:name} for system property.
  - Feature: add support of short URLs in EST, REST and SCEP gateways.
  - Add support of tomcat 10+
- CLI
  - N/A
- MGMT-CLI (Management Client)
  - N/A
- Dependencies
  - Replace JSON parser gson with jackson.
  - Bouncycastle: 1.73 -> 1.76
  - ipkcs11wrapper: 1.0.5 -> 1.0.7
  - log4j: 2.19.0 -> 2.20.0
  - mariadb-java-client: 3.1.4 -> 3.2.0
  - slf4j: 1.7.32 -> 1.7.36

## 6.3.0
- Release date: 2023/04/29
- CA
  - Do not check the uniqueness of serial number in database if it contains
    at least 95 random bits.
  - Fixed bug "the scheduled generation of CRLs does not work".
  - Split the database of CA to 2 databases: 1 only for the CA's
    configuration, and 1 for the generated certificate and CRLs.
    Note: software of this version works also with databases of versions
    between 6.0.0 and 6.2.x.
- OCSP
  - N/A
- Gateway
  - N/A
- CLI
  - N/A
- MGMT-CLI (Management Client)
  - N/A
- Dependencies
  - ipkcs11wrapper: 1.0.4 --> 1.0.5
  - bouncycastle: 1.72 --> 1.73
  - replace tinylog with log4j2 v2.19.0.
- Misc
  - Compared to 6.2.0, there is only one ZIP-file for all software components.
  - Source: the modules audit, audit-extra, datasource, password, security,
    shell-base, util, xipki-tomcat-password have beed moved to
    [xipki/commons](https://github.com/xipki/commons/).

## 6.2.0
- Release date: March 26, 2023
- CA
    - Extend the entities to generate CRLs from master CAs to all CAs.
    - Rewritten the PKCS#11 code.
- OCSP
    - Rewritten the PKCS#11 code.
- CLI
    - Support PBE-encrypted password in the karaf shell.
    - Support PBE-encrypted password in the SSL configuration.
    - Rewritten the PKCS#11 code.
    - Add missing letters in SecurePasswordInputPanel.
- MGMT-CLI (Management Client)
    - Support PBE-encrypted password in the karaf shell.
    - Support PBE-encrypted password in the SSL configuration.
    - Rewritten the PKCS#11 code.
    - Add missing letters in SecurePasswordInputPanel.
- DB Tool
    - N/A
- Dependencies
    - Replace jpkcs11wrapper v1.0.0 by ipkcs11wrapper v1.0.4.
    - tinylog: 2.6.0 --> 2.6.1
    - JDBC driver postgresql: 42.5.3 --> 42.6.0
    - JDBC driver mariadb: 3.1.2 --> 3.1.3
    - zip4j: 2.11.3 --> 2.11.5

## 6.1.0
- Release date: February 5, 2023
- CA
    - Use SQL scripts instead the Liquibase XML file to initialize the database
    - Rewritten the PKCS#11 code
- OCSP
    - Use SQL scripts instead the Liquibase XML file to initialize the database
    - Rewritten the PKCS#11 code
- CLI
    - Rewritten the PKCS#11 code
- MGMT-CLI (Management Client)
    - Add command ca:sql to execute SQL scripts.
- DB Tool
    - Removed. Merged to MGMT-CLI.
- Dependencies
    - Removed dependency liquibase.
    - Replace fastjson by gson
    - Replace sunpkcs11-wrapper by jpkcs11wrapper
    - apache-karaf: 4.3.7 --> 4.4.3
    - tinylog: 2.5.0 --> 2.6.0
    - JDBC driver mariadb-java-client:  2.7.6 --> 3.1.2
    - JDBC driver postgresql: 42.4.2 --> 42.5.3

## 6.0.0
- Release date: October 15, 2022
- CA
  - CA communicates only with RA over RESTful API with mutual TLS.
  - Remove the support of protocols CMP and SCEP with CA.
  - Add support of EST.
  - Add protocol proxies (RA) for different protocols CMP, SCEP, EST and RESTful API.
  - Change the database schema of CA.
  - Reduce the minimal interval to generate CRL from 1 day to 1 hour.
  - Add integrity protection of the audit entries.
  - Add feature to save the keypair generated by the CA (in encrypted form).
  - Add feature to generate keypair in software token, in hardware token, or from keypool (database).
- OCSP
  - N/A
- CLI
  - Add option to encrypt the database export result.
  - Remove support of JDK 8.
- MGMT-CLI (Management Client)
  - Add new module mgmt-cli (was part of the module cli)
- DB Tool
  - N/A
- Dependencies
  - Bouncycastle from 1.70 to 1.72
  - Fastjson from 1.2.79 to 1.2.83
  - Liquibase fom 4.7.1 to 4.15.0
  - Tinylog from 2.3.2 to 2.5.0
  - H2 jdbc driver from 1.4.200 to 2.1.214
  - MariaDB jdbc driver from 2.7.5 to 2.7.6
  - PostgreSQL jdbc drive from 4.2.24 to 42.2.24 to 42.4.2

## 5.3.15
- Release date: February 12, 2022
- CA
  - Add support of JDK 17
  - Add option to control whether to save certificates in the database.
  - Add option sql.type to use database other than pre-defined types
  - Customize behaviour for ncipher HSM and smartcard-based HSM
  - Allow the specification of Utimaco's vendor user `CKU_CS_GENERIC`
  - Add license mechanism
  - Embed the bouncycastle jars in the installation binary
- OCSP
  - Add support of JDK 17
  - Allow configuration of sign algorithms not matching keys
  - Add option sql.type to use database other than pre-defined types
  - Customize behaviour for ncipher HSM and smartcard-based HSM
  - Allow the specification of Utimaco's vendor user `CKU_CS_GENERIC`
  - Add license mechanism
  - Embed the bouncycastle jars in the installation binary
  - Use h2-database for OCSP cache and CRL by default (can be configured to other database type)
- CLI
  - Add support of JDK 17
  - Correct the configuration of sslTruststorePassword
  - Customize behaviour for ncipher HSM and smartcard-based HSM
  - Allow the specification of Utimaco's vendor user `CKU_CS_GENERIC`
- DB Tool
  - Add support of JDK 17
  - Add option sql.type to use database other than pre-defined types
- Dependencies
  - Update liquibase 3.10.3 to 4.7.1, pkcs11-wrapper from 1.4.8 to 1.4.9, karaf from 4.2.14 to 4.2.15 (jdk8) and 4.3.6.

## 5.3.14
- Release date: December 24, 2021
- CA
  - Feature: Include postgres jdbc driver in the binary.
  - Feature: Deprecate the use of CertPublisher.isAsyn().
  - Feature: Add support of SM2 in unprofessional HSMs.
  - Feature: Generating self-signed certificate requires now only subject instead of CSR.
  - Feature: Allow the per-HSM configuration of the vendor mechanisms.
  - Feature: Use id-certProfile defined in CMPv3 instead of xipki's customized method to specify the certificate profile.
  - Feature: Extend the certificate profile to specify the behaviour of notAfter (STRICT, CutOff, BY_CA).
- OCSP
  - Feature: Allow the per-HSM configuration of the vendor mechanisms.
  - Feature: Add option to control maxNextUpdatePeriod in OCSP response.
  - Feature: Reduce the column size of OCSP response in the OCSP cache database.
- CLI
  - Feature: Allow the per-HSM configuration of the vendor mechanisms.
- DB Tool
  - N/A
- Dependencies
  - Update karaf 4.2.11 to 4.2.14, bouncycastle 1.69 to 1.70, slf4j from 1.7.25 to 1.7.32, pkcs11-wrapper from 1.4.7 to 1.4.8, fastjson 1.2.76 to 1.2.79

## 5.3.13
- Release date: June 20, 2021
- CA
  - Bug fix: Fix NullPointerException if no SubjectKeyIdentifier mode is configured in CertProfile.
  - Feature: In PKCS#11 emulator, use AES_GCM instead of PBE to encrypt the secret/private keys
  - Feature: Rename the binary from ca-war-*.zip to xipki-ca-*.zip
- OCSP
  - Feature: In PKCS#11 emulator, use AES_GCM instead of PBE to encrypt the secret/private keys
  - Feature: Rename the binary from ocsp-war-*.zip to xipki-ocsp-*.zip
- CLI
  - Feature: Exclude the original bouncycastle jars delivered in karaf.
  - Feature: In PKCS#11 emulator, use AES_GCM instead of PBE to encrypt the secret/private keys
- DB Tool
  - Feature: Rename the binary from dbtool-*.zip to xipki-dbtool-*.zip
- Dependencies
  - N/A

## 5.3.12
  - Release date: June 20, 2021
  - CA
    - Bug fix: Fix file path bug in Windows
    - Bug fix: In CMP, Use NULL Sender if MAC is used to protect the message
    - Bug fix: Fixed incorrect behaviour of extra-control
    - Feature: Add support of certificates signed with SHAKE128WITHRSAPSS, SHAKE256WITHRSAPSS, ECDSAWITHSHAKE128 and ECDSAWITHSHAKE256.
    - Feature: Allow the configuration of signature algorithm *withRSAandMGF1 with *withRSAPSS.
    - Feature: Allow the configuration of method to compute SubjectKeyIdentifier
    - Feature: Reduce the minimal size of serial number from 9 to 1
    - Feature: Allow the derivation of subject field from the SubjectPublicKeyInfo
    - Feature: Allow sending certchain in CMP and SCEP response
    - Feature: Allow generating random serial number for self-signed certificate
  - OCSP
    - Feature: Better Hash Algorithm's Parameters (ASN.1)
    - Feature: Allow configuration of signature algorithm *withRSAandMGF1 with *withRSAPSS.
  - CLI
    - Bug fix: Fixed ClassNotFoundException for JDBC classes.
    - Bug fix: Fixed incorrect behaviour of extra-control
    - Feature: Allow configuration of signature algorithm *withRSAandMGF1 with *withRSAPSS.
    - Feature: Set the default type of cert profile of ca:profile-add to xijson.
    - Feature: Add commands xi:osinfo, xi:file-exists, xi:datetime, xi:key-exists-p11.
  - DB Tool
    - N/A
  - Dependencies
    - Bump bouncycastle from 1.68 to 1.69
    - Bump apache-karaf from 4.2.9 to 4.2.11
    - Bump hikaricp from 3.4.5 to 4.0.3
    - Bump fastjson from 1.2.73 to 1.2.76
    - Bump fastjson from 2.1.2 to 2.3.2
    - Bump liquibase from 3.6.3 to 3.10.3.

## 5.3.11
  - Release date: Dec 24, 2020
  - CA
    - Split large java classes
    - Changed max. validity of CAB EE cert: 825 -> 397
    - Simplified the SQL queries
    - Added expiredCertsOnCrl extension if expired certificates in contained in CRL
    - Do not remove revoked but expired certs
    - Bump bouncycastle from 1.66 to 1.68
  - OCSP
    - Split large java classes
    - Simplified the SQL queries
    - Bump bouncycastle from 1.66 to 1.68
  - CLI
    - Split large java classes
    - Bump bouncycastle from 1.66 to 1.68
  - DB Tool
    - Split large java classes

## 5.3.10
  - Release date: Oct 7, 2020
  - CA
    - Fixed "Duplicate primary key ID" database error in some cluster databases. #186
    - Added option to control whether to include the expired certificate. #188
    - Add a dummy CRLEntry in an indirect CRL without revoked certificates to contain the certificate's issuer name. #189
    - Removed table DELTACRL_CACHE. Use better method to generate the delta CRL.
    - Removed generation of CRL with only CA or EE certs, this feature will not be used in usual.
    - Removed support of custom extension xipki-authorizationTemplate
    - Removed unsupported options duplicate-subject and duplicate-key
    - Removed xipki custom request extension cmpRequestExtensions (1.3.6.1.4.1.45522.1.3)
  - OCSP
    - Fixed "Duplicate primary key ID" database error in some cluster databases. #186
  - CLI
    - N/A
  - DB Tool
    - N/A

## 5.3.9
  - Release date: Aug 9, 2020
  - CA
    - Relax FQDN check
    - Handle the file calock correctly
    - Fixed #179 handle requestor name case-insensitive
    - Fixed #180 CA cannot process certificate request (CA generate keypair) via REST service
    - Removed support of audit over syslog (not needed)
    - Removed support of yubikey token (not tested)
    - Use tinylog instead log4j2
  - OCSP
    - Removed support of yubikey token (not tested)
    - Use tinylog instead log4j2
  - CLI
    - Removed support of yubikey token (not tested)
    - Use tinylog instead log4j2
  - DB Tool
    - New module introduced.

## 5.3.8
  - Release date: Jul 09, 2020
  - CA
    - Fixed BUG: Set extension critical if contains key-purpose timeStamping
    - Fixed Bug: add extension deltaCRLIndicator to DeltaCRL
    - Verify SCT before adding it to the cert
    - Unify the use of X.509 certificate and CRL
    - Add validation of IPv6 address
    - Log software version
    - Remove the CA controls DUPLICATE_{KEY|SUBJECT}
    - For pre-defined DSA parameters, using Pi as seed
    - Check pathLenConstraint before issuing certificate
    - Use tagNo or tagName to identify a SAN tag in a certificate request
    - accept also PEM encoded CSR in rest servlet
  - OCSP
    - Unify the use of X.509 certificate and CRL
    - Log software version
    - Use generatedAt instead thisUpdate for OCSP cache
  - CLI
    - Unify the use of X.509 certificate and CRL
    - For pre-defined DSA parameters, using Pi as seed
    - Add default value to slot, better usage for the param id

## 5.3.7
  - Release date: Mar 15, 2020
  - CA
    - Make XIPKI_BASE configurable.
    - Do not set the highest bit, increase the dflt bit length from 127 to 159 of serial numbers
    - Use overlap.days instead overlap.minutes to control the overlap in CRL
    - Update hikaricp 3.4.1 to 3.4.2, fastjson 1.2.62 to 1.2.66.
  - OCSP
    - Make XIPKI_BASE configurable.
    - Fixed #447 OCSP-server cannot parse CRLs without revoked certificates.
    - Corrected type from 'ejbca' to 'ejbca-db' in the configuration file.
    - Fixed #148 Ocspd ignores the folder certs in case of CRL as source in ocspd.
    - Use bytes instead of bits to specify the length of serial number.
    - Change fullcrl.intervals from 1 to 7.
    - Fixed #154 OCSP server cannot answer request with unknown extension.
    - Update hikaricp 3.4.1 to 3.4.2, fastjson 1.2.62 to 1.2.66.
  - CLI
    - Better print of time in the benchmark test
    - Update karaf 4.2.7 to 4.2.8, hikaricp 3.4.1 to 3.4.2, fastjson 1.2.62 to 1.2.66.

## 5.3.6
  - Release date: Jan 7, 2020
  - CA
    - BUG: Fixed #134 The issuerCertIssuer in the extension AKI is not set correctly
    - Better handle of proxyed TLS connection
    - Removed the support of insecure JKS keystore
  - OCSP
    - BUG: Fixed NPE
    - BUG: Fixed #137: set OCSP extension extendedRevoke to not critical
    - BUG Fixed #140: OCSP response cacher saves time in (incorrect) milliseconds instead of (correct) seconds.
    - Better handle of proxyed TLS connection
    - Removed the support of insecure JKS keystore
    - Changed the mode in ocsp-responder.json from RFC6960 to RFC2560 (configurable)
    - #138 Set the extension nonce in OCSP response as NOT critical
    - Include extn extendedRevoke only if unknown marked as revoked
  - CLI
    - Removed the support of insecure JKS keystore

## 5.3.6
  - Release date: Jan 7, 2020
  - CA
    - BUG: Fixed #134 The issuerCertIssuer in the extension AKI is not set correctly
    - Better handle of proxyed TLS connection
    - Removed the support of insecure JKS keystore
  - OCSP
    - BUG: Fixed NPE
    - BUG: Fixed #137: set OCSP extension extendedRevoke to not critical
    - BUG Fixed #140: OCSP response cacher saves time in (incorrect) milliseconds instead of (correct) seconds.
    - Better handle of proxyed TLS connection
    - Removed the support of insecure JKS keystore
    - Changed the mode in ocsp-responder.json from RFC6960 to RFC2560 (configurable)
    - #138 Set the extension nonce in OCSP response as NOT critical
    - Include extn extendedRevoke only if unknown marked as revoked
  - CLI
    - Removed the support of insecure JKS keystore

## 5.3.5
  - Release date: Nov 5, 2019
  - CA
    - Upgrade bcprov-jdk15on and bcpkix-jdk15on to 1.64
    - Fixed bug #128 "CA cannot start with NULL CMP_CONTROL"
    - Downgrade liquibase from 3.8.0 to 3.6.3 to support MariaDB 10.3+
    - Securities accepts explicit P11ModuleFactories
  - OCSP
    - Upgrade bcprov-jdk15on and bcpkix-jdk15on to 1.64
    - Downgrade liquibase from 3.8.0 to 3.6.3 to support MariaDB 10.3+
    - Securities accepts explicit P11ModuleFactories
  - CLI
    - Optimized the display of benchmark with number over 1,000,000,000
    - Securities accepts explicit P11ModuleFactories

## 5.3.4
  - Release date: Sep 6, 2019
  - OCSP
    - Fixed bug "OCSP server cannot answer anymore" (this bug is introduced in 5.3.3)

## 5.3.3
  - Release date: Aug 8, 2019
  - CA
    - Add feature to log the HTTP requests and responses
    - Remove the extension authorityInfoAccess from the mandatory list
  - OCSP
    - Add feature to log the HTTP requests and responses
    - Add option to configure how to handle expired CRLs:
       - Default or ignoreExpiredCrls=false: consider the last imported CRLs as valid.
       - ignoreExpiredCrls=true: return OCSP response tryLater.

## 5.3.2
  - Release date: Jul 4, 2019
  - CA
    - Use EXPLICIT tag for the GMT 0015 IdentityCode
    - Reduce the table size to make it loadable if the database has charset utf8mb4 in MySQL/MariaDB.
  - ALL
    - Remove the leading zero of DSA's P, Q and G in CK_DSA_PARAMS.
    - EC: use Object Identifier of a curve instead name if possible
    - EdDSA: use curveId instead of curveName in PKCS#11 keypair generation.
  - OCSP
    - Added configuration of OCSP responder for the store types xipki-db, ejbca and crl.

## 5.3.1
  - Release date: Jun 10, 2019
  - CA
    - Replace the logging backend logback by log4j2.
    - Reintroduced the support of databases H2 and HSQLDB.
  - OCSP
    - Use stream parser to parse the CRL to get small memory usage even for very large CRLs.
    - Extend the OCSP store type "crl" to support multiple CRLs, even for the same CA.
    - Replace the logging backend logback by log4j2.
    - Reintroduced the support of databases H2 and HSQLDB.

## 5.3.0
  - Release date: May 12, 2019
  - CA
    - Add support of RFC8410 (Edwards and Montgomery Curves).
    - Add REST API to enroll certificate whose keypair is generated by the CA
  - OCSP
    - Add support of Ed25519 and Ed448 as signature algorithm.
  - CLI
    - Add support to generate keypair, generate CSR, and enrol certificates of edwards and montgomery curves.

## 5.2.0
  - Release date: Apr 27, 2019
  - CA
    - New feature to configure fixed value of subject RDN in the certificate profile
    - Make sure that the certificate serial number is randomly generated with at least 70 bit entropy and not weak by checking the NAF weight.
    - In the extension CertificatePolicies, the OID for User Notice is not correct. This has been fixed.
    - Add the management of the certificate of parent CAs for given CA
    - Extension AuthorityKeyIdentifier embeds both KeyIdentifier and (authorityCertIssuer, authorityCertSerialNumber) in case of incorrect configuration. However exactly one of them is allowed. This has been fixed.
    - Add the native support of jurisdictionOfIncorporationCountryName, jurisdictionOfIncorporationLocalityName and jurisdictionOfIncorporationStateOrProvinceName
    - Add the native support of extensions IdentityCode, InsuranceNumber, ICRegistrationNumber, OrganizationCode and TaxationNumber defined in the chinese standard GM/T 0015
    - Add support of specification of extension admission in subject
    - Add CA/Browser certificate profiles.
    - Add support of Certificate Transparency (RFC 6962)
    - Increase the max. size of a certificate from 3000 to 4500 bytes.
  - OCSP
    - Add the configuration of OCSP response behaviour for unknown certificate
    - The OCSP cacher exhausts the database connections. This has been fixed.
  - CLI
    - Extend the command csr-p11 and csr-p12 to generate CSR with complex subject and extensions
    - Simplify and extend the configuration of custom extension

## 5.1.0
  - Release date: Mar 17, 2019
  - Relax the limitation of OCSP response in HTTP GET
  - New feature to add NextUpdate to OCSP Response, even if no NextUpdate is available. This is configurable.
  - Optimize the mechanism to generate CRL
  - Add example modules to demonstrate how to extend XiPKI OCSP server to use customized certificate status source.
  - Better mechanism to handle emailAddress in Subject / SubjectAltName
  - Add support of OCSP certificate status source published by EJBCA
  - Simplify the specification of customized extension in certificate profile.
  - If ca.war and ocsp.war are both in one tomcat instance, and one war cannot be started, the other too. This has been fixed.
  - Add support of certificate status source based on the database of XiPKI CA.

## 5.0.1
 - Release date: Feb 17, 2019
 - Validity other than {num}'y' will not be handled correctly. This has been fixed.
 - Increase the iteration count of PBKDF2 from 1000 to 10,000.
 - The flag 'crlUpdateInProcess' is not set correctly. This has been fixed.
 - OCSP-server DbCertStatusStore logic to detect issuer changes is wrong. This has been fixed.  

## 5.0.0
 - Release date: Dec 28, 2018
 - Optimized the file operations
 - Merged modules
 - Change the distributions
    - CA: from stand-alone karaf based application to WAR package.
    - OCSP: from stand-alone karaf based application to WAR package.
    - SDK: replaced by xipki-cli
    - CLI: Command Line Interface. Introduced in version 5.0.0.
 - Merged classes
 - Change the specification format of certificate profile from XML to JSON
 - Change the configuration format of CA, OCSP, PKCS#11 module, CMP client from XML to JSON
 - Add the remote management of CA via REST API
 - Add the remote management of OCSP via REST API
