# Change Log

See also <https://github.com/xipki/xipki/releases>

## 6.7.3
- Release date: 2027/mm/dd
- xipki-ca
  - Fixed: a delta CRL with 1000 or more certificates revoked since the base CRL could
    contain certificates twice.
  - Fixed: the certificate of a CA without issued certificates could not be changed
    (`ca-up --cert`), if the caconf is in its own database: the table `CERT` was searched
    there. The certificate is now changed in both databases. If the change in the CA
    database fails, the CA takes the certificate of the caconf at its start, as long as it
    has no issued certificates (before: the CA did not start, "the certificate differs").
  - Fixed: re-enrollment takes over keyUsage, extendedKeyUsage, subjectAltName (only if the
    subject is unchanged), qcStatements, biometricInfo and subjectInfoAccess from the old
    certificate, if they are not in the request. Formerly exactly these were left out, and
    all others were taken over.
  - Fixed: the re-enrollment of a certificate without extensions failed with an internal
    error.
  - Fixed: the removal of expired certificates did not end if a certificate could not be
    removed, e.g. since a publisher was not available. Such a certificate is now tried again
    by the next daily run.
  - Fixed: a certificate profile with the extension STIR-TNAuthList could not be loaded, if
    `inRequest` is `optional`.
  - Fixed: the conversion of the CA configuration file to a ZIP file failed with a
    NullPointerException, if the certificate of a signer is in a file.
  - Fixed: with several CA configuration files, the entries of `dbSchemas` that are not in the
    first file were ignored.
  - Fixed: integers of the type NUMBER could not be read from an Oracle database.
  - Fixed: certificate profiles of the CA/Browser Forum: public domains which only end with
    the text of a domain for special use, e.g. `myexample.com`, were rejected, and the
    reverse domains (`in-addr.arpa`, `ip6.arpa`) were accepted.
- xipki-ocsp
  - Fixed: after an error of the database, the store `ejbca-db` did not work again until the
    restart of the OCSP responder or a change of the CAs.
  - Fixed: `includes` and `excludes` of `caCerts` of the store `ejbca-db` never matched a CA:
    with `includes`, the store had no CA, and `excludes` had no effect.
- xipki-mgmt-cli (database tool)
  - Fixed: the export of the CA configuration did not contain the aliases of the CAs, always
    contained the validity mode STRICT, and added the alias `null` to certprofiles without
    aliases.
  - Fixed: the imports deleted the folder `--in-dir` at the end, also if it contained other
    files, e.g. if a wrong folder was specified. An import is now rejected if the folder is
    not empty (except with `--resume`).
  - Fixed: the export of the OCSP database to a folder starting with `~`: the encrypted
    export was empty, and the database was exported unencrypted to the home directory.
  - Fixed: the digest comparison could end without any message after an error while reading
    the reference database. If only revoked certificates are compared, the good certificates
    were reported as missing in the target database.
  - Fixed: the option `--ca-cert` of `diff-digest` had no effect, always all CAs were compared.
  - Fixed: if the digest comparison failed, the thread reading the reference database could
    remain, so that the command did not end.
  - Fixed: the option `--resume` of the imports never worked: the folder with the progress
    was deleted after a failure. It is now kept after a failure (it contains the decrypted
    export) and deleted after success. Resuming also failed if the path of the folder
    contained `-`.
  - Fixed: the import of the OCSP database deleted all certificates imported before, if the
    first certificates of a file could not be imported.
  - Fixed: the decrypted ZIP file remained in the parent folder of `--in-dir`, if it could not
    be unpacked, and an import from a folder whose path contains `..` or `.` failed.
- xipki-gateway
  - Fixed (security): a requestor could revoke, suspend and unsuspend certificates of any CA
    of the gateway with CMP and REST, also of CAs outside its `caProfiles`, and through the
    URL of another CA (REST `ca-sha1`, CMP issuer). New optional element `revokeCas` of the
    requestors (`simple-requestors.json`): the CAs whose certificates the requestor may
    revoke and unsuspend (`ALL` for all CAs, an empty list for none), default the CAs of
    `caProfiles`. `ALL` is case-insensitive in all elements of the requestors. The target CA
    must be the CA of the URL. A requestor that revokes at CAs outside its `caProfiles` needs
    `revokeCas`. With CMP, the request to the CA contains the SHA-1 fingerprint of the CA
    certificate, so that no other CA with the same subject revokes the certificates.
    Thanks to Kate Gray for reporting this issue.
  - SDK: new command `cacert_hash` (hash value of the CA certificate),
    `SdkClient.getHash(HashAlgo, caName)`. With a CA server that does not support it, the
    client gets the CA certificate instead.
  - Fixed: a request with DH-based proof of possession (`dhPop`) was answered with an internal
    error instead of a bad proof of possession, if the subject key is e.g. an RSA key, if the
    issuer and serial number of the DH certificate are missing, or if the signature is
    malformed.
  - Fixed: EST `serverkeygen`: the boundary of the multipart response could contain `/`,
    which is only allowed in a quoted parameter.
- xipki-gateway (ACME)
  - Fixed: the ACME responder was not closed at the shutdown: its threads and database
    connections stayed open, and the unused nonces were not saved.
  - Fixed: the certificate could not be downloaded any more after a restart of the gateway,
    or once the order was no longer in the cache.
  - Fixed: the CA and the certificate profile of an order with notBefore or notAfter could be
    missing in the database. After a restart of the gateway, the certificate of such an order
    could not be issued.
  - Fixed: the URL of the orders list without account ID was answered with HTTP 500 instead
    of 404.
- xipki-ca, xipki-ocsp
  - Fixed: log and audit messages contained the subject of the certificate instead of its
    issuer.
- xipki-ca, xipki-ocsp, xipki-gateway
  - Fixed: password-based encrypted passwords (`PBE:`) with non-ASCII characters were
    decrypted to a wrong password.
  - Fixed: audit `embed`: entries could be lost if several threads logged at the same time.
  - Fixed: the audit service `file-mac` could not be started if the latest log file was
    empty, i.e. after a start without any audit entry on that day.
  - Fixed: audit `file-mac` and `database-mac`: an error while storing an audit entry let
    the audited operation fail after it had been executed (e.g. a certificate was issued,
    but an error returned). The error is now logged, the operation succeeds, and the CA
    reports unhealthy until an entry is stored again. The MAC chain stays consistent. New
    option `fail-on-store-error=true` for the former behaviour.
  - Fixed: audit `database-mac` did not start with a database created with 6.7.1 or older:
    6.7.2 had renamed `INTEGRITY.ID` to `INTEGRITY.SHARD_ID`. The column is `ID` again, its
    value the shard id; the integrity row of 6.7.1 (`ID=1`) is taken over by its shard.
    Databases created with 6.7.2 must rename `INTEGRITY.SHARD_ID` back to `ID`.
  - Upgrade from 6.7.1 or older with audit `database-mac`: change `AUDIT.TIME` to `CHAR(24)`
    (time with the ending `Z` since 6.7.2); otherwise the audit service does not start.

## 6.7.2
- Release date: 2026/12/19
- xipki-ca, xipki-gateway (CMP)
  - Fixed #405: with confirmCert=true, confirmed certificates were revoked if not signed
    with SHA-1, because certHash was always compared with SHA-1.
    The certHash is now verified as specified in RFC 9810, section 5.3.18: with the
    hash algorithm in the field hashAlg of CertStatus, otherwise with the hash algorithm
    of the certificate signature (SHA-512 for Ed25519, SHAKE256 for Ed448). For ML-DSA
    and composite ML-DSA, the field hashAlg is required.
  - certConf with a certHash that does not match is answered with an error.
- xipki-ca (certprofile)
  - #404: the values of the extensions SubjectKeyIdentifier, AuthorityKeyIdentifier,
    IssuerAltName, AuthorityInfoAccess, CRLDistributionPoints, FreshestCRL and
    SignedCertificateTimestampList are computed by the CA; values in the request are
    ignored. A certprofile defining a constant value for one of these extensions, or for
    BasicConstraints, KeyUsage, ExtendedKeyUsage, OCSP NoCheck and CertificatePolicies,
    is rejected.
  - #404: the SubjectAltName of a CA can be configured with the key SAN in the
    extraControl of the CA, as GeneralName entries in the form [tag]value separated by
    '|', e.g. `SAN=[uri]https://iaca.example.org|[rfc822]pki@example.org`. It overrides
    the extension SubjectAltName of the CA certificate, and is used as the IssuerAltName
    of the certificates issued by the CA (not of the self-signed root CA certificate).
    This is required for CAs whose certificate has no SubjectAltName but whose
    certificates need the IssuerAltName, e.g. the IACA of ISO/IEC 18013-5. The value
    can be specified in the QA configuration with the field subjectAltNames of an
    issuer.
- xipki-ca (KeyUsage)
  - Fixed #406: ML-KEM and composite ML-KEM certificates may have only keyEncipherment
    (RFC 9935, draft-ietf-lamps-pq-composite-kem), X25519 and X448 certificates only
    keyAgreement, encipherOnly and decipherOnly (RFC 8410). Other key usages are removed
    if optional; if required, the enrollment is rejected.
  - certprofiles: corrected the key usages for ML-KEM, composite ML-KEM, X25519 and X448
    keys, also in the shipped certprofile-tls.json, certprofile-tls-c.json and
    certprofile-smime.json.
- xipki-ca (QCStatements)
  - Added support of the QCStatement QcPSB (0.4.0.194126.1.3, ETSI TS 119 412-6 V1.2.1),
    configured with statementValue.qcPsb (countryOfLegislation, authSourceIdentification,
    legislationIdentification) or a constant, or taken from the request if no value is
    configured. countryOfLegislation must be an ISO 3166 alpha-2 country code or 'EU'.
  - QcPSB in the request is validated before issuing, also if the extension
    QCStatements is copied from the request.
- xipki-ca (root CA)
  - Fixed: self-signed root CA certificates could not contain the extensions
    SubjectAltName and CRLDistributionPoints. The extensions AuthorityInfoAccess,
    CRLDistributionPoints and FreshestCRL now use the CA URIs of the CA. The
    SubjectAltName entries are specified with the option --san of the command gen-rootca,
    or the field subjectAltNames of genSelfIssued in the CA configuration.
    These entries go to the extensions SubjectAltName and IssuerAltName of the root CA
    certificate, if present in the certprofile; e.g. for the IACA of ISO/IEC 18013-5
    only to IssuerAltName.
- xipki-cli (CMP client)
  - certHash in certConf is computed as specified in RFC 9810, section 5.3.18. For
    ML-DSA (SHAKE256) and composite ML-DSA (SHA-512), the field hashAlg is set.
- xihsm
  - ML-DSA and ML-KEM private keys may contain CKA_SEED (PKCS#11 v3.2): the private key
    is computed from the seed if CKA_VALUE is absent; CKA_SEED and CKA_VALUE must match.
  - Unknown attributes of stored objects, e.g. written by another version of xihsm, are
    logged and ignored.
- Dependencies
  - bouncycastle (lts8on): bcprov 2.73.12.1 -> 2.73.14, bcpkix and bcutil 2.73.12 -> 2.73.14
  - dnsjava: 3.6.5 -> 3.7.1
  - jline: 4.4.1 -> 4.7.1
  - slf4j: 2.0.18 -> 2.0.20
  - JDBC drivers: h2 2.4.240 -> 2.5.252, mariadb 3.5.10 -> 3.5.11,
    postgresql 42.7.13 -> 42.7.15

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
  - Add support of file-based CA configuraion.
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
  - Bouncycaste: 1.73 -> 1.76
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
  - Customize behavour for ncipher HSM and smartcard-based HSM
  - Allow the specification of Utimaco's vendor user `CKU_CS_GENERIC`
  - Add license mechanism
  - Embed the bouncycastle jars in the installation binary
- OCSP
  - Add support of JDK 17
  - Allow configuration of sign algorithms not matching keys
  - Add option sql.type to use database other than pre-defined types
  - Customize behavour for ncipher HSM and smartcard-based HSM
  - Allow the specification of Utimaco's vendor user `CKU_CS_GENERIC`
  - Add license mechanism
  - Embed the bouncycastle jars in the installation binary
  - Use h2-database for OCSP cache and CRL by default (can be configured to other database type)
- CLI
  - Add support of JDK 17
  - Correct the configuration of sslTruststorePassword
  - Customize behavour for ncipher HSM and smartcard-based HSM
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
    - Added expiredCertsOnCrl extesion if expired certificates in contained in CRL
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
    - Add feature to log the the HTTP requests and responses
    - Remove the extension authorityInfoAccess from the mandatory list
  - OCSP
    - Add feature to log the the HTTP requests and responses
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
    - EC: use Object Identifer of a curve instead name if possible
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
    - Add the management of the certificate of parenet CAs for given CA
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
    - CA: from stand-alone karaf based appication to WAR package.
    - OCSP: from stand-alone karaf based appication to WAR package.
    - SDK: replaced by xipki-cli
    - CLI: Command Line Interface. Introduced in version 5.0.0.
 - Merged classes
 - Change the specification format of certificate profile from XML to JSON
 - Change the configuration format of CA, OCSP, PKCS#11 module, CMP client from XML to JSON
 - Add the remote management of CA via REST API
 - Add the remote management of OCSP via REST API
