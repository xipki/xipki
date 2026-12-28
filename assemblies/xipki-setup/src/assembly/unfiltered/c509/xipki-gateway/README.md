Deployment in Tomcat (10 and 11)
----
The gateway is deployed as the root web application `webapps/ROOT.war`. It serves the URLs
`/est/`, `/crest/` and `/cacme/` (CBOR ACME); `/.well-known/est/` is an alias of `/est/`.
The installation backs up an existing root web application, e.g. Tomcat's default `webapps/ROOT`.

1. (Optional) Replace
  `org.xipki.pkix.auth.SimpleRequestorAuthenticator` with your own
   implementation in the following files:
  - `tomcat/xipki/etc/est-gateway.json`
  - `tomcat/xipki/etc/rest-gateway.json`
  After the replacement, you may delete configuration file 
  `tomcat/xipki/etc/simple-requestors.json`.

2. (Optional) CBOR ACME (draft-liao-acme-c509): ACME (RFC 8555) with CBOR, CWT and COSE for
   natively signed C509 certificates. The directory URL is
   `https://<host>:<HTTPS-port>/cacme/directory`.
   1. Set `"gateway.c509acme.enabled"` to `true` in `setup/conf.json` before `./prepare.sh`, or
      set `"c509acme": true` in `tomcat/xipki/etc/gateway.json`.
   2. Initialize the database configured in
      `tomcat/xipki/etc/c509-acme/database/acme-db.properties` with the certificate format C509:
      in xipki-mgmt-cli, call
      `sql --db-conf /path/to/acme-db.properties --cert-format C509 xipki/sql/acme-init.sql`.
      The gateway refuses a database without the certificate format C509. Use a database of
      its own, not the one of the X.509 ACME (`/acme/`).
   3. Adapt the `acme`-block in `tomcat/xipki/etc/c509-acme-gateway.json`. It has the same
      fields as `acme-gateway.json` of X.509 (see there for DNSSEC), except:
      - `challengeTypes`: only `dns-01` and `http-01`. `tls-alpn-01` is rejected, it needs a
        TLS implementation with C509 certificates.
      - `caProfiles.keyTypes`: the C509 public key algorithms of the CSR, e.g. `1` (EC P-256),
        `2` (EC P-384), `3` (EC P-521), `12` (Ed25519), `13` (Ed448), `0` (RSA),
        `17` (ML-DSA-44). They also select the CA, e.g. a Merkle Tree CA.
   4. Clients: the commands `acme-enroll`, `acme-revoke`, `acme-key-change` and
      `acme-account-deactivate` of xipki-cli with the option `--c509`. The account keys are
      EC P-256/P-384/P-521, Ed25519, Ed448 or RSA keys; ML-DSA account keys are not supported.
      With an external account binding (`eabKeys` in the configuration), `acme-enroll` needs
      `--eab-kid` and `--eab-key` to create the account.
      With `--challenge dns-01 --dns-server <host:port>`, `acme-enroll` answers the TXT
      records itself with a DNS server at this address; the gateway must use it as resolver
      (`dnsResolvers`), e.g. in tests and closed environments.

3. Execute the command  
   `./install.sh -t <tomcat dir of protocol gateway server>`.

## X.509 and C509 in one gateway
A gateway may serve one X.509 CA server and one C509 CA server. Set `caServers` in
`tomcat/xipki/etc/gateway.json` to
```json
"caServers":[{
  "certFormat":"X509",
  "caNames":["rootca", "subca"],
  "sdkClient":{ ... }
},{
  "certFormat":"C509",
  "caNames":["c509subca"],
  "sdkClient":{ ... }
}]
```
and enable the protocols per format in `protocols`: `acme`, `cmp`, `est`, `rest` and `scep` for X.509,
`c509acme`, `c509est` and `c509rest` for C509. A protocol enabled for a format without a CA server of
this format is not started for this format (the error is logged).
- `caNames` must contain the names (and aliases) of all CAs. A name must not be in both lists.
- REST: only the URL prefix determines the format, `/rest/` is for X.509 and `/crest/` for C509,
  regardless of the CA name. The aliases in `caProfiles` of `rest-gateway.json` apply to both.
- EST: the URL determines the CA, either directly or via an alias in `caProfiles`, and the CA
  determines the format. Therefore an alias, and hence also the short URL `/est/` (alias
  `default`), belongs to only one format.

An EST request for a CA which is not listed is answered with 404. With only one CA server, `caNames`
is not required. A missing `certFormat` means `X509`. `sdkClient` is the short form for only an X.509 CA server. ACME (`/acme/`), CMP and
SCEP always use the X.509 CA server, CBOR ACME (`/cacme/`) the C509 CA server.
