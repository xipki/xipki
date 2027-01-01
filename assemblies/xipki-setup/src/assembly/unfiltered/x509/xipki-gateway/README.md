Deployment in Tomcat (10 and 11)
----
The gateway is deployed as the root web application `webapps/ROOT.war`. It serves the URLs
`/acme/`, `/cmp/`, `/est/`, `/rest/` (X.509), `/crest/` and `/cacme/` (C509) and `/scep/`; `/.well-known/est/` and `/.well-known/cmp/` are aliases of `/est/` and `/cmp/`.
The installation backs up an existing root web application, e.g. Tomcat's default `webapps/ROOT`.

1. (Optional) Replace
  `org.xipki.pkix.auth.SimpleRequestorAuthenticator` with your own
   implementation in the following files:
  - `tomcat/xipki/etc/cmp-gateway.json`
  - `tomcat/xipki/etc/est-gateway.json`
  - `tomcat/xipki/etc/rest-gateway.json`
  - `tomcat/xipki/etc/scep-gateway.json`
  After the replacement, you may delete configuration file 
  `tomcat/xipki/etc/simple-requestors.json`.

2. (Optional) If SCEP is supported:  
   You need to have two SCEP certificates with private keys. For the demo you may generate this
   certificate in the `xipki-mgmt-cli` via the command:  
   `source xipki/ca-setup/setup-scep-p12.script`,
   and then copy the generated files `scep-sign.p12` and `scep-enc.p12`
   in `xipki/scep-setup/keycerts` of `xipki-mgmt-cli` to the folder `tomcat/xipki/keycerts`.  
   By default, the SCEP key signs the responses and decrypts the requests. To use a separate
   key for the decryption, add the block `decryptors` to `tomcat/xipki/etc/scep-gateway.json`
   (same structure as `signers`, only the type `pkcs12` is supported):
   ```json
   "decryptors":{
     "decryptors":[{
       "names":["subca"],
       "decryptor":{
         "type":"pkcs12",
         "conf":"password=CHANGEIT,keystore=file:keycerts/scep1-enc.p12"
       }
     }]
   }
   ```
   Instead of (or in addition to) `decryptors`, a `default` decryptor may be configured.
   The client selects the certificates by their keyUsage (RFC 8894): the signer certificate must
   have `digitalSignature` but not `keyEncipherment`, the decryptor certificate
   `keyEncipherment` but neither `digitalSignature` nor `contentCommitment`. Both certificates
   are returned in the GetCACert response.
3. (Optional) If ACME is supported (The server URL is https://<host>:<HTTPS-port>/acme/ or http://<host>:<HTTP-port>/acme/.):  
   1. Initialize the database configured in `tomcat/xipki/etc/acme/database/acme-db.properties`:    
      In xipki-mgmt-cli, call `sql --db-conf /path/to/acme-db.properties --cert-format X509 xipki/sql/acme-init.sql`
   2. Adapt the `acme`-block in the `tomcat/xipki/etc/acme-gateway.json`.
      For compatibility, DNSSEC verification for ACME `dns-01` challenge validation is disabled
      by default. It should be enabled in production if you use `dns-01`.
      To enable it, set the following fields in `tomcat/xipki/etc/acme-gateway.json`:
      - `allowPrivateChallengeTargets`: leave this as `false` unless you explicitly want
        `http-01` or `tls-alpn-01` to reach private/internal addresses
      - `dnssecValidation`: set to `true`
      - `dnssecTrustAnchorsFile`: set to the trust-anchor file, for example
        `etc/acme/root-trust-anchors.zone`
      - `dnsResolvers`: optional explicit recursive resolvers such as your internal DNS servers,
        used for all challenge types (TXT for `dns-01`, A/AAAA for `http-01` and
        `tls-alpn-01`). If not set, the name servers in `/etc/resolv.conf` are used (must be
        set on Windows). `/etc/hosts` is not used.
        The gateway validates the DNSSEC signatures itself (queries with DO=1 and CD=1), so the
        resolvers need not validate, but they must pass the DNSSEC records (RRSIG, DNSKEY, DS)
        through. Answers expanded from DNS wildcards or DNAME records are not accepted.
      A sample trust-anchor file is provided in
      `tomcat/xipki/etc/acme/root-trust-anchors.zone`. The example `.zone` file is derived from
      the IANA "Trust Anchors and Rollovers" publication:
      https://www.iana.org/dnssec/files
      Add the DS of a new root KSK when IANA publishes it (see
      https://data.iana.org/root-anchors/root-anchors.xml), keeping the current one. The
      gateway checks the file every minute and reloads it if its modification time or size
      has changed; if the new file is invalid, the current trust anchors are kept.

      The challenges are validated by `challengeValidatorThreads` threads (default 10), of which
      one account uses at most a quarter. `maxProcessingChallengesPerAccount` (default 100)
      limits the authorizations of an account under validation; above it, the client gets the
      error `rateLimited` (HTTP 429). A single order may exceed the limit if no other order of
      the account is under validation. An order has at most `maxIdentifiersPerOrder` (default
      100) DNS names.
   3. Clients: any ACME client (RFC 8555), or the commands `acme-enroll`, `acme-revoke`,
      `acme-key-change` and `acme-account-deactivate` of xipki-cli. Their account keys are
      EC P-256/P-384/P-521 or RSA keys. With an external account binding (`eabKeys` in the
      configuration), `acme-enroll` needs `--eab-kid` and `--eab-key` to create the account.
      With `--challenge dns-01 --dns-server <host:port>`, `acme-enroll` answers the TXT
      records itself with a DNS server at this address; the gateway must use it as resolver
      (`dnsResolvers`), e.g. in tests and closed environments.
4. Execute the command  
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
- `caNames` must contain the names (and aliases) of all CAs. A name must not be in both lists.
- REST: only the URL prefix determines the format, `/rest/` is for X.509 and `/crest/` for C509,
  regardless of the CA name. The aliases in `caProfiles` of `rest-gateway.json` apply to both.
- EST: the URL determines the CA, either directly or via an alias in `caProfiles`, and the CA
  determines the format. Therefore an alias, and hence also the short URL `/est/` (alias
  `default`), belongs to only one format.

An EST request for a CA which is not listed is answered with 404. With only one CA server, `caNames`
is not required. A missing `certFormat` means `X509`. `sdkClient` is the short form for only an X.509 CA server. ACME, CMP and SCEP
always use the X.509 CA server.
