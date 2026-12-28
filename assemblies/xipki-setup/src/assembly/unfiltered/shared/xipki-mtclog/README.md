Issuance logs of Merkle Tree CAs (optional)
====
The web application `mtclog` publishes the issuance logs of Merkle Tree CAs (X.509 and C509) read-only over
HTTP, as defined in C2SP `tlog-tiles` with the profile `mtc-tlog`. Monitors read them to find misissued
certificates. The CA does not need it to issue certificates, and it can be installed later: it reads the
existing MTC database of the CA.

- **Visibility**: everyone who can reach the URL can read all log entries, including the subject names of the
  certificates (of the public keys only the hash). For an internal PKI, restrict the access or do not install it.
- **Trust**: it only reads the database and has no private key. Changed entries or hashes are detected by the
  monitors, since they do not match the root hash signed by the CA.

Deployment in Tomcat (10 and 11)
----
It can be installed in its own Tomcat, or in the Tomcat of the OCSP responder, but not together with the CA, the
protocol gateway or the PKI Admin.
1. Copy the certificates of the Merkle Tree CAs to `tomcat/xipki/etc/mtclog/`, and list them as `caCerts` in
   `tomcat/xipki/etc/mtclog/mtclog.json`. Only the logs of these CAs are published. No private key is needed.
2. (Optional) If you use database other than MariaDB and MySQL:
   Overwrite `mtc-db.properties` in the folder `tomcat/xipki/etc/mtclog/database` with the one in the
   corresponding sub folder.
3. Adapt `tomcat/xipki/etc/mtclog/database/mtc-db.properties`: it is the MTC database of the CA. Use a database
   user which has only the right to SELECT from the tables `MTC_LOG`, `MTC_ENTRY`, `MTC_TILE` and `MTC_LANDMARK`.
4. (Optional) Own Tomcat only: configure the TCP port in `tomcat/conf/server.xml`. The default HTTP port is 8084.
5. Execute the command
   `./install.sh -t <tomcat dir>`

In the Tomcat of the OCSP responder, install the OCSP responder first. Only `webapps/mtclog.war` and
`xipki/etc/mtclog` are then installed; the ports, JDBC drivers and password files of the OCSP responder are used.

Access URL
-----
The CA prefix URL is `http://<host>:<port>/mtclog/<CA ID>`, and the URL of a log is
`<CA prefix URL>/<log number>`, e.g. `http://localhost:8084/mtclog/32473.1/1/checkpoint`.

| Resource                       | Content                                                      |
|:-------------------------------|:-------------------------------------------------------------|
| `checkpoint`                   | tree size and root hash, signed by the CA                    |
| `tile/<L>/<N>[.p/<W>]`         | hashes of the Merkle tree                                    |
| `tile/entries/<N>[.p/<W>]`     | log entries, compressed (gzip) if supported by the client    |
| `landmarks`                    | active landmarks                                             |

- Put a reverse proxy or a CDN in front of it: tiles and entries never change (`Cache-Control: immutable`), so
  most requests do not reach the database. The checkpoint may be cached for one second only.
- Do not delete entries of a published log: the protocol requires that all entries remain available.
- `mtc-tlog` requires that the key of the CA is an ML-DSA-44 key. Logs of CAs with other keys are published too, but
  only XiPKI can verify the signature of the checkpoint.
- To declare the URL in the CA certificate (extension `mtcTlogPrefixURLs`), create the CA with
  `tlog.prefix.urls=<CA prefix URL>` in the option `--mtc-control`; separate several URLs by spaces.
