Deployment in Tomcat (10 and 11)
----
1. (Optional) If you use database other than MariaDB and MySQL:  
   Overwrite the configuration files `*-db.properties` in the folder `tomcat/xipki/etc/ca/database`
   with those in the corresponding sub folder.
2. Adapt the database configurations `*-db.properties` in the folder `tomcat/xipki/etc/ca/database`.
3. Create new databases configured in Step 2.
4. Execute the command  
   `./install.sh -t <tomcat dir of CA server>`

Moving to other databases
----
The commands `export-*` and `import-*` of `xipki-mgmt-cli` copy the databases, also to another
database product. For a backup, use the tools of the database product.

1. Stop the CA, the OCSP responder and the gateway.
2. Export all databases while the servers are stopped:
   - `export-ca` (CA configuration and CA), `export-ocsp`,
   - `export-mtc`, if there are Merkle Tree CAs. The MTC database refers to the CA database: always
     export and import both. The command refuses to run while a CA writes its issuance log,
   - `export-acme`, for each ACME database of the gateway.
3. Initialize the new databases with the command `sql` as at the installation. The databases of
   ACME, the CA and OCSP must have the same certificate format (`--cert-format`) as before.
4. Import with `import-ca`, `import-ocsp`, `import-mtc` and `import-acme`. `import-mtc` verifies the
   entries of the issuance logs against their latest checkpoint.
5. Change the configuration files `*-db.properties` and start the servers.

If an import fails, its folder with the **decrypted** export is kept, such that the import can be
continued with the option `--resume`. Delete the folder if you do not continue.

**Merkle Tree CAs: never continue an issuance log from an old copy.** If the CA has issued
certificates after the export or backup was made, it would sign a second history of the same log, with
the same serial numbers for other certificates. Start a new log in this case: import with
`import-mtc --new-log`. After restoring a backup with the tools of the database product, call
`mtc-new-log` before the first certificate is issued, or export and import the restored database with
`--new-log` before the CA is started. The CA does not know the certificates issued after the export or
backup, and cannot revoke them.
