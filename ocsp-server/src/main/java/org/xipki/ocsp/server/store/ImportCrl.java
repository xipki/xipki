// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.ocsp.CrlID;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.crl.C509CertificateList;
import org.xipki.c509.crl.C509PerIssuerRevokedCerts;
import org.xipki.c509.crl.C509RevokedCertsControl;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509NameVariant;
import org.xipki.c509.registry.ConstCertificateType;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.SqlUtil;
import org.xipki.ocsp.server.store.CrlStreamParser.RevokedCert;
import org.xipki.ocsp.server.store.CrlStreamParser.RevokedCertsIterator;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Import CRLs to database.
 *
 * @author Lijun Liao (xipki)
 */
class ImportCrl {

  private static class CertInfo {
    private long id;

    private int crlId;

    private boolean revoked;

    private int revocationReason;

    private long revocationTime;

    private long invalidityTime;

    boolean isDifferent(
        int reason, long revocationTime, long invalidityTime, int crlId) {
      return this.crlId != crlId || !revoked
          || this.revocationReason != reason
          || this.revocationTime != revocationTime
          || this.invalidityTime != invalidityTime;
    }

  } // class CertInfo

  private static class CrlDirInfo {

    private final int crlId;

    private final String crlName;

    private final File crlDir;

    private final boolean crlDownloded;

    private final boolean updateMe;

    private String cacertFp;

    private CertRevocationInfo revocationinfo;

    private boolean shareCaWithOtherCrl = false;

    private final boolean deleteMe;

    private final File updatemeFile;

    private final File crlFile;

    CrlDirInfo(int crlId, String crlName, File crlDir, boolean updateMe, boolean deleteMe,
              boolean crlDownloaded, File updatemeFile, File crlFile) {
      this.crlId = crlId;
      this.crlName = crlName;
      this.crlDir = crlDir;
      this.updateMe = updateMe;
      this.deleteMe = deleteMe;
      this.crlDownloded = crlDownloaded;
      this.updatemeFile = updatemeFile;
      this.crlFile = crlFile;
    }

  } // class CrlDirInfo

  private static class CertWrapper {

    private final CertVariant cert;

    private final NameVariant subject;

    private final String base64Sha1Fp;

    private final String base64Encoded;

    private final byte[] subjectKeyIdentifier;

    private Integer databaseId;

    CertWrapper(CertVariant cert) {
      this.cert = cert;
      this.subject = cert.subject();
      byte[] encoded = cert.getEncoded();
      this.base64Sha1Fp = HashAlgo.SHA1.base64Hash(encoded);
      this.base64Encoded = Base64.encodeToString(encoded);
      this.subjectKeyIdentifier = cert.subjectKeyId();
    }

  } // class CertWrapper

  static class ImportCrlException extends Exception {

    public ImportCrlException(String message, Throwable cause) {
      super(message, cause);
    }

    public ImportCrlException(String message) {
      super(message);
    }

  } // class ImportCrlException

  private static final Logger LOG = LoggerFactory.getLogger(ImportCrl.class);

  private static final String KEY_CA_REVOCATION_TIME = "ca.revocation.time";

  private static final String KEY_CA_INVALIDITY_TIME = "ca.invalidity.time";

  private static final String SQL_UPDATE_CRL_INFO = "UPDATE CRL_INFO SET INFO=? WHERE ID=?";

  private static final String SQL_INSERT_CRL_INFO =
      SqlUtil.buildInsertSql("CRL_INFO", "ID,NAME,INFO");

  private static final String SQL_UPDATE_CERT_REV
      = "UPDATE CERT SET REV=?,RR=?,RT=?,RIT=?,LUPDATE=?,CRL_ID=? WHERE ID=?";

  private static final String SQL_INSERT_CERT_REV =
      SqlUtil.buildInsertSql("CERT", "ID,IID,SN,REV,RR,RT,RIT,LUPDATE,CRL_ID");

  private static final String SQL_DELETE_CERT = "DELETE FROM CERT WHERE IID=? AND SN=?";

  private static final String SQL_UPDATE_CERT_LUPDATE = "UPDATE CERT SET LUPDATE=? WHERE ID=?";

  private static final String SQL_UPDATE_CERT
      = "UPDATE CERT SET LUPDATE=?,NBEFORE=?,NAFTER=?,CRL_ID=?,HASH=? WHERE ID=?";

  private static final String SQL_INSERT_CERT = SqlUtil.buildInsertSql("CERT",
      "ID,IID,SN,REV,RR,RT,RIT,LUPDATE,NBEFORE,NAFTER,CRL_ID,HASH");

  private static final String CORE_SQL_SELECT_ID_CERT =
      "ID,REV,RR,RT,RIT,CRL_ID FROM CERT WHERE IID=? AND SN=?";

  private final String basedir;

  private final String sqlSelectIdCert;

  private final DataSourceWrapper datasource;

  private final HashAlgo certhashAlgo;

  /** The format of the certificates and CRLs. */
  private final CertFormat certFormat;

  private final int sqlBatchCommit;

  private final boolean ignoreExpiredCrls;

  private PreparedStatement psDeleteCert;

  private PreparedStatement psInsertCert;

  private PreparedStatement psInsertCertRev;

  private PreparedStatement psSelectIdCert;

  private PreparedStatement psUpdateCert;

  private PreparedStatement psUpdateCertRev;

  private PreparedStatement psUpdateCertLastupdate;

  private final AtomicInteger cachedIssuerId = new AtomicInteger(0);

  public ImportCrl(DataSourceWrapper datasource, String basedir,
                  int sqlBatchCommit, boolean ignoreExpiredCrls)
      throws DataAccessException, NoSuchAlgorithmException {
    this.sqlBatchCommit = Args.min(sqlBatchCommit, "sqlBatchCommit", 1);
    this.ignoreExpiredCrls = ignoreExpiredCrls;
    this.datasource = Args.notNull(datasource, "datasource");
    this.basedir = Args.notNull(basedir, "basedir");
    this.certhashAlgo = DbCertStatusStore.getCertHashAlgo(datasource);
    this.certFormat = AbstractDbCertStatusStore.getCertFormat(datasource);
    this.sqlSelectIdCert = datasource.buildSelectFirstSql(1, CORE_SQL_SELECT_ID_CERT);
  }

  public boolean importCrlToOcspDb() {
    File[] crlDirs = new File(basedir).listFiles();
    if (crlDirs == null) {
      crlDirs = new File[0];
    }
    // parse the CRL directories except the CRL
    Set<CrlDirInfo> crlDirInfos = new HashSet<>();

    for (File crlDir : crlDirs) {
      String crlName = getCrlNameFromDir(crlDir);
      if (StringUtil.isBlank(crlName)) {
        continue;
      }

      // make sure that the crl id is not 0.
      int crlId = getCrlIdFromName(crlName);
      if (crlId == 0) {
        LOG.error("Please rename the directory {}", crlDir.getPath());
        return false;
      }

      // make sure that no two directories have the same crl id.
      CrlDirInfo parsedInfo = null;
      for (CrlDirInfo m : crlDirInfos) {
        if (m.crlId == crlId) {
          parsedInfo = m;
        }
      }

      if (parsedInfo != null) {
        LOG.error("Please rename one of the directories {} or {}",
            crlDir.getPath(), parsedInfo.crlDir.getPath());
        return false;
      }

      boolean crlDownloaded = new File(crlDir, "crl.download").exists();
      File generatedDir = new File(crlDir, ".generated");
      File updatemeFile = new File(crlDownloaded ? generatedDir : crlDir, "UPDATEME");
      File crlFile = crlDownloaded ? new File(generatedDir, "new-ca.crl")
          : new File(crlDir, "ca.crl");

      if (!updatemeFile.exists()) {
        // no change
        continue;
      }

      File caCertFile = new File(crlDir, "ca.crt");
      if (!caCertFile.exists()) {
        LOG.error("CA certificate file {} does not exist", caCertFile.getPath());
        return false;
      }

      CertRevocationInfo caRevInfo = null;
      File revFile = new File(crlDir, "REVOCATION");
      if (revFile.exists()) {
        Properties props;
        try {
          props = CrlDbCertStatusStore.loadProperties(revFile);
        } catch (IOException ex) {
          LOG.error("error reading {}", revFile.getPath(), ex);
          return false;
        }

        String str = props.getProperty(KEY_CA_REVOCATION_TIME);
        if (StringUtil.isNotBlank(str)) {
          try {
            Instant revocationTime = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);
            Instant invalidityTime = null;

            str = props.getProperty(KEY_CA_INVALIDITY_TIME);
            if (StringUtil.isNotBlank(str)) {
              invalidityTime = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);
            }
            caRevInfo = new CertRevocationInfo(CrlReason.UNSPECIFIED,
                          revocationTime, invalidityTime);
          } catch (CodecException ex) {
            LOG.error("error reading {}", revFile.getPath(), ex);
            return false;
          }
        }
      }

      String cacertFp;
      try {
        byte[] derCertBytes = CertUtil.toRawEncoded(IoUtil.read(caCertFile));
        cacertFp = HashAlgo.SHA1.hexHash(derCertBytes);
      } catch (IOException ex) {
        LOG.error("error reading {}", caCertFile.getPath(), ex);
        return false;
      }

      boolean deleteMe = new File(crlDir, "DELETEME").exists();
      CrlDirInfo crlDirInfo = new CrlDirInfo(crlId, crlName, crlDir,
          true, deleteMe, crlDownloaded, updatemeFile, crlFile);
      crlDirInfo.cacertFp = cacertFp;
      crlDirInfo.revocationinfo = caRevInfo;
      crlDirInfos.add(crlDirInfo);
    }

    // pre processing
    for (CrlDirInfo m : crlDirInfos) {
      File crlDir = m.crlDir;
      if (m.deleteMe || m.revocationinfo != null) {
        // make sure that CA to be deleted or revoked CA is not specified in
        // two different folders
        for (CrlDirInfo n : crlDirInfos) {
          if (m != n && m.cacertFp.equals(n.cacertFp)) {
            LOG.error("{} and {} specify repeatedly a revoked CA certificate.",
                crlDir.getPath(), n.crlDir.getPath());
            return false;
          }
        }
      } else {
        // make sure that unrevoked CA to be updated has the file ca.crl.
        if (m.updateMe) {
          if (!(m.crlFile.exists() && m.crlFile.isFile())) {
            LOG.error("{} has UPDATEME but no {}", crlDir.getPath(), m.crlFile.getName());
            return false;
          }
        }
      }

      boolean shareCaWithOtherCrl = false;
      for (CrlDirInfo n : crlDirInfos) {
        if (m != n && m.cacertFp.equals(n.cacertFp)) {
          shareCaWithOtherCrl = true;
          break;
        }
      }
      m.shareCaWithOtherCrl = shareCaWithOtherCrl;
    }

    Connection conn = null;
    boolean autoCommitChanged = false;
    try {
      conn = datasource.getConnection();

      // disable the autoCommit for better performance
      boolean origAutocommit = conn.getAutoCommit();
      if (origAutocommit) {
        conn.setAutoCommit(false);
        autoCommitChanged = true;
      }

      psDeleteCert    = datasource.prepareStatement(conn, SQL_DELETE_CERT);
      psInsertCert    = datasource.prepareStatement(conn, SQL_INSERT_CERT);
      psInsertCertRev = datasource.prepareStatement(conn, SQL_INSERT_CERT_REV);
      psSelectIdCert  = datasource.prepareStatement(conn, sqlSelectIdCert);
      psUpdateCert    = datasource.prepareStatement(conn, SQL_UPDATE_CERT);
      psUpdateCertRev = datasource.prepareStatement(conn, SQL_UPDATE_CERT_REV);
      psUpdateCertLastupdate = datasource.prepareStatement(conn, SQL_UPDATE_CERT_LUPDATE);

      for (CrlDirInfo crlDirInfo : crlDirInfos) {
        if (crlDirInfo.updateMe) {
          importCrl(conn, crlDirInfo);
        }
      }

      return true;
    } catch (Throwable th) {
      LogUtil.error(LOG, th, "could not import CRL to OCSP database");
    } finally {
      if (conn != null) {
        try {
          commit(conn);
        } catch (Throwable th) {
          LOG.error("could not import CRL to OCSP database (Connection.commit)");
        }

        if (autoCommitChanged) {
          // change the autoCommit back to original value.
          try {
            conn.setAutoCommit(true);
          } catch (SQLException ex) {
            LOG.error("could not import CRL to OCSP database (Connection.setAutoCommit)");
          }
        }
      }

      for (PreparedStatement ps : new PreparedStatement[]{psDeleteCert,
          psInsertCert, psInsertCertRev, psSelectIdCert,
          psUpdateCert, psUpdateCertRev, psUpdateCertLastupdate}) {
        releaseResources(ps, null);
      }

      if (conn != null) {
        datasource.returnConnection(conn);
      }
    }

    return false;
  } // method importCrlToOcspDb

  private void importCrl(Connection conn, CrlDirInfo crlDirInfo) {
    File crlDir = crlDirInfo.crlDir;
    File generatedDir = new File(crlDir, ".generated");
    try {
      IoUtil.mkdirs(generatedDir);
    } catch (IOException ex) {
      LOG.error("error mkdirs", ex);
      return;
    }

    // Delete the files UPDATE.SUCC and UPDATE.FAIL
    IoUtil.deleteFile(new File(generatedDir, "UPDATEME.SUCC"));
    IoUtil.deleteFile(new File(generatedDir, "UPDATEME.FAIL"));

    long startTimeSec = Instant.now().getEpochSecond();

    int id = crlDirInfo.crlId;
    String crlName = crlDirInfo.crlName;

    boolean updateSucc = false;
    CertWrapper caCert = null;

    try {
      LOG.info("Importing CRL (id={}, name={}) in the folder {}", id, crlName, crlDir.getPath());

      File caCertFile = new File(crlDir, "ca.crt");
      try {
        caCert = new CertWrapper(checkFormat(CertUtil.parseCert(caCertFile)));
      } catch (CertificateException ex) {
        LOG.error("could not parse CA certificate {}", caCertFile.getPath(), ex);
        return;
      }

      CrlStreamParser crl = null;
      C509CertificateList c509Crl = null;
      CrlInfo crlInfo = null;
      boolean isDelta = false;

      if (!crlDirInfo.deleteMe && crlDirInfo.revocationinfo == null) {
        NameVariant issuer;
        BigInteger crlNumber;
        BigInteger baseCrlNumber;
        Instant thisUpdate;
        Instant nextUpdate;

        if (certFormat == CertFormat.C509) {
          CrlVariant crlVariant = CertUtil.parseCrl(crlDirInfo.crlFile);
          if (!crlVariant.hasC509()) {
            LOG.error("the CRL is not a C509 CRL, ignore it");
            return;
          }

          c509Crl = crlVariant.c509().getC509();
          C509Name c509Issuer = c509Name(c509Crl.authority(), "authority of the CRL");
          issuer = NameVariant.ofC509(c509Issuer);
          crlNumber = crlVariant.crlNumber();
          baseCrlNumber = crlVariant.baseCrlNumber();
          thisUpdate = crlVariant.thisUpdate();
          nextUpdate = crlVariant.nextUpdate();
          isDelta = baseCrlNumber != null;
        } else {
          // X.509 CRLs may be very large
          crl = new CrlStreamParser(crlDirInfo.crlFile);
          issuer = NameVariant.ofX509(crl.issuer());
          crlNumber = crl.crlNumber();
          baseCrlNumber = crl.baseCrlNumber();
          thisUpdate = crl.thisUpdate();
          nextUpdate = crl.nextUpdate();
          isDelta = crl.isDeltaCrl();
        }

        Instant now = Instant.now();
        if (nextUpdate != null && nextUpdate.isBefore(now)) {
          if (ignoreExpiredCrls) {
            LOG.error("CRL is expired, ignore it");
            return;
          }
        } else if (thisUpdate.isAfter(now)) {
          LOG.error("CRL is not valid yet, ignore it");
          return;
        }

        CertVariant crlSignerCert;
        if (caCert.subject.equals(issuer)) {
          crlSignerCert = caCert.cert;
        } else {
          CertVariant crlIssuerCert = null;
          File issuerCertFile = new File(crlDir, "issuer.crt");
          if (issuerCertFile.exists()) {
            crlIssuerCert = parseCert(issuerCertFile);
          }

          if (crlIssuerCert == null) {
            LOG.error("issuerCert may not be null");
            return;
          }

          if (!crlIssuerCert.subject().equals(issuer)) {
            LOG.error("issuerCert and CRL do not match");
            return;
          }

          crlSignerCert = crlIssuerCert;
        }

        if (crlNumber == null) {
          LOG.error("crlNumber is not specified, ignore the CRL");
          return;
        }

        LOG.info("The CRL is a {}", isDelta ? "DeltaCRL" : "FullCRL");
        CrlID crlId = null;
        if (crl != null) {
          File urlFile = new File(crlDirInfo.crlDir, "crl.url");
          // Construct CrlID
          String crlDp = null;
          if (crlDirInfo.crlDownloded) {
            File crlDownloadFile = new File(crlDirInfo.crlDir, "crl.download");
            Properties props = CrlDbCertStatusStore.loadProperties(crlDownloadFile);
            crlDp = props.getProperty("crldp");

            if (urlFile.exists()) {
              LOG.warn("use {} only, ignore {}", crlDownloadFile.getPath(), urlFile.getPath());
            }
          } else {
            if (urlFile.exists()) {
              crlDp = StringUtil.toUtf8String(IoUtil.read(urlFile)).trim();
            }
          }

          crlId = new CrlID(crlDp, crlNumber, thisUpdate);
        }

        String str = datasource.getFirstStringValue(conn, "CRL_INFO", "INFO",
                      "ID='" + id + "'");
        boolean addNew = str == null;

        if (addNew) {
          if (isDelta) {
            LOG.error("Given CRL is a DeltaCRL for the full CRL with " +
                "number {}, please import this full CRL first.", baseCrlNumber);
            return;
          }
        } else {
          CrlInfo oldCrlInfo = new CrlInfo(str);
          if (crlNumber.compareTo(oldCrlInfo.crlNumber()) < 0) {
            // It is permitted if the CRL number equals to the one in Database.
            // This enables the resume of importing process if error occurred.
            LOG.error("Given CRL is older than existing CRL, ignore it");
            return;
          }

          if (isDelta) {
            BigInteger lastFullCrlNumber = oldCrlInfo.baseCrlNumber();
            if (lastFullCrlNumber == null) {
              lastFullCrlNumber = oldCrlInfo.crlNumber();
            }

            if (!baseCrlNumber.equals(lastFullCrlNumber)) {
              LOG.error("Given CRL is a deltaCRL for the full CRL with " +
                  "number {}, please import this full CRL first.", crlNumber);
              return;
            }
          }
        }

        // Verify the signature
        boolean sigValid = (crl != null)
            ? crl.verifySignature(crlSignerCert.publicKey())
            : c509Crl.verify(KeyUtil.getContentVerifierFactory(crlSignerCert.publicKey()));
        if (!sigValid) {
          LOG.error("signature of CRL is invalid, ignore the CRL");
          return;
        }

        crlInfo = new CrlInfo(crlNumber, baseCrlNumber, thisUpdate, nextUpdate, crlId);
      }

      if (crlDirInfo.deleteMe) {
        deleteCa(conn, crlDirInfo, caCert);
      } else {
        importCa(conn, crlDirInfo, caCert);
      }

      commit(conn);

      if (crlInfo == null) {
        LOG.info("Ignored CRL (name={}) in the folder {}: CA is revoked",
            crlName, crlDir.getPath());
      } else {
        importCrlInfo(conn, id, crlName, crlInfo,
            crlDirInfo.shareCaWithOtherCrl, caCert.base64Sha1Fp);
        commit(conn);

        if (crl != null) {
          importRevokedCerts(conn, id, caCert, crl, startTimeSec);
        } else {
          importRevokedCerts(conn, id, caCert, c509Crl, startTimeSec);
        }
        importCerts(conn, id, caCert, crlDir);
        commit(conn);

        if (!isDelta) {
          deleteEntriesNotUpdatedSince(conn, id, startTimeSec);
          commit(conn);
        }
      }

      if (crlDirInfo.crlDownloded) {
        if (crlInfo == null) {
          throw new IllegalStateException("should not reach here (crlInfo == null)");
        }

        IoUtil.renameTo(crlDirInfo.crlFile, new File(generatedDir, "ca.crl"));
        File newCrlFpFile = new File(generatedDir, "new-ca.crl.fp");
        String hashInfo = null;
        if (newCrlFpFile.exists()) {
          hashInfo = new String(IoUtil.read(newCrlFpFile));
        }

        BigInteger crlNumber = crlInfo.crlNumber();
        String info;
        if (hashInfo == null) {
          info = "crlnumber=" + crlNumber.toString()
              + "\nnextupdate=" + DateUtil.toUtcTimeyyyyMMddhhmmss(crlInfo.nextUpdate());
        } else {
          info = "crlnumber=" + crlNumber.toString()
              + "\nnextupdate=" + DateUtil.toUtcTimeyyyyMMddhhmmss(crlInfo.nextUpdate())
              + "\nhash=" + hashInfo;
        }
        IoUtil.save(new File(generatedDir, "ca.crl.info"),
            info.getBytes(StandardCharsets.UTF_8));
        if (newCrlFpFile.exists()) {
          IoUtil.deleteFile0(newCrlFpFile);
        }
      }

      updateSucc = true;
      LOG.info("Imported CRL (id={}) in the folder {}", id, crlDir.getPath());
    } catch (Throwable th) {
      LOG.error("Importing CRL (id={}) in the folder {} FAILED", id, crlDir.getPath(), th);
    } finally {
      try {
        commit(conn);
      } catch (Throwable th) {
        LOG.error("Importing CRL (id={}) in the folder {} FAILED (Connect.commit)",
            id, crlDir.getPath(), th);
      }

      crlDirInfo.updatemeFile.setLastModified(Instant.now().toEpochMilli());
      try {
        IoUtil.renameTo(crlDirInfo.updatemeFile,
            new File(generatedDir, "UPDATEME." + (updateSucc ? "SUCC" : "FAIL")));
      } catch (IOException ex) {
        LOG.error("error renaming file", ex);
      }

      if (!updateSucc && caCert != null) {
        if (!crlDirInfo.shareCaWithOtherCrl && caCert.databaseId != null) {
          // try to delete the issuer if no certificate is associated with it
          try {
            datasource.deleteFromTableWithException(conn, "ISSUER", "ID", caCert.databaseId);
          } catch (Throwable th) {
            LOG.warn("error deleting from table ISSUER for ID {}", caCert.databaseId);
          }
        }
      }

      if (!updateSucc && crlDirInfo.crlDownloded && crlDirInfo.crlFile.exists()) {
        try {
          IoUtil.renameTo(crlDirInfo.crlFile, new File(generatedDir, "INVALID-new-ca.crl"));
        } catch (IOException ex) {
          LOG.error("error renaming file", ex);
        }
      }
    }
  } // method importCrl

  /**
   * Delete CA.
   *
   * @param conn The database connection.
   * @param crlDirInfo CRL directory information.
   * @throws DataAccessException
   *         If database exception occurs.
   */
  private void deleteCa(Connection conn, CrlDirInfo crlDirInfo, CertWrapper caCert)
      throws DataAccessException {
    Integer issuerId = datasource.getFirstIntValue(conn, "ISSUER", "ID",
                        "S1C='" + caCert.base64Sha1Fp + "'");
    if (issuerId == null) {
      LOG.info("No issuer for CRL {} in the folder {} found in database",
          crlDirInfo.crlId, crlDirInfo.crlDir.getPath());
      return;
    }

    // Delete the table CERT first
    datasource.deleteFromTable(conn, "CERT", "IID", issuerId);

    // Delete the table ISSUER
    datasource.deleteFromTable(conn, "ISSUER", "ID", issuerId);
  } // method deleteCa

  /**
   * Import the CA certificate with revocation information.
   *
   * @param conn The database connection.
   * @param crlDirInfo CRL directory information.
   * @throws DataAccessException
   *         If database exception occurs.
   */
  private void importCa(Connection conn, CrlDirInfo crlDirInfo, CertWrapper caCert)
      throws DataAccessException {
    CertRevocationInfo revInfo = crlDirInfo.revocationinfo;

    Integer issuerId = datasource.getFirstIntValue(conn, "ISSUER", "ID",
                        "S1C='" + caCert.base64Sha1Fp + "'");

    PreparedStatement ps = null;
    String sql = null;

    try {
      int offset = 1;
      if (issuerId == null) {
        // issuer not exists
        int maxId = (int) datasource.getMax(conn, "ISSUER", "ID");
        issuerId = Math.max(cachedIssuerId.get(), maxId) + 1;
        cachedIssuerId.set(issuerId);

        sql = SqlUtil.buildInsertSql("ISSUER", "ID,SUBJECT,NBEFORE,NAFTER,S1C,CERT,REV_INFO");
        ps = datasource.prepareStatement(conn, sql);
        String subject = caCert.subject.nameText();

        ps.setInt(offset++, issuerId);
        ps.setString(offset++, subject);
        ps.setLong(offset++, caCert.cert.notBefore().getEpochSecond());
        ps.setLong(offset++, caCert.cert.notAfter().getEpochSecond());
        ps.setString(offset++, caCert.base64Sha1Fp);
        ps.setString(offset++, caCert.base64Encoded);
        ps.setString(offset, revInfo == null ? null : revInfo.encode());
      } else {
        // issuer exists
        sql = "UPDATE ISSUER SET REV_INFO=? WHERE ID=?";
        ps = datasource.prepareStatement(conn, sql);
        ps.setString(offset++, revInfo == null ? null : revInfo.encode());
        ps.setInt(offset, issuerId);
      }

      ps.executeUpdate();

      caCert.databaseId = issuerId;
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }
  } // method importCa

  private void importCrlInfo(
      Connection conn, int id, String name, CrlInfo crlInfo,
      boolean shareCaWithOtherCrl, String sha1FpOfIssuerCert)
      throws DataAccessException {
    boolean exists = datasource.columnExists(conn, "CRL_INFO", "ID", id);

    PreparedStatement ps = null;
    String sql = null;

    try {
      // issuer exists
      if (exists) {
        sql = SQL_UPDATE_CRL_INFO;
        ps = datasource.prepareStatement(conn, sql);
        ps.setString(1, crlInfo.getEncoded());
        ps.setInt(2, id);
      } else {
        sql = SQL_INSERT_CRL_INFO;
        ps = datasource.prepareStatement(conn, sql);
        ps.setInt(1, id);
        ps.setString(2, name);
        ps.setString(3, crlInfo.getEncoded());
      }

      ps.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }

    // If one issuer has more than one CRLs, the CRL_ID is set to 0,
    // otherwise set it to the id
    try {
      sql = "UPDATE ISSUER SET CRL_ID=? WHERE S1C=?";
      ps = datasource.prepareStatement(conn, sql);
      if (shareCaWithOtherCrl) {
        // clear the CRL_ID
        ps.setNull(1, Types.INTEGER);
      } else {
        // update the CRL_ID
        ps.setInt(1, id);
      }
      ps.setString(2, sha1FpOfIssuerCert);
      ps.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }
  } // method importCrlInfo

  private void importRevokedCerts(
      Connection conn, int crlInfoId, CertWrapper caCert, CrlStreamParser crl, long startTimeSec)
      throws DataAccessException, ImportCrlException, IOException {
    int caId = caCert.databaseId;
    AtomicLong maxId = new AtomicLong(datasource.getMax(conn, "CERT", "ID"));

    boolean isDeltaCrl = crl.isDeltaCrl();

    // import the revoked information
    try (RevokedCertsIterator revokedCertList = crl.revokedCertificates()) {
      int num = 0;
      while (revokedCertList.hasNext()) {
        num++;

        // If the system time is adjusted to a previous time point during the
        // import process, Instant.now() may be before startTime.
        // Since all entries in the database whose Last-Update is before
        // startTime will be deleted, we must ensure that the Last-Update is
        // not before startTime.
        long updateTimeSec = Math.max(Instant.now().getEpochSecond(), startTimeSec);

        RevokedCert revCert = revokedCertList.next();
        BigInteger serial = revCert.serialNumber();
        long rt = revCert.revocationDate();
        long rit = revCert.invalidityDate();
        CrlReason reason = revCert.reason();
        X500Name issuer = revCert.certificateIssuer();
        if (issuer != null && !issuer.equals(caCert.subject.x509())) {
          throw new ImportCrlException("invalid CRLEntry for certificate number " + serial);
        }

        if (reason == CrlReason.REMOVE_FROM_CRL) {
          if (isDeltaCrl) {
            deleteCert(caId, serial);
          } else {
            LOG.warn("ignore CRL entry with reason removeFromCRL in non-Delta CRL");
          }
          continue;
        }

        saveRevokedCert(caId, crlInfoId, serial, reason.code(), rt, rit, updateTimeSec, maxId);

        if (num % sqlBatchCommit == 0) {
          commit(conn);
        }
      }

      LOG.info("imported {} revoked certificates", num);
    }

    commit(conn);
  } // method importRevokedCerts

  private void importRevokedCerts(
      Connection conn, int crlInfoId, CertWrapper caCert, C509CertificateList crl,
      long startTimeSec) throws DataAccessException, ImportCrlException {
    int caId = caCert.databaseId;
    AtomicLong maxId = new AtomicLong(datasource.getMax(conn, "CERT", "ID"));

    for (C509PerIssuerRevokedCerts perIssuer : crl.body().groups()) {
      importPerIssuerRevokedCerts(caId, caCert.subject.c509(), crl.authority().c509Name(),
          crlInfoId, crl.isDelta(), perIssuer, conn, startTimeSec, maxId);
    }
  }

  /**
   * Returns the C509 name. The names of other types, e.g. of an X.509 CA, are not supported: the
   * CA certificate is a C509 certificate.
   */
  static C509Name c509Name(C509NameVariant name, String desc) throws ImportCrlException {
    C509Name c509Name = name.c509Name();
    if (c509Name == null) {
      throw new ImportCrlException("cannot import the C509 CRL: the " + desc
          + " is not a C509 name but a name of the type "
          + ConstCertificateType.describe(name.type()) + ", which is not supported");
    }
    return c509Name;
  }

  private void importPerIssuerRevokedCerts(
      int caId, C509Name caCertSubject,
      C509Name crlAuthority, int crlInfoId, boolean isDeltaCrl,
      C509PerIssuerRevokedCerts perIssuerRevokedCerts, Connection conn,
      long startTimeSec, AtomicLong maxId)
      throws ImportCrlException, DataAccessException {
    C509RevokedCertsControl layout = perIssuerRevokedCerts.layout();
    if (layout == null) {
      // no entries
      return;
    }

    int serialLength = layout.serialLength();
    int dateLength = layout.dateLength();
    if (dateLength < 1) {
      throw new ImportCrlException("cannot import CRL without revocation time");
    }

    int removedEntryLen = layout.removedEntrySize();
    int revokedEntryLen = layout.revokedEntrySize();
    long baseDate = layout.baseDate();
    boolean hasReasons = layout.hasReasons();

    C509NameVariant issuerVariant = perIssuerRevokedCerts.issuer();
    C509Name issuer;
    if (issuerVariant == null) {
      issuer = crlAuthority;
    } else {
      issuer = c509Name(issuerVariant, "issuer of the revoked certificates");
    }

    if (issuer != null && !issuer.equals(caCertSubject)) {
      throw new ImportCrlException("could not import CRL with issuer '" + issuer + "'");
    }

    byte[] removedBytes = perIssuerRevokedCerts.removedBytes();
    int removedBytesLen = removedBytes == null ? 0 : removedBytes.length;
    if (removedBytesLen > 0 && !isDeltaCrl) {
      LOG.warn("ignore removed-from-CRL entries in non-Delta CRL");
    }

    if (removedBytesLen > 0 && isDeltaCrl) {
      if (removedBytesLen % removedEntryLen != 0) {
        throw new ImportCrlException("number of the removed-from-CRL is not multiple of "
            + removedEntryLen + ": " + removedBytesLen);
      }

      int num = removedBytesLen / removedEntryLen;
      int off = 0;
      for (int i = 0; i < num; i++) {
        byte[] serialBytes = Arrays.copyOfRange(removedBytes, off, off + serialLength);
        // entry: serial | date
        off += removedEntryLen;

        deleteCert(caId, new BigInteger(1, serialBytes));

        if (i > 0 && i % sqlBatchCommit == 0) {
          commit(conn);
        }
      }
      commit(conn);

      LOG.info("Deleted {} removed-from-CRL certificates", num);
    }

    byte[] revokedBytes = perIssuerRevokedCerts.revokedBytes();
    int revokedBytesLen = revokedBytes == null ? 0 : revokedBytes.length;

    if (revokedBytesLen > 0) {
      if (revokedBytesLen % revokedEntryLen != 0) {
        throw new ImportCrlException("revokedBytes.length is not multiple of "
            + revokedEntryLen + ": " + revokedBytesLen);
      }

      // If the system time is adjusted to a previous time point during the
      // import process, Instant.now() may be before startTime.
      // Since all entries in the database whose Last-Update is before
      // startTime will be deleted, we must ensure that the Last-Update is
      // not before startTime.
      long updateTimeSec = Math.max(Instant.now().getEpochSecond(), startTimeSec);

      int num = revokedBytesLen / revokedEntryLen;
      int off = 0;

      for (int i = 0; i < num; i++) {
        byte[] serialBytes = Arrays.copyOfRange(revokedBytes, off, off + serialLength);
        off += serialLength;

        byte[] dateBytes = Arrays.copyOfRange(revokedBytes, off, off + dateLength);
        off += dateLength;
        long rt = revocationTime(baseDate, dateBytes);
        int reasonCode = 0; // CrlReason.UNSPECIFIED.code();
        if (hasReasons) {
          reasonCode = 0xff & revokedBytes[off++];
        }

        BigInteger serial = new BigInteger(1, serialBytes);

        saveRevokedCert(caId, crlInfoId, serial, reasonCode, rt, 0, updateTimeSec, maxId);

        if (i % sqlBatchCommit == 0) {
          commit(conn);
        }
      }

      commit(conn);
      LOG.info("Imported/updated {} revoked certificates", num);
    }
  }

  private void deleteCert(int caId, BigInteger serial) throws DataAccessException {
    try {
      psDeleteCert.setInt(1, caId);
      psDeleteCert.setString(2, serial.toString(16));
      psDeleteCert.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(SQL_DELETE_CERT, ex);
    }
  }

  private void saveRevokedCert(
      int caId, int crlInfoId, BigInteger serial, int reasonCode, long rt, long rit,
      long updateTimeSec, AtomicLong maxId) throws DataAccessException {
    String sql = null;
    try {
      CertInfo existingCertInfo = getCertInfo(caId, serial);
      PreparedStatement ps;

      if (existingCertInfo == null) {
        sql = SQL_INSERT_CERT_REV;
        ps = psInsertCertRev;

        int offset = 1;

        long id = maxId.incrementAndGet();
        ps.setLong(offset++, id);
        ps.setInt(offset++, caId);
        ps.setString(offset++, serial.toString(16));
        ps.setInt(offset++, 1);
        ps.setInt(offset++, reasonCode);
        ps.setLong(offset++, rt);
        if (rit != 0) {
          ps.setLong(offset++, rit);
        } else {
          ps.setNull(offset++, Types.BIGINT);
        }
        ps.setLong(offset++, updateTimeSec);
        ps.setInt(offset, crlInfoId);
      } else if (existingCertInfo.isDifferent(reasonCode, rt, rit, crlInfoId)) {
        sql = SQL_UPDATE_CERT_REV;
        ps = psUpdateCertRev;
        int offset = 1;

        ps.setInt(offset++, 1);
        ps.setInt(offset++, reasonCode);
        ps.setLong(offset++, rt);
        if (rit != 0) {
          ps.setLong(offset++, rit);
        } else {
          ps.setNull(offset++, Types.BIGINT);
        }
        ps.setLong(offset++, updateTimeSec);
        ps.setInt(offset++, crlInfoId);
        ps.setLong(offset, existingCertInfo.id);
      } else {
        sql = SQL_UPDATE_CERT_LUPDATE;
        ps = psUpdateCertLastupdate;
        ps.setLong(1, updateTimeSec);
        ps.setLong(2, existingCertInfo.id);
      }

      ps.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    }
  } // method saveRevokedCert

  /** Checks that the certificate has the format of the database. */
  private CertVariant checkFormat(CertVariant cert) throws CertificateException {
    if (cert.certFormat() != certFormat) {
      throw new CertificateException("the certificate is not a " + certFormat + " certificate");
    }
    return cert;
  }

  private void importCerts(Connection conn, int crlInfoId, CertWrapper caCert, File crlDir)
      throws DataAccessException {
    int caId = caCert.databaseId;
    AtomicLong maxId = new AtomicLong(datasource.getMax(conn, "CERT", "ID"));

    // import the certificates
    // cert dirs
    File certsDir = new File(crlDir, "certs");

    if (!certsDir.exists()) {
      LOG.info("the folder {} does not exist, ignore it", certsDir.getPath());
      return;
    }

    if (!certsDir.isDirectory()) {
      LOG.warn("the path {} does not point to a folder, ignore it", certsDir.getPath());
      return;
    }

    if (!certsDir.canRead()) {
      LOG.warn("the folder {} may not be read, ignore it", certsDir.getPath());
      return;
    }

    // import certificates
    File[] certFiles = certsDir.listFiles( (dir, name) -> name.endsWith(".der")
                || name.endsWith(".crt") || name.endsWith(".pem"));

    if (certFiles != null && certFiles.length > 0) {
      int num = 0;
      for (File certFile : certFiles) {
        num++;
        CertVariant cert;
        try {
          cert = checkFormat(CertUtil.parseCert(certFile));
        } catch (IllegalArgumentException | IOException | CertificateException ex) {
          LOG.warn("could not parse certificate {}, ignore it", certFile.getPath());
          continue;
        }

        String certLogId = "(file " + certFile.getName() + ")";
        addCertificate(maxId, crlInfoId, caCert, cert, certLogId);

        if (num >= sqlBatchCommit) {
          num = 0;
          commit(conn);
        }
      }

      commit(conn);
    }

    // import certificate serial numbers
    File[] serialNumbersFiles = certsDir.listFiles( (dir, name) -> name.endsWith(".serials"));

    if (serialNumbersFiles != null && serialNumbersFiles.length > 0) {
      int num = 0;
      for (File serialNumbersFile : serialNumbersFiles) {
        num++;
        try (BufferedReader reader = new BufferedReader(new FileReader(serialNumbersFile))) {
          String line;
          while ((line = reader.readLine()) != null) {
            BigInteger serialNumber = new BigInteger(line.trim(), 16);
            addCertificateBySerialNumber(maxId, caId, crlInfoId, serialNumber);
          }
        } catch (IOException ex) {
          LOG.warn("could not import certificates by serial numbers " +
                  "from file {}, ignore it", serialNumbersFile.getPath());
          continue;
        }

        if (num >= sqlBatchCommit) {
          num = 0;
          commit(conn);
        }
      }

      commit(conn);
    }
  } // method importCerts

  private static CertVariant parseCert(File certFile) throws ImportCrlException {
    try {
      return CertUtil.parseCert(certFile);
    } catch (CertificateException | IOException ex) {
      throw new ImportCrlException("could not parse certificate " +
          "from file " + certFile + ": " + ex.getMessage(), ex);
    }
  } // method parseCert

  private CertInfo getCertInfo(int caId, BigInteger serialNumber) throws DataAccessException {
    ResultSet rs = null;
    try {
      psSelectIdCert.setInt(1, caId);
      psSelectIdCert.setString(2, serialNumber.toString(16));
      rs = psSelectIdCert.executeQuery();
      if (!rs.next()) {
        return null;
      }

      CertInfo ci = new CertInfo();
      ci.crlId = rs.getInt("CRL_ID");
      ci.id = rs.getLong("ID");
      ci.invalidityTime = rs.getLong("RIT");
      ci.revocationReason = rs.getInt("RR");
      ci.revocationTime = rs.getLong("RT");
      ci.revoked = rs.getBoolean("REV");

      return ci;
    } catch (SQLException ex) {
      throw datasource.translate(sqlSelectIdCert, ex);
    } finally {
      releaseResources(null, rs);
    }
  } // method getCertInfo

  private void addCertificate(
      AtomicLong maxId, int crlInfoId, CertWrapper caCert, CertVariant cert, String certLogId)
      throws DataAccessException {
    int caId = caCert.databaseId;

    // not issued by the given issuer
    if (!caCert.subject.equals(cert.issuer())) {
      LOG.warn("certificate {} is not issued by the given CA, ignore it", certLogId);
      return;
    }

    // we don't use the binary read from file, since it may contain redundant
    // ending bytes.
    byte[] encodedCert = cert.getEncoded();
    String b64CertHash = certhashAlgo.base64Hash(encodedCert);

    if (caCert.subjectKeyIdentifier != null) {
      byte[] aki = cert.authorityKeyId();
      if (aki == null || !Arrays.equals(caCert.subjectKeyIdentifier, aki)) {
        LOG.warn("certificate {} is not issued by the given CA, ignore it", certLogId);
        return;
      }
    } // end if

    LOG.info("Importing certificate {}", certLogId);
    CertInfo existingCertInfo = getCertInfo(caId, cert.serialNumber());

    PreparedStatement ps;
    String sql = null;

    try {
      if (existingCertInfo == null) {
        sql = SQL_INSERT_CERT;
        ps = psInsertCert;

        long id = maxId.incrementAndGet();
        int offset = 1;
        ps.setLong(offset++, id);
        // ISSUER ID IID
        ps.setInt(offset++, caId);
        // serial number SN
        ps.setString(offset++, cert.serialNumber().toString(16));
        // whether revoked REV
        ps.setInt(offset++, 0);
        // revocation reason RR
        ps.setNull(offset++, Types.SMALLINT);
        // revocation time RT
        ps.setNull(offset++, Types.BIGINT);
        ps.setNull(offset++, Types.BIGINT);

        // last update LUPDATE
        ps.setLong(offset++, Instant.now().getEpochSecond());

        // not before NBEFORE
        ps.setLong(offset++, cert.notBefore().getEpochSecond());
        // not after NAFTER
        ps.setLong(offset++, cert.notAfter().getEpochSecond());
        ps.setInt(offset++, crlInfoId);

        ps.setString(offset, b64CertHash);
      } else {
        if (existingCertInfo.revoked || existingCertInfo.crlId != crlInfoId) {
          sql = SQL_UPDATE_CERT;
          ps = psUpdateCert;

          int offset = 1;
          // last update LUPDATE
          ps.setLong(offset++, Instant.now().getEpochSecond());

          // not before NBEFORE
          ps.setLong(offset++, cert.notBefore().getEpochSecond());
          // not after NAFTER
          ps.setLong(offset++, cert.notAfter().getEpochSecond());
          ps.setInt(offset++, crlInfoId);

          ps.setString(offset++, b64CertHash);
          ps.setLong(offset, existingCertInfo.id);
        } else {
          sql = SQL_UPDATE_CERT_LUPDATE;
          ps = psUpdateCertLastupdate;

          // last update LUPDATE
          ps.setLong(1, Instant.now().getEpochSecond());
          ps.setLong(2, existingCertInfo.id);
        }
      }

      ps.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    }

    LOG.info("Imported  certificate {}", certLogId);
  } // method addCertificate

  private void addCertificateBySerialNumber(
      AtomicLong maxId, int caId, int crlInfoId, BigInteger serialNumber)
      throws DataAccessException {
    LOG.info("Importing certificate by serial number {}", serialNumber);
    CertInfo existingCertInfo = getCertInfo(caId, serialNumber);

    PreparedStatement ps;
    String sql = null;

    try {
      if (existingCertInfo == null) {
        sql = SQL_INSERT_CERT;
        ps = psInsertCert;
        long id = maxId.incrementAndGet();
        int offset = 1;

        ps.setLong(offset++, id);
        // ISSUER ID IID
        ps.setInt(offset++, caId);
        // serial number SN
        ps.setString(offset++, serialNumber.toString(16));
        // whether revoked REV
        ps.setInt(offset++, 0);
        // revocation reason RR
        ps.setNull(offset++, Types.SMALLINT);
        // revocation time RT
        ps.setNull(offset++, Types.BIGINT);
        ps.setNull(offset++, Types.BIGINT);
        // last update LUPDATE
        ps.setLong(offset++, Instant.now().getEpochSecond());

        // not before NBEFORE, we use the minimal time
        ps.setLong(offset++, 0);
        // not after NAFTER, use Long.MAX_VALUE
        ps.setLong(offset++, Long.MAX_VALUE);
        ps.setInt(offset++, crlInfoId);
        ps.setString(offset, null);
      } else {
        if (existingCertInfo.revoked || existingCertInfo.crlId != crlInfoId) {
          sql = SQL_UPDATE_CERT;
          ps = psUpdateCert;

          int offset = 1;
          // last update LUPDATE
          ps.setLong(offset++, Instant.now().getEpochSecond());

          // not before NBEFORE, we use the minimal time
          ps.setLong(offset++, 0);
          // not after NAFTER, use Long.MAX_VALUE
          ps.setLong(offset++, Long.MAX_VALUE);
          ps.setInt(offset++, crlInfoId);
          ps.setString(offset++, null);
          ps.setLong(offset, existingCertInfo.id);
        } else {
          sql = SQL_UPDATE_CERT_LUPDATE;
          ps = psUpdateCertLastupdate;

          // last update LUPDATE
          ps.setLong(1, Instant.now().getEpochSecond());
          ps.setLong(2, existingCertInfo.id);
        }
      }

      ps.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    }

    LOG.info(" Imported certificate by serial number {}", serialNumber);
  } // method addCertificateBySerialNumber

  private void deleteEntriesNotUpdatedSince(Connection conn, int crlInfoId, long timeSec)
      throws DataAccessException {
    // remove the unmodified entries
    String sql = "DELETE FROM CERT WHERE CRL_ID=" + crlInfoId + " AND LUPDATE<" + timeSec;
    PreparedStatement stmt = datasource.prepareStatement(conn, sql);
    try {
      stmt.executeUpdate();
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      releaseResources(stmt, null);
    }
  } // method deleteEntriesNotUpdatedSince

  private void releaseResources(PreparedStatement ps, ResultSet rs) {
    datasource.releaseResources(ps, rs, false);
  }

  private static int getCrlIdFromName(String name) {
    int intvalue = name.hashCode();
    if (intvalue < 0) {
      intvalue *= -1;
    }
    return intvalue;
  }

  private void commit(Connection conn) throws DataAccessException {
    try {
      conn.commit();
    } catch (SQLException ex) {
      throw datasource.translate("commit", ex);
    }
  }

  private static String getCrlNameFromDir(File dir) {
    if (!dir.isDirectory()) {
      return null;
    }

    String dirName = dir.getName();
    String crlName = null;

    if (dirName.length() > 4 && dirName.startsWith("crl-")) {
      crlName = dirName.substring(4).trim(); // 4 = "crl-".length()
    }

    return StringUtil.isBlank(dirName) ? null : crlName;
  } // method getCrlNameFromDir

  /**
   * Returns the revocation time (epoch second).
   *
   * @param baseDate the base date (epoch second).
   * @param date the offset to the base date in seconds, unsigned big-endian, 1 to 8 bytes.
   */
  static long revocationTime(long baseDate, byte[] date) throws ImportCrlException {
    long offset = 0;
    for (byte b : date) {
      offset = (offset << 8) | (b & 0xff);
    }

    // offset is negative if it does not fit in a long
    long time = baseDate + offset;
    if (offset < 0 || (baseDate > 0 && time < 0)) {
      throw new ImportCrlException("revocation time is out of range");
    }
    return time;
  }

}
