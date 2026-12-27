// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.diffdb;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.speed.ProcessLog;
import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.CertFormat;
import org.xipki.pkix.cert.CertVariant;

import java.io.File;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Compare content of two databases.
 *
 * @author Lijun Liao (xipki)
 */
class DigestDiff {

  private static final Logger LOG = LoggerFactory.getLogger(DigestDiff.class);

  private final DataSourceWrapper refDatasource;

  private final boolean revokedOnly;

  private final DataSourceWrapper targetDatasource;

  private final DbType refDbType;

  private final DbType targetDbType;

  private final HashAlgo certhashAlgo;

  private Set<byte[]> includeCaCerts;

  private final String reportDirName;

  private final AtomicBoolean stopMe;

  private final int numPerSelect;

  private final int numTargetThreads;

  /**
   * Whether the table CERT has the column RIT (revocation invalidity time).
   */
  private final boolean withRevInvTime;

  public DigestDiff(
      DataSourceWrapper refDatasource, DataSourceWrapper targetDatasource, String reportDirName,
      boolean revokedOnly, AtomicBoolean stopMe, int numPerSelect, int numThreads)
      throws DataAccessException {
    this.refDatasource = Args.notNull(refDatasource, "refDatasource");
    this.revokedOnly = revokedOnly;
    this.targetDatasource = Args.notNull(targetDatasource, "targetDatasource");
    this.reportDirName = Args.notNull(reportDirName, "reportDirName");
    this.stopMe = Args.notNull(stopMe, "stopMe");
    this.numPerSelect = Args.positive(numPerSelect, "numPerSelect");

    this.refDbType = detectDbType(refDatasource);
    this.targetDbType = detectDbType(targetDatasource);

    // both databases must have the same certificate format
    String refSource = "reference database " + refDatasource.name();
    String targetSource = "target database " + targetDatasource.name();
    CertFormat refFormat = DbCertFormat.detect(refDatasource.getDbSchema(null), refSource);
    CertFormat targetFormat = DbCertFormat.detect(targetDatasource.getDbSchema(null), targetSource);
    DbCertFormat.assertSameFormat(refFormat, refSource, targetFormat, targetSource);
    this.withRevInvTime = DbCertFormat.of(refFormat).hasRevInvTimeColumn();

    // An OCSP database contains only the hash of the certificates (CERTHASH_ALGO), a CA
    // database contains the certificates, from which any hash can be computed.
    boolean refIsOcsp = refDbType == DbType.XIPKI_OCSP_v4;
    boolean targetIsOcsp = targetDbType == DbType.XIPKI_OCSP_v4;
    if (refIsOcsp && targetIsOcsp) {
      HashAlgo refAlgo = detectOcspDbCerthashAlgo(refDatasource);
      HashAlgo targetAlgo = detectOcspDbCerthashAlgo(targetDatasource);
      if (refAlgo != targetAlgo) {
        throw new IllegalArgumentException(StringUtil.concatObjects(
            "Could not compare OCSP datasources with different CERTHASH_ALGO: " +
            "refDataSource (",refAlgo, ") and targetDataSource (", targetAlgo, ")"));
      }
      this.certhashAlgo = refAlgo;
    } else if (refIsOcsp) {
      this.certhashAlgo = detectOcspDbCerthashAlgo(refDatasource);
    } else if (targetIsOcsp) {
      this.certhashAlgo = detectOcspDbCerthashAlgo(targetDatasource);
    } else {
      this.certhashAlgo = HashAlgo.SHA1;
    }

    // number of threads
    this.numTargetThreads = Math.min(numThreads, targetDatasource.maximumPoolSize() - 1);

    if (this.numTargetThreads != numThreads) {
      LOG.info("reduce the numTargetThreads from {} to {}",
          numTargetThreads, this.numTargetThreads);
    }
  } // constructor

  public Set<byte[]> isIncludeCaCerts() {
    return includeCaCerts;
  }

  public void setIncludeCaCerts(Set<byte[]> includeCaCerts) {
    this.includeCaCerts = includeCaCerts;
  }

  public void diff() throws Exception {
    Map<Integer, byte[]> caIdCertMap = getCas(targetDatasource, targetDbType);
    List<Integer> refCaIds = new LinkedList<>();
    String refSql = (refDbType == DbType.XIPKI_OCSP_v4)
        ? "SELECT ID FROM ISSUER" : "SELECT ID FROM CA";

    PreparedStatement refStmt = null;
    try {
      refStmt = refDatasource.prepareStatement(refSql);
      ResultSet refRs = null;
      try {
        refRs = refStmt.executeQuery();
        while (refRs.next()) {
          refCaIds.add(refRs.getInt(1));
        }
      } catch (SQLException ex) {
        throw refDatasource.translate(refSql, ex);
      } finally {
        refDatasource.releaseResources(refStmt, refRs);
      }
    } finally {
      refDatasource.releaseResources(refStmt, null);
    }

    final int numBlocksToRead = numTargetThreads * 3 / 2;
    for (Integer refCaId : refCaIds) {
      RefDigestReader refReader = RefDigestReader.getInstance(refDatasource, refDbType,
          certhashAlgo, refCaId, numBlocksToRead, numPerSelect, stopMe, withRevInvTime);
      diffSingleCa(refReader, caIdCertMap);
    }
  } // method diff

  private void diffSingleCa(RefDigestReader refReader, Map<Integer, byte[]> caIdCertBytesMap)
      throws IOException, InterruptedException {
    CertVariant caCert = refReader.caCert();
    byte[] caCertBytes = caCert.getEncoded();

    if (includeCaCerts != null && !includeCaCerts.isEmpty()) {
      boolean include = false;
      for (byte[] m : includeCaCerts) {
        if (Arrays.equals(m, caCertBytes)) {
          include = true;
          break;
        }
      }
      if (!include) {
        System.out.println("skipped CA " + refReader.caSubjectName());
      }
    }

    String commonName = caCert.hasX509() ? caCert.x509Cert().commonName()
        : caCert.c509Cert().commonName();
    File caReportDir = new File(reportDirName, "ca-" + commonName);

    int idx = 2;
    while (caReportDir.exists()) {
      caReportDir = new File(reportDirName, "ca-" + commonName + "-" + (idx++));
    }

    DigestDiffReporter reporter = new DigestDiffReporter(caReportDir.getPath(), caCertBytes);

    Integer caId = null;
    for (Entry<Integer, byte[]> entry : caIdCertBytesMap.entrySet()) {
      if (Arrays.equals(caCertBytes, entry.getValue())) {
        caId = entry.getKey();
      }
    }

    if (caId == null) {
      reporter.addNoCaMatch();
      refReader.close();
      reporter.close();
      return;
    }

    TargetDigestReader target = null;

    try {
      reporter.start();
      ProcessLog processLog = new ProcessLog(refReader.totalAccount());
      System.out.println("Processing certificates of CA \n\t'" + refReader.caSubjectName() + "'");
      processLog.printHeader();

      target = new TargetDigestReader(revokedOnly, processLog, refReader,
          reporter, targetDatasource, targetDbType, certhashAlgo, caId,
          numPerSelect, numTargetThreads, stopMe, withRevInvTime);

      target.awaitTerminiation();
      processLog.printTrailer();
    } catch (InterruptedException ex) {
      throw ex;
    } catch (Exception ex) {
      reporter.addError("Exception thrown: " +
          ex.getClass().getName() + ": " + ex.getMessage());
      LOG.error("exception in diffSingleCa", ex);
    } finally {
      reporter.close();
      refReader.close();
      if (target != null) {
        target.close();
      }
    }
  } // method diffSingleCa

  private static Map<Integer, byte[]> getCas(DataSourceWrapper datasource, DbType dbType)
      throws DataAccessException {
    // get a list of available CAs in the target database
    String sql = "SELECT ID,CERT FROM " + (dbType == DbType.XIPKI_OCSP_v4 ? "ISSUER" : "CA");

    PreparedStatement stmt = datasource.prepareStatement(sql);
    Map<Integer, byte[]> caIdCertMap = new HashMap<>(5);
    ResultSet rs = null;
    try {
      rs = stmt.executeQuery();
      while (rs.next()) {
        caIdCertMap.put(rs.getInt("ID"), Base64.decodeFast(rs.getString("CERT")));
      }
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(stmt, rs);
    }

    return caIdCertMap;
  } // method getCas

  public static DbType detectDbType(DataSourceWrapper datasource) throws DataAccessException {
    Connection conn = datasource.getConnection();
    try {
      String dbSchemaVersion = datasource.getDbSchemaEntry(null, "VERSION");
      if (datasource.tableExists(conn, "CA")) {
        if ("8".equals(dbSchemaVersion)) {
          return DbType.XIPKI_CA_v8;
        } else {
          throw new IllegalArgumentException("unknown DBSCHEMA version " + dbSchemaVersion);
        }
      } else if (datasource.tableExists(conn, "ISSUER")) {
        if ("4".equals(dbSchemaVersion)) {
          return DbType.XIPKI_OCSP_v4;
        } else {
          throw new IllegalArgumentException("unknown DBSCHEMA version " + dbSchemaVersion);
        }
      } else {
        throw new IllegalArgumentException("unknown database schema");
      }
    } finally {
      datasource.returnConnection(conn);
    }
  } // method

  public static HashAlgo detectOcspDbCerthashAlgo(DataSourceWrapper datasource)
      throws DataAccessException {
    String str = datasource.getDbSchemaEntry(null, "CERTHASH_ALGO");
    try {
      return HashAlgo.getInstance(str);
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalArgumentException(ex);
    }
  } // method detectOcspDbCerthashAlgo

}
