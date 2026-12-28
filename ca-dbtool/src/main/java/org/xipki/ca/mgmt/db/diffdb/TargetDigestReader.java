// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.diffdb;

import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.speed.ProcessLog;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;

import java.io.Closeable;
import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Reader of certificate information for the comparison from the target
 * database.
 *
 * @author Lijun Liao (xipki)
 */
class TargetDigestReader implements Closeable {

  private class Retriever implements Runnable {

    private final boolean revokedOnly;

    private final Connection conn;

    private PreparedStatement inArraySelectStmt;

    Retriever(boolean revokedOnly) throws DataAccessException {
      this.revokedOnly = revokedOnly;
      conn = datasource.getConnection();

      try {
        inArraySelectStmt = datasource.prepareStatement(conn, inArrayCertsSql);
      } catch (DataAccessException ex) {
        datasource.returnConnection(conn);
        throw ex;
      }
    } // constructor

    @Override
    public void run() {
      while (!stopMe.get()) {
        CertsBundle bundle;
        try {
          bundle = reader.nextCerts();
        } catch (Exception ex) {
          exception = ex;
          break;
        }

        if (bundle == null) {
          break;
        }

        try {
          Map<BigInteger, DigestEntry> refCerts = bundle.certs();
          Map<BigInteger, DigestEntry> resp = query(bundle);

          List<BigInteger> serialNumbers = bundle.serialNumbers();
          int size = serialNumbers.size();

          for (BigInteger serialNumber : serialNumbers) {
            DigestEntry refCert = refCerts.get(serialNumber);
            DigestEntry targetCert = resp.get(serialNumber);

            if (revokedOnly && !refCert.isRevoked()) {
              // the target contains only revoked certificates
              if (targetCert != null) {
                reporter.addUnexpected(serialNumber);
              }
              continue;
            }

            if (targetCert != null) {
              if (refCert.contentEquals(targetCert)) {
                reporter.addGood(serialNumber);
              } else {
                reporter.addDiff(refCert, targetCert);
              }
            } else {
              reporter.addMissing(serialNumber);
            }
          }
          processLog.addNumProcessed(size);
          processLog.printStatus();
        } catch (Exception ex) {
          exception = ex;
          break;
        }
      }

      releaseResources(inArraySelectStmt, null);
      datasource.returnConnection(conn);
    } // method run

    private Map<BigInteger, DigestEntry> query(CertsBundle bundle) throws DataAccessException {
      List<BigInteger> serialNumbers = bundle.serialNumbers();
      int size = serialNumbers.size();

      if (size == numPerSelect) {
        return getCertsViaInArraySelect(inArraySelectStmt, inArrayCertsSql, serialNumbers);
      }

      // the last bundle of a block has less serial numbers
      String sql = buildInArraySql(size);
      PreparedStatement ps = datasource.prepareStatement(conn, sql);
      try {
        return getCertsViaInArraySelect(ps, sql, serialNumbers);
      } finally {
        releaseResources(ps, null);
      }
    } // method query

  } // class Retriever

  private final DbType dbType;

  private final HashAlgo certhashAlgo;

  private final DataSourceWrapper datasource;

  private final int numPerSelect;

  private final String inArrayCertsSqlPrefix;

  private final String inArrayCertsSql;

  private final AtomicBoolean stopMe;

  private Exception exception;

  private final ExecutorService executor;

  private final RefDigestReader reader;

  private final DigestDiffReporter reporter;

  private final ProcessLog processLog;

  public TargetDigestReader(
      boolean revokedOnly, ProcessLog processLog, RefDigestReader reader,
      DigestDiffReporter reporter, DataSourceWrapper datasource, DbType dbType,
      HashAlgo certHashAlgo, int caId, int numPerSelect, int numThreads, AtomicBoolean stopMe)
      throws DataAccessException {
    this.processLog = Args.notNull(processLog, "processLog");
    this.numPerSelect = numPerSelect;
    this.dbType = Args.notNull(dbType, "dbControl");
    this.reader = Args.notNull(reader, "reader");
    this.reporter = Args.notNull(reporter, "reporter");
    this.stopMe = Args.notNull(stopMe, "stopMe");
    this.datasource = Args.notNull(datasource, "datasource");
    this.certhashAlgo = Args.notNull(certHashAlgo, "certhashAlgo");

    if (dbType == DbType.XIPKI_OCSP_v4) {
      String certHashAlgoInDb = datasource.getDbSchemaEntry(null, "CERTHASH_ALGO");
      HashAlgo ha;
      try {
        ha = HashAlgo.getInstance(certHashAlgoInDb);
      } catch (NoSuchAlgorithmException ex) {
        throw new IllegalArgumentException(ex);
      }

      if (certHashAlgo != ha) {
        throw new IllegalArgumentException("certHashAlgo in parameter (" + certHashAlgo +
            ") != in DB (" + certHashAlgoInDb + ")");
      }
    }

    if (dbType == DbType.XIPKI_OCSP_v4) {
      inArrayCertsSqlPrefix = StringUtil.concat("SN,REV,RR,RT,RIT,HASH FROM CERT WHERE IID=",
          Integer.toString(caId), " AND SN IN (?");
    } else {
      String hashOrCertColumn = (certHashAlgo == HashAlgo.SHA1) ? "SHA1" : "CERT";
      inArrayCertsSqlPrefix = StringUtil.concat("SN,REV,RR,RT,RIT,", hashOrCertColumn,
          " FROM CERT WHERE CA_ID=", Integer.toString(caId), " AND SN IN (?");
    }

    inArrayCertsSql = buildInArraySql(numPerSelect);

    List<Retriever> retrievers = new ArrayList<>(numThreads);

    try {
      for (int i = 0; i < numThreads; i++) {
        Retriever retriever = new Retriever(revokedOnly);
        retrievers.add(retriever);
      }

      executor = Executors.newFixedThreadPool(numThreads);
      for (Retriever retriever : retrievers) {
        executor.execute(retriever);
      }
    } catch (Exception ex) {
      close();
      throw ex;
    }
  } // constructor

  @Override
  public final void close() {
    if (executor != null) {
      executor.shutdownNow();
    }
  }

  private String buildInArraySql(int num) {
    return datasource.buildSelectFirstSql(num,
        inArrayCertsSqlPrefix + ",?".repeat(Math.max(0, num - 1)) + ")");
  }

  private Map<BigInteger, DigestEntry> getCertsViaInArraySelect(
      PreparedStatement batchSelectStmt, String sql, List<BigInteger> serialNumbers)
      throws DataAccessException {
    final int n = serialNumbers.size();
    Collections.sort(serialNumbers);
    ResultSet rs = null;

    try {
      for (int i = 0; i < n; i++) {
        batchSelectStmt.setString(i + 1, serialNumbers.get(i).toString(16));
      }

      rs = batchSelectStmt.executeQuery();
      return buildResult(rs, serialNumbers);
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      releaseResources(null, rs);
    }
  } // method getCertsViaInArraySelect

  private Map<BigInteger, DigestEntry> buildResult(ResultSet rs, List<BigInteger> serialNumbers)
      throws SQLException {
    Map<BigInteger, DigestEntry> ret = new HashMap<>(serialNumbers.size());
    Set<BigInteger> requested = new HashSet<>(serialNumbers);

    while (rs.next()) {
      BigInteger serialNumber = new BigInteger(rs.getString("SN"), 16);
      if (!requested.contains(serialNumber)) {
        continue;
      }

      boolean revoked = rs.getBoolean("REV");
      Integer revReason = null;
      Long revTime = null;
      Long revInvTime = null;
      if (revoked) {
        revReason = rs.getInt("RR");
        revTime = rs.getLong("RT");
        revInvTime = rs.getLong("RIT");
        if (revInvTime == 0) {
          revInvTime = null;
        }
      }

      String base64Certhash = getBase64HashValue(rs);
      DigestEntry certB = new DigestEntry(serialNumber, revoked, revReason,
                            revTime, revInvTime, base64Certhash);
      ret.put(serialNumber, certB);
    }

    return ret;
  } // method buildResult

  private void releaseResources(PreparedStatement ps, ResultSet rs) {
    datasource.releaseResources(ps, rs);
  }

  public void awaitTermination() throws Exception {
    executor.shutdown();

    while (!executor.awaitTermination(1000, TimeUnit.MILLISECONDS)) {
      if (exception != null) {
        throw exception;
      }
    }

    if (exception != null) {
      throw exception;
    }
  } // method awaitTermination

  private String getBase64HashValue(ResultSet rs) throws SQLException {
    if (dbType == DbType.XIPKI_OCSP_v4) {
      // HASH is CHAR(86): padded with spaces
      return rs.getString("HASH").trim();
    }
    if (certhashAlgo == HashAlgo.SHA1) {
      return rs.getString("SHA1");
    } else {
      byte[] encodedCert = Base64.decodeFast(rs.getString("CERT"));
      return certhashAlgo.base64Hash(encodedCert);
    }
  } // method getBase64HashValue
}
