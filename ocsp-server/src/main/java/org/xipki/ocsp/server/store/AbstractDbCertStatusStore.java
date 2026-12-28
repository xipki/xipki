// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.api.C509RequestIssuer;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.IssuerFilter;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.RandomUtil;

import java.security.cert.CertificateException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Common part of the certificate status stores whose data are in a database.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class AbstractDbCertStatusStore extends OcspStore {

  private static final Logger LOG = LoggerFactory.getLogger(AbstractDbCertStatusStore.class);

  protected final Object lock = new Object();

  protected final AtomicBoolean storeUpdateInProcess = new AtomicBoolean(false);

  protected DataSourceWrapper datasource;

  protected String sqlCs;

  protected String sqlCsWithCertHash;

  protected IssuerFilter issuerFilter;

  protected boolean initialized;

  private ScheduledThreadPoolExecutor scheduledThreadPoolExecutor;

  /**
   * Updates the issuers from the database.
   */
  protected abstract void updateIssuerStore();

  /**
   * Returns the services to be executed periodically.
   * @return the services, by default only the update of the issuers.
   */
  protected List<Runnable> scheduledServices() {
    return Collections.singletonList(this::updateIssuerStore);
  }

  /**
   * (Re-)starts the scheduled services, if the update interval is set.
   */
  protected void startScheduledServices() {
    if (this.scheduledThreadPoolExecutor != null) {
      this.scheduledThreadPoolExecutor.shutdownNow();
    }

    if (updateInterval != null) {
      List<Runnable> scheduledServices = scheduledServices();
      int size = scheduledServices == null ? 0 : scheduledServices.size();
      if (size > 0) {
        this.scheduledThreadPoolExecutor = new ScheduledThreadPoolExecutor(size);
        long intervalSeconds = updateInterval.approxMinutes() * 60;
        for (Runnable service : scheduledServices) {
          this.scheduledThreadPoolExecutor.scheduleAtFixedRate(service,
              intervalSeconds + RandomUtil.nextInt(60), intervalSeconds, TimeUnit.SECONDS);
        }
      }
    }
  }

  /**
   * Returns the certificate format of the database, given by the DBSCHEMA entry CERTFORMAT:
   * absent or X509 for X.509, C509 for C509.
   */
  static CertFormat getCertFormat(DataSourceWrapper datasource) throws DataAccessException {
    String value = datasource.getDbSchemaEntry(null, "CERTFORMAT");
    if (value == null || CertFormat.X509.name().equalsIgnoreCase(value)) {
      return CertFormat.X509;
    } else if (CertFormat.C509.name().equalsIgnoreCase(value)) {
      return CertFormat.C509;
    } else {
      throw new DataAccessException("invalid CERTFORMAT '" + value
          + "' in table DBSCHEMA, expected X509 or C509");
    }
  }

  /**
   * Parses the certificate of an issuer in the database.
   * @param certFormat the certificate format of the database.
   */
  static CertVariant parseIssuerCert(CertFormat certFormat, int id, byte[] certBytes)
      throws CertificateException {
    CertVariant cert = CertUtil.parseCert(certBytes);
    if (cert.certFormat() != certFormat) {
      throw new CertificateException("the certificate of the issuer with ID " + id + " is a "
          + cert.certFormat() + " certificate, but the CERTFORMAT of the database is "
          + certFormat);
    }
    return cert;
  }

  /**
   * Returns the invalidity time if it is before the revocation time, otherwise the revocation
   * time.
   */
  static Instant earlierTime(CertRevocationInfo revInfo) {
    Instant revTime = revInfo.revocationTime();
    Instant invTime = revInfo.invalidityTime();
    return (invTime != null && invTime.isBefore(revTime)) ? invTime : revTime;
  }

  /**
   * Returns the revocation information for the response to the request. A C509 OCSP response has
   * no separate invalidity time: the earlier one of revocation and invalidity time is used.
   */
  static CertRevocationInfo revocationInfo(RequestIssuer reqIssuer, CertRevocationInfo revInfo) {
    return (reqIssuer instanceof C509RequestIssuer)
        ? new CertRevocationInfo(revInfo.reason(), earlierTime(revInfo), null) : revInfo;
  }

  /**
   * Checks that the requests can distinguish the issuer from the existing ones.
   */
  static void checkNoConflict(IssuerEntry issuer, Collection<IssuerEntry> existingIssuers)
      throws Exception {
    for (IssuerEntry m : existingIssuers) {
      if (m.conflicts(issuer)) {
        throw new Exception("found at least two issuers with the same "
            + (issuer.cert().hasX509() ? "subject and key" : "certificate"));
      }
    }
  }

  /**
   * Borrow PreparedStatement.
   * @return the next idle preparedStatement, {@code null} will be returned if
   *         no PreparedStatement can be created within 5 seconds.
   */
  protected PreparedStatement preparedStatement(String sqlQuery) throws DataAccessException {
    return datasource.prepareStatement(sqlQuery);
  }

  protected void releaseDbResources(PreparedStatement ps, ResultSet rs) {
    datasource.releaseResources(ps, rs);
  }

  /**
   * Returns whether the store is initialized and the given SQL query can be executed.
   * @param testSql the SQL query to test the database.
   * @return whether the store is healthy.
   */
  protected boolean isHealthy(String testSql) {
    if (!isInitialized()) {
      return false;
    }

    try {
      PreparedStatement ps = preparedStatement(testSql);
      ResultSet rs = null;
      try {
        rs = ps.executeQuery();
        return true;
      } finally {
        releaseDbResources(ps, rs);
      }
    } catch (Exception ex) {
      LogUtil.error(LOG, ex);
      return false;
    }
  }

  @Override
  public void close() {
    if (scheduledThreadPoolExecutor != null) {
      scheduledThreadPoolExecutor.shutdown();
      scheduledThreadPoolExecutor = null;
    }

    if (datasource != null) {
      datasource.close();
    }
  }

  protected boolean isInitialized() {
    return initialized;
  }

}
