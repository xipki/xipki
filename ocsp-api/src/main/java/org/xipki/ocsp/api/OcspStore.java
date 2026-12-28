// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.api;

import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.api.CertStatusInfo.UnknownCertBehaviour;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.conf.Validity;

import java.io.Closeable;
import java.math.BigInteger;
import java.time.Instant;

/**
 * OCSP Store definition.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class OcspStore implements Closeable {

  protected String name;

  /**
   * The base directory, against which relative paths in the configuration are resolved.
   * May be {@code null}.
   */
  protected String basedir;

  protected UnknownCertBehaviour unknownCertBehaviour = UnknownCertBehaviour.unknown;

  /**
   * Number of days for the archive cutoff, see {@link #includeArchiveCutoff}.
   * Only for X.509 OCSP responses.
   */
  protected int retentionInterval;

  /** Whether to include the extension archive cutoff. Only for X.509 OCSP responses. */
  protected boolean includeArchiveCutoff;

  /** Whether to include the extension CRL ID. Only for X.509 OCSP responses. */
  protected boolean includeCrlId;

  protected boolean ignoreExpiredCert;

  protected boolean ignoreNotYetValidCert;

  protected Validity minNextUpdatePeriod;

  protected Validity maxNextUpdatePeriod;

  protected Validity updateInterval;

  public OcspStore() {
  }

  /**
   * Whether the store knows the reqIssuer.
   * @param reqIssuer
   *          Requested issuer
   * @return whether this OCSP store knows the given issuer.
   */
  public abstract boolean knowsIssuer(RequestIssuer reqIssuer);

  /**
   * Returns the certificate for the given {@link RequestIssuer}.
   *
   * @param reqIssuer
   *          Requested issuer
   * @return the certificate of the given issuer.
   */
  public abstract CertVariant getIssuerCert(RequestIssuer reqIssuer);

  /**
   * Ignores expired CRLs. Only applied to CRL-based datasource.
   *
   * @return whether expired CRLs will be ignored.
   */
  protected boolean isIgnoreExpiredCrls() {
    return false;
  }

  /**
   * Return the certificate status.
   *
   * @param time
   *          Time of the certificate status. Must not be {@code null}.
   * @param reqIssuer
   *          Requested issuer
   * @param serialNumber
   *          Serial number of the target certificate. Must not be {@code null}.
   * @param includeCertHash
   *          Whether to include the hash of target certificate in the response.
   * @param includeRit
   *          Whether to include the revocation invalidity time in the response.
   * @param inheritCaRevocation
   *          Whether to inherit CA revocation
   * @return the certificate status.
   * @throws OcspStoreException
   *           If OCSP store failed to retrieve the status.
   */
  public final CertStatusInfo getCertStatus(
      Instant time, RequestIssuer reqIssuer, BigInteger serialNumber, boolean includeCertHash,
      boolean includeRit, boolean inheritCaRevocation) throws OcspStoreException {
    CertStatusInfo info = getCertStatus0(time, reqIssuer, serialNumber,
                              includeCertHash, includeRit, inheritCaRevocation);

    if (info == null) {
      return null;
    }

    Instant nextUpdate = info.nextUpdate();

    if (minNextUpdatePeriod != null) {
      Instant minNextUpdate = minNextUpdatePeriod.add(time);
      if (nextUpdate == null || minNextUpdate.isAfter(nextUpdate)) {
        info.setNextUpdate(minNextUpdate);
      }
    }

    if (maxNextUpdatePeriod != null) {
      Instant maxNextUpdate = maxNextUpdatePeriod.add(time);
      if (nextUpdate == null || nextUpdate.isAfter(maxNextUpdate)) {
        info.setNextUpdate(maxNextUpdate);
      }
    }

    return info;
  } // method getCertStatus

  /**
   * Return the certificate status.
   *
   * @param time
   *          Time of the certificate status. Must not be {@code null}.
   * @param reqIssuer
   *          Requested issuer
   * @param serialNumber
   *          Serial number of the target certificate. Must not be {@code null}.
   * @param includeCertHash
   *          Whether to include the hash of target certificate in the response.
   * @param includeRit
   *          Whether to include the revocation invalidity time in the response.
   * @param inheritCaRevocation
   *          Whether to inherit CA revocation
   * @return the certificate status.
   * @throws OcspStoreException
   *           If OCSP store failed to retrieve the status.
   */
  protected abstract CertStatusInfo getCertStatus0(
      Instant time, RequestIssuer reqIssuer, BigInteger serialNumber,
      boolean includeCertHash, boolean includeRit, boolean inheritCaRevocation)
      throws OcspStoreException;

  /**
   * Initialize the OCSP store.
   *
   * @param sourceConf
   *          Source configuration. Could be {@code null}.
   * @param datasource
   *          Datasource. Could be {@code null}.
   * @throws OcspStoreException
   *           If OCSP store cannot be initialized.
   */
  public abstract void init(JsonMap sourceConf, DataSourceWrapper datasource)
      throws OcspStoreException;

  public abstract boolean isHealthy();

  public void setBasedir(String basedir) {
    this.basedir = basedir;
  }

  public void setName(String name) {
    this.name = Args.notBlank(name, "name");
  }

  public String name() {
    return name;
  }

  public UnknownCertBehaviour unknownCertBehaviour() {
    return unknownCertBehaviour;
  }

  public void setUnknownCertBehaviour(UnknownCertBehaviour unknownCertBehaviour) {
    this.unknownCertBehaviour = unknownCertBehaviour;
  }

  public boolean isIncludeArchiveCutoff() {
    return includeArchiveCutoff;
  }

  public void setIncludeArchiveCutoff(boolean includeArchiveCutoff) {
    this.includeArchiveCutoff = includeArchiveCutoff;
  }

  public int retentionInterval() {
    return retentionInterval;
  }

  public void setRetentionInterval(int retentionInterval) {
    this.retentionInterval = retentionInterval;
  }

  public boolean isIncludeCrlId() {
    return includeCrlId;
  }

  public void setIncludeCrlId(boolean includeCrlId) {
    this.includeCrlId = includeCrlId;
  }

  public boolean isIgnoreExpiredCert() {
    return ignoreExpiredCert;
  }

  public void setIgnoreExpiredCert(boolean ignoreExpiredCert) {
    this.ignoreExpiredCert = ignoreExpiredCert;
  }

  public boolean isIgnoreNotYetValidCert() {
    return ignoreNotYetValidCert;
  }

  public void setIgnoreNotYetValidCert(boolean ignoreNotYetValidCert) {
    this.ignoreNotYetValidCert = ignoreNotYetValidCert;
  }

  public Validity minNextUpdatePeriod() {
    return minNextUpdatePeriod;
  }

  public void setNextUpdatePeriodLimit(
      Validity minNextUpdatePeriod, Validity maxNextUpdatePeriod) {
    if (minNextUpdatePeriod != null && maxNextUpdatePeriod != null) {
      if (minNextUpdatePeriod.compareTo(maxNextUpdatePeriod) > 0) {
        throw new IllegalArgumentException(String.format(
            "minNextUpdatePeriod (%s) > maxNextUpdatePeriod (%s) is not allowed",
            minNextUpdatePeriod, maxNextUpdatePeriod));
      }
    }

    this.minNextUpdatePeriod = minNextUpdatePeriod;
    this.maxNextUpdatePeriod = maxNextUpdatePeriod;
  }

  public Validity maxNextUpdatePeriod() {
    return maxNextUpdatePeriod;
  }

  public Validity updateInterval() {
    return updateInterval;
  }

  public void setUpdateInterval(Validity updateInterval) {
    this.updateInterval = updateInterval;
  }

  protected static String overviewString(CertVariant cert) {
    return "subject: " + cert.subjectText() + ", issuer: " +
        cert.issuerText() + ", serialNo: " + cert.serialNumberHex();
  }

}
