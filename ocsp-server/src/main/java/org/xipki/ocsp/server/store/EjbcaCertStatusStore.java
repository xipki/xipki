// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Hex;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.api.CertStatusInfo;
import org.xipki.ocsp.api.CertStatusInfo.CertStatus;
import org.xipki.ocsp.api.CertStatusInfo.UnknownCertBehaviour;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.IssuerFilter;
import org.xipki.ocsp.server.OcspServerConf;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.CompareUtil;
import org.xipki.util.misc.LogUtil;

import java.math.BigInteger;
import java.security.cert.CertificateEncodingException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Ejbca Cert Status Store definition. The certificates are always X.509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
public class EjbcaCertStatusStore extends AbstractDbCertStatusStore {

  private static final Logger LOG = LoggerFactory.getLogger(EjbcaCertStatusStore.class);

  private final HashAlgo certHashAlgo = HashAlgo.SHA1;

  private EjbcaIssuerStore issuerStore;

  private boolean initializationFailed;

  /** Whether CertificateData has the column invalidityDate: absent in old versions of EJBCA. */
  private boolean hasInvalidityDate;

  @Override
  protected void updateIssuerStore() {
    if (storeUpdateInProcess.get()) {
      return;
    }

    final String sql = "SELECT data FROM CAData";

    synchronized (lock) {
      storeUpdateInProcess.set(true);
      try {
        PreparedStatement ps = preparedStatement(sql);
        ResultSet rs = null;

        try {
          Map<String, EjbcaIssuerEntry> newIssuers = new HashMap<>();

          rs = ps.executeQuery();
          while (rs.next()) {
            String caData = rs.getString("data");

            String str = extractTextFromCaData(caData, "catype", "int");
            if (!"1".equals(str)) {
              // not X.509CA
              continue;
            }

            String b64Cert = extractTextFromCaData(caData, "certificatechain", "string");
            if (b64Cert == null) {
              // not an X.509CA
              continue;
            }

            CertVariant cert = CertVariant.ofX509(
                X509Util.parseCert(StringUtil.toUtf8Bytes(b64Cert.trim())));

            EjbcaIssuerEntry issuerEntry = new EjbcaIssuerEntry(cert);
            String sha1Fp = issuerEntry.id();

            // the filter uses base64, the EJBCA database (id of the entry) hex fingerprints
            if (!issuerFilter.includeIssuerWithSha1Fp(
                HashAlgo.SHA1.base64Hash(cert.getEncoded()))) {
              continue;
            }

            for (EjbcaIssuerEntry m : newIssuers.values()) {
              if (m.hashes.conflicts(issuerEntry.hashes)) {
                throw new Exception("found at least two issuers with the same subject and key");
              }
            }

            // extract the revocation time of CA
            str = extractTextFromCaData(caData, "revokationreason", "int");
            if (str != null && !"-1".contentEquals(str)) {
              // CA is revoked
              str = extractTextFromCaData(caData, "revokationdate", "long");

              Instant revTime = (str == null || "-1".contentEquals(str))
                  ? Instant.now() : Instant.ofEpochMilli(Long.parseLong(str));
              issuerEntry.setRevocationInfo(revTime);
            }

            newIssuers.put(sha1Fp, issuerEntry);
          }

          // no change in the issuerStore
          Set<String> newIds = newIssuers.keySet();
          Set<String> ids = (issuerStore != null) ? issuerStore.ids() : Collections.emptySet();

          boolean issuersUnchanged = issuerStore != null && (ids.size() == newIds.size())
              && ids.containsAll(newIds) && newIds.containsAll(ids);

          if (issuersUnchanged) {
            for (String id : newIds) {
              EjbcaIssuerEntry entry = issuerStore.getIssuerForId(id);
              EjbcaIssuerEntry newEntry = newIssuers.get(id);
              if (!newEntry.equals(entry)) {
                issuersUnchanged = false;
                break;
              }
            }
          }

          if (issuersUnchanged) {
            // the previous update may have failed
            initializationFailed = false;
            return;
          }

          initialized = false;
          this.issuerStore = new EjbcaIssuerStore(newIssuers.values());

          if (LOG.isInfoEnabled()) {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, EjbcaIssuerEntry> m : newIssuers.entrySet()) {
              sb.append(overviewString(m.getValue().cert())).append("\n");
            }
            if (sb.length() > 1) {
              sb.deleteCharAt(sb.length() - 1);
            }
            LOG.info("Updated store {} with issuers {}", name, sb);
          }

          LOG.info("Updated issuers of store {}", name);
          initializationFailed = false;
          initialized = true;
        } finally {
          releaseDbResources(ps, rs);
        }
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "error while executing updateIssuerStore()");
        initializationFailed = true;
        initialized = true;
      } finally {
        storeUpdateInProcess.set(false);
      }
    } // end lock
  } // method updateIssuerStore

  @Override
  protected CertStatusInfo getCertStatus0(
      Instant time, RequestIssuer reqIssuer, BigInteger serialNumber, boolean includeCertHash,
      boolean includeRit, boolean inheritCaRevocation) throws OcspStoreException {
    if (serialNumber.signum() != 1) { // non-positive serial number
      return CertStatusInfo.getUnknownCertStatusInfo(Instant.now(), null);
    }

    if (!initialized) {
      throw new OcspStoreException("initialization of CertStore is still in process");
    }

    if (initializationFailed) {
      throw new OcspStoreException("initialization of CertStore failed");
    }

    try {
      EjbcaIssuerEntry issuer = issuerStore.getIssuerForFp(reqIssuer);
      if (issuer == null) {
        return null;
      }

      String sql = includeCertHash ? sqlCsWithCertHash : sqlCs;

      Instant thisUpdate = Instant.now();

      ResultSet rs = null;

      boolean unknown = true;
      boolean ignore = false;
      String hexCertHash = null;
      boolean revoked = false;
      int reason = 0;
      long revTime = 0;
      long invalTime = 0;

      PreparedStatement ps = datasource.prepareStatement(sql);

      try {
        ps.setString(1, issuer.id());
        // decimal serial number
        ps.setString(2, serialNumber.toString());
        rs = ps.executeQuery();

        if (rs.next()) {
          unknown = false;

          long timeInMs = time.toEpochMilli();
          if (ignoreNotYetValidCert) {
            long notBefore = rs.getLong("notBefore");
            if (timeInMs < notBefore) {
              ignore = true;
            }
          }

          if (!ignore && ignoreExpiredCert) {
            long notAfterInSec = rs.getLong("expireDate");
            if (timeInMs > notAfterInSec) {
              ignore = true;
            }
          }

          if (!ignore) {
            if (includeCertHash) {
              hexCertHash = rs.getString("fingerprint");
            }

            int status = rs.getInt("status");
            revoked = status == 40;
            if (revoked) {
              reason = rs.getInt("revocationReason");
              revTime = rs.getLong("revocationDate") / 1000;
              if (includeRit && hasInvalidityDate) {
                // NULL and -1 if not set
                invalTime = Math.max(0, rs.getLong("invalidityDate") / 1000);
              }
            }
          }
        } // end if (rs.next())
      } catch (SQLException ex) {
        throw datasource.translate(sql, ex);
      } finally {
        releaseDbResources(ps, rs);
      }

      CertStatusInfo certStatusInfo;
      if (unknown) {
        certStatusInfo = CertStatusInfo.getUnknownCertStatusInfo(thisUpdate, null);
      } else if (ignore) {
        certStatusInfo = CertStatusInfo.getIgnoreCertStatusInfo(thisUpdate, null);
      } else {
        byte[] certHash = (hexCertHash == null) ? null : Hex.decode(hexCertHash);

        if (revoked) {
          Instant invTime = (invalTime == 0 || invalTime == revTime)
              ? null : Instant.ofEpochSecond(invalTime);
          CertRevocationInfo revInfo = revocationInfo(reqIssuer,
              new CertRevocationInfo(reason, Instant.ofEpochSecond(revTime), invTime));

          certStatusInfo = CertStatusInfo.getRevokedCertStatusInfo(revInfo,
              certHashAlgo, certHash, thisUpdate, null, null);
        } else {
          certStatusInfo = CertStatusInfo.getGoodCertStatusInfo(certHashAlgo,
              certHash, thisUpdate, null, null);
        }
      }

      if (includeArchiveCutoff) {
        if (retentionInterval != 0) {
          Instant date;
          // expired certificate remains in status store forever
          if (retentionInterval < 0) {
            date = issuer.notBefore();
          } else {
            Instant t1 = Instant.now().minus(retentionInterval, ChronoUnit.DAYS);
            date = issuer.notBefore().isAfter(t1) ? issuer.notBefore() : t1;
          }

          certStatusInfo.setArchiveCutOff(date);
        }
      }

      if ((!inheritCaRevocation) || issuer.revocationInfo() == null) {
        return certStatusInfo;
      }

      CertRevocationInfo caRevInfo = issuer.revocationInfo();
      CertStatus certStatus = certStatusInfo.certStatus();
      boolean replaced = false;
      if (certStatus == CertStatus.GOOD) {
        replaced = true;
      } else if (certStatus == CertStatus.UNKNOWN || certStatus == CertStatus.IGNORE) {
        if (unknownCertBehaviour == UnknownCertBehaviour.good) {
          replaced = true;
        }
      } else if (certStatus == CertStatus.REVOKED) {
        if (certStatusInfo.revocationInfo().revocationTime().isAfter(caRevInfo.revocationTime())) {
          replaced = true;
        }
      }

      if (replaced) {
        CertRevocationInfo newRevInfo = (caRevInfo.reason() == CrlReason.CA_COMPROMISE)
            ? caRevInfo
            : new CertRevocationInfo(CrlReason.CA_COMPROMISE,
                caRevInfo.revocationTime(), caRevInfo.invalidityTime());
        certStatusInfo = CertStatusInfo.getRevokedCertStatusInfo(newRevInfo,
            certStatusInfo.certHashAlgo(), certStatusInfo.certHash(),
            certStatusInfo.thisUpdate(), certStatusInfo.nextUpdate(), certStatusInfo.certprofile());
      }
      return certStatusInfo;
    } catch (DataAccessException ex) {
      throw new OcspStoreException(ex.getMessage(), ex);
    }

  } // method getCertStatus0

  @Override
  public boolean isHealthy() {
    if (isInitializationFailed()) {
      return false;
    }

    return isHealthy("SELECT cAId FROM CAData");
  } // method isHealthy

  /**
   * Initialize the store.
   *
   * @param sourceConf
   * the store source configuration. It contains following key-value pairs:
   * <ul>
   * <li>caCerts: optional
   *   <p>
   *   CA certificate files to be included / excluded.</li>
   *  </ul>
   * @param datasource DataSource.
   */
  @Override
  public void init(JsonMap sourceConf, DataSourceWrapper datasource) throws OcspStoreException {
    if (includeCrlId) {
      throw new OcspStoreException("includeCrlId must not be true");
    }

    OcspServerConf.CaCerts caCerts = null;
    if (sourceConf != null) {
      caCerts = OcspServerConf.CaCerts.parseSourceConf(sourceConf);
    }

    this.datasource = Args.notNull(datasource, "datasource");

    try {
      hasInvalidityDate = datasource.tableHasColumn(null, "CertificateData", "invalidityDate");
    } catch (DataAccessException ex) {
      throw new OcspStoreException("could not determine whether the table CertificateData has "
          + "the column invalidityDate: " + ex.getMessage(), ex);
    }
    LOG.info("Store {}: the table CertificateData has {} column invalidityDate", name,
        hasInvalidityDate ? "the" : "no");

    String coreSql = "notBefore,expireDate,status,revocationReason," +
        (hasInvalidityDate ? "invalidityDate," : "") +
        "revocationDate FROM CertificateData WHERE cAFingerprint=? AND serialNumber=?";
    sqlCs = datasource.buildSelectFirstSql(1, coreSql);

    sqlCsWithCertHash = datasource.buildSelectFirstSql(1, "fingerprint," + coreSql);

    Set<CertVariant> includeIssuers = null;
    Set<CertVariant> excludeIssuers = null;

    if (caCerts != null) {
      if (CollectionUtil.isNotEmpty(caCerts.includes())) {
        includeIssuers = DbCertStatusStore.parseCerts(caCerts.includes(), basedir);
      }

      if (CollectionUtil.isNotEmpty(caCerts.excludes())) {
        excludeIssuers = DbCertStatusStore.parseCerts(caCerts.excludes(), basedir);
      }
    }

    this.issuerFilter = new IssuerFilter(includeIssuers, excludeIssuers);

    updateIssuerStore();

    startScheduledServices();
  } // method init

  @Override
  public boolean knowsIssuer(RequestIssuer reqIssuer) {
    return issuerStore != null && null != issuerStore.getIssuerForFp(reqIssuer);
  }

  @Override
  public CertVariant getIssuerCert(RequestIssuer reqIssuer) {
    EjbcaIssuerEntry issuer =
        issuerStore == null ? null : issuerStore.getIssuerForFp(reqIssuer);
    return (issuer == null) ? null : issuer.cert();
  }

  protected boolean isInitializationFailed() {
    return initializationFailed;
  }

  /**
   * Extracts the first value of the given type in the entry of the key in the CA data (a map
   * encoded by {@code java.beans.XMLEncoder}). The value may be nested in the entry, e.g. the
   * {@code <long>} of a {@code java.util.Date} or the {@code <string>} of a list. Returns
   * {@code null} if the key is absent or its entry contains no such value (e.g. {@code <null/>}).
   */
  private static String extractTextFromCaData(String caData, String key, String valueType) {
    String keyTag = "<string>" + key + "</string>";
    int index = caData.indexOf(keyTag);
    if (index == -1) {
      return null;
    }
    index += keyTag.length();

    // the entry of the key ends where the next entry of the map starts
    int entryEnd = caData.indexOf("<void method=\"put\">", index);
    if (entryEnd == -1) {
      entryEnd = caData.length();
    }

    String valueStartTag = "<" + valueType + ">";
    String valueEndTag = "</" + valueType + ">";

    index = caData.indexOf(valueStartTag, index);
    if (index == -1 || index >= entryEnd) {
      return null;
    }
    int startIndex = index + valueStartTag.length();

    index = caData.indexOf(valueEndTag, startIndex);
    return (index == -1 || index > entryEnd) ? null : caData.substring(startIndex, index);
  } // method extractTextFromCaData

  /**
   * IssuerEntry for the EJBCA database.
   */
  private static class EjbcaIssuerEntry {

    private final String id;

    private final IssuerHashes hashes;

    private final Instant notBefore;

    private final CertVariant cert;

    private CertRevocationInfo revocationInfo;

    public EjbcaIssuerEntry(CertVariant cert) throws CertificateEncodingException {
      this.cert = Args.notNull(cert, "cert");
      this.notBefore = cert.notBefore();
      byte[] encodedCert = cert.getEncoded();
      this.id = HashAlgo.SHA1.hexHash(encodedCert);
      this.hashes = new IssuerHashes(cert);
    }

    public String id() {
      return id;
    }

    public boolean matchHash(RequestIssuer reqIssuer) {
      return hashes.match(reqIssuer);
    }

    public void setRevocationInfo(Instant revocationTime) {
      this.revocationInfo = new CertRevocationInfo(CrlReason.CA_COMPROMISE,
          Args.notNull(revocationTime, "revocationTime"), null);
    }

    public CertRevocationInfo revocationInfo() {
      return revocationInfo;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public CertVariant cert() {
      return cert;
    }

    @Override
    public int hashCode() {
      return id.hashCode();
    }

    @Override
    public boolean equals(Object obj) {
      if (obj == this) {
        return true;
      }

      if (!(obj instanceof EjbcaIssuerEntry)) {
        return false;
      }

      EjbcaIssuerEntry other = (EjbcaIssuerEntry) obj;
      return id.equals(other.id) && CompareUtil.equals(revocationInfo, other.revocationInfo);
      // The comparison of id implies the comparison of hashes, notBefore and cert.
    } // method equals

  }

  /**
   * IssuerStore for the EJBCA database.
   */
  private static class EjbcaIssuerStore {

    private final List<EjbcaIssuerEntry> entries;

    private final Set<String> ids;

    public EjbcaIssuerStore(Collection<EjbcaIssuerEntry> entries) {
      this.entries = new ArrayList<>(entries.size());
      Set<String> idSet = new HashSet<>(entries.size());

      for (EjbcaIssuerEntry entry : entries) {
        for (EjbcaIssuerEntry existingEntry : this.entries) {
          if (existingEntry.id().contentEquals(entry.id())) {
            throw new IllegalArgumentException(
                "issuer with the same id (fingerprint) " + entry.id() + " already available");
          }
        }
        this.entries.add(entry);
        idSet.add(entry.id());
      }

      this.ids = Collections.unmodifiableSet(idSet);
    }

    public int size() {
      return ids.size();
    }

    public Set<String> ids() {
      return ids;
    }

    public EjbcaIssuerEntry getIssuerForId(String id) {
      for (EjbcaIssuerEntry entry : entries) {
        if (entry.id().contentEquals(id)) {
          return entry;
        }
      }

      return null;
    }

    public EjbcaIssuerEntry getIssuerForFp(RequestIssuer reqIssuer) {
      for (EjbcaIssuerEntry entry : entries) {
        if (entry.matchHash(reqIssuer)) {
          return entry;
        }
      }

      return null;
    }

  }
}
