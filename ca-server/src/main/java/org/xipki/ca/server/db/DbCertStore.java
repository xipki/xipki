// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.db;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.CRLEntry;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertStatistics;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.CaConfStore;
import org.xipki.ca.server.CaIdNameMap;
import org.xipki.ca.server.CaUtil;
import org.xipki.ca.server.CertRevInfoWithSerial;
import org.xipki.ca.server.CertStore;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.Pack;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.api.CryptoApi;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.QueryExecutor;
import org.xipki.datasource.ResultRow;
import org.xipki.datasource.SqlUtil;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlEntryVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.RevokedCertificates;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.FpIdCalculator;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.LruCache;
import org.xipki.util.misc.NameId;
import org.xipki.util.misc.UniqueIdGenerator;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.xipki.ca.sdk.ErrorCode.BAD_REQUEST;
import static org.xipki.ca.sdk.ErrorCode.CERT_REVOKED;
import static org.xipki.ca.sdk.ErrorCode.CERT_UNREVOKED;
import static org.xipki.ca.sdk.ErrorCode.DATABASE_FAILURE;
import static org.xipki.ca.sdk.ErrorCode.NOT_PERMITTED;
import static org.xipki.ca.sdk.ErrorCode.SYSTEM_FAILURE;

/**
 * DB Cert Store definition.
 *
 * @author Lijun Liao (xipki)
 */
public class DbCertStore extends QueryExecutor implements CertStore {

  private static final Logger LOG = LoggerFactory.getLogger(DbCertStore.class);

  private static final CryptoApi cryptoApi = CryptoApiFactory.get();

  private final String sqlCertForId;

  private final String sqlCertWithRevInfo;

  private final String sqlCertWithRevInfoBySubjectAndSan;

  private final String sqlCertWithRevInfoBySubjectWithoutSan;

  private final String sqlCertIdByCaSn;

  private final String sqlCertInfo;

  private final String sqlCertStatusForSubjectFp;

  private final String sqlCrl;

  private final String sqlCrlWithNo;

  private final String sqlCrlWithType;

  private final String sqlCrlWithTypeAndNo;

  private static final String SQL_PREFIX_UNREVOKED_SN =
      "SN,LUPDATE FROM CERT WHERE CA_ID=? AND REV=0 AND SN";

  private final String sqlSelectUnrevokedSn100;

  private final LruCache<Integer, String> cacheSqlExpiredSerials = new LruCache<>(5);

  private final LruCache<Integer, String> cacheSqlSuspendedSerials = new LruCache<>(5);

  private final LruCache<Integer, String> cacheSqlRevokedCerts = new LruCache<>(5);

  private final LruCache<Integer, String> cacheSqlSerials = new LruCache<>(5);

  private final LruCache<Integer, String> cacheSqlSerialsRevoked = new LruCache<>(5);

  private final UniqueIdGenerator idGenerator;

  private final AtomicInteger cachedCrlId = new AtomicInteger(0);

  private final long earliestNotBefore;

  private final String SQL_ADD_CERT;

  private static final String SQL_REVOKE_CERT =
      "UPDATE CERT SET LUPDATE=?,REV=?,RT=?,RIT=?,RR=? WHERE ID=?";

  // The conditions on REV and RR make sure that the status has not been changed
  // concurrently since it was read.
  private static final String SQL_COND_UNREVOKED = " AND REV=0";

  private static final String SQL_COND_SUSPENDED =
      " AND REV=1 AND RR=" + CrlReason.CERTIFICATE_HOLD.code();

  private static final String SQL_REVOKE_SUSPENDED_CERT =
      "UPDATE CERT SET LUPDATE=?,RR=? WHERE ID=?" + SQL_COND_SUSPENDED;

  private static final String SQL_MAX_CRLNO = "SELECT MAX(CRL_NO) FROM CRL WHERE CA_ID=?";

  private static final String SQL_MAX_FULL_CRLNO =
      "SELECT MAX(CRL_NO) FROM CRL WHERE CA_ID=? AND DELTACRL = 0";

  private static final String SQL_MAX_THISUPDATE_CRL =
      "SELECT MAX(THISUPDATE) FROM CRL WHERE CA_ID=? AND DELTACRL=?";

  private final String SQL_ADD_CRL;

  private static final String SQL_REMOVE_CERT_FOR_ID = "DELETE FROM CERT WHERE ID=?";

  private final int caConfDbSchemaVersion;

  private final int maxX500nameLen;

  private final CertFormat certFormat;

  private final String keypairEncAlg = "AES/GCM/NoPadding";

  private final int keypairEncAlgId = 1;

  private String keypairEncProvider;

  private String keypairEncKeyId;

  private SecretKey keypairEncKey;

  private final CaConfStore  caConfStore;

  public DbCertStore(DataSourceWrapper datasource, CaConfStore caConfStore,
                    UniqueIdGenerator idGenerator)
      throws DataAccessException, CaMgmtException {
    super(datasource);

    this.caConfStore = Args.notNull(caConfStore, "caConfStore");

    this.certFormat = CaUtil.checkCertFormat(datasource.getDbSchema(null),
        "CA database " + datasource.name());

    Map<String, String> caConfDbSchemaInfo = caConfStore.getDbSchemas();
    String vendor = caConfStore.getDbSchemas().get("VENDOR");
    if (vendor != null && !vendor.equalsIgnoreCase("XIPKI")) {
      throw new CaMgmtException("unsupported vendor " + vendor);
    }

    this.caConfDbSchemaVersion = Integer.parseInt(caConfDbSchemaInfo.get("VERSION"));
    if (this.caConfDbSchemaVersion < 9) {
      throw new CaMgmtException("caConfDbSchemaVersion < 9 unsupported: " + caConfDbSchemaVersion);
    }

    String str = caConfDbSchemaInfo.get("X500NAME_MAXLEN");
    this.maxX500nameLen = str == null ? 350 : Integer.parseInt(str);

    String addCertSql = "ID,LUPDATE,SN,SUBJECT,FP_S,FP_RS,FP_SAN,NBEFORE,NAFTER,REV," +
        "RT,RIT,RR,PID,CA_ID,RID,EE,TID,SHA1,REQ_SUBJECT,CRL_SCOPE,CERT,PRIVATE_KEY";
    this.SQL_ADD_CERT = SqlUtil.buildInsertSql("CERT", addCertSql);

    this.SQL_ADD_CRL = SqlUtil.buildInsertSql("CRL",
        "ID,CA_ID,CRL_NO,THISUPDATE,NEXTUPDATE,DELTACRL,BASECRL_NO,CRL_SCOPE,SHA1,CRL");

    updateDbInfo();

    this.idGenerator = Args.notNull(idGenerator, "idGenerator");

    this.sqlCertForId = buildSelectFirstSql("PID,RID,REV,RR,RT,RIT,CERT FROM CERT WHERE ID=?");

    this.sqlCertWithRevInfo = buildSelectFirstSql(
        "ID,REV,RR,RT,RIT,PID,CERT FROM CERT WHERE CA_ID=? AND SN=?");

    this.sqlCertWithRevInfoBySubjectAndSan = buildSelectFirstSql("NBEFORE DESC",
        "ID,NBEFORE,REV,RR,RT,RIT,PID,CERT FROM CERT WHERE CA_ID=? AND FP_S=? AND FP_SAN=?");

    // FP_SAN is NULL if the certificate has no SubjectAltName: "FP_SAN=?" never matches NULL
    this.sqlCertWithRevInfoBySubjectWithoutSan = buildSelectFirstSql("NBEFORE DESC",
        "ID,NBEFORE,REV,RR,RT,RIT,PID,CERT FROM CERT WHERE CA_ID=? AND FP_S=? AND FP_SAN IS NULL");

    this.sqlCertIdByCaSn = buildSelectFirstSql("ID FROM CERT WHERE CA_ID=? AND SN=?");

    this.sqlCertInfo = buildSelectFirstSql(
        "PID,RID,REV,RR,RT,RIT,CERT FROM CERT WHERE CA_ID=? AND SN=?");

    this.sqlCertStatusForSubjectFp = buildSelectFirstSql("REV FROM CERT WHERE FP_S=? AND CA_ID=?");

    // THISUPDATE has the precision of seconds: of CRLs generated in the same second, the
    // one with the highest CRL number is the latest.
    this.sqlCrl = buildSelectFirstSql("THISUPDATE DESC,CRL_NO DESC",
        "THISUPDATE,CRL FROM CRL WHERE CA_ID=?");

    this.sqlCrlWithNo = buildSelectFirstSql("THISUPDATE DESC",
        "THISUPDATE,CRL FROM CRL WHERE CA_ID=? AND CRL_NO=?");

    this.sqlCrlWithType = buildSelectFirstSql("THISUPDATE DESC,CRL_NO DESC",
        "THISUPDATE,CRL FROM CRL WHERE CA_ID=? AND DELTACRL=?");

    this.sqlCrlWithTypeAndNo = buildSelectFirstSql("THISUPDATE DESC",
        "THISUPDATE,CRL FROM CRL WHERE CA_ID=? AND DELTACRL=? AND CRL_NO=?");

    // serial numbers are unique only within one CA
    this.sqlSelectUnrevokedSn100 = buildArraySql(datasource, SQL_PREFIX_UNREVOKED_SN, 100);
    this.earliestNotBefore = datasource.getMin(null, "CERT", "NBEFORE");
  } // constructor

  @Override
  public void removeCa(String name) throws CaMgmtException {
    removeEntry(name, "CA");
  }

  @Override
  public void removeCertProfile(String name) throws CaMgmtException {
    removeEntry(name, "PROFILE");
  }

  @Override
  public void removeRequestor(String name) throws CaMgmtException {
    removeEntry(name, "REQUESTOR");
  }

  private void removeEntry(String name, String table) throws CaMgmtException {
    Args.notBlank(name, "name");
    final String sql = "DELETE FROM " + table + " WHERE NAME=?";

    try {
      execUpdatePrepStmt0(sql, col2Str(name));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }
  }

  @Override
  public void addCertProfile(NameId ident) throws CaMgmtException {
    addNameId(ident, "PROFILE");
  }

  @Override
  public void addRequestor(NameId ident) throws CaMgmtException {
    addNameId(ident, "REQUESTOR");
  }

  private void addNameId(NameId ident, String table) throws CaMgmtException {
    Args.notNull(ident, "ident");

    if (existsIdent(ident, table)) {
      return;
    }

    int num;
    try {
      final String sql = SqlUtil.buildInsertSql(table, "ID,NAME");
      num = execUpdatePrepStmt0(sql, col2Int(ident.id()), col2Str(ident.name()));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }

    if (num == 0) {
      throw new CaMgmtException("could not add requestor " + ident);
    }

    if (LOG.isInfoEnabled()) {
      LOG.info("added {} '{}'", table, ident);
    }
  } // method addRequestor

  @Override
  public void addCa(NameId ident, CertVariant caCert, CertRevocationInfo caRevInfo)
      throws CaMgmtException {
    Args.notNull(ident, "ident");
    Args.notNull(caCert, "caCert");

    if (existsIdent(ident, "CA")) {
      byte[] existingCert;
      try {
        existingCert = Base64.decode(datasource.getFirstStringValue(
            null, "CA", "CERT", "ID=" + ident.id()));
      } catch (DataAccessException e) {
        throw new CaMgmtException(e);
      }

      if (Arrays.equals(existingCert, caCert.getEncoded())) {
        return;
      }

      // The certificate of a CA can only be changed while the CA has issued no certificates,
      // and the caconf is the leading database: an interrupted change of the certificate is
      // completed here.
      long numCerts;
      try {
        numCerts = getCountOfCerts(ident, false);
      } catch (OperationException ex) {
        throw new CaMgmtException(ex);
      }

      if (numCerts > 0) {
        throw new CaMgmtException("an entry in table CA with ID=" +
            ident.id() + " exists, but the certificate differs");
      }

      LOG.warn("the certificate of CA {} in the certstore differs from the one in the caconf, "
          + "the CA has no certificates: replace it by the one in the caconf", ident);
      changeCaCert(ident, caCert);
      return;
    }

    int num;
    try {
      String subjectText = CertUtil.cutText(caCert.subjectText(), maxX500nameLen);
      String sql = SqlUtil.buildInsertSql("CA", "ID,NAME,REV_INFO,SUBJECT,CERT");
      String caRevInfoStr = (caRevInfo == null) ? null : caRevInfo.encode();
      num = execUpdatePrepStmt0(sql, col2Int(ident.id()),
          col2Str(ident.name()), col2Str(caRevInfoStr), col2Str(subjectText),
          col2Str(Base64.encodeToString(caCert.getEncoded())));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }

    if (num == 0) {
      throw new CaMgmtException("could not add CA " + ident);
    }
  }

  @Override
  public void changeCaCert(NameId ident, CertVariant caCert) throws CaMgmtException {
    Args.notNull(ident, "ident");
    Args.notNull(caCert, "caCert");

    int num;
    try {
      num = execUpdatePrepStmt0("UPDATE CA SET SUBJECT=?,CERT=? WHERE ID=?",
          col2Str(CertUtil.cutText(caCert.subjectText(), maxX500nameLen)),
          col2Str(Base64.encodeToString(caCert.getEncoded())), col2Int(ident.id()));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }

    if (num == 0) {
      // no entry: the CA is added with the new certificate at its start
      LOG.info("CA {} is not in the certstore yet, the certificate is stored at its start",
          ident);
    }
  }

  private boolean existsIdent(NameId ident, String table) throws CaMgmtException {
    String existingName;
    try {
      existingName = datasource.getFirstStringValue(null, table, "NAME", "ID=" + ident.id());
    } catch (DataAccessException e) {
      throw new CaMgmtException(e);
    }

    if (existingName == null) {
      return false;
    }

    if (ident.name().equals(existingName)) {
      // already existing, do nothing
      return true;
    }

    // an entry with given id exists, but the name differs.
    throw new CaMgmtException("an entry in table " + table + " with ID=" + ident.id() +
        " exists, but the name differs (expected " + ident.name() + ", is " + existingName + ")");
  }

  @Override
  public void revokeCa(String caName, CertRevocationInfo revocationInfo) throws CaMgmtException {
    try {
      execUpdatePrepStmt0("UPDATE CA SET REV_INFO=? WHERE NAME=?",
          col2Str(revocationInfo.encode()), col2Str(caName));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }
  }

  @Override
  public void unrevokeCa(String caName) throws CaMgmtException {
    try {
      execUpdatePrepStmt0("UPDATE CA SET REV_INFO=? WHERE NAME=?",
          col2Str(null), col2Str(caName));
    } catch (OperationException ex) {
      throw new CaMgmtException(ex);
    }
  }

  @Override
  public boolean addCert(ExtendedCertInfo certInfo, boolean saveKeypair) {
    if (saveKeypair && certInfo.privateKey() != null) {
      if (keypairEncKey == null) {
        LOG.error("no keypair encryption key is configured");
        // no key encryption is configured
        return false;
      }
    }

    Args.notNull(certInfo, "certInfo");

    byte[] encodedCert = null;

    try {
      String privateKeyInfo = null;
      CertWithDbId cert = certInfo.cert();
      String tid = certInfo.transactionId();
      NameVariant reqSubject = certInfo.requestedSubject();

      final long certId = idGenerator.nextId();
      if (saveKeypair && certInfo.privateKey() != null) {
        // we use certId as the nonce
        byte[] nonce = new byte[12];
        Pack.longToBigEndian(certId, nonce, 4);
        byte[] encodedPrivateKey = certInfo.privateKey().getEncoded();
        Cipher cipher = (keypairEncProvider != null)
            ? Cipher.getInstance(keypairEncAlg, keypairEncProvider)
            : cryptoApi.newCipher(keypairEncAlg);

        GCMParameterSpec spec = new GCMParameterSpec(96, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, keypairEncKey, spec);
        byte[] encrypted = cipher.doFinal(encodedPrivateKey);
        privateKeyInfo = keypairEncAlgId + ":" + keypairEncKeyId + ":" +
            Base64.encodeToString(nonce) + ":" + Base64.encodeToString(encrypted);
      }

      String subjectText = CertUtil.cutText(cert.subjectText(), maxX500nameLen);
      long fpSubject = cert.cert().subject().fpCanonicalizedName();

      ExtensionVariant extn = cert.cert().getExtension(ExtensionID.subjectAlternativeName);
      Long fpSan = null;
      if (extn != null) {
        fpSan = FpIdCalculator.hash(extn.encodedValue());
      }

      String reqSubjectText = null;
      Long fpReqSubject = null;
      if (reqSubject != null) {
        fpReqSubject = reqSubject.fpCanonicalizedName();
        if (fpSubject == fpReqSubject) {
          fpReqSubject = null;
        } else {
          reqSubjectText = CaUtil.sortName(reqSubject).cutNameText(maxX500nameLen);
        }
      }

      encodedCert = cert.getEncodedCert();
      String b64FpCert = HashAlgo.SHA1.base64Hash(encodedCert);

      CertVariant cert0 = cert.cert();
      boolean isEeCert = cert0.basicConstraints() == -1;

      CertRevocationInfo revInfo = certInfo.revocationInfo();
      Instant invTime = (revInfo == null) ? null : revInfo.invalidityTime();

      List<SqlColumn2> columns = new ArrayList<>(23);

      columns.add(col2Long(certId));
      // currentTimeSeconds
      columns.add(col2Long(Instant.now().getEpochSecond()));
      columns.add(col2Str(cert0.serialNumber().toString(16)));
      columns.add(col2Str(subjectText));
      columns.add(col2Long(fpSubject));
      columns.add(col2Long(fpReqSubject));
      columns.add(col2Long(fpSan));
      // notBeforeSeconds
      columns.add(col2Long(cert0.notBefore().getEpochSecond()));
      // notAfterSeconds
      columns.add(col2Long(cert0.notAfter().getEpochSecond()));
      columns.add(col2Bool(revInfo != null));
      // revTimeSeconds, revInvalidityTimeSeconds, revReason
      columns.add(col2Long(revInfo == null ? null : revInfo.revocationTime().getEpochSecond()));
      columns.add(col2Long(invTime == null ? null : invTime.getEpochSecond()));
      columns.add(col2Int(revInfo == null ? null : revInfo.reason().code()));

      columns.add(col2Int(certInfo.profile().id()));
      columns.add(col2Int(certInfo.issuer().id()));
      columns.add(col2Int(certInfo.requestor().id()));

      columns.add(col2Int(isEeCert ? 1 : 0));
      columns.add(col2Str(tid));
      columns.add(col2Str(b64FpCert));
      columns.add(col2Str(reqSubjectText));
      // in this version we set CRL_SCOPE to fixed value 0
      columns.add(col2Int(0));
      columns.add(col2Str(Base64.encodeToString(encodedCert)));
      columns.add(col2Str(privateKeyInfo));

      execUpdatePrepStmt0(SQL_ADD_CERT, columns.toArray(new SqlColumn2[0]));

      cert.setCertId(certId);
    } catch (Exception ex) {
      LOG.error("could not save certificate {}: {}. Message: {}",
          certInfo.cert().subjectText(),
          encodedCert == null ? "null" : Base64.encodeToString(encodedCert, true), ex.getMessage());
      LOG.debug("error", ex);
      return false;
    }

    return true;
  } // method addCert

  @Override
  public long getMaxFullCrlNumber(NameId ca) throws OperationException {
    return getMaxCrlNumber(ca, SQL_MAX_FULL_CRLNO);
  }

  @Override
  public long getMaxCrlNumber(NameId ca) throws OperationException {
    return getMaxCrlNumber(ca, SQL_MAX_CRLNO);
  }

  private long getMaxCrlNumber(NameId ca, String sql) throws OperationException {
    Args.notNull(ca, "ca");
    long maxCrlNumber = execQueryLongPrepStmt(sql, col2Int(ca.id()));
    return (maxCrlNumber < 0) ? 0 : maxCrlNumber;
  } // method getMaxCrlNumber

  @Override
  public long getThisUpdateOfCurrentCrl(NameId ca, boolean deltaCrl) throws OperationException {
    Args.notNull(ca, "ca");
    return execQueryLongPrepStmt(SQL_MAX_THISUPDATE_CRL,
        col2Int(ca.id()), col2Int(deltaCrl ? 1 : 0));
  } // method getThisUpdateOfCurrentCrl

  @Override
  public void addCrl(NameId ca, CrlVariant crl) throws OperationException {
    notNulls(ca, "ca", crl, "crl");

    BigInteger bn = crl.crlNumber();
    Long crlNumber = (bn == null) ? null : bn.longValueExact();
    bn = crl.baseCrlNumber();
    Long baseCrlNumber = (bn == null) ? null : bn.longValueExact();

    int currentMaxCrlId = (int) getMax("CRL", "ID");
    int crlId = Math.max(cachedCrlId.get(), currentMaxCrlId) + 1;
    cachedCrlId.set(crlId);

    byte[] encodedCrl = crl.getEncoded();
    String b64Sha1 = HashAlgo.SHA1.base64Hash(encodedCrl);
    String b64Crl = Base64.encodeToString(encodedCrl);

    List<SqlColumn2> columns = new ArrayList<>(10);
    columns.add(col2Int(crlId));
    columns.add(col2Int(ca.id()));
    columns.add(col2Long(crlNumber));
    columns.add(col2Long(crl.thisUpdate().getEpochSecond()));
    columns.add(col2Long(crl.nextUpdate().getEpochSecond()));
    columns.add(col2Bool((baseCrlNumber != null)));
    columns.add(col2Long(baseCrlNumber));
    // in this version we set CRL_SCOPE to fixed value 0
    columns.add(col2Int(0));
    columns.add(col2Str(b64Sha1));
    columns.add(col2Str(b64Crl));

    execUpdatePrepStmt0(SQL_ADD_CRL, columns.toArray(new SqlColumn2[0]));
  } // method addCrl

  @Override
  public CertWithRevocationInfo revokeCert(
      NameId ca, BigInteger serialNumber, CertRevocationInfo revInfo,
      CaIdNameMap idNameMap) throws OperationException {
    notNulls(ca, "ca", serialNumber, "serialNumber", revInfo, "revInfo");

    CertWithRevocationInfo certWithRevInfo =
        getCertWithRevocationInfo(ca.id(), serialNumber, idNameMap);
    if (certWithRevInfo == null) {
      LOG.warn("certificate with CA={} and serialNumber={} does not exist",
          ca.name(), LogUtil.formatCsn(serialNumber));
      return null;
    }

    CertRevocationInfo currentRevInfo = certWithRevInfo.revInfo();
    if (currentRevInfo != null) {
      CrlReason currentReason = currentRevInfo.reason();
      if (currentReason == CrlReason.CERTIFICATE_HOLD) {
        if (revInfo.reason() == CrlReason.CERTIFICATE_HOLD) {
          throw new OperationException(CERT_REVOKED, "certificate already revoked with the " +
              "requested reason " + currentReason.description());
        } else {
          revInfo.setRevocationTime(currentRevInfo.revocationTime());
          revInfo.setInvalidityTime(currentRevInfo.invalidityTime());
        }
      } else {
        throw new OperationException(CERT_REVOKED,
            "certificate already revoked with reason " + currentReason.description());
      }
    }

    Long invTimeSeconds = null;
    if (revInfo.invalidityTime() != null) {
      invTimeSeconds = revInfo.invalidityTime().getEpochSecond();
    }

    String sql = SQL_REVOKE_CERT
        + (currentRevInfo == null ? SQL_COND_UNREVOKED : SQL_COND_SUSPENDED);

    int count = execUpdatePrepStmt0(sql,
        col2Long(Instant.now().getEpochSecond()), col2Bool(true),
        // revTimeSeconds
        col2Long(revInfo.revocationTime().getEpochSecond()),
        col2Long(invTimeSeconds), col2Int(revInfo.reason().code()),
        col2Long(certWithRevInfo.cert().certId())); // certId
    if (count == 0) {
      throw new OperationException(CERT_REVOKED, "certificate status changed concurrently");
    } else if (count != 1) {
      String message = (count > 1)
          ? count + " rows modified, but exactly one is expected"
          : "no row is modified, but exactly one is expected";
      throw new OperationException(SYSTEM_FAILURE, message);
    }

    certWithRevInfo.setRevInfo(revInfo);
    return certWithRevInfo;
  } // method revokeCert

  @Override
  public CertWithRevocationInfo revokeSuspendedCert(
      NameId ca, SerialWithId serialNumber, CrlReason reason, CaIdNameMap idNameMap)
      throws OperationException {
    notNulls(ca, "ca", serialNumber, "serialNumber", reason, "reason");

    CertWithRevocationInfo certWithRevInfo =
        getCertWithRevocationInfo(serialNumber.id(), idNameMap);
    if (certWithRevInfo == null) {
      LOG.warn("certificate with CA={} and serialNumber={} does not exist",
          ca.name(), LogUtil.formatCsn(serialNumber.serial()));
      return null;
    }

    CertRevocationInfo currentRevInfo = certWithRevInfo.revInfo();
    if (currentRevInfo == null || currentRevInfo.reason() != CrlReason.CERTIFICATE_HOLD) {
      // the certificate has been unsuspended or revoked concurrently, skip it.
      LOG.info("certificate with CA={} and serialNumber={} is no longer suspended, skip it",
          ca.name(), LogUtil.formatCsn(serialNumber.serial()));
      return null;
    }

    int count = execUpdatePrepStmt0(SQL_REVOKE_SUSPENDED_CERT,
        col2Long(Instant.now().getEpochSecond()),
        col2Int(reason.code()), col2Long(serialNumber.id())); // certId

    if (count == 0) {
      // the certificate has been unsuspended or revoked concurrently, skip it.
      LOG.info("status of certificate with CA={} and serialNumber={} changed concurrently, " +
          "skip it", ca.name(), LogUtil.formatCsn(serialNumber.serial()));
      return null;
    } else if (count != 1) {
      String message = (count > 1) ? count + " rows modified, but exactly one is expected"
          : "no row is modified, but exactly one is expected";
      throw new OperationException(SYSTEM_FAILURE, message);
    }

    currentRevInfo.setReason(reason);
    return certWithRevInfo;
  } // method revokeSuspendedCert

  @Override
  public CertWithDbId unsuspendCert(
      NameId ca, BigInteger serialNumber, CaIdNameMap idNamMap)
      throws OperationException {
    notNulls(ca, "ca", serialNumber, "serialNumber");

    CertWithRevocationInfo certWithRevInfo =
        getCertWithRevocationInfo(ca.id(), serialNumber, idNamMap);
    if (certWithRevInfo == null) {
      if (LOG.isWarnEnabled()) {
        LOG.warn("certificate with CA={} and serialNumber={} does not exist",
            ca.name(), LogUtil.formatCsn(serialNumber));
      }
      return null;
    }

    CertRevocationInfo currentRevInfo = Optional.ofNullable(certWithRevInfo.revInfo())
        .orElseThrow(() -> new OperationException(CERT_UNREVOKED, "certificate is not revoked"));

    CrlReason currentReason = currentRevInfo.reason();
    if (currentReason != CrlReason.CERTIFICATE_HOLD) {
      throw new OperationException(NOT_PERMITTED,
          "could not unsuspend certificate revoked with reason " + currentReason.description());
    }

    SqlColumn2 nullInt = new SqlColumn2(ColumnType.INT, null);
    String sql = SQL_REVOKE_CERT + SQL_COND_SUSPENDED;
    int count = execUpdatePrepStmt0(sql,
        col2Long(Instant.now().getEpochSecond()), // currentTimeSeconds
        col2Bool(false), nullInt, nullInt, nullInt,
        col2Long(certWithRevInfo.cert().certId())); // certId

    if (count == 0) {
      CertWithRevocationInfo current = getCertWithRevocationInfo(ca.id(), serialNumber, idNamMap);
      if (current == null || current.revInfo() == null) {
        throw new OperationException(CERT_UNREVOKED,
            "certificate status changed concurrently: not revoked");
      } else {
        throw new OperationException(NOT_PERMITTED,
            "certificate status changed concurrently: revoked with reason "
            + current.revInfo().reason().description());
      }
    } else if (count != 1) {
      String message = (count > 1)
          ? count + " rows modified, but exactly one is expected"
          : "no row is modified, but exactly one is expected";
      throw new OperationException(SYSTEM_FAILURE, message);
    }

    return certWithRevInfo.cert();
  } // method unsuspendCert

  @Override
  public void removeCert(long id) throws OperationException {
    execUpdatePrepStmt0(SQL_REMOVE_CERT_FOR_ID, col2Long(id));
  }

  @Override
  public long getCountOfCerts(NameId ca, boolean onlyRevoked) throws OperationException {
    final String sql = onlyRevoked ? "SELECT COUNT(*) FROM CERT WHERE CA_ID=? AND REV=1"
        : "SELECT COUNT(*) FROM CERT WHERE CA_ID=?";

    return execQueryLongPrepStmt(sql, col2Int(ca.id()));
  } // method getCountOfCerts

  @Override
  public long getCountOfCerts(long notBeforeSince) throws OperationException {
    if (notBeforeSince <= earliestNotBefore) {
      final String sql = "SELECT COUNT(*) FROM CERT";
      return execQueryLongPrepStmt(sql);
    } else {
      final String sql = "SELECT COUNT(*) FROM CERT WHERE NBEFORE>?";
      return execQueryLongPrepStmt(sql, col2Long(notBeforeSince - 1));
    }
  } // method getCountOfCerts

  @Override
  public List<SerialWithId> getSerialNumbers(
      NameId ca,  long startId, int numEntries, boolean onlyRevoked) throws OperationException {
    notNulls(ca, "ca", numEntries, "numEntries");

    LruCache<Integer, String> cache = onlyRevoked ? cacheSqlSerialsRevoked : cacheSqlSerials;
    String sql = cache.get(numEntries);
    if (sql == null) {
      String coreSql = "ID,SN FROM CERT WHERE ID>? AND CA_ID=?";
      if (onlyRevoked) {
        coreSql += " AND REV=1";
      }
      sql = datasource.buildSelectFirstSql(numEntries, "ID ASC", coreSql);
      cache.put(numEntries, sql);
    }

    return getSerialWithIds(sql, numEntries, col2Long(startId - 1), col2Int(ca.id()));
  } // method getSerialNumbers

  private List<SerialWithId> getSerialWithIds(String sql, int numEntries, SqlColumn2... params)
      throws OperationException {
    List<ResultRow> rows = execQueryPrepStmt0(sql, params);

    List<SerialWithId> ret = new ArrayList<>();
    for (ResultRow rs : rows) {
      ret.add(new SerialWithId(rs.getLong("ID"), new BigInteger(rs.getString("SN"), 16)));
      if (ret.size() >= numEntries) {
        break;
      }
    }

    return ret;
  }

  @Override
  public List<SerialWithId> getExpiredUnrevokedSerialNumbers(
      NameId ca, long startId, long expiredAt, int numEntries) throws OperationException {
    Args.notNull(ca, "ca");
    Args.positive(numEntries, "numEntries");

    String sql = cacheSqlExpiredSerials.get(numEntries);
    if (sql == null) {
      sql = datasource.buildSelectFirstSql(numEntries, "ID ASC",
          "ID,SN FROM CERT WHERE ID>? AND CA_ID=? AND NAFTER<? AND REV=0");
      cacheSqlExpiredSerials.put(numEntries, sql);
    }

    return getSerialNumbers0(sql, numEntries, col2Long(startId - 1), col2Int(ca.id()),
        col2Long(expiredAt));
  } // method getExpiredSerialNumbers

  @Override
  public List<SerialWithId> getSuspendedCertSerials(
      NameId ca, Instant latestLastUpdate, int numEntries) throws OperationException {
    Args.notNull(ca, "ca");
    String sql = cacheSqlSuspendedSerials.get(Args.positive(numEntries, "numEntries"));
    if (sql == null) {
      sql = datasource.buildSelectFirstSql(numEntries,
          "ID,SN FROM CERT WHERE CA_ID=? AND LUPDATE<? AND RR=?");
      cacheSqlSuspendedSerials.put(numEntries, sql);
    }

    return getSerialNumbers0(sql, numEntries, col2Int(ca.id()),
        col2Long(latestLastUpdate.getEpochSecond() + 1),
        col2Int(CrlReason.CERTIFICATE_HOLD.code()));
  } // method getSuspendedCertIds

  private List<SerialWithId> getSerialNumbers0(String sql, int numEntries, SqlColumn2... params)
      throws OperationException {
    List<ResultRow> rows = execQueryPrepStmt0(sql, params);
    List<SerialWithId> ret = new ArrayList<>();
    for (ResultRow row : rows) {
      ret.add(new SerialWithId(row.getLong("ID"), new BigInteger(row.getString("SN"), 16)));
      if (ret.size() >= numEntries) {
        break;
      }
    }
    return ret;
  } // method getExpiredSerialNumbers

  private byte[] getEncodedCrl(NameId ca) throws OperationException {
    Args.notNull(ca, "ca");

    List<ResultRow> rows = execQueryPrepStmt0(sqlCrl, col2Int(ca.id()));
    long currentThisUpdate = 0;

    String b64Crl = null;
    // iterate all entries to make sure that the latest CRL will be returned
    for (ResultRow rs : rows) {
      long thisUpdate = rs.getLong("THISUPDATE");
      if (thisUpdate >= currentThisUpdate) {
        b64Crl = rs.getString("CRL");
        currentThisUpdate = thisUpdate;
      }
    }

    return (b64Crl == null) ? null : Base64.decodeFast(b64Crl);
  } // method getEncodedCrl

  @Override
  public byte[] getEncodedCrl(NameId ca, Long crlNumber, Boolean deltaCrl)
      throws OperationException {
    Args.notNull(ca, "ca");

    if (deltaCrl != null) {
      ResultRow rs = (crlNumber == null)
          ? execQuery1PrepStmt0(sqlCrlWithType, col2Int(ca.id()), col2Bool(deltaCrl))
          : execQuery1PrepStmt0(sqlCrlWithTypeAndNo, col2Int(ca.id()), col2Bool(deltaCrl),
              col2Long(crlNumber));
      return rs == null ? null : Base64.decodeFast(rs.getString("CRL"));
    }

    if (crlNumber == null) {
      return getEncodedCrl(ca);
    }

    ResultRow rs = execQuery1PrepStmt0(sqlCrlWithNo, col2Int(ca.id()), col2Long(crlNumber));

    return rs == null ? null : Base64.decodeFast(rs.getString("CRL"));
  } // method getEncodedCrl

  @Override
  public int cleanupCrls(NameId ca, int numCrls) throws OperationException {
    Args.notNull(ca, "ca");
    Args.positive(numCrls, "numCrls");

    List<Long> crlNumbers = new LinkedList<>();

    List<ResultRow> rows = execQueryPrepStmt0(
        "SELECT CRL_NO FROM CRL WHERE CA_ID=? AND DELTACRL=?", col2Int(ca.id()), col2Bool(false));
    for (ResultRow rs : rows) {
      crlNumbers.add(rs.getLong("CRL_NO"));
    }

    int size = crlNumbers.size();
    Collections.sort(crlNumbers);

    int numCrlsToDelete = size - numCrls;
    if (numCrlsToDelete < 1) {
      return 0;
    }

    long crlNumber = crlNumbers.get(numCrlsToDelete - 1);
    execUpdatePrepStmt0("DELETE FROM CRL WHERE CA_ID=? AND CRL_NO<?",
        col2Int(ca.id()), col2Long(crlNumber + 1));

    return numCrlsToDelete;
  } // method cleanupCrls

  @Override
  public ExtendedCertInfo getCertForId(
      NameId ca, CertVariant caCert, long certId, CaIdNameMap idNameMap) throws OperationException {
    notNulls(ca, "ca", caCert, "caCert", idNameMap, "idNameMap");

    ResultRow rs = execQuery1PrepStmt0(sqlCertForId, col2Long(certId));
    if (rs == null) {
      return null;
    }

    CertVariant cert = parseCert(Base64.decodeFast(rs.getString("CERT")));
    CertWithDbId certWithMeta = new CertWithDbId(cert);
    certWithMeta.setCertId(certId);
    ExtendedCertInfo certInfo = new ExtendedCertInfo(certWithMeta, null,
        ca, caCert, idNameMap.getCertprofile(rs.getInt("PID")),
        idNameMap.getRequestor(rs.getInt("RID")));
    certInfo.setRevocationInfo(buildCertRevInfo(rs));
    return certInfo;
  } // method getCertForId

  @Override
  public CertWithRevocationInfo getCertWithRevocationInfo(long certId, CaIdNameMap idNameMap)
      throws OperationException {
    ResultRow rs = execQuery1PrepStmt0(sqlCertForId, col2Long(certId));
    if (rs == null) {
      return null;
    }
    return buildCertWithRevInfo(certId, rs, idNameMap);
  }

  @Override
  public CertWithRevocationInfo getCertWithRevocationInfo(
      int caId, BigInteger serial, CaIdNameMap idNameMap) throws OperationException {
    notNulls(serial, "serial", idNameMap, "idNameMap");

    ResultRow rs = execQuery1PrepStmt0(sqlCertWithRevInfo,
                      col2Int(caId), col2Str(serial.toString(16)));
    if (rs == null) {
      return null;
    }

    return buildCertWithRevInfo(rs.getLong("ID"), rs, idNameMap);
  } // method getCertWithRevocationInfo

  @Override
  public CertWithRevocationInfo getCertWithRevocationInfoBySubject(
      int caId, NameVariant subject, byte[] san, CaIdNameMap idNameMap) throws OperationException {
    Args.notNull(subject, "subject");

    long fpSubject = subject.fpCanonicalizedName();
    ResultRow rs = (san == null)
        ? execQuery1PrepStmt0(sqlCertWithRevInfoBySubjectWithoutSan,
            col2Int(caId), col2Long(fpSubject))
        : execQuery1PrepStmt0(sqlCertWithRevInfoBySubjectAndSan,
            col2Int(caId), col2Long(fpSubject), col2Long(FpIdCalculator.hash(san)));
    if (rs == null) {
      return null;
    }

    return buildCertWithRevInfo(rs.getLong("ID"), rs, idNameMap);
  } // method getCertWithRevocationInfo

  private CertWithRevocationInfo buildCertWithRevInfo(
      long certId, ResultRow rs, CaIdNameMap idNameMap) throws OperationException {
    CertVariant cert = parseCert(Base64.decodeFast(rs.getString("CERT")));
    CertWithDbId certWithMeta = new CertWithDbId(cert);
    certWithMeta.setCertId(certId);

    CertWithRevocationInfo ret = new CertWithRevocationInfo();
    ret.setCertprofile(idNameMap.getCertprofileName(rs.getInt("PID")));
    ret.setCert(certWithMeta);
    ret.setRevInfo(buildCertRevInfo(rs));
    return ret;
  } // method getCertWithRevocationInfo

  @Override
  public long getCertId(NameId ca, BigInteger serial) throws OperationException {
    notNulls(ca, "ca", serial, "serial");

    ResultRow rs = execQuery1PrepStmt0(sqlCertIdByCaSn, col2Int(ca.id()),
        col2Str(serial.toString(16)));
    return (rs == null) ? 0 : rs.getLong("ID");
  }

  @Override
  public ExtendedCertInfo getCertInfo(
      NameId ca, CertVariant caCert, BigInteger serial, CaIdNameMap idNameMap)
      throws OperationException {
    notNulls(ca, "ca", caCert, "caCert", idNameMap, "idNameMap", serial, "serial");

    ResultRow rs = execQuery1PrepStmt0(sqlCertInfo, col2Int(ca.id()),
        col2Str(serial.toString(16)));
    if (rs == null) {
      return null;
    }

    byte[] encodedCert = Base64.decodeFast(rs.getString("CERT"));
    CertWithDbId certWithMeta = new CertWithDbId(parseCert(encodedCert));

    ExtendedCertInfo certInfo = new ExtendedCertInfo(certWithMeta, null,
        ca, caCert, idNameMap.getCertprofile(rs.getInt("PID")),
        idNameMap.getRequestor(rs.getInt("RID")));

    certInfo.setRevocationInfo(buildCertRevInfo(rs));
    return certInfo;
  } // method getCertInfo

  /**
   * Get certificate for given subject and transactionId.
   *
   * @param subjectName Subject of Certificate or requested Subject.
   * @param transactionId the transactionId
   * @return certificate for given subject and transactionId.
   * @throws OperationException
   *         If error occurs.
   */
  @Override
  public CertVariant getCert(NameVariant subjectName, String transactionId)
      throws OperationException {
    final String sql = buildSelectFirstSql("CERT FROM CERT WHERE TID=? AND (FP_S=? OR FP_RS=?)");

    long fpSubject = subjectName.fpCanonicalizedName();

    SqlColumn2[] params = new SqlColumn2[3];
    params[0] = col2Str(transactionId);
    params[1] = col2Long(fpSubject);
    params[2] = col2Long(fpSubject);

    List<ResultRow> rows = execQueryPrepStmt0(sql, params);
    return rows == null || rows.isEmpty() ? null
        : parseCert(Base64.decodeFast(rows.get(0).getString("CERT")));
  } // method getCert

  @Override
  public List<CertListInfo> listCerts(
      NameId ca, String subjectPattern, Instant validFrom, Instant validTo,
      CertListOrderBy orderBy, int numEntries) throws OperationException {
    Args.notNull(ca, "ca");
    Args.positive(numEntries, "numEntries");

    StringBuilder sb = new StringBuilder(200);
    sb.append("SN,NBEFORE,NAFTER,SUBJECT,REV,RT,RIT,RR FROM CERT WHERE CA_ID=?");

    List<SqlColumn2> params = new ArrayList<>(4);
    params.add(col2Int(ca.id()));

    if (validFrom != null) {
      sb.append(" AND NBEFORE<?");
      params.add(col2Long(validFrom.getEpochSecond() - 1));
    }
    if (validTo != null) {
      sb.append(" AND NAFTER>?");
      params.add(col2Long(validTo.getEpochSecond()));
    }

    if (subjectPattern != null) {
      NameVariant subjectPattern0 = certFormat == CertFormat.C509
          ? NameVariant.ofC509(subjectPattern) : NameVariant.ofX509(subjectPattern);
      sb.append(" AND SUBJECT LIKE ?");

      StringBuilder buffer = new StringBuilder(100);
      buffer.append("%");
      // the texts must have the same form as in the column SUBJECT (NameVariant.nameText)
      for (String rdnText : subjectPattern0.rdnTexts()) {
        if (rdnText.indexOf('%') != -1) {
          throw new OperationException(BAD_REQUEST,
              "the character '%' is not allowed in subjectPattern");
        }
        buffer.append(rdnText.replace('*', '%')).append("%");
      }
      params.add(col2Str(buffer.toString()));
    }

    String sortByStr = null;
    if (orderBy != null) {
      if (orderBy == CertListOrderBy.NOT_BEFORE) {
        sortByStr = "NBEFORE";
      } else if (orderBy == CertListOrderBy.NOT_BEFORE_DESC) {
        sortByStr = "NBEFORE DESC";
      } else if (orderBy == CertListOrderBy.NOT_AFTER) {
        sortByStr = "NAFTER";
      } else if (orderBy == CertListOrderBy.NOT_AFTER_DESC) {
        sortByStr = "NAFTER DESC";
      } else if (orderBy == CertListOrderBy.SUBJECT) {
        sortByStr = "SUBJECT";
      } else if (orderBy == CertListOrderBy.SUBJECT_DESC) {
        sortByStr = "SUBJECT DESC";
      } else {
        throw new IllegalStateException("unknown CertListOrderBy " + orderBy);
      }
    }

    final String sql = datasource.buildSelectFirstSql(numEntries, sortByStr, sb.toString());
    List<ResultRow> rows = execQueryPrepStmt0(sql, params.toArray(new SqlColumn2[0]));

    List<CertListInfo> ret = new LinkedList<>();
    for (ResultRow rs : rows) {
      CertListInfo info = new CertListInfo(new BigInteger(rs.getString("SN"), 16),
          rs.getString("SUBJECT"), Instant.ofEpochSecond(rs.getLong("NBEFORE")),
          Instant.ofEpochSecond(rs.getLong("NAFTER")), buildCertRevInfo(rs));
      ret.add(info);
    }
    return ret;
  } // method listCerts

  @Override
  public List<CertRevInfoWithSerial> getRevokedCerts(
      NameId ca, Instant notExpiredAt, long startId, int numEntries) throws OperationException {
    notNulls(ca, "ca", notExpiredAt, "notExpiredAt");
    Args.positive(numEntries, "numEntries");

    String sql = cacheSqlRevokedCerts.get(numEntries);
    if (sql == null) {
      String coreSql = "ID,SN,RR,RT,RIT FROM CERT WHERE ID>? AND CA_ID=? AND REV=1 AND NAFTER>?";
      sql = datasource.buildSelectFirstSql(numEntries, "ID ASC", coreSql);
      cacheSqlRevokedCerts.put(numEntries, sql);
    }

    List<ResultRow> rows = execQueryPrepStmt0(sql, col2Long(startId - 1),
        col2Int(ca.id()), col2Long(notExpiredAt.getEpochSecond() + 1));

    List<CertRevInfoWithSerial> ret = new LinkedList<>();
    for (ResultRow rs : rows) {
      long revInvalidityTime = rs.getLong("RIT");
      Instant invalidityTime = (revInvalidityTime == 0) ? null
          : Instant.ofEpochSecond(revInvalidityTime);
      CertRevInfoWithSerial revInfo = new CertRevInfoWithSerial(
          rs.getLong("ID"), new BigInteger(rs.getString("SN"), 16),
          rs.getInt("RR"), Instant.ofEpochSecond(rs.getLong("RT")), invalidityTime);
      ret.add(revInfo);
    }

    return ret;
  } // method getRevokedCerts

  @Override
  public List<CertRevInfoWithSerial> getCertsForDeltaCrl(
      NameId ca, long baseCrlNumber, Instant notExpiredAt) throws OperationException {
    notNulls(ca, "ca", notExpiredAt, "notExpiredAt");

    // Get the Base FullCRL
    byte[] encodedCrl = getEncodedCrl(ca, baseCrlNumber);

    CrlVariant crl;
    try {
      crl = CertUtil.parseCrl(encodedCrl);
    } catch (CRLException e) {
      throw new OperationException(SYSTEM_FAILURE, "could not parse CRL");
    }

    List<RevokedCertificates> revokedCertsInCrlList;
    try {
      // Get revoked certs in CRL
      revokedCertsInCrlList = crl.getRevokedCertificatesList();
    } catch (CodecException e) {
      throw new OperationException(SYSTEM_FAILURE,
          "could not get the list of revoked certificates");
    }

    if (revokedCertsInCrlList.size() > 1) {
      throw new OperationException(SYSTEM_FAILURE,
          "More than one issuer in CRL is not allowed here");
    }
    // the list is empty if the base CRL has no revoked certificate
    RevokedCertificates revokedCertsInCrl = revokedCertsInCrlList.isEmpty() ? null
        : revokedCertsInCrlList.get(0);
    Iterable<CrlEntryVariant> crlEntries = revokedCertsInCrl == null
        ? List.of() : revokedCertsInCrl;

    Set<BigInteger> allSnSet = null;
    // serial numbers of certificates with reason certificateHold in the base CRL
    Set<BigInteger> heldSnSet = new HashSet<>();
    List<BigInteger> snList = new LinkedList<>();
    List<CertRevInfoWithSerial> ret = new LinkedList<>();

    PreparedStatement ps = null;
    try {
      for (CrlEntryVariant crlEntry : crlEntries) {
        if (allSnSet == null) {
          int averageSize = revokedCertsInCrl == null ? 1 : revokedCertsInCrl.getSize();
          allSnSet = new HashSet<>((int) (1.1 * averageSize));
        }

        BigInteger sn = crlEntry.serialNumber();
        snList.add(sn);
        allSnSet.add(sn);
        Integer reason = crlEntry.revocationReason();

        if (reason != null && reason == CrlReason.CERTIFICATE_HOLD.code()) {
          heldSnSet.add(sn);
        }

        if (snList.size() == 100) {
          // check whether revoked certificates have been unrevoked.
          // due to the memory consumption, the rows are read one by one.
          if (ps == null) {
            ps = prepareStatement(sqlSelectUnrevokedSn100);
          }

          addUnrevokedCerts(ps, ca.id(), snList, ret);
          snList.clear();
        }
      }
    } catch (SQLException ex) {
      throw new OperationException(DATABASE_FAILURE,
          datasource.translate(sqlSelectUnrevokedSn100, ex).getMessage());
    } finally {
      datasource.releaseResources(ps, null);
    }

    if (!snList.isEmpty()) {
      // check whether the remaining (less than 100) revoked certificates have been unrevoked.
      String sql = buildArraySql(datasource, SQL_PREFIX_UNREVOKED_SN, snList.size());
      ps = prepareStatement(sql);
      try {
        addUnrevokedCerts(ps, ca.id(), snList, ret);
      } catch (SQLException ex) {
        throw new OperationException(DATABASE_FAILURE,
            datasource.translate(sql, ex).getMessage());
      } finally {
        datasource.releaseResources(ps, null);
      }
    }

    // get list of certificates revoked after the generation of Base FullCRL
    // we check all revoked certificates with LUPDATE field
    // (last update) > THISUPDATE - 1.
    final int numEntries = 1000;

    String coreSql = "ID,SN,RR,RT,RIT FROM CERT WHERE ID>? AND CA_ID=? " +
        "AND REV=1 AND NAFTER>? AND LUPDATE>?";
    String sql = datasource.buildSelectFirstSql(numEntries, "ID ASC", coreSql);
    ps = prepareStatement(sql);
    // ID of the last read row, the next page starts after it
    long lastId = 0;

    // -1: so that no entry is ignored: consider all revoked certificates with
    // Database.lastUpdate >= CRL.thisUpdate
    final long updatedSince = crl.thisUpdate().getEpochSecond() - 1;

    try {
      ResultSet rs;
      while (true) {
        ps.setLong(1, lastId);
        ps.setInt(2, ca.id());
        ps.setLong(3, notExpiredAt.getEpochSecond() + 1);
        ps.setLong(4, updatedSince);
        rs = ps.executeQuery();

        try {
          int num = 0;
          while (rs.next()) {
            num++;
            long id = rs.getLong("ID");
            lastId = id;

            BigInteger sn = new BigInteger(rs.getString("SN"), 16);
            if (allSnSet != null && allSnSet.contains(sn)) {
              // already contained in the base CRL, unless it was on hold there and has been
              // revoked with another reason afterwards.
              boolean holdChanged = heldSnSet.contains(sn)
                  && rs.getInt("RR") != CrlReason.CERTIFICATE_HOLD.code();
              if (!holdChanged) {
                continue;
              }
            }

            long revInvalidityTime = rs.getLong("RIT");
            Instant invalidityTime = (revInvalidityTime == 0) ? null
                : Instant.ofEpochSecond(revInvalidityTime);

            CertRevInfoWithSerial revInfo = new CertRevInfoWithSerial(id, sn, rs.getInt("RR"),
                Instant.ofEpochSecond(rs.getLong("RT")), invalidityTime);
            ret.add(revInfo);
          }

          if (num < numEntries) {
            // no more entries
            break;
          }
        } finally {
          datasource.releaseResources(null, rs);
        }
      }
    } catch (SQLException ex) {
      throw new OperationException(DATABASE_FAILURE,
          datasource.translate(sql, ex).getMessage());
    } finally {
      datasource.releaseResources(ps, null);
    }

    return ret;
  } // method getCertsForDeltaCrl

  @Override
  public CertStatus getCertStatusForSubject(NameId ca, NameVariant subject)
      throws OperationException {
    long subjectFp = subject.fpCanonicalizedName();
    ResultRow rs = execQuery1PrepStmt0(sqlCertStatusForSubjectFp,
        col2Long(subjectFp), col2Int(ca.id()));

    return (rs == null) ? CertStatus.UNKNOWN
        : rs.getBoolean("REV") ? CertStatus.REVOKED : CertStatus.GOOD;
  } // method getCertStatusForSubjectFp

  @Override
  public boolean isHealthy() {
    try {
      execQueryStmt(buildSelectFirstSql("ID FROM CA"));
      return true;
    } catch (Exception ex) {
      LOG.error("isHealthy(). {}: {}", ex.getClass().getName(), ex.getMessage());
      LOG.debug("isHealthy()", ex);
      return false;
    }
  } // method isHealthy

  @Override
  public void updateDbInfo() throws CaMgmtException {
    // Save keypair control
    String str = caConfStore.getDbSchemas().get("KEYPAIR_ENC_KEY");
    if (str == null) {
      return;
    }

    try {
      char[] keyChars = Passwords.resolvePassword(str);
      byte[] encodedEncKey = Hex.decode(keyChars);
      int n = encodedEncKey.length;
      if (n != 16 && n != 24 && n != 32) {
        throw new CaMgmtException("error resolving KEYPAIR_ENC_KEY");
      }
      this.keypairEncKey = new SecretKeySpec(encodedEncKey, "AES");
      this.keypairEncKeyId = Hex.encode(Arrays.copyOf(HashAlgo.SHA1.hash(encodedEncKey), 8));
    } catch (PasswordResolverException ex) {
      throw new CaMgmtException("error resolving KEYPAIR_ENC_KEY", ex);
    }

    try {
      Cipher.getInstance(keypairEncAlg, "SunJCE");
      keypairEncProvider = "SunJCE";
    } catch (NoSuchProviderException | NoSuchAlgorithmException | NoSuchPaddingException ex) {
      try {
        Cipher cipher = cryptoApi.newCipher(keypairEncAlg);
        keypairEncProvider = cipher.getProvider().getName();
      } catch (NoSuchAlgorithmException | NoSuchProviderException | NoSuchPaddingException ex2) {
        throw new IllegalStateException("Unsupported cipher " + keypairEncAlg);
      }
    }
  }

  @Override
  public CertStatistics getCertStatistics(
      String from, String to, boolean revokedOnly, CaIdNameMap idNameMap,
      NameId[] caIds, NameId[] profileIds, NameId[] requestorIds)
      throws DataAccessException, CaMgmtException {
    if (from == null ^ to == null) {
      throw new CaMgmtException("from and to shall be both present or both absent");
    }

    int fromYear;
    int fromMonth;
    int toYear;
    int toMonth;

    OffsetDateTime now = OffsetDateTime.now();
    ZoneOffset zoneOffset = now.getOffset();

    if (from != null) {
      fromYear  = Integer.parseInt(from.substring(0, 4));
      fromMonth = Integer.parseInt(from.substring(4, 6));
      toYear    = Integer.parseInt(to.substring(0, 4));
      toMonth   = Integer.parseInt(to.substring(4, 6));
      int numMonths = toYear * 12 + toMonth - fromYear * 12 - fromMonth;
      if (numMonths < 0) {
        throw new CaMgmtException("from (" + from +
            ") shall not be after to (" + to + ").");
      }
    } else {
      toYear = now.getYear();
      toMonth = now.getMonthValue();

      fromYear = now.getYear() - 1;
      fromMonth = now.getMonthValue() + 1;
      if (fromMonth > 12) {
        fromMonth = 1;
        fromYear += 1;
      }
    }

    CertStatistics.YearMonth from1 = new CertStatistics.YearMonth(fromYear, fromMonth);
    CertStatistics.YearMonth to1 = new CertStatistics.YearMonth(toYear, toMonth);

    if ((caIds != null && caIds.length == 0)
        || (profileIds != null && profileIds.length == 0)
        || (requestorIds != null && requestorIds.length == 0)) {
      return new CertStatistics(from1, to1, new CertStatistics.Summary(), new ArrayList<>());
    }

    Connection conn = datasource.getConnection();
    try {
      // Summary by CAs
      CertStatistics.Summary summary = getSummary(conn, revokedOnly, zoneOffset,
          fromYear, fromMonth, toYear, toMonth, idNameMap, caIds, profileIds, requestorIds);

      // Details
      String criteria = buildStaticsCriteria(
          revokedOnly, caIds, profileIds, requestorIds);
      List<CertStatistics.ByYear> certsData =
          getCertsData(zoneOffset, fromYear, fromMonth, toYear, toMonth, criteria);
      return new CertStatistics(from1, to1, summary, certsData);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  private static String buildStaticsCriteria(
      boolean revokedOnly, NameId[] caIds, NameId[] profileIds, NameId[] requestorIds,
      ZoneOffset offset, int fromYear, int fromMonth, int toYear, int toMonth) {
    String criteria = buildStaticsCriteria0(revokedOnly, caIds, profileIds, requestorIds);
    if (!criteria.isEmpty()) {
      criteria += " AND ";
    }

    OffsetDateTime start = toOffsetDateTime(fromYear, fromMonth, offset);
    OffsetDateTime end = (toMonth == 12)
        ? toOffsetDateTime(toYear + 1, 1, offset)
        : toOffsetDateTime(toYear, toMonth + 1, offset);

    criteria += "NBEFORE>" + (start.toEpochSecond() - 1) +
        " AND NBEFORE<" + (end.toEpochSecond() + 1);
    return criteria;
  }

  private static String buildStaticsCriteria(
      boolean revokedOnly, NameId[] caIds, NameId[] profileIds, NameId[] requestorIds) {
    String criteria = buildStaticsCriteria0(revokedOnly, caIds, profileIds, requestorIds);
    if (!criteria.isEmpty()) {
      criteria += " AND ";
    }

    criteria += "NBEFORE>? AND NBEFORE<?";
    return criteria;
  }

  private static String buildStaticsCriteria0(
      boolean revokedOnly, NameId[] caIds, NameId[] profileIds, NameId[] requestorIds) {
    List<String> singleCriterias = new ArrayList<>(4);
    if (caIds != null) {
      singleCriterias.add(buildStaticsCriteria("CA_ID", caIds));
    }

    if (profileIds != null) {
      singleCriterias.add(buildStaticsCriteria("PID", profileIds));
    }

    if (requestorIds != null) {
      singleCriterias.add(buildStaticsCriteria("RID", requestorIds));
    }

    if (revokedOnly) {
      singleCriterias.add("REV=1");
    }

    String criteria = "";
    if (!singleCriterias.isEmpty()) {
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < singleCriterias.size(); i++) {
        if (i > 0) {
          sb.append(" AND ");
        }
        sb.append(singleCriterias.get(i));
      }
      criteria = sb.toString();
    }

    return criteria;
  }

  private static String buildStaticsCriteria(String name, NameId[] nameIds) {
    StringBuilder sb = new StringBuilder();
    if (nameIds.length == 1) {
      sb.append(name).append("=").append(nameIds[0].id());
    } else {
      sb.append(name).append(" IN (");
      for (int i = 0; i < nameIds.length; i++) {
        if (i != 0) {
          sb.append(",");
        }
        sb.append(nameIds[i].id());
      }
      sb.append(")");
    }
    return sb.toString();
  }

  private List<CertStatistics.ByYear> getCertsData(
      ZoneOffset zoneOffset, int fromYear, int fromMonth, int toYear, int toMonth, String criteria)
      throws DataAccessException {
    final String sql = "SELECT COUNT(*) FROM CERT WHERE " + criteria;

    PreparedStatement ps = datasource.prepareStatement(sql);
    try {
      int numYears = toYear - fromYear + 1;
      List<CertStatistics.ByYear> byYears = new ArrayList<>(numYears);

      for (int year = fromYear; year <= toYear; year++) {
        List<CertStatistics.ByMonth> months = new ArrayList<>(12);

        int fMonth = (year == fromYear) ? fromMonth : 1;
        int eMonth = (year < toYear)    ? 12 : toMonth;

        for (int m = fMonth; m <= eMonth; m++) {
          OffsetDateTime from = toOffsetDateTime(year, m, zoneOffset);
          OffsetDateTime to = (m == 12)
              ? toOffsetDateTime(year + 1, 1, zoneOffset)
              : toOffsetDateTime(year, m + 1, zoneOffset);
          int numCerts = getNumCerts(ps, from, to);
          months.add(new CertStatistics.ByMonth(m, numCerts));
        }

        int total = 0;
        for (CertStatistics.ByMonth month : months) {
          total += month.getTotal();
        }

        byYears.add(new CertStatistics.ByYear(year, total, months));
      }

      return byYears;
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(ps, null, false);
    }
  }

  private static OffsetDateTime toOffsetDateTime(
      int year, int month, ZoneOffset zoneOffset) {
    return OffsetDateTime.of(year, month, 1, 0, 0, 0, 0, zoneOffset);
  }

  private CertStatistics.Summary getSummary(
      Connection conn, boolean revokedOnly, ZoneOffset zoneOffset,
      int fromYear, int fromMonth, int toYear, int toMonth,
      CaIdNameMap idNameMap, NameId[] caIds, NameId[] profileIds, NameId[] requestorIds)
      throws DataAccessException {
    CertStatistics.Summary summary = new CertStatistics.Summary();
    NameId[] tCaIds = caIds;
    if (caIds == null) {
      tCaIds = idNameMap.getAllCas();
    }

    Map<String, Integer> summaryByCa = new HashMap<>();
    for (NameId m : tCaIds) {
      String criteria = buildStaticsCriteria(revokedOnly,
          new NameId[] {m}, profileIds, requestorIds,
          zoneOffset, fromYear, fromMonth, toYear, toMonth);
      int count = datasource.getCount(conn, "CERT", criteria);
      summaryByCa.put(m.name(), count);
    }
    summary.setByCa(summaryByCa);

    // Summary by Profiles
    NameId[] tProfileIds = profileIds;
    if (profileIds == null) {
      tProfileIds = idNameMap.getAllProfiles();
    }

    Map<String, Integer> summaryByProfile = new HashMap<>();
    for (NameId m : tProfileIds) {
      String criteria = buildStaticsCriteria(revokedOnly,
          caIds, new NameId[]{m}, requestorIds,
          zoneOffset, fromYear, fromMonth, toYear, toMonth);
      int count = datasource.getCount(conn, "CERT", criteria);
      summaryByProfile.put(m.name(), count);
    }
    summary.setByProfile(summaryByProfile);

    // Summary by Profiles
    NameId[] tRequestorIds = requestorIds;
    if (requestorIds == null) {
      tRequestorIds = idNameMap.getAllRequestors();
    }

    Map<String, Integer> summaryByRequestor = new HashMap<>();
    for (NameId m : tRequestorIds) {
      String criteria = buildStaticsCriteria(revokedOnly,
          caIds, profileIds, new NameId[]{m},
          zoneOffset, fromYear, fromMonth, toYear, toMonth);
      int count = datasource.getCount(conn, "CERT", criteria);
      summaryByRequestor.put(m.name(), count);
    }
    summary.setByRequestor(summaryByRequestor);

    return summary;
  }

  private int getNumCerts(PreparedStatement ps, OffsetDateTime from, OffsetDateTime to)
      throws SQLException {
    ps.setLong(1, from.toEpochSecond() - 1);
    ps.setLong(2, to.toEpochSecond() + 1);
    ResultSet rs = null;
    try {
      rs = ps.executeQuery();
      rs.next();
      return rs.getInt(1);
    } finally {
      datasource.releaseResources(null, rs);
    }
  }

  private static CertRevocationInfo buildCertRevInfo(ResultRow rs) {
    boolean revoked = rs.getBoolean("REV");
    if (!revoked) {
      return null;
    }

    long revTime    = rs.getLong("RT");
    long revInvTime = rs.getLong("RIT");

    Instant invalidityTime = (revInvTime == 0) ? null : Instant.ofEpochSecond(revInvTime);
    return new CertRevocationInfo(rs.getInt("RR"),
        Instant.ofEpochSecond(revTime), invalidityTime);
  }

  private long getMax(String table, String column) throws OperationException {
    try {
      return datasource.getMax(null, table, column);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex.getMessage());
    }
  }

  private int execUpdatePrepStmt0(String sql, SqlColumn2... params) throws OperationException {
    try {
      return execUpdatePrepStmt(sql, params);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex);
    }
  }

  private ResultRow execQuery1PrepStmt0(String sql, SqlColumn2... params)
      throws OperationException {
    try {
      return execQuery1PrepStmt(sql, params);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex);
    }
  }

  private List<ResultRow> execQueryPrepStmt0(String sql, SqlColumn2... params)
      throws OperationException {
    try {
      return execQueryPrepStmt(sql, params);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex);
    }
  }

  private PreparedStatement buildPrepStmt0(String sql, SqlColumn2... columns)
      throws OperationException {
    try {
      return buildPrepStmt(sql, columns);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex);
    }
  }

  private long execQueryLongPrepStmt(String sql, SqlColumn2... params)
      throws OperationException {
    PreparedStatement ps = buildPrepStmt0(sql, params);
    ResultSet rs = null;
    try {
      rs = ps.executeQuery();
      return rs.next() ? rs.getLong(1) : 0;
    } catch (SQLException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, datasource.translate(sql, ex));
    } finally {
      datasource.releaseResources(ps, rs);
    }
  }

  private PreparedStatement prepareStatement(String sqlQuery) throws OperationException {
    try {
      return datasource.prepareStatement(sqlQuery);
    } catch (DataAccessException ex) {
      throw new OperationException(ErrorCode.DATABASE_FAILURE, ex);
    }
  } // method borrowPrepStatement

  private static boolean isX509OnHold(CRLEntry crlEntry) {
    Extensions extensions = crlEntry.getExtensions();
    Extension extn = (extensions == null) ? null
        : extensions.getExtension(ExtensionOIDs.reasonCode);
    return extn != null
        && extn.getReasonCode().getValue() == CrlReason.CERTIFICATE_HOLD.code();
  }

  /**
   * Queries the certificates with the given serial numbers that are no longer revoked, and adds
   * a REMOVE_FROM_CRL entry for each of them to {@code ret}. The statement must have been
   * prepared with {@link #buildArraySql} for exactly {@code snList.size()} serial numbers.
   */
  private void addUnrevokedCerts(PreparedStatement ps, int caId, List<BigInteger> snList,
                                 List<CertRevInfoWithSerial> ret) throws SQLException {
    ps.setInt(1, caId);
    int idx = 2;
    for (BigInteger sn : snList) {
      ps.setString(idx++, sn.toString(16));
    }

    ResultSet rs = ps.executeQuery();
    try {
      while (rs.next()) {
        ret.add(new CertRevInfoWithSerial(0L,
            new BigInteger(rs.getString("SN"), 16), CrlReason.REMOVE_FROM_CRL,
            //revocationTime, invalidityTime
            Instant.ofEpochSecond(rs.getLong("LUPDATE")), null));
      }
    } finally {
      datasource.releaseResources(null, rs);
    }
  }

  private static String buildArraySql(DataSourceWrapper datasource, String prefix, int num) {
    String sql = prefix + " IN (?" + ",?".repeat(Math.max(0, num - 1)) + ")";
    return datasource.buildSelectFirstSql(num, sql);
  }

  private static CertVariant parseCert(byte[] encodedCert) throws OperationException {
    try {
      return CertUtil.parseCert(encodedCert);
    } catch (CertificateException ex) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex);
    }
  }

}
