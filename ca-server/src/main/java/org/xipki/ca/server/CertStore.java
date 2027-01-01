// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertStatistics;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.sdk.OperationException;
import org.xipki.datasource.DataAccessException;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;

/**
 * Cert Store interface.
 *
 * @author Lijun Liao (xipki)
 */
public interface CertStore {

  enum CertStatus {

    UNKNOWN,
    REVOKED,
    GOOD

  } // class CertStatus

  class SerialWithId {

    private final long id;

    private final BigInteger serial;

    public SerialWithId(long id, BigInteger serial) {
      this.id = id;
      this.serial = serial;
    }

    public BigInteger serial() {
      return serial;
    }

    public long id() {
      return id;
    }

  }

  void removeCa(String name) throws CaMgmtException;

  void removeCertProfile(String name) throws CaMgmtException;

  void removeRequestor(String name) throws CaMgmtException;

  void addCertProfile(NameId ident) throws CaMgmtException;

  void addRequestor(NameId ident) throws CaMgmtException;

  void addCa(NameId ident, CertVariant caCert, CertRevocationInfo caRevInfo) throws CaMgmtException;

  /** Replaces the certificate of the CA. */
  void changeCaCert(NameId ident, CertVariant caCert) throws CaMgmtException;

  void revokeCa(String caName, CertRevocationInfo revocationInfo) throws CaMgmtException;

  void unrevokeCa(String caName) throws CaMgmtException;

  /**
   * Saves the certificate, as revoked if {@code certInfo} contains the revocation information.
   */
  boolean addCert(ExtendedCertInfo certInfo, boolean saveKeypair);

  long getMaxFullCrlNumber(NameId ca) throws OperationException;

  long getMaxCrlNumber(NameId ca) throws OperationException;

  long getThisUpdateOfCurrentCrl(NameId ca, boolean deltaCrl) throws OperationException;

  void addCrl(NameId ca, CrlVariant crl) throws OperationException;

  CertWithRevocationInfo revokeCert(
      NameId ca, BigInteger serialNumber, CertRevocationInfo revInfo,
      CaIdNameMap idNameMap) throws OperationException;

  CertWithRevocationInfo revokeSuspendedCert(
      NameId ca, SerialWithId serialNumber, CrlReason reason, CaIdNameMap idNameMap)
      throws OperationException;

  CertWithDbId unsuspendCert(NameId ca, BigInteger serialNumber, CaIdNameMap idNamMap)
      throws OperationException;

  void removeCert(long id) throws OperationException;

  long getCountOfCerts(NameId ca, boolean onlyRevoked) throws OperationException;

  long getCountOfCerts(long notBeforeSince) throws OperationException;

  List<SerialWithId> getSerialNumbers(
      NameId ca,  long startId, int numEntries, boolean onlyRevoked) throws OperationException;

  /**
   * Returns the expired and not revoked certificates with ID &gt;= {@code startId}, in ascending
   * order of the ID.
   */
  List<SerialWithId> getExpiredUnrevokedSerialNumbers(
      NameId ca, long startId, long expiredAt, int numEntries) throws OperationException;

  List<SerialWithId> getSuspendedCertSerials(NameId ca, Instant latestLastUpdate, int numEntries)
      throws OperationException;

  default byte[] getEncodedCrl(NameId ca, Long crlNumber) throws OperationException {
    return getEncodedCrl(ca, crlNumber, null);
  }

  /**
   * Returns the encoded CRL.
   * @param ca the CA.
   * @param crlNumber the CRL number, or {@code null} for the latest CRL.
   * @param deltaCrl {@code true} for delta CRLs only, {@code false} for full CRLs only,
   *                 {@code null} for both.
   * @return the CRL, or {@code null} if there is none.
   * @throws OperationException if error occurs.
   */
  byte[] getEncodedCrl(NameId ca, Long crlNumber, Boolean deltaCrl) throws OperationException;

  int cleanupCrls(NameId ca, int numCrls) throws OperationException;

  ExtendedCertInfo getCertForId(NameId ca, CertVariant caCert, long certId, CaIdNameMap idNameMap)
      throws OperationException;

  CertWithRevocationInfo getCertWithRevocationInfo(long certId, CaIdNameMap idNameMap)
      throws OperationException;

  CertWithRevocationInfo getCertWithRevocationInfo(
      int caId, BigInteger serial, CaIdNameMap idNameMap) throws OperationException;

  CertWithRevocationInfo getCertWithRevocationInfoBySubject(
      int caId, NameVariant subject, byte[] san, CaIdNameMap idNameMap) throws OperationException;

  long getCertId(NameId ca, BigInteger serial) throws OperationException;

  ExtendedCertInfo getCertInfo(
      NameId ca, CertVariant caCert, BigInteger serial, CaIdNameMap idNameMap)
      throws OperationException;

  /**
   * Get the latest certificate of the CA for given subject and transactionId.
   *
   * @param ca the CA which issued the certificate.
   * @param subjectName Subject of Certificate or requested Subject.
   * @param transactionId the transactionId
   * @return certificate for given subject and transactionId.
   * @throws OperationException
   *         If error occurs.
   */
  CertVariant getCert(NameId ca, NameVariant subjectName, String transactionId)
      throws OperationException;

  List<CertListInfo> listCerts(
      NameId ca, String subjectPattern, Instant validFrom,
      Instant validTo, CertListOrderBy orderBy, int numEntries) throws OperationException;

  List<CertRevInfoWithSerial> getRevokedCerts(
      NameId ca, Instant notExpiredAt, long startId, int numEntries) throws OperationException;

  List<CertRevInfoWithSerial> getCertsForDeltaCrl(
      NameId ca, long baseCrlNumber, Instant notExpiredAt) throws OperationException;

  CertStatus getCertStatusForSubject(NameId ca, NameVariant subject) throws OperationException;

  boolean isHealthy();

  void updateDbInfo() throws CaMgmtException;

  CertStatistics getCertStatistics(
      String from, String to, boolean revokedOnly, CaIdNameMap idNameMap,
      NameId[] caIds, NameId[] profileIds, NameId[] requestorIds)
      throws DataAccessException, CaMgmtException;

}
