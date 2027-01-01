// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.cert.CtLog.SignedCertificateTimestampList;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.kpgen.KeypairGenerator;
import org.xipki.ca.api.mgmt.CaProfileEntry;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.MtcCertResponse;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.ca.server.mtc.MtcCosigners;
import org.xipki.ca.server.mtc.MtcLog;
import org.xipki.ca.server.mtc.MtcProofSigner;
import org.xipki.ca.server.mtc.MtcStore;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.MtcOIDs;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.UnsignedSigner;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.Audits;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.NameId;

import java.io.Closeable;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.stream.Collectors;

import static org.xipki.ca.sdk.CaAuditConstants.NAME_message;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_gen_cert;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_revoke_cert;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_suspend_cert;
import static org.xipki.ca.sdk.ErrorCode.BAD_CERT_TEMPLATE;
import static org.xipki.ca.sdk.ErrorCode.CERT_REVOKED;
import static org.xipki.ca.sdk.ErrorCode.NOT_PERMITTED;
import static org.xipki.ca.sdk.ErrorCode.SYSTEM_FAILURE;
import static org.xipki.ca.sdk.ErrorCode.UNKNOWN_CERT;
import static org.xipki.ca.sdk.ErrorCode.UNKNOWN_CERT_PROFILE;

/**
 * X509 CA.
 *
 * @author Lijun Liao (xipki)
 */
public class Ca extends CaModule implements Closeable {

  static class GrantedCertTemplate {

    private final BigInteger certId;

    private final boolean batch;

    private final ConcurrentSigner signer;
    private final ExtensionsVariant extensions;
    private final IdentifiedCertprofile certprofile;
    private final Instant grantedNotBefore;
    private final Instant grantedNotAfter;
    private final NameVariant requestedSubject;
    private final SubjectPublicKeyInfoVariant grantedPublicKey;
    private final PrivateKeyInfo privateKey;
    private final String warning;

    private NameVariant grantedSubject;
    private String grantedSubjectText;

    GrantedCertTemplate(
        boolean batch, BigInteger certId, ExtensionsVariant extensions,
        IdentifiedCertprofile certprofile, Instant grantedNotBefore,
        Instant grantedNotAfter, NameVariant requestedSubject,
        SubjectPublicKeyInfoVariant grantedPublicKey, PrivateKeyInfo privateKey,
        ConcurrentSigner signer, String warning) {
      this.batch = batch;
      this.certId = certId == null ? BigInteger.ZERO : certId;
      this.extensions = extensions;
      this.certprofile = certprofile;
      this.grantedNotBefore = grantedNotBefore;
      this.grantedNotAfter = grantedNotAfter;
      this.requestedSubject = requestedSubject;
      this.grantedPublicKey = grantedPublicKey;
      this.privateKey = privateKey;
      this.signer = signer;
      this.warning = warning;
    }

    void setGrantedSubject(NameVariant subject) {
      this.grantedSubject = subject;
      this.grantedSubjectText = subject.nameText();
    }

    String auditPrefix() {
      return batch ? certId + "." : "";
    }

    void audit(AuditEvent event) {
      String prefix = auditPrefix();

      if (!grantedSubject.equals(requestedSubject)) {
        event.addEventData(prefix + CaAuditConstants.NAME_req_subject,
            "\"" + requestedSubject.nameText() + "\"");
      }

      event.addEventData(prefix + CaAuditConstants.NAME_subject,
          "\"" + grantedSubject.nameText() + "\"");
      event.addEventData(prefix + CaAuditConstants.NAME_certprofile,
          certprofile.ident().name());
      event.addEventData(prefix + CaAuditConstants.NAME_not_before,
          DateUtil.toUtcTimeyyyyMMddhhmmss(grantedNotBefore));
      event.addEventData(prefix + CaAuditConstants.NAME_not_after,
          DateUtil.toUtcTimeyyyyMMddhhmmss(grantedNotAfter));
    }
  }

  static class OperationExceptionWithIndex extends OperationException {

    private final int index;

    public OperationExceptionWithIndex(int index, OperationException underlying) {
      super(underlying.errorCode(), underlying);
      this.index = index;
    }

    public int getIndex() {
      return index;
    }

  }

  private static final Logger LOG = LoggerFactory.getLogger(Ca.class);

  private final CtLogClient ctlogClient;

  private final CertStore certstore;

  private final CaIdNameMap caIdNameMap;

  private final CaManagerImpl caManager;

  private final PublisherModule publisherModule;

  private final CrlModule crlModule;

  private final GrandCertTemplateBuilder grandCertTemplateBuilder;

  private final RevokerModule revokerModule;

  private final RemoverModule removerModule;

  private final boolean saveCert;

  private final boolean saveKeypair;

  /**
   * Issuance log of a Merkle Tree CA, {@code null} for other CAs.
   */
  private final MtcLog mtcLog;

  private final MtcVerifier mtcVerifier;

  /**
   * Whether the CA is a Merkle Tree CA (also in slave mode, where {@link #mtcLog} is null).
   */
  private final boolean mtcCa;

  public Ca(CaManagerImpl caManager, CaInfo caInfo,
            CertStore certstore, CtLogClient ctlogClient)
      throws OperationException {
    super(caInfo);

    if (caInfo.isSignerRequired()) {
      try {
        caInfo.initSigner(caManager.securityFactory());
      } catch (XiSecurityException ex) {
        LogUtil.error(LOG, ex, "security.createSigner caSigner for CA " + caIdent);
        throw new OperationException(SYSTEM_FAILURE, ex);
      }
    }

    this.caManager = Args.notNull(caManager, "caManager");
    this.caIdNameMap = caManager.idNameMap();
    this.ctlogClient = ctlogClient;
    this.certstore = Args.notNull(certstore, "certstore");

    this.publisherModule = new PublisherModule(caManager, caInfo, certstore);
    this.crlModule       = new CrlModule(caManager, caInfo, certstore, publisherModule);
    this.grandCertTemplateBuilder = new GrandCertTemplateBuilder(caInfo);
    this.revokerModule = new RevokerModule(caManager, caInfo, certstore, publisherModule);
    this.removerModule = new RemoverModule(caManager, caInfo, certstore, publisherModule);
    this.saveKeypair = caInfo.isSaveKeypair();
    this.saveCert = caInfo.isSaveCert();
    if (!this.saveCert) {
      LOG.warn("CA {}: Certificates will not be saved in the database and will not be published!",
          caInfo.ident().name());
    }

    MtcControl mtcControl = caInfo.mtcControl();
    this.mtcCa = mtcControl != null;
    if (mtcControl == null) {
      this.mtcLog = null;
      this.mtcVerifier = null;
    } else {
      MtcLog log = null;
      try {
        this.mtcVerifier = newMtcVerifier(caInfo);
        if (caManager.isMasterMode()) {
          // the reconciler uses only fields assigned above.
          log = initMtc(caManager, caInfo, mtcControl, this::reconcileMtcEntry);
        } else {
          // only one instance may write the issuance log.
          LOG.warn("CA {}: Merkle Tree Certificates are issued only by the CA in master mode",
              caInfo.ident().name());
        }
      } catch (OperationException | RuntimeException ex) {
        // nobody closes this CA: stop the tasks scheduled by the modules
        closeModules();
        throw ex;
      }
      this.mtcLog = log;
    }
  } // constructor

  private void assertMtcLogAvailable() throws OperationException {
    if (mtcLog == null) {
      throw new OperationException(NOT_PERMITTED, "Merkle Tree CA " + caIdent.name()
          + " is served only by the CA in master mode");
    }
  }

  private static MtcLog initMtc(CaManagerImpl caManager, CaInfo caInfo, MtcControl control,
                                MtcLog.Reconciler reconciler)
      throws OperationException {
    String caName = caInfo.ident().name();
    if (caInfo.ctlogControl() != null && caInfo.ctlogControl().isEnabled()) {
      throw new OperationException(SYSTEM_FAILURE,
          "CT log and MTC cannot be both activated for CA " + caName);
    }

    if (!caInfo.isSaveCert()) {
      // the certificates are needed for revocation and for the landmark-relative certificates.
      throw new OperationException(SYSTEM_FAILURE,
          "Merkle Tree CA " + caName + " must save the certificates");
    }

    TrustAnchorId caId = TrustAnchorId.ofText(control.caId());
    TrustAnchorId certCaId;
    try {
      certCaId = MtcCaCert.caIdOf(caInfo.cert().subject());
    } catch (CodecException ex) {
      throw new OperationException(SYSTEM_FAILURE, ex);
    }

    if (!caId.equals(certCaId)) {
      throw new OperationException(SYSTEM_FAILURE, "CA " + caName
          + ": subject of the CA certificate is not the trust anchor ID " + caId);
    }

    SelfSignedCertBuilder.checkMtcCaCert(caInfo.cert(), control);
    if (!SelfSignedCertBuilder.hasTlogPrefixUrls(caInfo.cert(), control)) {
      LOG.warn("CA {}: the CA certificate does not contain exactly the CA prefix URLs of {}",
          caName, MtcControl.KEY_TLOG_PREFIX_URLS);
    }

    DataSourceWrapper ds = caManager.getMtcDataSource(control.datasource());
    if (ds == null) {
      throw new OperationException(SYSTEM_FAILURE, "CA " + caName
          + ": MTC datasource " + control.datasource() + " is not configured");
    }

    ConcurrentSigner signer = caInfo.getSigner(null);
    if (signer == null) {
      throw new OperationException(SYSTEM_FAILURE, "CA " + caName + " has no signer");
    }

    MtcCosigners cosigners;
    try {
      cosigners = MtcCosigners.of(control, caManager.basedir(),
          MtcCaCert.of(caInfo.cert()).cosignerKey());
    } catch (Exception ex) {
      throw new OperationException(SYSTEM_FAILURE, "CA " + caName
          + ": invalid external cosigners: " + ex.getMessage());
    }

    // the size estimation of a new log needs an upper bound of the CA signature size.
    int maxSignatureSize = CertSizeEstimator.maxSignatureSize(caInfo.caKeySpec());
    if (maxSignatureSize == 0) {
      LOG.warn("CA {}: unknown signature size of the CA key, the size of the first "
          + "certificates of a new MTC log is checked only after the cosigning", caName);
    }

    MtcLog log = new MtcLog(caId, control, new MtcStore(ds), signer, cosigners,
        maxSignatureSize);
    try {
      log.init(reconciler);
    } catch (Exception ex) {
      log.close();
      LogUtil.error(LOG, ex, "could not initialize MTC log of CA " + caName);
      throw new OperationException(SYSTEM_FAILURE, ex);
    }
    return log;
  }

  private static MtcVerifier newMtcVerifier(CaInfo caInfo) throws OperationException {
    try {
      return MtcCaCert.of(caInfo.cert()).newVerifier();
    } catch (CodecException ex) {
      throw new OperationException(SYSTEM_FAILURE, "CA " + caInfo.ident().name()
          + ": invalid certificate of a Merkle Tree CA: " + ex.getMessage());
    }
  }

  public MtcLog mtcLog() {
    return mtcLog;
  }

  /**
   * Records the certificate of a logged entry the CA has no record of (crash between the
   * storage of the entry and of the certificate): the certificate is rebuilt from the entry and
   * the stored public key, and saved as revoked with reason cessationOfOperation.
   * <p>
   * A known certificate is never revoked here: the pending row of a delivered certificate is
   * deleted only with the next batch, so that it may still exist after a restart.
   */
  private boolean reconcileMtcEntry(long serial, MtcLogEntry entry,
                                    MtcLog.EntryMeta meta, MtcLog.Inclusion inclusion)
      throws Exception {
    BigInteger serialNumber = BigInteger.valueOf(serial);
    if (getCertWithRevocationInfo(serialNumber) != null) {
      return false;
    }

    long index = serial & ((1L << 48) - 1);
    MtcProof proof;
    if (inclusion == null) {
      proof = new MtcProof(Collections.emptyList(), index, index + 1,
          Collections.emptyList(), Collections.emptyList());
    } else {
      proof = MtcProofSigner.toProof(TrustAnchorId.ofText(caInfo.mtcControl().caId()), inclusion);
    }

    CertVariant cert = rebuildMtcCert(serialNumber, entry, meta.spki(), proof);

    NameId profile = meta.profileId() == null ? null
        : caIdNameMap.getCertprofile(meta.profileId());
    NameId requestor = meta.requestorId() == null ? null
        : caIdNameMap.getRequestor(meta.requestorId());
    if (profile == null || requestor == null) {
      throw new OperationException(SYSTEM_FAILURE, "unknown certificate profile "
          + meta.profileId() + " or requestor " + meta.requestorId());
    }

    ExtendedCertInfo info = new ExtendedCertInfo(
        new CertWithDbId(cert), null, caIdent, caCert, profile, requestor);
    info.setTransactionId(meta.transactionId());

    saveRevokedMtcCert(null, info);
    LOG.warn("CA {}: Merkle Tree Certificate {} is in the issuance log but was unknown to the CA,"
        + " recorded as revoked", caIdent.name(), LogUtil.formatCsn(serialNumber));
    return true;
  }

  /**
   * Saves and publishes a certificate which has not been delivered as revoked with reason
   * cessationOfOperation. This is one database operation: if it were saved first and revoked
   * afterwards, a failure in between would leave a valid certificate.
   */
  private void saveRevokedMtcCert(RequestorInfo requestor, ExtendedCertInfo info)
      throws OperationException {
    CrlReason reason = CrlReason.CESSATION_OF_OPERATION;
    info.setRevocationInfo(new CertRevocationInfo(reason, Instant.now(), null));

    AuditEvent event = newAuditEvent(TYPE_revoke_cert, requestor);
    event.addEventData(CaAuditConstants.NAME_serial,
        LogUtil.formatCsn(info.cert().serialNumber()));
    event.addEventData(CaAuditConstants.NAME_reason, reason.description());
    boolean successful = false;
    try {
      successful = publisherModule.publishCert(info, false) != 1;
    } finally {
      finish(event, successful);
    }

    if (!successful) {
      throw new OperationException(SYSTEM_FAILURE, "could not save certificate");
    }
  }

  private CertVariant rebuildMtcCert(BigInteger serialNumber, MtcLogEntry entry,
                                     byte[] spki, MtcProof proof) throws CodecException {
    if ((entry.type() == MtcLogEntry.TYPE_C509_TBS_CERT_ENTRY) != caCert.hasC509()) {
      throw new CodecException("type " + entry.type()
          + " of the log entry does not match the format of the CA certificate");
    }

    if (caCert.hasC509()) {
      C509TBSCertificate tbs = C509TBSCertificateLogEntry.parse(entry.tbsCertEntryData())
          .toTbsCertificate(serialNumber, ConstSignatureAlgorithm.mtcProof,
              C509SubjectPublicKeyInfo.parse(spki));
      return CertVariant.ofC509(new C509Cert(new C509Certificate(tbs,
          new BytesSignatureValue(proof.encode()))));
    }

    AlgorithmIdentifier algId = new AlgorithmIdentifier(MtcOIDs.id_alg_mtcProof);
    X509TBSCertificate tbs = TBSCertificateLogEntry.fromContentOctets(entry.tbsCertEntryData())
        .toTbsCertificate(new Asn1Integer(serialNumber), algId,
            SubjectPublicKeyInfo.fromEncoded(spki));
    return CertVariant.ofX509(new X509Cert(
        new X509Certificate(tbs, algId, new Asn1BitString(proof.encode()))));
  }

  /**
   * Returns the landmark-relative certificate (draft-ietf-plants-merkle-tree-certs, section 6.3)
   * of a standalone Merkle Tree Certificate. It contains the same TBSCertificate, its MTCProof
   * contains no signatures: the inclusion proof leads to a landmark subtree.
   *
   * @param serialNumber serial number of the standalone certificate.
   * @return the response, without certificate if no landmark covers the certificate yet.
   * @throws OperationException if the CA is not a Merkle Tree CA, or the certificate is unknown.
   */
  public MtcCertResponse getMtcLandmarkCert(BigInteger serialNumber) throws OperationException {
    if (!mtcCa) {
      throw new OperationException(NOT_PERMITTED, "CA is not a Merkle Tree CA");
    }
    assertMtcLogAvailable();

    if (serialNumber.signum() <= 0 || serialNumber.bitLength() > 64) {
      throw new OperationException(UNKNOWN_CERT, "unknown certificate");
    }

    int logNumber = serialNumber.shiftRight(48).intValue();
    long index = serialNumber.longValue() & ((1L << 48) - 1);

    CertWithRevocationInfo certInfo = getCertWithRevocationInfo(serialNumber);
    if (certInfo == null) {
      throw new OperationException(UNKNOWN_CERT, "unknown certificate");
    }

    if (certInfo.isRevoked()) {
      // relying parties do not check the revocation of landmark-relative certificates.
      throw new OperationException(CERT_REVOKED, "certificate is revoked");
    }

    CertVariant cert = certInfo.cert().cert();

    if (logNumber != mtcLog.logNumber()) {
      throw new OperationException(NOT_PERMITTED, "the certificate is in the log " + logNumber
          + ", which is not active any more");
    }

    MtcLog.LandmarkProof lp = mtcLog.getLandmarkProof(logNumber, index);
    if (lp == null) {
      return MtcCertResponse.ofNotYetAvailable(mtcLog.secondsToNextLandmark());
    }

    MtcProof proof = new MtcProof(Collections.emptyList(), lp.subtree().start(),
        lp.subtree().end(), lp.inclusionProof(), Collections.emptyList());
    byte[] landmarkCert;
    if (cert.hasC509()) {
      landmarkCert = new C509Certificate(cert.c509().getCert().body(),
          new BytesSignatureValue(proof.encode())).getEncoded();
    } else {
      X509Certificate standalone = cert.x509().getCert();
      landmarkCert = new X509Certificate(standalone.getTBSCertificate(),
          standalone.getSignatureAlgorithm(), new Asn1BitString(proof.encode())).getEncoded();
    }
    return new MtcCertResponse(landmarkCert, logNumber, lp.landmarkNumber(), 0);
  }

  public NameId caIdent() {
    return caIdent;
  }

  public CaInfo caInfo() {
    return caInfo;
  }

  public CertVariant caCert() {
    return caCert;
  }

  public List<byte[]> encodedCaCertChain() {
    return encodedCaCertChain;
  }

  public CertVariant getCert(BigInteger serialNumber) throws OperationException {
    ExtendedCertInfo certInfo = certstore.getCertInfo(caIdent, caCert, serialNumber, caIdNameMap);
    return (certInfo == null) ? null : certInfo.cert().cert();
  }

  /**
   * Returns the certificate satisfying the given search criteria.
   * @param subjectName Subject of the certificate.
   * @param transactionId transactionId.
   * @return the certificate satisfying the given search criteria
   * @throws OperationException
   *         if error occurs.
   */
  public CertVariant getCert(NameVariant subjectName, String transactionId)
      throws OperationException {
    return certstore.getCert(caIdent, subjectName, transactionId);
  }

  public CertWithRevocationInfo getCertWithRevocationInfo(BigInteger serialNumber)
      throws OperationException {
    return certstore.getCertWithRevocationInfo(caIdent.id(), serialNumber, caIdNameMap);
  }

  public CertWithRevocationInfo getCertWithRevocationInfoBySubject(NameVariant subject, byte[] san)
      throws OperationException {
    return certstore.getCertWithRevocationInfoBySubject(caIdent.id(), subject, san, caIdNameMap);
  }

  public List<CertListInfo> listCerts(
      String subjectPattern, Instant validFrom, Instant validTo,
      CertListOrderBy orderBy, int numEntries) throws OperationException {
    return certstore.listCerts(caIdent, subjectPattern, validFrom, validTo, orderBy, numEntries);
  }

  public CrlVariant getCurrentCrl(RequestorInfo requestor) throws OperationException {
    return getCrl(requestor, null);
  }

  public CrlVariant getCrl(RequestorInfo requestor, Long crlNumber) throws OperationException {
    return crlModule.getCrl(requestor, crlNumber, null);
  } // method getCrl

  /**
   * Returns the CRL.
   * @param requestor the requestor.
   * @param crlNumber the CRL number, or {@code null} for the latest CRL.
   * @param crlDp the URI of the distribution point of the CRL, or {@code null} for any.
   * @return the CRL, or {@code null} if there is none.
   * @throws OperationException if error occurs.
   */
  public CrlVariant getCrl(RequestorInfo requestor, Long crlNumber, String crlDp)
      throws OperationException {
    return crlModule.getCrl(requestor, crlNumber, crlDp);
  }

  public CrlVariant generateCrlOnDemand(RequestorInfo requestor) throws OperationException {
    return crlModule.generateCrlOnDemand(requestor);
  }

  public boolean republishCerts(List<String> publisherNames, int numThreads) {
    return publisherModule.republishCerts(publisherNames, numThreads);
  }

  public CertWithRevocationInfo revokeCert(
      RequestorInfo requestor, BigInteger serialNumber, CrlReason reason, Instant invalidityTime)
      throws OperationException {
    AuditEvent event = newAuditEvent(
        reason == CrlReason.CERTIFICATE_HOLD ? TYPE_suspend_cert : TYPE_revoke_cert, requestor);
    try {
      CertWithRevocationInfo ret = revokerModule.revokeCert(
          serialNumber, reason, invalidityTime, event);
      finishNullable(event, ret, "unknown certificate");
      return ret;
    } catch (OperationException ex) {
      if (!(ex instanceof OperationExceptionWithIndex)) {
        event.addEventData(NAME_message, ex.errorMessage());
      }
      finish(event, false);
      throw ex;
    }
  }

  public CertWithDbId unsuspendCert(RequestorInfo requestor, BigInteger serialNumber)
      throws OperationException {
    AuditEvent event = newAuditEvent(CaAuditConstants.TYPE_unsuspend_cert, requestor);
    try {
      CertWithDbId ret = revokerModule.unsuspendCert(serialNumber, event);
      finishNullable(event, ret, "unknown certificate");
      return ret;
    } catch (OperationException ex) {
      if (!(ex instanceof OperationExceptionWithIndex)) {
        event.addEventData(NAME_message, ex.errorMessage());
      }
      finish(event, false);
      throw ex;
    }
  }

  public CertWithDbId removeCert(RequestorInfo requestor, BigInteger serialNumber)
      throws OperationException {
    AuditEvent event = newAuditEvent(CaAuditConstants.TYPE_remove_cert, requestor);
    try {
      CertWithDbId ret = removerModule.removeCert(serialNumber, event);
      finishNullable(event, ret, "unknown certificate or could not publish the removal");
      return ret;
    } catch (OperationException ex) {
      if (!(ex instanceof OperationExceptionWithIndex)) {
        event.addEventData(NAME_message, ex.errorMessage());
      }
      finish(event, false);
      throw ex;
    }
  }

  private void finishNullable(AuditEvent event, Object result, String messageIfNull) {
    if (result == null) {
      event.addEventData(NAME_message, messageIfNull);
    }
    finish(event, result != null);
  }

  public void revokeCa(RequestorInfo requestor, CertRevocationInfo revocationInfo)
      throws OperationException {
    revokerModule.revokeCa(requestor, revocationInfo);
  }

  public void unrevokeCa(RequestorInfo requestor) throws OperationException {
    revokerModule.unrevokeCa(requestor);
  }

  public List<ExtendedCertInfo> generateCerts(
      RequestorInfo requestor, List<CertTemplateData> certTemplates, String transactionId)
      throws OperationException {
    AuditEvent event = newAuditEvent(TYPE_gen_cert, requestor);
    try {
      List<ExtendedCertInfo> ret = generateCerts(requestor, certTemplates, transactionId, event);
      finish(event, true);
      return ret;
    } catch (OperationExceptionWithIndex ex) {
      finish(event, false);
      throw ex;
    }
  }

  private List<ExtendedCertInfo> generateCerts(
      RequestorInfo requestor, List<CertTemplateData> certTemplates,
      String transactionId, AuditEvent event) throws OperationExceptionWithIndex {
    Args.notEmpty(certTemplates, "certTemplates");

    final int n = certTemplates.size();
    List<GrantedCertTemplate> gcts = new ArrayList<>(n);

    List<KeypairGenerator> keypairGenerators = null;
    boolean caGenKeypair = false;
    for (CertTemplateData certTemplate : certTemplates) {
      if (certTemplate.isServerkeygen()) {
        caGenKeypair = true;
        break;
      }
    }

    if (caGenKeypair) {
      List<String> keypairGenNames = caInfo.keypairGenNames();
      if (CollectionUtil.isNotEmpty(keypairGenNames)) {
        keypairGenerators = new ArrayList<>(keypairGenNames.size());
        for (String name : keypairGenNames) {
          KeypairGenerator keypairGen = caManager.getKeypairGenerator(name);
          if (keypairGen != null) {
            keypairGenerators.add(keypairGen);
          }
        }
      }
    }

    boolean batch = n > 1;
    for (int i = 0; i < n; i++) {
      CertTemplateData certTemplate = certTemplates.get(i);
      try {
        IdentifiedCertprofile certprofile = Optional.ofNullable(
            getCertprofile(certTemplate.certprofileName()))
            .orElseThrow(() -> new OperationException(UNKNOWN_CERT_PROFILE,
                "unknown cert profile " + certTemplate.certprofileName()));

        GrantedCertTemplate gct = grandCertTemplateBuilder.create(
            batch, certprofile, certTemplate, keypairGenerators);
        gct.audit(event);
        gcts.add(gct);
      } catch (OperationException ex) {
        LOG.error("     FAILED createGrantedCertTemplate: CA={}, " +
                "profile={}, subject='{}'", caIdent.name(),
            certTemplate.certprofileName(), certTemplate.subject());
        event.addEventData((batch ? certTemplate.certReqId() + "." : "") +
                              CaAuditConstants.NAME_message, ex.getMessage());
        throw new OperationExceptionWithIndex(i, ex);
      }
    }

    List<ExtendedCertInfo> certInfos = new ArrayList<>(n);
    OperationExceptionWithIndex exception = null;

    for (int i = 0; i < n; i++) {
      if (exception != null) {
        break;
      }
      GrantedCertTemplate gct = gcts.get(i);
      final NameId certprofilIdent = gct.certprofile.ident();
      final String subjectText = gct.grantedSubjectText;
      LOG.info("     START generateCertificate: CA={}, profile={}, subject='{}'",
          caIdent.name(), certprofilIdent.name(), subjectText);

      boolean successful = false;
      try {
        ExtendedCertInfo certInfo = generateCert(requestor, i, gct, transactionId, event);
        successful = true;
        certInfos.add(certInfo);

        if (LOG.isInfoEnabled()) {
          String prefix = certInfo.isAlreadyIssued() ? "RETURN_OLD_CERT" : "SUCCESSFUL";
          CertWithDbId cert = certInfo.cert();
          LOG.info("{} generateCertificate: CA={}, profile={}, subject='{}', serialNumber={}",
              prefix, caIdent.name(), certprofilIdent.name(),
              cert.subjectText(), cert.serialNumberHex());
        }
      } catch (OperationException ex) {
        exception = new OperationExceptionWithIndex(i, ex);
      } catch (Throwable th) {
        exception = new OperationExceptionWithIndex(i, new OperationException(SYSTEM_FAILURE, th));
      } finally {
        if (!successful) {
          LOG.error("    FAILED generateCertificate: CA={}, profile={}, subject='{}'",
              caIdent.name(), certprofilIdent.name(), subjectText);
        }
      }
    }

    if (exception != null) {
      LOG.error("could not generate certificate for request[{}], " +
              "reverted all generated certificates", exception.getIndex());
      for (ExtendedCertInfo m : certInfos) {
        BigInteger serial = m.cert().serialNumber();
        if (mtcCa) {
          // Merkle Tree Certificates are in the append-only issuance log: revoke them.
          try {
            revokeCert(requestor, serial, CrlReason.CESSATION_OF_OPERATION, null);
          } catch (Throwable thr) {
            LogUtil.error(LOG, thr, "could not revoke Merkle Tree Certificate serial=" + serial);
          }
          continue;
        }

        // delete generated certificates
        try {
          removeCert(requestor, serial);
        } catch (Throwable thr) {
          LogUtil.error(LOG, thr, "could not delete certificate serial=" + serial);
        }
      }

      LogUtil.warn(LOG, exception);
      throw exception;
    }

    return certInfos;
  }

  public ExtendedCertInfo generateCert(
      RequestorInfo requestor, CertTemplateData certTemplate, String transactionId)
      throws OperationException {
    Args.notNull(certTemplate, "certTemplate");
    AuditEvent event = newAuditEvent(CaAuditConstants.TYPE_gen_cert, requestor);
    try {
      ExtendedCertInfo ret = generateCerts(requestor,
          Collections.singletonList(certTemplate), transactionId, event).get(0);
      finish(event, true);
      return ret;
    } catch (OperationException ex) {
      if (!(ex instanceof OperationExceptionWithIndex)) {
        event.addEventData(NAME_message, ex.errorMessage());
      }
      finish(event, false);
      throw ex;
    }
  }

  private ExtendedCertInfo generateCert(
      RequestorInfo requestor, int index, GrantedCertTemplate gct,
      String transactionId, AuditEvent event) throws OperationExceptionWithIndex {
    try {
      ExtendedCertInfo ret = generateCert0(requestor, gct, transactionId, event);
      setEventStatus(event, ret != null);
      return ret;
    } catch (OperationException ex) {
      event.addEventData(gct.auditPrefix() + CaAuditConstants.NAME_message, ex.getMessage());
      setEventStatus(event, false);
      if (ex instanceof OperationExceptionWithIndex) {
        throw (OperationExceptionWithIndex) ex;
      } else {
        throw new OperationExceptionWithIndex(index, ex);
      }
    }
  }

  private ExtendedCertInfo generateCert0(
      RequestorInfo requestor, GrantedCertTemplate gct, String transactionId, AuditEvent event)
      throws OperationException {
    Args.notNull(gct, "gct");
    IdentifiedCertprofile certprofile = gct.certprofile;

    ExtensionControl extnSctCtrl =
        certprofile.extensionControls().getControl(ExtensionID.signedCertificateTimestampList);
    boolean ctlogEnabled = caInfo.ctlogControl() != null && caInfo.ctlogControl().isEnabled();

    if (!ctlogEnabled) {
      if (extnSctCtrl != null && extnSctCtrl.isRequired()) {
        throw new OperationException(SYSTEM_FAILURE, "extension " +
            ExtensionID.signedCertificateTimestampList +
            " is required but CTLog of the CA is not activated");
      }
    }

    String auditPrefix = gct.auditPrefix();

    if (mtcCa) {
      assertMtcLogAvailable();
      if (extnSctCtrl != null && extnSctCtrl.isRequired()) {
        throw new OperationException(NOT_PERMITTED,
            "extension " + ExtensionID.signedCertificateTimestampList
            + " is not allowed for Merkle Tree Certificates");
      }
      return generateMtcCert(requestor, gct, transactionId, event);
    }

    BigInteger serialNumber;
    while (true) {
      serialNumber = caInfo.nextSerial();
      if (caInfo.caEntry().base().snSize() > 12) {
        // Serial number have enough entropy (at least 12 bytes), do not check
        // the uniqueness.
        // We need 2^{48} (about 10^{16}) serial numbers to have two same
        // serial numbers with 1/2 probability.
        break;
      }

      if (certstore.getCertId(caIdent, serialNumber) == 0) {
        break;
      }
    }

    event.addEventData(auditPrefix + CaAuditConstants.NAME_serial,
        LogUtil.formatCsn(serialNumber));

    ExtendedCertInfo ret;

    try {
      SignerEntry crlSigner = crlModule.getCrlSigner();
      CertVariant crlSignerCert = (crlSigner == null) ? null : crlSigner.certificate();

      ExtensionValues extensionTuples = certprofile.getExtensions(
          gct.requestedSubject, gct.grantedSubject, gct.extensions,
          gct.grantedPublicKey, caInfo.publicCaInfo(), crlSignerCert,
          gct.grantedNotBefore, gct.grantedNotAfter);

      // configured in the extraControl of the CA, or of the CA certificate
      AltNameVariant caSubjectAltName = caInfo.publicCaInfo().subjectAltName();

      // the maximal size is checked before signing (and before the precertificate is sent to
      // the CT logs), with a zero-filled signature of the maximal size of the CA key.
      int maxCertSize = gct.certprofile.maxCertSize();
      AtomicContentSigner sizingSigner = null;
      if (maxCertSize > 0) {
        int maxSigSize = CertSizeEstimator.maxSignatureSize(caInfo.caKeySpec());
        int maxC509SigSize = CertSizeEstimator.maxC509SignatureSize(caInfo.caKeySpec());
        if (maxSigSize > 0 && maxC509SigSize > 0) {
          sizingSigner = CertSizeEstimator.sizingSigner(gct.signer, maxSigSize, maxC509SigSize);
        }
      }

      CertVariant cert;
      if (caCert.hasC509()) {
        C509CertificateBuilder certBuilder = C509CertificateBuilder
            .of(gct.grantedSubject.c509(), gct.grantedPublicKey.c509())
            .issuedBy(caCert.c509().getCert())
            .akiMode(extensionTuples.akiMode())
            .issuerAltName(extensionTuples.issuerAltNameMode(),
                caSubjectAltName == null ? null : caSubjectAltName.c509())
            .serialNumber(serialNumber)
            .validity(gct.grantedNotBefore, gct.grantedNotAfter);

        CaUtil.addC509Extensions(extensionTuples, certBuilder, certprofile.extensionControls());
        if (sizingSigner != null) {
          checkEstimatedSize(certBuilder.build(sizingSigner).getEncoded().length, maxCertSize);
        }
        cert = CertVariant.ofC509(new C509Cert(certBuilder.build(gct.signer)));
      } else {
        X509Certificate.V3CertBuilder certBuilder = new X509Certificate.V3CertBuilder(
            serialNumber, gct.grantedNotBefore, gct.grantedNotAfter,
            gct.grantedSubject.x509(), gct.grantedPublicKey.x509());

        certBuilder.issuedBy(caCert.x509().getCert());
        certBuilder.akiMode(extensionTuples.akiMode());
        certBuilder.issuerAltName(extensionTuples.issuerAltNameMode(),
            caSubjectAltName == null ? null : caSubjectAltName.x509());
        CaUtil.addX509Extensions(extensionTuples, certBuilder, certprofile.extensionControls());

        boolean addCtlog = ctlogEnabled && extnSctCtrl != null;
        if (addCtlog) {
          certBuilder.addExtension(Extension.ofPreCertificate(true));

          if (sizingSigner != null) {
            // without the SCTs: rejected before the CT logs are called
            checkEstimatedSize(certBuilder.build(sizingSigner).getEncoded().length, maxCertSize);
          }

          X509Certificate precert = certBuilder.build(gct.signer);

          CtLogPublicKeyFinder finder = Optional.ofNullable(
              caManager.ctLogPublicKeyFinder()).orElseThrow(() ->
              new OperationException(SYSTEM_FAILURE,
                  "ctLog not configured for CA " + caInfo.ident().name()));

          List<X509Cert> certchain = null;
          if (caInfo.certchain() != null) {
            certchain = caInfo.certchain().stream().map(CertVariant::x509)
                        .collect(Collectors.toList());
          }
          SignedCertificateTimestampList scts = ctlogClient.getCtLogScts(
              precert, caCert.x509(), certchain, finder);

          // remove the precertificate extension
          certBuilder.removeExtension(ExtensionOIDs.id_precertificate);

          // add the SCTs extension: ofSignedCertificateTimestampList wraps the TLS-encoded list
          // in the OCTET STRING SignedCertificateTimestampList (RFC 6962 3.3)
          certBuilder.addExtension(Extension.ofSignedCertificateTimestampList(
              extnSctCtrl.isCritical(), scts.getEncoded()));
        }

        if (sizingSigner != null) {
          checkEstimatedSize(certBuilder.build(sizingSigner).getEncoded().length, maxCertSize);
        }
        cert = CertVariant.ofX509(new X509Cert(certBuilder.build(gct.signer)));
      }

      // the estimation is an upper bound, the check of the real size remains
      byte[] encodedCert = cert.getEncoded();
      if (maxCertSize > 0) {
        int certSize = encodedCert.length;
        if (certSize > maxCertSize) {
          throw new OperationException(NOT_PERMITTED,
            String.format("certificate exceeds the maximal allowed size: %d > %d",
                certSize, maxCertSize));
        }
      }

      if (!verifySignature(cert)) {
        throw new OperationException(SYSTEM_FAILURE,
            "could not verify the signature of generated certificate");
      }

      CertWithDbId certWithMeta = new CertWithDbId(cert);
      ret = new ExtendedCertInfo(certWithMeta, gct.privateKey, caIdent, caCert,
              gct.certprofile.ident(), requestor.ident());
      ret.setTransactionId(transactionId);
      ret.setRequestedSubject(gct.requestedSubject);

      if (saveCert && publisherModule.publishCert(ret, saveKeypair) == 1) {
        throw new OperationException(SYSTEM_FAILURE, "could not save certificate");
      }
    } catch (BadCertTemplateException ex) {
      throw new OperationException(BAD_CERT_TEMPLATE, ex);
    } catch (OperationException ex) {
      throw ex;
    } catch (Throwable th) {
      LogUtil.error(LOG, th, "could not generate certificate");
      throw new OperationException(SYSTEM_FAILURE, th);
    }

    if (gct.warning != null) {
      ret.setWarningMessage(gct.warning);
    }

    return ret;
  } // method generateCertificate0

  private static void checkEstimatedSize(int estimatedSize, int maxCertSize)
      throws OperationException {
    if (estimatedSize > maxCertSize) {
      throw new OperationException(NOT_PERMITTED,
          String.format("certificate would exceed the maximal allowed size: %d > %d",
              estimatedSize, maxCertSize));
    }
  }

  /**
   * Generates a standalone Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs).
   */
  private ExtendedCertInfo generateMtcCert(
      RequestorInfo requestor, GrantedCertTemplate gct, String transactionId, AuditEvent event)
      throws OperationException {
    IdentifiedCertprofile certprofile = gct.certprofile;
    MtcControl control = caInfo.mtcControl();

    // e.g. a profile changed after it has been associated with the CA
    if (certprofile.hasNoWellDefinedExpirationDate()) {
      throw new OperationException(NOT_PERMITTED, "certificate profile " + certprofile.ident()
          + " has no well-defined expiration date, not allowed for Merkle Tree certificates");
    }

    // the cosigned subtrees are only valid as long as the certificate lifetime. The validity
    // period includes notBefore and notAfter (RFC 5280), and is counted from now if notBefore
    // is in the future, so that the landmark expiry (now + max.cert.lifetime) covers notAfter.
    Instant notAfter = gct.grantedNotAfter;
    Instant now = Instant.now();
    Instant start = gct.grantedNotBefore.isBefore(now) ? gct.grantedNotBefore : now;
    Instant maxNotAfter = start.plus(control.maxCertLifetime()).minusSeconds(1);
    if (notAfter.isAfter(maxNotAfter)) {
      notAfter = maxNotAfter;
    }

    if (!gct.grantedNotBefore.isBefore(notAfter)) {
      throw new OperationException(BAD_CERT_TEMPLATE, "notBefore " + gct.grantedNotBefore
          + " is not before notAfter " + notAfter + " (max.cert.lifetime "
          + control.maxCertLifetime() + ")");
    }

    if (caCert.hasC509() && gct.grantedSubject.equals(caCert.subject())) {
      // the issuer would be encoded as null, which is not allowed in the log entry.
      throw new OperationException(BAD_CERT_TEMPLATE, "subject is the one of the CA");
    }

    long[] reserved;
    try {
      reserved = mtcLog.reserve();
    } catch (IllegalStateException ex) {
      throw new OperationException(SYSTEM_FAILURE, ex.getMessage());
    }

    int logNumber = (int) reserved[0];
    long index = reserved[1];
    BigInteger serialNumber = BigInteger.valueOf(logNumber).shiftLeft(48)
        .or(BigInteger.valueOf(index));
    if (serialNumber.compareTo(control.maxSerial()) > 0) {
      mtcLog.cancel(logNumber, index);
      throw new OperationException(SYSTEM_FAILURE, "serial number " + serialNumber.toString(16)
          + " exceeds max.serial of the MTC control, start a new CA");
    }

    event.addEventData(gct.auditPrefix() + CaAuditConstants.NAME_serial,
        LogUtil.formatCsn(serialNumber));

    MtcProofSigner signer = new MtcProofSigner(mtcLog, logNumber, index, mtcLog.maxWaitTime(),
        certprofile.ident().id(), requestor.ident().id(), transactionId);

    ExtendedCertInfo ret = null;
    CertVariant placeholderCert = null;
    CertVariant signedCert = null;
    boolean stored = false;
    try {
      SignerEntry crlSigner = crlModule.getCrlSigner();
      CertVariant crlSignerCert = (crlSigner == null) ? null : crlSigner.certificate();

      ExtensionValues extensionTuples = certprofile.getExtensions(
          gct.requestedSubject, gct.grantedSubject, gct.extensions,
          gct.grantedPublicKey, caInfo.publicCaInfo(), crlSignerCert,
          gct.grantedNotBefore, notAfter);

      MtcCertBuilder certBuilder =
          newMtcCertBuilder(gct, serialNumber, notAfter, extensionTuples);

      // checks before the entry is submitted to the log.
      CertVariant unsignedCert = certBuilder.build(UnsignedSigner.INSTANCE.contentSigner());
      placeholderCert = certBuilder.build(MtcProofSigner.placeholder(index));

      // MTCLogEntry is limited to 65535 bytes.
      byte[] tbsLogEntry = unsignedCert.hasC509()
          ? C509TBSCertificateLogEntry.ofCertificate(unsignedCert.getEncoded()).getEncoded()
          : TBSCertificateLogEntry.of(unsignedCert.x509().getCert().getTBSCertificate())
              .getEncoded();
      if (tbsLogEntry.length > MtcLogEntry.MAX_SIZE - 8) {
        throw new OperationException(NOT_PERMITTED, "TBSCertificateLogEntry is too large");
      }

      int maxCertSize = certprofile.maxCertSize();
      if (maxCertSize > 0) {
        // + 4: BIT STRING and the length fields of the Certificate may grow; in C509 the
        // signature algorithm and the header of the byte string.
        int estimatedSize = unsignedCert.getEncoded().length
            + mtcLog.estimatedProofSize(index) + 4;
        if (estimatedSize > maxCertSize) {
          throw new OperationException(NOT_PERMITTED,
              String.format("certificate would exceed the maximal allowed size: %d > %d",
                  estimatedSize, maxCertSize));
        }
      }

      signedCert = certBuilder.build(signer);
      CertVariant cert = signedCert;

      byte[] encodedCert = cert.getEncoded();
      if (maxCertSize > 0 && encodedCert.length > maxCertSize) {
        // the entry is in the log, the certificate is recorded as revoked.
        throw new OperationException(NOT_PERMITTED,
            String.format("certificate exceeds the maximal allowed size: %d > %d",
                encodedCert.length, maxCertSize));
      }

      try {
        mtcVerifier.verify(cert);
      } catch (MtcVerifier.MtcVerificationException ex) {
        throw new OperationException(SYSTEM_FAILURE,
            "could not verify the generated Merkle Tree Certificate: " + ex.getMessage());
      }

      CertWithDbId certWithMeta = new CertWithDbId(cert);
      ret = new ExtendedCertInfo(certWithMeta, gct.privateKey, caIdent, caCert,
          certprofile.ident(), requestor.ident());
      ret.setTransactionId(transactionId);
      ret.setRequestedSubject(gct.requestedSubject);

      if (publisherModule.publishCert(ret, saveKeypair) == 1) {
        throw new OperationException(SYSTEM_FAILURE, "could not save certificate");
      }
      stored = true;
      mtcLog.recorded(logNumber, index);
    } catch (BadCertTemplateException ex) {
      throw new OperationException(BAD_CERT_TEMPLATE, ex);
    } catch (OperationException ex) {
      throw ex;
    } catch (Throwable th) {
      LogUtil.error(LOG, th, "could not generate Merkle Tree Certificate");
      throw new OperationException(SYSTEM_FAILURE, th);
    } finally {
      signer.cancelIfUnused();
      if (!stored && signer.mayBeLogged()) {
        recordUndeliveredMtcCert(requestor, gct, transactionId,
            signedCert != null ? signedCert : placeholderCert);
      }
    }

    if (gct.warning != null) {
      ret.setWarningMessage(gct.warning);
    }

    return ret;
  } // method generateMtcCert

  /**
   * Builds the same certificate with different signers.
   */
  @FunctionalInterface
  private interface MtcCertBuilder {
    CertVariant build(AtomicContentSigner signer) throws Exception;
  }

  private MtcCertBuilder newMtcCertBuilder(
      GrantedCertTemplate gct, BigInteger serialNumber, Instant notAfter,
      ExtensionValues extensionTuples) throws Exception {
    AltNameVariant caSubjectAltName = caInfo.publicCaInfo().subjectAltName();

    if (caCert.hasC509()) {
      C509CertificateBuilder certBuilder = C509CertificateBuilder
          .of(gct.grantedSubject.c509(), gct.grantedPublicKey.c509())
          .issuedBy(caCert.c509().getCert())
          .akiMode(extensionTuples.akiMode())
          .issuerAltName(extensionTuples.issuerAltNameMode(),
              caSubjectAltName == null ? null : caSubjectAltName.c509())
          .serialNumber(serialNumber)
          .validity(gct.grantedNotBefore, notAfter);
      CaUtil.addC509Extensions(extensionTuples, certBuilder,
          gct.certprofile.extensionControls());
      return signer -> CertVariant.ofC509(new C509Cert(certBuilder.build(signer)));
    }

    X509Certificate.V3CertBuilder certBuilder = new X509Certificate.V3CertBuilder(
        serialNumber, gct.grantedNotBefore, notAfter,
        gct.grantedSubject.x509(), gct.grantedPublicKey.x509());

    certBuilder.issuedBy(caCert.x509().getCert());
    certBuilder.akiMode(extensionTuples.akiMode());
    certBuilder.issuerAltName(extensionTuples.issuerAltNameMode(),
        caSubjectAltName == null ? null : caSubjectAltName.x509());
    CaUtil.addX509Extensions(extensionTuples, certBuilder, gct.certprofile.extensionControls());
    return signer -> CertVariant.ofX509(new X509Cert(certBuilder.build(signer)));
  }

  /**
   * Records a Merkle Tree Certificate whose entry is (or may be) in the issuance log, but which
   * is not delivered: it is saved as revoked, so that it is covered by CRL and OCSP and no
   * landmark-relative certificate is delivered for it.
   */
  private void recordUndeliveredMtcCert(
      RequestorInfo requestor, GrantedCertTemplate gct, String transactionId, CertVariant cert) {
    BigInteger serial = cert.serialNumber();
    String serialText = LogUtil.formatCsn(serial);
    try {
      CertWithRevocationInfo existing = getCertWithRevocationInfo(serial);
      if (existing != null) {
        // recorded by the reconciliation of the MTC log (stale entry) or by publishCert.
        if (!existing.isRevoked()) {
          revokeCert(requestor, serial, CrlReason.CESSATION_OF_OPERATION, null);
        }
        mtcLog.recorded(serial.shiftRight(48).intValue(), serial.longValue() & ((1L << 48) - 1));
        LOG.warn("CA {}: Merkle Tree Certificate {} is in the issuance log but has not been "
            + "delivered, it is revoked", caIdent.name(), serialText);
        return;
      }

      ExtendedCertInfo info = new ExtendedCertInfo(new CertWithDbId(cert), null,
          caIdent, caCert, gct.certprofile.ident(), requestor.ident());
      info.setTransactionId(transactionId);
      info.setRequestedSubject(gct.requestedSubject);

      saveRevokedMtcCert(requestor, info);
      mtcLog.recorded(serial.shiftRight(48).intValue(), serial.longValue() & ((1L << 48) - 1));
      LOG.warn("CA {}: Merkle Tree Certificate {} is in the issuance log but has not been "
          + "delivered, recorded as revoked", caIdent.name(), serialText);
    } catch (Throwable th) {
      // the certificate is logged, so that it can be recorded and revoked manually.
      LogUtil.error(LOG, th, "CA " + caIdent.name() + ": Merkle Tree Certificate " + serialText
          + " may be in the issuance log but could not be recorded as revoked, record and revoke"
          + " it manually: " + Base64.encodeToString(cert.getEncoded()));
    }
  }

  public IdentifiedCertprofile getCertprofile(String certprofileName) {
    if (certprofileName == null) {
      return null;
    }

    Set<CaProfileEntry> profileNameAndAliases = caManager.getCertprofilesForCa(caIdent.name());
    CaProfileEntry matchedEntry = null;
    for (CaProfileEntry entry : profileNameAndAliases) {
      if (entry.containsNameOrAlias(certprofileName)) {
        matchedEntry = entry;
        break;
      }
    }
    return (matchedEntry == null) ? null
        : caManager.getIdentifiedCertprofile(matchedEntry.profileName());
  } // method getCertprofile

  public RequestorInfo.CertRequestorInfo getRequestor(CertVariant requestorCert) {
    Set<CaHasRequestorEntry> requestorEntries = caManager.getRequestorsForCa(caIdent.name());
    if (CollectionUtil.isEmpty(requestorEntries)) {
      return null;
    }

    for (CaHasRequestorEntry m : requestorEntries) {
      RequestorEntryWrapper entry = caManager.getRequestorWrapper(m.requestorIdent().name());

      if (!RequestorEntry.TYPE_CERT.equals(entry.dbEntry().type())) {
        continue;
      }

      if (entry.dbEntry().faulty()) {
        continue;
      }

      if (entry.cert().cert().equals(requestorCert)) {
        return new RequestorInfo.CertRequestorInfo(m, entry.cert());
      }
    }

    return null;
  }

  public boolean healthy() {
    ConcurrentSigner signer = caInfo.getSigner(null);

    boolean healthy = true;
    if (signer != null) {
      healthy = signer.isHealthy();
    }

    if (healthy) {
      healthy = certstore.isHealthy();
    }

    if (healthy) {
      healthy = crlModule.healthy();
    }

    if (healthy && mtcLog != null) {
      healthy = mtcLog.isHealthy();
    }

    if (healthy) {
      // e.g. the last audit entry could not be stored
      try {
        healthy = Audits.getAuditService().healthy();
      } catch (RuntimeException ex) {
        // the audit service is not initialized
        healthy = false;
      }
    }

    return healthy;
  } // method healthCheck

  public String hexSha1OfCert() {
    return caInfo.hexSha1OfCert();
  }

  @Override
  public void close() {
    if (mtcLog != null) {
      mtcLog.close();
    }
    closeModules();
  }

  /** Stops the scheduled tasks of the modules. */
  private void closeModules() {
    crlModule.close();
    revokerModule.close();
    removerModule.close();

    ScheduledThreadPoolExecutor executor = caManager.scheduledThreadPoolExecutor();

    if (executor != null) {
      executor.purge();
    }
  }

}
