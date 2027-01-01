// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.crl.C509CRLInfo;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.sdk.*;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InsufficientPermissionException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.auth.TlsHelper;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.xipki.ca.api.mgmt.PermissionConstants.ENROLL_CERT;
import static org.xipki.ca.api.mgmt.PermissionConstants.ENROLL_CROSS;
import static org.xipki.ca.api.mgmt.PermissionConstants.GEN_CRL;
import static org.xipki.ca.api.mgmt.PermissionConstants.GET_CERT;
import static org.xipki.ca.api.mgmt.PermissionConstants.REENROLL_CERT;
import static org.xipki.ca.api.mgmt.PermissionConstants.REMOVE_CERT;
import static org.xipki.ca.api.mgmt.PermissionConstants.REVOKE_CERT;
import static org.xipki.ca.api.mgmt.PermissionConstants.UNSUSPEND_CERT;
import static org.xipki.ca.sdk.ErrorCode.*;
import static org.xipki.ca.sdk.SdkConstants.*;

/**
 * Sdk Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class SdkResponder {

  private class PendingPoolCleaner implements Runnable {

    @Override
    public void run() {
      Set<ExtendedCertInfo> remainingCerts =
          pendingCertPool.removeConfirmTimeoutedCertificates();
      if (CollectionUtil.isEmpty(remainingCerts)) {
        return;
      }

      Instant invalidityDate = Instant.now();
      Ca ca = null;
      for (ExtendedCertInfo remainingCert : remainingCerts) {
        String caName = remainingCert.issuer().name();
        BigInteger serialNumber = remainingCert.cert().serialNumber();

        if (ca == null || !ca.caIdent().name().equals(caName)) {
          try {
            ca = caManager.getCaInstance(caName);
          } catch (CaMgmtException e) {
            LOG.error("could not revoke certificate (CA={}, serialNumber={}): unknown CA",
                caName, LogUtil.formatCsn(serialNumber));
            continue;
          }
        }

        try {
          ca.revokeCert(null, serialNumber, CrlReason.CESSATION_OF_OPERATION, invalidityDate);
        } catch (Throwable th) {
          LOG.error("could not revoke certificate (CA={}, serialNumber={}): {}",
              ca.caInfo().ident(), LogUtil.formatCsn(serialNumber), th.getMessage());
        }
      }
    } // method run

  } // class PendingPoolCleaner

  // 10 minutes
  private static final int DFLT_CONFIRM_WAIT_TIME_MS = 600 * 1000;
  private final PendingCertificatePool pendingCertPool;

  private static final Logger LOG = LoggerFactory.getLogger(SdkResponder.class);

  /** Extensions taken over from the old certificate, if they are not in the request. */
  private static final Set<ExtensionID> reenrollCertExtnIds;

  private final String reverseProxyMode;

  private final CaManagerImpl caManager;

  private ScheduledThreadPoolExecutor threadPoolExecutor;

  static {
    reenrollCertExtnIds = CollectionUtil.asUnmodifiableSet(
        ExtensionID.biometricInfo,  ExtensionID.extendedKeyUsage,
        ExtensionID.keyUsage,       ExtensionID.qcStatements,
        ExtensionID.subjectAlternativeName, ExtensionID.subjectInfoAccess);
  }

  public SdkResponder(String reverseProxyMode, CaManagerImpl caManager) {
    this.reverseProxyMode = reverseProxyMode;
    this.caManager = Args.notNull(caManager, "caManager");
    this.pendingCertPool = new PendingCertificatePool();

    threadPoolExecutor = new ScheduledThreadPoolExecutor(1);
    threadPoolExecutor.setRemoveOnCancelPolicy(true);
    threadPoolExecutor.scheduleAtFixedRate(new PendingPoolCleaner(), 10, 10, TimeUnit.MINUTES);
  }

  public SdkResponse service(String path, byte[] request, XiHttpRequest httpRequest) {
    try {
      SdkResponse resp = service0(path, request, httpRequest);
      if (resp instanceof ErrorResponse) {
        LOG.warn("returned ErrorResponse: {}", resp);
      }
      return resp;
    } catch (Throwable th) {
      LOG.error("Throwable thrown, this should not happen!", th);
      return new ErrorResponse(null, SYSTEM_FAILURE, "internal error");
    }
  }

  private SdkResponse service0(String path, byte[] request, XiHttpRequest httpRequest) {
    try {
      if (caManager == null) {
        return new ErrorResponse(null, SYSTEM_FAILURE,
            "responderManager in servlet not configured");
      }

      String caName = null;
      String command = null;

      if (path.length() > 1) {
        // the first char is always '/'
        String coreUri = path;
        int sepIndex = coreUri.indexOf('/', 1);
        if (sepIndex == -1 || sepIndex == coreUri.length() - 1) {
          return new ErrorResponse(null, PATH_NOT_FOUND, "invalid path " + path);
        }

        // skip also the first char ('/')
        String caAlias = coreUri.substring(1, sepIndex).toLowerCase();
        command = coreUri.substring(sepIndex + 1).toLowerCase();

        if ("-".equals(caAlias)) {
          caName = "-";
        } else {
          caName = caManager.getCaNameForAlias(caAlias);
          if (caName == null) {
            caName = caAlias;
          }
        }
      }

      if (StringUtil.isBlank(command)) {
        return new ErrorResponse(null, PATH_NOT_FOUND, "command is not specified");
      }

      // the client is authenticated before the request is decoded and the CA is looked up:
      // an unauthenticated client learns nothing about the CAs
      CertVariant clientCert;
      try {
        clientCert = TlsHelper.getTlsClientCert(httpRequest, reverseProxyMode);
      } catch (IOException ex) {
        LogUtil.error(LOG, ex, "error getTlsClientCert");
        return new ErrorResponse(null, UNAUTHORIZED, "error retrieving client certificate");
      }

      if (clientCert == null) {
        return new ErrorResponse(null, UNAUTHORIZED, "no client certificate");
      }

      CaIdentifierRequest req = null;
      // these requests contain the CA identifier, and are decoded independent of the path
      try {
        switch (command) {
          case CMD_poll_cert:
            req = PollCertRequest.decode(requireNonNullRequest(request));
            break;
          case CMD_revoke_cert:
            req = RevokeCertsRequest.decode(requireNonNullRequest(request));
            break;
          case CMD_remove_cert:
          case CMD_unsuspend_cert:
            req = UnsuspendOrRemoveCertsRequest.decode(requireNonNullRequest(request));
            break;
          default:
            break;
        }
      } catch (CodecException e) {
        throw new OperationException(BAD_REQUEST, e);
      }

      // get the CA instance
      Ca ca;
      if (!"-".equals(caName)) {
        try {
          ca = caManager.getCaInstance(caName);
        } catch (CaMgmtException e) {
          return new ErrorResponse(null, PATH_NOT_FOUND, "CA unknown");
        }

        if (ca == null) {
          return new ErrorResponse(null, PATH_NOT_FOUND, "unknown CA '" + caName + "'");
        }
      } else {
        switch (command) {
          case CMD_caname:
          case CMD_cacert2:
          case CMD_cacerts2: {
            try {
              req = CaIdentifierRequest.decode(requireNonNullRequest(request));
            } catch (CodecException e) {
              throw new OperationException(BAD_REQUEST, e);
            }
            break;
          }
          case CMD_poll_cert:
          case CMD_remove_cert:
          case CMD_revoke_cert:
          case CMD_unsuspend_cert:
            // already decoded
            break;
          default:
            return new ErrorResponse(null, PATH_NOT_FOUND,
                "invalid command '" + command + "'");
        }

        ca = caManager.getCa(req);
        if (ca == null) {
          String message = "could not find CA for " + req.idText();
          return new ErrorResponse(null, PATH_NOT_FOUND, message);
        }
      }

      if (ca.caInfo().status() != CaStatus.active) {
        return new ErrorResponse(null, PATH_NOT_FOUND,
            "CA '" + ca.caIdent().name() + "' is out of service");
      }

      RequestorInfo requestor = ca.getRequestor(clientCert);

      if (requestor == null) {
        return new ErrorResponse(null, NOT_PERMITTED, "no requestor specified");
      }

      switch (command) {
        case CMD_health:
          return ca.healthy() ? null
              : new ErrorResponse(null, SYSTEM_UNAVAILABLE, "CA is not healthy");
        case CMD_cacert:
          return buildCertChainResponse(ca.caInfo().cert(), null);
        case CMD_cacert_hash:
          return getCaCertHash(ca, requireNonNullRequest(request));
        case CMD_cacerts:
          return buildCertChainResponse(ca.caInfo().cert(), ca.caInfo().certchain());
        case CMD_enroll: assertPermitted(requestor, ENROLL_CERT);
          return enroll(ca, requireNonNullRequest(request), requestor, false, false);
        case CMD_reenroll: assertPermitted(requestor, REENROLL_CERT);
          return enroll(ca, requireNonNullRequest(request), requestor, true, false);
        case CMD_enroll_cross: assertPermitted(requestor, ENROLL_CROSS);
          return enroll(ca, requireNonNullRequest(request), requestor, false, true);
        case CMD_poll_cert:
          if (!(requestor.isPermitted(ENROLL_CERT) || requestor.isPermitted(REENROLL_CERT))) {
            throw new OperationException(NOT_PERMITTED);
          }
          return poll(ca, (PollCertRequest) req, "-".equals(caName));
        case CMD_revoke_cert: assertPermitted(requestor, REVOKE_CERT);
          return revoke(requestor, ca, (RevokeCertsRequest) req, "-".equals(caName));
        case CMD_confirm_enroll:
          if (!(requestor.isPermitted(ENROLL_CERT) || requestor.isPermitted(REENROLL_CERT))) {
            throw new OperationException(NOT_PERMITTED);
          }
          return confirmCertificates(requestor, ca, requireNonNullRequest(request));
        case CMD_revoke_pending_cert:
          if (!(requestor.isPermitted(ENROLL_CERT) || requestor.isPermitted(REENROLL_CERT))) {
            throw new OperationException(NOT_PERMITTED);
          }

          TransactionIdRequest tReq = null;
          try {
            tReq = TransactionIdRequest.decode(requireNonNullRequest(request));
          } catch (CodecException e) {
            throw new OperationException(BAD_REQUEST, e);
          }
          revokePendingCertificates(requestor, ca, tReq.tid());
          return null;
        case CMD_unsuspend_cert: assertPermitted(requestor, UNSUSPEND_CERT);
          return removeOrUnsuspend(requestor, ca,
              (UnsuspendOrRemoveCertsRequest) req, true, "-".equals(caName));
        case CMD_remove_cert: assertPermitted(requestor, REMOVE_CERT);
          return removeOrUnsuspend(requestor, ca, (UnsuspendOrRemoveCertsRequest) req,
              false, "-".equals(caName));
        case CMD_gen_crl: assertPermitted(requestor, GEN_CRL);
          return genCrl(requestor, ca, requireNonNullRequest(request));
        case CMD_crl:
          return getCrl(requestor, ca, requireNonNullRequest(request));
        case CMD_crlinfo:
          return getCrlInfo(requestor, ca, requireNonNullRequest(request));
        case CMD_get_cert: assertPermitted(requestor, GET_CERT);
          return getCert(ca, requireNonNullRequest(request));
        case CMD_get_mtc_cert: assertPermitted(requestor, GET_CERT);
          return getMtcCert(ca, requireNonNullRequest(request));
        case CMD_profileinfo:
          return getProfileInfo(requireNonNullRequest(request));
        case CMD_cacert2:
          return buildCertChainResponse(ca.caCert(), null);
        case CMD_cacerts2:
          return buildCertChainResponse(ca.caCert(), ca.caInfo.certchain());
        case CMD_caname: String name = ca.caIdent().name();
          Set<String> aliases = caManager.getAliasesForCa(name);
          String[] aliasArray = CollectionUtil.isEmpty(aliases) ? null
              : aliases.toArray(new String[0]);

          return new CaNameResponse(name, aliasArray);
        default:
          return new ErrorResponse(null, PATH_NOT_FOUND,
              "invalid command '" + command + "'");
      }
    } catch (OperationException ex) {
      LogUtil.warn(LOG, ex);
      return new ErrorResponse(null, ex.errorCode(), ex.errorMessage());
    }
  } // method service

  private static byte[] requireNonNullRequest(byte[] reqBytes) throws OperationException {
    return Optional.ofNullable(reqBytes).orElseThrow(
        () -> new OperationException(BAD_REQUEST, "request must no be null"));
  }

  /**
   * Returns the hash value of the encoded CA certificate, as {@code cacert} returns it.
   */
  private static PayloadResponse getCaCertHash(Ca ca, byte[] request)
      throws OperationException {
    HashAlgo hashAlgo;
    try {
      hashAlgo = HashAlgo.getInstance(CaCertHashRequest.decode(request).hashAlgo());
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    } catch (NoSuchAlgorithmException e) {
      throw new OperationException(BAD_REQUEST, "unsupported hash algorithm");
    }
    return new PayloadResponse(ca.caInfo().certHash(hashAlgo));
  }

  private CertChainResponse buildCertChainResponse(CertVariant cert, List<CertVariant> certchain) {
    int size = 1 + (certchain == null ? 0 : certchain.size());
    byte[][] certs = new byte[size][];
    certs[0] = cert.getEncoded();
    if (size > 1) {
      for (int i = 1; i < size; i++) {
        certs[i] = certchain.get(i - 1).getEncoded();
      }
    }

    return new CertChainResponse(certs);
  }

  private SdkResponse enroll(Ca ca, byte[] request, RequestorInfo requestor,
      boolean reenroll, boolean crossCert) throws OperationException {
    EnrollCertsRequest req;
    try {
      req = EnrollCertsRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }

    EnrollCertsRequest.Entry[] entries = req.entries();

    List<CertTemplateData> certTemplates = new ArrayList<>(entries.length);

    Set<String> profiles = new HashSet<>();

    for (EnrollCertsRequest.Entry entry : entries) {
      String profile = entry.certprofile();
      Instant notBefore = entry.notBefore();
      Instant notAfter = entry.notAfter();

      NameVariant subject = null;
      ExtensionsVariant extensions = null;
      SubjectPublicKeyInfoVariant publicKeyInfo = null;

      if (entry.p10req() != null) {
        // The PKCS#10 will only be used for transport of public key, subject
        // and extensions. The verification of POP is skipped here.
        CsrVariant certTemp;
        try {
          certTemp = CertUtil.parseCsr(entry.p10req());
        } catch (Exception ex) {
          throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
        }
        subject = certTemp.subject();
        publicKeyInfo = certTemp.subjectPKInfo();
        extensions = certTemp.extensionRequest();
      } else {
        NameType subject0 = entry.subject();
        if (subject0 == null) {
          if (!reenroll) {
            throw new OperationException(BAD_CERT_TEMPLATE, "subject is not set");
          }
        } else {
          subject = subject0.name();
        }

        try {
          if (entry.extensions() != null) {
            extensions = CertUtil.parseExtensions(entry.extensions());
          }

          if (entry.subjectPublicKey() != null) {
            publicKeyInfo = CertUtil.parseSubjectPKInfo(entry.subjectPublicKey());
          }
        } catch (CodecException e) {
          throw new OperationException(BAD_REQUEST, e);
        }
      }

      // the old certificate is checked with and without CSR
      if (reenroll) {
        OldCertInfo oldCertInfo = entry.oldCertInfo();

        if (oldCertInfo == null) {
          throw new OperationException(BAD_CERT_TEMPLATE,
              "Neither oldCertIsn nor oldCertSubject is specified in " +
              "reenroll_cert command, but exactly one of them is permitted");
        }

        boolean reusePublicKey = oldCertInfo.isReusePublicKey();
        String text;
        CertWithRevocationInfo oldCert;

        if (oldCertInfo.isn() != null) {
          OldCertInfo.ByIssuerAndSerial ocIsn = oldCertInfo.isn();
          String issuer = ocIsn.issuer().name().nameText();
          if (!issuer.equals(ca.caCert().subjectText())) {
            throw new OperationException(UNKNOWN_CERT, "unknown issuer " + issuer);
          }

          BigInteger serialNumber = ocIsn.serialNumber();
          text = "certificate with the issuer '" + issuer + "' and serial number " + serialNumber;
          oldCert = ca.getCertWithRevocationInfo(serialNumber);
        } else if (oldCertInfo.fsn() != null) {
          OldCertInfo.BySha1FpAndSerial ocFsn = oldCertInfo.fsn();
          String sha1Fp = Hex.encode(ocFsn.caCertSha1());
          if (!sha1Fp.equalsIgnoreCase(ca.hexSha1OfCert())) {
            throw new OperationException(UNKNOWN_CERT, "unknown issuer sha1fp" + sha1Fp);
          }

          BigInteger serialNumber = ocFsn.serialNumber();
          text = "certificate with the issuer (sha1fp) '" + sha1Fp +
              "' and serial number " + serialNumber;
          oldCert = ca.getCertWithRevocationInfo(serialNumber);
        } else {
          OldCertInfo.BySubject ocSubject = oldCertInfo.subject();
          NameVariant oldSubject;
          try {
            oldSubject = CertUtil.parseName(ca.caCert.certFormat(), ocSubject.subject());
          } catch (CodecException e) {
            throw new OperationException(SYSTEM_FAILURE,
                "could not parse subject of old certificate");
          }

          String subjectText = oldSubject.nameText();
          text = "certificate with subject '" + subjectText + "'";
          oldCert = ca.getCertWithRevocationInfoBySubject(oldSubject, ocSubject.san());
        }

        if (oldCert == null) {
          throw new OperationException(UNKNOWN_CERT, "found no " + text);
        }

        if (oldCert.isRevoked()) {
          throw new OperationException(CERT_REVOKED, "could not update a revoked " + text);
        }

        if (profile == null) {
          profile = oldCert.certprofile();
          profiles.add(profile);
        }

        if (subject == null) {
          subject = oldCert.cert().cert().subject();
        }

        if (publicKeyInfo == null && reusePublicKey) {
          publicKeyInfo = oldCert.cert().cert().subjectPublicKeyInfo();
        }

        // extensions
        Map<ExtensionID, ExtensionVariant> extns = new HashMap<>();
        if (extensions != null) {
          // add all requested extensions
          List<ExtensionID> oids = extensions.getExtensionIDs();
          for (ExtensionID oid : oids) {
            extns.put(oid, extensions.getExtension(oid));
          }
        }

        // Take over the missing extensions from the old certificate. The old SubjectAltName
        // belongs to the old subject: it is not taken over if the subject changes. The order of
        // the attributes is ignored, since the CA issues them in the order of the profile.
        boolean sameSubject = subject.canonicalizedName().equals(
            oldCert.cert().cert().subject().canonicalizedName());
        // null if the old certificate has no extensions
        ExtensionsVariant oldExtensions = oldCert.cert().cert().getExtensions();
        if (oldExtensions != null) {
          for (ExtensionID id : oldExtensions.getExtensionIDs()) {
            if (!extns.containsKey(id) && reenrollCertExtnIds.contains(id)
                && (sameSubject || !ExtensionID.subjectAlternativeName.equals(id))) {
              extns.put(id, oldExtensions.getExtension(id));
            }
          }
        }

        extensions = extns.isEmpty() ? null
            : ExtensionsVariant.of(ca.caCert.certFormat(), extns.values());
      }

      if (profile == null) {
        throw new OperationException(UNKNOWN_CERT_PROFILE, "cert profile is not set");
      }

      profiles.add(profile);
      boolean serverkeygen = publicKeyInfo == null;
      CertTemplateData certTemplate = new CertTemplateData(subject, publicKeyInfo,
          notBefore, notAfter, extensions, profile, entry.certReqId(), serverkeygen);
      certTemplate.setForCrossCert(crossCert);
      certTemplate.setKeypairAlgorithm(entry.keypairAlgorithm());
      certTemplates.add(certTemplate);
    }

    // check the profile
    for (String profile : profiles) {
      if (!requestor.isCertprofilePermitted(profile)) {
        throw new OperationException(NOT_PERMITTED, "cert profile " + profile + " is not allowed");
      }

      if (crossCert) {
        IdentifiedCertprofile idProfile = Optional.ofNullable(
            caManager.getIdentifiedCertprofile(profile)).orElseThrow(() ->
                new OperationException(UNKNOWN_CERT_PROFILE, "unknown cert profile " + profile));

        if (CertLevel.CROSS != idProfile.certLevel()) {
          throw new OperationException(BAD_CERT_TEMPLATE,
              "cert profile " + profile + " is not for CROSS certificate");
        }
      } else {
        // cross certificates need the permission ENROLL_CROSS, which is checked only for the
        // command enroll_cross. An unknown profile is rejected while generating the certificate.
        IdentifiedCertprofile idProfile = caManager.getIdentifiedCertprofile(profile);
        if (idProfile != null && CertLevel.CROSS == idProfile.certLevel()) {
          throw new OperationException(BAD_CERT_TEMPLATE,
              "cert profile " + profile + " is only for CROSS certificate");
        }
      }
    }

    long waitForConfirmUtil = 0;
    boolean explicitConform = req.explicitConfirm() != null && req.explicitConfirm();

    if (explicitConform) {
      // both are needed to find the certificate to be confirmed
      if (req.transactionId() == null) {
        throw new OperationException(BAD_REQUEST,
            "transactionId is required if explicitConfirm is true");
      }

      for (CertTemplateData certTemplate : certTemplates) {
        if (certTemplate.certReqId() == null) {
          throw new OperationException(BAD_REQUEST,
              "certReqId is required if explicitConfirm is true");
        }
      }

      int confirmWaitTimeMs = req.confirmWaitTimeMs() == null
          ? DFLT_CONFIRM_WAIT_TIME_MS : req.confirmWaitTimeMs();
      waitForConfirmUtil = Clock.systemUTC().millis() + confirmWaitTimeMs;
    }

    EnrollOrPollCertsResponse.Entry[] rentries = generateCertificates(
        requestor, ca, certTemplates, req, waitForConfirmUtil);
    if (rentries == null) {
      return new ErrorResponse(req.transactionId(), SYSTEM_FAILURE, null);
    }

    EnrollOrPollCertsResponse resp = new EnrollOrPollCertsResponse();
    resp.setTransactionId(req.transactionId());

    resp.setEntries(rentries);
    if (explicitConform) {
      resp.setConfirmWaitTime(waitForConfirmUtil);
    }

    EmbedCertsMode caCertMode = req.caCertMode();
    if (caCertMode == EmbedCertsMode.CERT) {
      resp.setExtraCerts(new byte[][] {ca.caCert().getEncoded()});
    } else if (caCertMode == EmbedCertsMode.CHAIN) {
      List<CertVariant> chain = ca.caInfo().certchain();
      if (CollectionUtil.isEmpty(chain)) {
        resp.setExtraCerts(new byte[][] {ca.caCert().getEncoded()});
      } else {
        resp.setExtraCerts(ca.encodedCaCertChain().toArray(new byte[0][0]));
      }
    }

    return resp;
  } // enroll

  private SdkResponse poll(Ca ca, PollCertRequest req, boolean caReqMatchChecked)
      throws OperationException {
    if (!caReqMatchChecked) {
      assertIssuerMatch(ca, req);
    }

    String tid = req.transactionId();

    PollCertRequest.Entry[] entries = req.entries();
    EnrollOrPollCertsResponse.Entry[] rentries =
        new EnrollOrPollCertsResponse.Entry[entries.length];

    for (int i = 0; i < entries.length; i++) {
      PollCertRequest.Entry m = entries[i];

      NameVariant subject = m.subject().name();
      byte[] certBytes = null;
      CertVariant cert = ca.getCert(subject, tid);

      ErrorEntry error = null;
      if (cert != null) {
        certBytes = cert.getEncoded();
      } else {
        error = new ErrorEntry(UNKNOWN_CERT, null);
      }

      rentries[i] = new EnrollOrPollCertsResponse.Entry(m.id(), error, certBytes, null);
    }

    EnrollOrPollCertsResponse resp = new EnrollOrPollCertsResponse();
    resp.setTransactionId(tid);
    resp.setEntries(rentries);
    return resp;
  }

  private SdkResponse revoke(RequestorInfo requestor, Ca ca,
                            RevokeCertsRequest req, boolean caReqMatchChecked)
      throws OperationException {
    if (!caReqMatchChecked) {
      assertIssuerMatch(ca, req);
    }

    RevokeCertsRequest.Entry[] entries = req.entries();
    SingleCertSerialEntry[] rentries = new SingleCertSerialEntry[entries.length];
    for (int i = 0; i < entries.length; i++) {
      RevokeCertsRequest.Entry entry = entries[i];

      BigInteger serialNumber = entry.serialNumber();
      CrlReason reason = entry.reason();

      ErrorEntry errorEntry = null;
      if (reason == CrlReason.REMOVE_FROM_CRL) {
        String msg = "Reason removeFromCRL is not permitted";
        errorEntry = new ErrorEntry(BAD_REQUEST, msg);
      } else {
        Instant invalidityTime = entry.invalidityTime();
        try {
          if (ca.revokeCert(requestor, serialNumber, reason, invalidityTime) == null) {
            errorEntry = new ErrorEntry(UNKNOWN_CERT, "unknown certificate");
          }
        } catch (OperationException e) {
          errorEntry = new ErrorEntry(e.errorCode(), e.errorMessage());
        }
      }

      rentries[i] = new SingleCertSerialEntry(serialNumber, errorEntry);
    }
    return new RevokeCertsResponse(rentries);
  }

  private SdkResponse removeOrUnsuspend(
      RequestorInfo requestor, Ca ca, UnsuspendOrRemoveCertsRequest req,
      boolean unsuspend, boolean caReqMatchChecked) throws OperationException {
    if (!caReqMatchChecked) {
      assertIssuerMatch(ca, req);
    }

    BigInteger[] entries = req.entries();
    SingleCertSerialEntry[] rentries = new SingleCertSerialEntry[entries.length];

    for (int i = 0; i < entries.length; i++) {
      BigInteger serialNumber = entries[i];
      ErrorEntry error = null;

      try {
        if (unsuspend) {
          if (ca.unsuspendCert(requestor, serialNumber) == null) {
            error = new ErrorEntry(UNKNOWN_CERT, "unknown certificate");
          }
        } else {
          if (ca.removeCert(requestor, serialNumber) == null) {
            error = new ErrorEntry(UNKNOWN_CERT,
                "unknown certificate or could not publish the removal");
          }
        }
      } catch (OperationException e) {
        error = new ErrorEntry(e.errorCode(), e.errorMessage());
      }

      rentries[i] = new SingleCertSerialEntry(serialNumber, error);
    }

    return new UnSuspendOrRemoveCertsResponse(rentries);
  }

  private void assertIssuerMatch(Ca ca, CaIdentifierRequest req)
      throws OperationException {
    NameType issuer = req.issuer();
    byte[] authorityKeyId = req.authorityKeyIdentifier();
    byte[] issuerCertSha1Fp = req.issuerCertSha1Fp();

    if (issuer == null && authorityKeyId == null && issuerCertSha1Fp == null) {
      throw new OperationException(BAD_REQUEST, "no issuer's identifier is specified");
    }

    if (issuer != null) {
      if (!issuer.name().equals(ca.caCert().subject())) {
        throw new OperationException(BAD_CERT_TEMPLATE, "issuer does not target at the CA");
      }
    }

    if (authorityKeyId != null) {
      byte[] caSki = ca.caCert().subjectKeyId();
      if (!Arrays.equals(caSki, authorityKeyId)) {
        throw new OperationException(BAD_CERT_TEMPLATE,
            "AuthorityKeyIdentifier does not target at the CA");
      }
    }

    if (issuerCertSha1Fp != null) {
      if (!Hex.encode(issuerCertSha1Fp).equalsIgnoreCase( ca.hexSha1OfCert())) {
        throw new OperationException(BAD_CERT_TEMPLATE,
            "IssuerCertSha1Fp does not target at the CA");
      }
    }
  }

  private SdkResponse genCrl(RequestorInfo requestor, Ca ca, byte[] request)
      throws OperationException {
    try {
      GenCrlRequest req = GenCrlRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }
    // TODO: consider req
    CrlVariant crl = ca.generateCrlOnDemand(requestor);
    return buildCrlResp(crl, "generate CRL");
  }

  private SdkResponse getCrl(RequestorInfo requestor, Ca ca, byte[] request)
      throws OperationException {
    GetCrlRequest req;
    try {
      req = GetCrlRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }
    CrlVariant crl = ca.getCrl(requestor, req.crlNumber(), req.crlDp());
    return crl == null ? crlNotFound(req) : buildCrlResp(crl, "get CRL");
  }

  private SdkResponse getCrlInfo(RequestorInfo requestor, Ca ca, byte[] request)
      throws OperationException {
    GetCrlRequest req;
    try {
      req = GetCrlRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }
    CrlVariant crl = ca.getCrl(requestor, req.crlNumber(), req.crlDp());
    return crl == null ? crlNotFound(req) : buildCrlInfoResp(crl);
  }

  private static SdkResponse crlNotFound(GetCrlRequest req) {
    String message = "found no CRL for crlNumber=" + req.crlNumber() + ", crlDp=" + req.crlDp();
    LOG.warn(message);
    return new ErrorResponse(null, PATH_NOT_FOUND, message);
  }

  private static SdkResponse buildCrlResp(CrlVariant crl, String desc) {
    if (crl == null) {
      String message = "could not " + desc;
      LOG.warn(message);
      return new ErrorResponse(null, SYSTEM_FAILURE, message);
    }

    return new CrlResponse(crl.getEncoded());
  }

  private static SdkResponse buildCrlInfoResp(CrlVariant crl) {
    if (crl.hasC509()) {
      // C509: the structure C509CRLInfo
      return new CrlInfoResponse(C509CRLInfo.fromCRL(crl.c509().getC509()).getEncoded());
    }

    // X.509: text with one name=value pair per line
    byte[] issuer = crl.x509().issuer().getEncoded();

    byte[] sha256sum = HashAlgo.SHA256.hash(crl.getEncoded());
    Instant thisUpdate = crl.thisUpdate();
    Instant nextUpdate = crl.nextUpdate();
    BigInteger crlNumber = crl.crlNumber();

    StringBuilder sb = new StringBuilder();
    sb.append("sha256sum=").append(Base64.encodeToString(sha256sum)).append("\n");
    sb.append("issuer=").append(Base64.encodeToString(issuer)).append("\n");
    sb.append("thisupdate=").append(thisUpdate.getEpochSecond()).append("\n");
    if (nextUpdate != null) {
      sb.append("nextupdate=").append(nextUpdate.getEpochSecond()).append("\n");
    }

    if (crlNumber != null) {
      sb.append("crlnumber=").append(crlNumber.toString(10)).append("\n");
    }

    return new CrlInfoResponse(sb.toString().getBytes(StandardCharsets.US_ASCII));
  }

  private SdkResponse getCert(Ca ca, byte[] request) throws OperationException {
    GetCertRequest req;
    try {
      req = GetCertRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }

    NameVariant issuer = req.issuer().name();
    if (!issuer.equals(ca.caCert().subject())) {
      throw new OperationException(BAD_REQUEST, "unknown issuer");
    }

    BigInteger sn = req.serialNumber();
    CertVariant cert = ca.getCert(sn);
    if (cert == null) {
      throw new OperationException(UNKNOWN_CERT, "unknown certificate");
    }
    return new PayloadResponse(cert.getEncoded());
  }

  private SdkResponse getMtcCert(Ca ca, byte[] request) throws OperationException {
    GetCertRequest req;
    try {
      req = GetCertRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }

    if (!req.issuer().name().equals(ca.caCert().subject())) {
      throw new OperationException(BAD_REQUEST, "unknown issuer");
    }

    return ca.getMtcLandmarkCert(req.serialNumber());
  }

  private SdkResponse getProfileInfo(byte[] request) throws OperationException {
    CertprofileInfoRequest req;
    try {
      req = CertprofileInfoRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }
    String profileName = req.profile();
    return caManager.getCertprofileInfo(profileName);
  }

  private static void assertPermitted(RequestorInfo requestor, int permission)
      throws OperationException {
    try {
      requestor.assertPermitted(permission);
    } catch (InsufficientPermissionException ex) {
      throw new OperationException(NOT_PERMITTED, ex.getMessage());
    }
  }

  private EnrollOrPollCertsResponse.Entry[] generateCertificates(
      RequestorInfo requestor, Ca ca, List<CertTemplateData> certTemplates,
      EnrollCertsRequest req, long waitForConfirmUtil) {
    String caName = ca.caInfo().ident().name();
    final int n = certTemplates.size();
    String tid = req.transactionId();
    Boolean b = req.groupEnroll();
    boolean groupEnroll = b != null && b;

    b = req.explicitConfirm();
    boolean explicitConfirm = b != null && b;

    List<EnrollOrPollCertsResponse.Entry> ret = new ArrayList<>(n);

    if (groupEnroll) {
      List<ExtendedCertInfo> certInfos = null;
      try {
        certInfos = ca.generateCerts(requestor, certTemplates, tid);

        for (int i = 0; i < n; i++) {
          ExtendedCertInfo certInfo = certInfos.get(i);

          BigInteger certReqId = certTemplates.get(i).certReqId();
          if (explicitConfirm) {
            pendingCertPool.addCertificate(tid, certReqId, certInfo, waitForConfirmUtil);
          }

          byte[] privateKeyBytes = null;
          if (certInfo.privateKey() != null) {
            privateKeyBytes = certInfo.privateKey().getEncoded();
          }

          byte[] certBytes = certInfo.cert().getEncodedCert();

          ret.add(new EnrollOrPollCertsResponse.Entry(
              certReqId, null, certBytes, privateKeyBytes));
        }

        return ret.toArray(new EnrollOrPollCertsResponse.Entry[0]);
      } catch (OperationException ex) {
        if (certInfos != null) {
          for (ExtendedCertInfo certInfo : certInfos) {
            BigInteger sn = certInfo.cert().serialNumber();
            try {
              ca.revokeCert(requestor, sn, CrlReason.CESSATION_OF_OPERATION, null);
            } catch (OperationException ex2) {
              LogUtil.error(LOG, ex2, "CA " + caName + " could not revoke certificate " + sn);
            }
          }
        }
        return null;
      }
    }

    for (CertTemplateData certTemplate : certTemplates) {
      BigInteger certReqId = certTemplate.certReqId();

      byte[] certBytes = null;
      byte[] privateKeyBytes = null;
      ErrorEntry error = null;
      try {
        ExtendedCertInfo certInfo = ca.generateCert(requestor, certTemplate, tid);

        if (explicitConfirm) {
          pendingCertPool.addCertificate(tid, certReqId, certInfo, waitForConfirmUtil);
        }

        if (certInfo.privateKey() != null) {
          privateKeyBytes = certInfo.privateKey().getEncoded();
        }

        certBytes = certInfo.cert().getEncodedCert();
      } catch (OperationException ex) {
        error = new ErrorEntry(ex.errorCode(), ex.errorMessage());
      }

      ret.add(new EnrollOrPollCertsResponse.Entry(
          certReqId, error, certBytes, privateKeyBytes));
    }

    return ret.toArray(new EnrollOrPollCertsResponse.Entry[0]);
  } // method generateCertificates

  protected SdkResponse confirmCertificates(RequestorInfo requestor, Ca ca, byte[] request)
      throws OperationException {
    ConfirmCertsRequest req;
    try {
      req = ConfirmCertsRequest.decode(request);
    } catch (CodecException e) {
      throw new OperationException(BAD_REQUEST, e);
    }

    String tid = req.transactionId();
    boolean successful = true;
    String errorMessage = null;
    for (ConfirmCertsRequest.Entry m : req.entries()) {
      BigInteger certReqId = m.certReqId();
      byte[] certHash = m.certhash();

      HashAlgo hashAlgo = null;
      if (m.hashAlgo() != null) {
        try {
          hashAlgo = HashAlgo.getInstance(m.hashAlgo());
        } catch (NoSuchAlgorithmException | RuntimeException ex) {
          LOG.warn("unsupported hashAlg {} under transactionId={}, certReqId={}",
              m.hashAlgo(), tid, certReqId);
          successful = false;
          errorMessage = "unsupported hashAlg " + m.hashAlgo();
          continue;
        }
      }

      PendingCertificatePool.RemoveResult result =
          pendingCertPool.removeCertificate(tid, certReqId, certHash, hashAlgo);
      if (result == PendingCertificatePool.RemoveResult.NOT_FOUND) {
        LOG.warn("no cert under transactionId={} and certReqId={}", tid, certReqId);
        continue;
      } else if (result == PendingCertificatePool.RemoveResult.HASH_MISMATCH) {
        // the certificate remains pending, and will be revoked below.
        LOG.warn("certHash=0X{} does not match the cert under transactionId={}, certReqId={}",
            Hex.encode(certHash), tid, certReqId);
        successful = false;
        errorMessage = "certHash does not match the certificate of certReqId " + certReqId;
        continue;
      }

      ExtendedCertInfo certInfo = result.certInfo();

      if (m.isAccept()) {
        continue;
      }

      BigInteger serialNumber = certInfo.cert().serialNumber();
      try {
        ca.revokeCert(requestor, serialNumber, CrlReason.CESSATION_OF_OPERATION, Instant.now());
      } catch (OperationException ex) {
        LogUtil.warn(LOG, ex, "could not revoke certificate ca=" +
            ca.caInfo().ident() + " serialNumber=" + LogUtil.formatCsn(serialNumber));
      }

      successful = false;
    }

    // all other certificates should be revoked
    if (!revokePendingCertificates(requestor, ca, tid)) {
      successful = false;
    }

    if (successful) {
      return null;
    }

    return (errorMessage == null) ? new ErrorResponse(tid, SYSTEM_FAILURE, null)
        : new ErrorResponse(tid, BAD_REQUEST, errorMessage);
  } // method confirmCertificates

  public boolean revokePendingCertificates(
      RequestorInfo requestor, Ca ca, String transactionId) {
    Set<ExtendedCertInfo> remainingCerts =
        pendingCertPool.removeCertificates(transactionId);

    if (CollectionUtil.isEmpty(remainingCerts)) {
      return true;
    }

    boolean successful = true;
    Instant invalidityDate = Instant.now();
    for (ExtendedCertInfo remainingCert : remainingCerts) {
      try {
        ca.revokeCert(requestor, remainingCert.cert().serialNumber(),
            CrlReason.CESSATION_OF_OPERATION, invalidityDate);
      } catch (OperationException ex) {
        successful = false;
      }
    }

    return successful;
  } // method revokePendingCertificates

  public void close() {
    if (threadPoolExecutor == null) {
      return;
    }
    threadPoolExecutor.shutdown();
    threadPoolExecutor = null;
  }

}
