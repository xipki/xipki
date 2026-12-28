// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.ocsp.OCSPRequest;
import org.xipki.asn1.ocsp.OCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponseStatus;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.OcspOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.ocsp.api.CertStatusInfo;
import org.xipki.ocsp.api.CertStatusInfo.CertStatus;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.OcspRespWithCacheInfo.ResponseCacheInfo;
import org.xipki.ocsp.server.ResponderOption.OcspMode;
import org.xipki.ocsp.server.store.IssuerEntry;
import org.xipki.ocsp.server.type.*;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.util.conf.QuadrupleState;
import org.xipki.util.exception.NoIdleSignerException;
import org.xipki.util.exception.PkixException;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.xipki.ocsp.server.OcspServerUtil.canBuildCertPath;
import static org.xipki.ocsp.server.OcspServerUtil.removeExtension;

/**
 * Answers the X.509 OCSP requests.
 *
 * @author Lijun Liao (xipki)
 */
class X509OcspAnswerer {

  private static class OcspRespControl {
    boolean canCacheInfo;
    boolean includeExtendedRevokeExtension;
    long cacheNextUpdate;

    public OcspRespControl() {
      includeExtendedRevokeExtension = false;
      cacheNextUpdate = Long.MAX_VALUE;
    }
  } // class OcspRespControl

  private static final byte[] DERNullBytes = new byte[]{0x05, 0x00};

  private static final byte[] bytes_certstatus_good = new byte[]{(byte) 0x80, 0x00};

  private static final byte[] bytes_certstatus_unknown = new byte[]{(byte) 0x82, 0x00};

  private static final byte[] bytes_certstatus_rfc6960_unknown =
      Hex.decode("a116180f31393730303130313030303030305aa0030a0106");

  private static final WritableOnlyExtension extension_pkix_ocsp_extendedRevoke;

  private static final Logger LOG = LoggerFactory.getLogger(X509OcspAnswerer.class);

  private static final Map<OcspResponseStatus, OcspRespWithCacheInfo> unsuccesfulOCSPRespMap;

  private static final byte[] encodedAcceptableResponses_Basic;

  private final OcspServer server;

  static {
    unsuccesfulOCSPRespMap = new HashMap<>(10);
    for (OcspResponseStatus status : OcspResponseStatus.values()) {
      if (status == OcspResponseStatus.successful) {
        continue;
      }
      OCSPResponse resp = new OCSPResponse(
          OCSPResponseStatus.getInstance(status.status()), null);
      byte[] encoded = resp.getEncoded();
      unsuccesfulOCSPRespMap.put(status, new OcspRespWithCacheInfo(encoded, null));
    }

    ExtendedExtension ext = new ExtendedExtension(
        OID.ID_PKIX_OCSP_EXTENDEDREVOKE, false, DERNullBytes);
    byte[] encoded = new byte[ext.encodedLength()];
    ext.write(encoded, 0);
    extension_pkix_ocsp_extendedRevoke = new WritableOnlyExtension(encoded);

    encodedAcceptableResponses_Basic = Hex.decode("300B06092B0601050507300101");
  } // method static

  X509OcspAnswerer(OcspServer server) {
    this.server = server;
  }

  OcspRespWithCacheInfo answer(Responder responder, byte[] request, boolean viaGet) {
    if (!responder.signer().supportsX509()) {
      LOG.warn("the signer of the responder {} cannot sign X.509 responses", responder.name());
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
    }

    RequestOption reqOpt = responder.requestOption();

    int version;
    try {
      version = OcspRequest.readRequestVersion(request);
    } catch (EncodingException ex) {
      String message = "could not extract version from request";
      LOG.warn(message);
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
    }

    if (!reqOpt.isVersionAllowed(version)) {
      String message = "invalid request version " + version;
      LOG.warn(message);
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
    }

    ResponseSigner signer = responder.signer();
    OcspServerConf.ResponseOption repOpt = responder.responseOption();

    try {
      Object reqOrErrorResp = checkSignature(request, reqOpt);
      if (reqOrErrorResp instanceof OcspRespWithCacheInfo) {
        // error
        return (OcspRespWithCacheInfo) reqOrErrorResp;
      }

      OcspRequest req = (OcspRequest) reqOrErrorResp;

      List<CertID> requestList = req.requestList();
      int requestsSize = requestList.size();
      if (requestsSize > reqOpt.maxRequestListCount()) {
        String message = requestsSize + " entries in RequestList, but maximal "
            + reqOpt.maxRequestListCount() + " is allowed";
        LOG.warn(message);
        return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
      }

      OcspRespControl repControl = new OcspRespControl();
      repControl.canCacheInfo = true;

      List<ExtendedExtension> reqExtensions = req.extensions();
      List<Extension> respExtensions = new LinkedList<>();

      ExtendedExtension ocspRespExtn = removeExtension(reqExtensions, OID.ID_PKIX_OCSP_RESPONSE);
      if (ocspRespExtn != null) {
        boolean containsBasic = ocspRespExtn.equalsExtnValue(encodedAcceptableResponses_Basic);
        if (!containsBasic) {
          // we need to parse the extension
          byte[] extnValue = new byte[ocspRespExtn.extnValueLength()];
          ocspRespExtn.writeExtnValue(extnValue, 0);
          Asn1Sequence seq = Asn1Sequence.fromEncoded(extnValue);
          final int size = seq.size();
          for (int i = 0; i < size; i++) {
            Asn1Oid oid = seq.getOidAt(i);
            if (OcspOIDs.id_pkix_ocsp_basic.equals(oid)) {
              containsBasic = true;
              break;
            }
          }
        }

        if (!containsBasic) {
          LOG.warn("basic OCSP response is not accepted by the client");
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        }
      }

      ExtendedExtension nonceExtn = removeExtension(reqExtensions, OID.ID_PKIX_OCSP_NONCE);

      if (nonceExtn != null) {
        if (reqOpt.nonceOccurrence() == QuadrupleState.forbidden) {
          LOG.warn("nonce forbidden, but is present in the request");
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        }

        if (reqOpt.nonceOccurrence() == QuadrupleState.ignore) {
          nonceExtn = null;
        } else {
          int len;
          try {
            len = nonceExtn.octetStringLengthOfExtnValue();
          } catch (EncodingException ex) {
            LOG.warn("nonce is not a valid OCTET STRING");
            return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
          }

          int min = reqOpt.nonceMinLen();
          int max = reqOpt.nonceMaxLen();

          if (len < min || len > max) {
            LOG.warn("length of nonce {} not within [{},{}]", len, min, max);
            return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
          }

          repControl.canCacheInfo = false;
          if (nonceExtn.isCritical()) {
            respExtensions.add(nonceExtn.revertCritical());
          } else {
            respExtensions.add(nonceExtn);
          }
        }
      } else {
        if (reqOpt.nonceOccurrence() == QuadrupleState.required) {
          LOG.warn("nonce required, but is not present in the request");
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        }
      }

      ConcurrentSigner concurrentSigner = null;
      if (responder.responderOption().mode() != OcspMode.RFC2560) {
        ExtendedExtension extn = removeExtension(reqExtensions, OID.ID_PKIX_OCSP_PREFSIGALGS);
        if (extn != null) {
          Asn1Sequence seq = Asn1Sequence.fromStream(extn.extnValueStream());

          final int size = seq.size();
          List<AlgorithmIdentifier> prefSigAlgs = new ArrayList<>(size);
          for (int i = 0; i < size; i++) {
            prefSigAlgs.add(AlgorithmIdentifier.fromAsn1((Asn1Sequence) seq.getObjectAt(i)));
          }
          concurrentSigner = signer.getSignerForPreferredSigAlgs(prefSigAlgs);
        }
      }

      if (!reqExtensions.isEmpty()) {
        boolean flag = false;
        for (ExtendedExtension m : reqExtensions) {
          if (m.isCritical()) {
            flag = true;
            break;
          }
        }

        if (flag) {
          if (LOG.isWarnEnabled()) {
            List<OID> oids = new LinkedList<>();
            for (ExtendedExtension m : reqExtensions) {
              if (m.isCritical()) {
                oids.add(m.extnType());
              }
            }
            LOG.warn("could not process critical request extensions: {}", oids);
          }

          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        }
      }

      if (concurrentSigner == null) {
        concurrentSigner = signer.getFirstSigner();
      }

      SignAlgo cacheDbSigAlg = null;
      BigInteger cacheDbSerialNumber = null;
      IssuerEntry cacheDbIssuer = null;
      byte[] cacheTag = null;

      boolean canCacheDb = (requestsSize == 1) && (server.responseCacher != null)
          && (nonceExtn == null) && server.responseCacher.isOnService();
      if (canCacheDb) {
        // try to find the cached response
        CertID certId = requestList.get(0);
        HashAlgo reqHashAlgo = certId.issuer().hashAlgorithm();
        if (!reqOpt.allows(reqHashAlgo)) {
          LOG.warn("CertID.hashAlgorithm {} not allowed",
              reqHashAlgo != null ? reqHashAlgo : certId.issuer().hashAlgorithmOID());
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        }

        cacheDbSigAlg = concurrentSigner.algorithm();
        cacheDbIssuer = server.responseCacher.getIssuer(certId.issuer());
        cacheDbSerialNumber = certId.serialNumber();
        cacheTag = responder.x509CacheTag(reqHashAlgo);

        if (cacheDbIssuer != null) {
          OcspRespWithCacheInfo cachedResp = server.responseCacher.getOcspResponse(
              cacheDbIssuer.id(), cacheTag,
              cacheDbSerialNumber, cacheDbSigAlg);
          if (cachedResp != null) {
            return cachedResp;
          }
        } else if (server.master) {
          // store the issuer certificate in cache database.
          CertVariant issuerCert = null;
          for (OcspStore store : responder.stores()) {
            issuerCert = store.getIssuerCert(certId.issuer());
            if (issuerCert != null) {
              break;
            }
          }

          if (issuerCert != null) {
            cacheDbIssuer = server.responseCacher.storeIssuer(issuerCert);
          }
        }

        if (cacheDbIssuer == null) {
          canCacheDb = false;
        }
      }

      ResponderID responderId = signer.getResponderId(repOpt.isResponderIdByName());
      OcspRespBuilder builder = new OcspRespBuilder(responderId);

      boolean unknownAsRevoked = false;
      AtomicBoolean unknownAsRevoked0 = new AtomicBoolean(false);
      for (CertID certID : requestList) {
        OcspRespWithCacheInfo failureOcspResp = processCertReq(
            unknownAsRevoked0, certID, builder, responder, reqOpt, repOpt, repControl);

        if (failureOcspResp != null) {
          return failureOcspResp;
        }

        if (unknownAsRevoked0.get()) {
          unknownAsRevoked = true;
        }
      }

      if (unknownAsRevoked && repControl.includeExtendedRevokeExtension) {
        respExtensions.add(extension_pkix_ocsp_extendedRevoke);
      }

      if (!respExtensions.isEmpty()) {
        builder.setResponseExtensions(new Extensions(respExtensions));
      }

      EmbedCertsMode certsMode = repOpt.embedCertsMode();
      TaggedCertSequence certsInResp =
            (certsMode == EmbedCertsMode.CERT) ? signer.sequenceOfCert()
          : (certsMode == EmbedCertsMode.NONE)   ? null
          // certsMode == EmbedCertsMode.SIGNER_AND_CA
          : signer.sequenceOfCertChain();

      Instant producedAt = Instant.now();
      byte[] encodeOcspResponse;
      try {
        encodeOcspResponse = builder.buildOCSPResponse(concurrentSigner, certsInResp, producedAt);
      } catch (NoIdleSignerException ex) {
        return unsuccesfulOCSPRespMap.get(OcspResponseStatus.tryLater);
      } catch (PkixException ex) {
        LogUtil.error(LOG, ex, "answer() basicOcspBuilder.build");
        return unsuccesfulOCSPRespMap.get(OcspResponseStatus.internalError);
      }

      long producedAtSeconds = producedAt.getEpochSecond();
      // cache response in database
      if (canCacheDb && repControl.canCacheInfo) {
        // Don't cache the response with status UNKNOWN, since this may result
        // in DDoS of storage
        Long cacheNextUpdate = (repControl.cacheNextUpdate == Long.MAX_VALUE)
            ? null : repControl.cacheNextUpdate;
        server.responseCacher.storeOcspResponse(
            cacheDbIssuer.id(), cacheTag,
            cacheDbSerialNumber, producedAtSeconds, cacheNextUpdate,
            cacheDbSigAlg, encodeOcspResponse);
      }

      if (viaGet && repControl.canCacheInfo) {
        ResponseCacheInfo cacheInfo = new ResponseCacheInfo(producedAtSeconds);
        if (repControl.cacheNextUpdate != Long.MAX_VALUE) {
          cacheInfo.setNextUpdate(repControl.cacheNextUpdate);
        }
        return new OcspRespWithCacheInfo(encodeOcspResponse, cacheInfo);
      } else {
        return new OcspRespWithCacheInfo(encodeOcspResponse, null);
      }
    } catch (Throwable th) {
      LogUtil.error(LOG, th);
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.internalError);
    }
  } // method ask

  private OcspRespWithCacheInfo processCertReq(
      AtomicBoolean unknownAsRevoked, CertID certId, OcspRespBuilder builder,
      Responder responder, RequestOption reqOpt,
      OcspServerConf.ResponseOption repOpt, OcspRespControl repControl) {
    HashAlgo reqHashAlgo = certId.issuer().hashAlgorithm();
    if (!reqOpt.allows(reqHashAlgo)) {
      LOG.warn("CertID.hashAlgorithm {} not allowed", reqHashAlgo);
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
    }

    CertStatusInfo certStatusInfo = null;
    boolean exceptionOccurs = false;

    BigInteger serial = certId.serialNumber();

    RequestIssuer reqIssuer = certId.issuer();
    Instant now = Instant.now();
    for (OcspStore store : responder.stores()) {
      if (!store.knowsIssuer(reqIssuer)) {
        continue;
      }

      try {
        certStatusInfo = store.getCertStatus(now, certId.issuer(), serial,
            repOpt.isIncludeCerthash(), repOpt.isIncludeInvalidityDate(),
            responder.responderOption().isInheritCaRevocation());

        if (certStatusInfo != null) {
          CertStatus status = certStatusInfo.certStatus();
          if (status == CertStatus.UNKNOWN || status == CertStatus.IGNORE) {
            switch (store.unknownCertBehaviour()) {
              case good:
                if (status == CertStatus.UNKNOWN) {
                  certStatusInfo.setCertStatus(CertStatus.GOOD);
                }
                break;
              case malformedRequest:
                return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
              case internalError:
                return unsuccesfulOCSPRespMap.get(OcspResponseStatus.internalError);
              case tryLater:
                return unsuccesfulOCSPRespMap.get(OcspResponseStatus.tryLater);
              case unknown:
              default:
                break;
            }
          } else if (status == CertStatus.CRL_EXPIRED) {
            return unsuccesfulOCSPRespMap.get(OcspResponseStatus.tryLater);
          }

          exceptionOccurs = false;
          break;
        }
      } catch (OcspStoreException ex) {
        exceptionOccurs = true;
        LogUtil.error(LOG, ex, "getCertStatus() of CertStatusStore " + store.name());
      }
    }

    if (exceptionOccurs) {
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.tryLater);
    }

    if (certStatusInfo == null) {
      LOG.info("issuer unknown, return {}", server.unknownIssuerBehaviour);
      switch (server.unknownIssuerBehaviour) {
        case unknown:
          Instant nextUpdate = Instant.now().plus(1, ChronoUnit.DAYS);
          certStatusInfo = CertStatusInfo.getIssuerUnknownCertStatusInfo(now, nextUpdate);
          break;
        case malformedRequest:
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
        case unauthorized:
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
        case internalError:
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.internalError);
        case tryLater:
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.tryLater);
        default:
          throw new IllegalStateException("unreachable code");
      }
    }

    // certStatusInfo may not be null in any case, since at least one store is
    // configured
    Instant thisUpdate = certStatusInfo.thisUpdate();
    if (thisUpdate == null) {
      thisUpdate = Instant.now();
    }

    Instant nextUpdate = certStatusInfo.nextUpdate();

    List<Extension> extensions = new LinkedList<>();
    unknownAsRevoked.set(false);
    byte[] certStatus;
    switch (certStatusInfo.certStatus()) {
      case GOOD:
        certStatus = bytes_certstatus_good;
        break;
      case ISSUER_UNKNOWN:
        repControl.canCacheInfo = false;
        certStatus = bytes_certstatus_unknown;
        break;
      case UNKNOWN:
      case IGNORE:
        repControl.canCacheInfo = false;
        if (responder.responderOption().mode() == OcspMode.RFC2560) {
          certStatus = bytes_certstatus_unknown;
        } else { // (ocspMode == OCSPMode.RFC6960)
          unknownAsRevoked.set(true);
          certStatus = bytes_certstatus_rfc6960_unknown;
        }
        break;
      case REVOKED:
        CertRevocationInfo revInfo = certStatusInfo.revocationInfo();
        certStatus = ResponseTemplate.getEncodeRevokedInfo(
            repOpt.isIncludeRevReason() ? revInfo.reason() : null, revInfo.revocationTime());

        Instant invalidityDate = revInfo.invalidityTime();
        if (repOpt.isIncludeInvalidityDate() && invalidityDate != null
            && !invalidityDate.equals(revInfo.revocationTime())) {
          extensions.add(ResponseTemplate.getInvalidityDateExtension(invalidityDate));
        }
        break;
      default:
        throw new IllegalStateException("unknown CertificateStatus:" + certStatusInfo.certStatus());
    } // end switch

    if (responder.responderOption().mode() != OcspMode.RFC2560) {
      repControl.includeExtendedRevokeExtension = true;
    }

    byte[] certHash = certStatusInfo.certHash();
    if (certHash != null) {
      extensions.add(ResponseTemplate.getCertHashExtension(
          certStatusInfo.certHashAlgo(), certHash));
    }

    // RFC 6960, section 2.2: no CRL reference in the response for a non-issued certificate
    CertStatus status = certStatusInfo.certStatus();
    if (certStatusInfo.crlId() != null
        && (status == CertStatus.GOOD || status == CertStatus.REVOKED)) {
      extensions.add(ResponseTemplate.getCrlIdExtension(certStatusInfo.crlId()));
    }

    if (certStatusInfo.archiveCutOff() != null) {
      extensions.add(ResponseTemplate.getArchiveOffExtension( certStatusInfo.archiveCutOff()));
    }

    if (LOG.isDebugEnabled()) {
      String certStatusText =
            Arrays.equals(certStatus, bytes_certstatus_good) ? "good"
          : Arrays.equals(certStatus, bytes_certstatus_unknown) ? "unknown"
          : Arrays.equals(certStatus, bytes_certstatus_rfc6960_unknown) ? "RFC6960_unknown"
          : unknownAsRevoked.get() ? "unknown_as_revoked" : "revoked";

      String msg = StringUtil.concatObjectsCap(250, "issuer: ", certId.issuer(),
          ", serialNumber: ", LogUtil.formatCsn(certId.serialNumber()),
          ", certStatus: ", certStatusText, ", thisUpdate: ", thisUpdate,
          ", nextUpdate: ", nextUpdate);
      if (certHash == null) {
        LOG.debug(msg);
      } else {
        LOG.debug("{}, certHash: {}", msg, Hex.encode(certHash));
      }
    }

    if (CollectionUtil.isEmpty(extensions)) {
      builder.addResponse(certId, certStatus, thisUpdate, nextUpdate, null);
    } else {
      builder.addResponse(certId, certStatus, thisUpdate, nextUpdate, new Extensions(extensions));
    }

    if (nextUpdate != null) {
      repControl.cacheNextUpdate =
          Math.min(repControl.cacheNextUpdate, nextUpdate.getEpochSecond());
    }

    return null;
  } // method processCertReq

  private Object checkSignature(byte[] request, RequestOption requestOption)
      throws PkixException {
    OCSPRequest req;
    try {
      if (!requestOption.isValidateSignature()) {
        return OcspRequest.getInstance(request);
      }

      if (!OcspRequest.containsSignature(request)) {
        if (requestOption.isSignatureRequired()) {
          LOG.warn("signature in request required");
          return unsuccesfulOCSPRespMap.get(OcspResponseStatus.sigRequired);
        } else {
          return OcspRequest.getInstance(request);
        }
      }

      try {
        req = OCSPRequest.fromEncoded(request);
      } catch (RuntimeException | CodecException ex) {
        // RuntimeException: e.g. caused by a malformed request.
        throw new EncodingException("could not parse OCSP request", ex);
      }
    } catch (EncodingException ex) {
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
    }

    List<X509Certificate> bcCerts = req.getCertificates();
    if (bcCerts == null || bcCerts.isEmpty()) {
      LOG.warn("no certificate found in request to verify the signature");
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
    }

    X509Cert[] certs = new X509Cert[bcCerts.size()];
    for (int i = 0; i < certs.length; i++) {
      try {
        certs[i] = new X509Cert(bcCerts.get(i));
      } catch (CodecException ex) {
        String message = ex.getMessage();
        LOG.warn("building X509Cert from ASN.1 Certificate, CodecException: {}", message);
        return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
      }
    }

    ContentVerifierFactory cvp;
    try {
      cvp = server.securityFactory.getContentVerifierFactory(CertVariant.ofX509(certs[0]));
    } catch (InvalidKeyException ex) {
      String message = ex.getMessage();
      LOG.warn("securityFactory.getContentVerifierFactory, InvalidKeyException: {}", message);
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
    }

    boolean sigValid;
    try {
      sigValid = req.isSignatureValid(cvp);
    } catch (SignatureException ex) {
      sigValid = false;
    }

    if (!sigValid) {
      LOG.warn("request signature is invalid");
      return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
    }

    // validate the certPath
    Instant referenceTime = Instant.now();
    if (canBuildCertPath(CertVariant.ofX509(certs[0]), requestOption, referenceTime)) {
      try {
        return OcspRequest.getInstance(req);
      } catch (EncodingException ex) {
        return unsuccesfulOCSPRespMap.get(OcspResponseStatus.malformedRequest);
      }
    }

    LOG.warn("could not build certpath for the request's signer certificate");
    return unsuccesfulOCSPRespMap.get(OcspResponseStatus.unauthorized);
  } // method checkSignature

}
