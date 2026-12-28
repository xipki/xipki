// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.ext.C509AcceptableResponseTypes;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.ext.C509PreferredSignatureAlgorithm;
import org.xipki.c509.ext.C509PreferredSignatureAlgorithms;
import org.xipki.c509.ocsp.*;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.sign.C509ExtendedSigner;
import org.xipki.codec.c509.ConstHashAlgorithm;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.InsertionOrderedMap;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.ocsp.api.C509RequestIssuer;
import org.xipki.ocsp.api.CertStatusInfo;
import org.xipki.ocsp.api.CertStatusInfo.CertStatus;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.OcspRespWithCacheInfo.ResponseCacheInfo;
import org.xipki.ocsp.server.store.IssuerEntry;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.conf.QuadrupleState;
import org.xipki.util.misc.LogUtil;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Answers the C509 OCSP requests.
 *
 * @author Lijun Liao (xipki)
 */
class C509OcspAnswerer {

  private static class ErrorOrCertStatusInfo {

    private OcspRespWithCacheInfo error;

    private BigInteger serialNumber;

    private C509CertStatus certStatus;

    private Instant thisUpdate;

    private Instant nextUpdate;

    private C509Extension[] extensions;

    public ErrorOrCertStatusInfo(OcspRespWithCacheInfo error) {
      this.error = error;
    }

    public ErrorOrCertStatusInfo(
        BigInteger serialNumber, C509CertStatus certStatus,
        Instant thisUpdate, Instant nextUpdate, C509Extension[] extensions) {
      this.serialNumber = serialNumber;
      this.certStatus = certStatus;
      this.thisUpdate = thisUpdate;
      this.nextUpdate = nextUpdate;
      this.extensions = extensions;
    }
  }

  private static class OcspRespControl {
    boolean canCacheInfo;
    long cacheNextUpdate;

    public OcspRespControl() {
      cacheNextUpdate = Long.MAX_VALUE;
    }
  } // class OcspRespControl

  private static final Logger LOG = LoggerFactory.getLogger(C509OcspAnswerer.class);

  private static final Map<C509ResponseStatus, OcspRespWithCacheInfo> unsuccesfulOCSPRespMap;

  private final OcspServer server;

  static {
    unsuccesfulOCSPRespMap = new HashMap<>(10);
    for (C509ResponseStatus status : C509ResponseStatus.values()) {
      C509ErrorOCSPResponse resp = new C509ErrorOCSPResponse(status);
      byte[] encoded = resp.getEncoded();
      unsuccesfulOCSPRespMap.put(status, new OcspRespWithCacheInfo(encoded, null));
    }
  } // method static

  C509OcspAnswerer(OcspServer server) {
    this.server = server;
  }

  OcspRespWithCacheInfo answer(Responder responder, byte[] request, boolean viaGet) {
    if (!responder.signer().supportsC509()) {
      LOG.warn("the signer of the responder {} cannot sign C509 responses", responder.name());
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized);
    }

    RequestOption reqOpt = responder.requestOption();

    C509OCSPRequest req;
    try {
      req = C509OCSPRequest.parse(request);
    } catch (CodecException | RuntimeException ex) {
      // RuntimeException: e.g. caused by an invalid value in the request.
      LOG.warn("could not parse the OCSP request: {}", ex.getMessage());
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
    }

    // check hash algorithm
    HashAlgo hashAlgo = null;
    boolean hashAlgoAllowed;
    try {
      hashAlgo = HashAlgo.getInstanceForC509Alg(req.hashAlgorithm());
      hashAlgoAllowed = reqOpt.allows(hashAlgo);
    } catch (NoSuchAlgorithmException ex) {
      hashAlgoAllowed = false;
    }

    if (!hashAlgoAllowed) {
      LOG.warn("hashAlgorithm {} not allowed", ConstHashAlgorithm.describe(req.hashAlgorithm()));
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
    }

    assert hashAlgo != null;

    ResponseSigner signer = responder.signer();
    OcspServerConf.ResponseOption repOpt = responder.responseOption();

    try {
      OcspRespWithCacheInfo errorResp = checkSignature(req, hashAlgo, reqOpt);
      if (errorResp != null) {
        // error
        return errorResp;
      }

      List<Long> processedRequestExtensionIds = new ArrayList<>(3);

      C509Extensions extensions = req.extensions();

      long extnId = ConstExtensionId.ocsp_pref_sig_algs;
      processedRequestExtensionIds.add(extnId);
      C509Extension extn = extensions.get(extnId);

      List<Integer> preferredSigAlgorithms = null;
      if (extn != null) {
        C509PreferredSignatureAlgorithms value = extn.value(C509PreferredSignatureAlgorithms.class);
        preferredSigAlgorithms = new ArrayList<>(value.entries().size());
        for (C509PreferredSignatureAlgorithm m : value.entries()) {
          preferredSigAlgorithms.add(m.signatureAlgorithm());
        }
      }

      extnId = ConstExtensionId.acceptableOcspResponseTypes;
      processedRequestExtensionIds.add(extnId);
      extn = extensions.get(extnId);

      List<C509OCSPResponse.Kind> acceptableResponseTypes = null;
      if (extn != null) {
        acceptableResponseTypes = new ArrayList<>(2);
        C509AcceptableResponseTypes value = extn.value(C509AcceptableResponseTypes.class);
        for (int type : value.types()) {
          try {
            acceptableResponseTypes.add(C509OCSPResponse.Kind.ofCode(type));
          } catch (CodecException ex) {
            LogUtil.warn(LOG, ex);
          }
        }
      }

      InsertionOrderedMap<C509HashedId, List<C509SingleCertRequest>> requestList =
          req.getRequestedCerts();
      int requestsSize = 0;
      for (List<C509SingleCertRequest> m : requestList.values()) {
        requestsSize += m.size();
      }

      if (requestsSize == 0 || requestsSize > reqOpt.maxRequestListCount()) {
        String message = requestsSize + " entries in RequestList, but not in [1, "
            + reqOpt.maxRequestListCount() + "]";
        LOG.warn(message);
        return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
      }

      OcspRespControl repControl = new OcspRespControl();
      repControl.canCacheInfo = true;

      C509OCSPResponse.Kind respKind;
      C509OCSPRequest.Kind reqKind = req.kind();
      if (acceptableResponseTypes == null) {
        if (reqKind == C509OCSPRequest.Kind.SIMPLE) {
          respKind = C509OCSPResponse.Kind.SIMPLE;
        } else {
          respKind = C509OCSPResponse.Kind.BASIC;
        }
      } else {
        if (reqKind == C509OCSPRequest.Kind.SIMPLE) {
          if (acceptableResponseTypes.contains(C509OCSPResponse.Kind.SIMPLE)) {
            respKind = C509OCSPResponse.Kind.SIMPLE;
          } else if (acceptableResponseTypes.contains(C509OCSPResponse.Kind.BASIC)) {
            respKind = C509OCSPResponse.Kind.BASIC;
          } else {
            respKind = null;
          }
        } else {
          if (acceptableResponseTypes.contains(C509OCSPResponse.Kind.BASIC)) {
            respKind = C509OCSPResponse.Kind.BASIC;
          } else if (requestsSize == 1
              && acceptableResponseTypes.contains(C509OCSPResponse.Kind.SIMPLE)) {
            respKind = C509OCSPResponse.Kind.SIMPLE;
          } else {
            respKind = null;
          }
        }

        if (respKind == null) {
          LOG.warn("OCSP response is not accepted by the client");
          return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
        }
      }

      byte[] nonce = req.nonce();
      if (nonce != null) {
        if (reqOpt.nonceOccurrence() == QuadrupleState.forbidden) {
          LOG.warn("nonce forbidden, but is present in the request");
          return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
        }

        if (reqOpt.nonceOccurrence() == QuadrupleState.ignore) {
          nonce = null;
        } else {
          int len = nonce.length;
          int min = reqOpt.nonceMinLen();
          int max = reqOpt.nonceMaxLen();

          if (len < min || len > max) {
            LOG.warn("length of nonce {} not within [{},{}]", len, min, max);
            return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
          }

          repControl.canCacheInfo = false;
        }
      } else {
        if (reqOpt.nonceOccurrence() == QuadrupleState.required) {
          LOG.warn("nonce required, but is not present in the request");
          return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
        }
      }

      if (!extensions.isEmpty()) {
        List<String> unprocessableCriticalExtnIds = new ArrayList<>(1);
        Set<Long> criticalExtnIds = extensions.criticalExtensionIds();
        for (long m : criticalExtnIds) {
          if (!processedRequestExtensionIds.contains(m)) {
            unprocessableCriticalExtnIds.add(ConstExtensionId.describe(m));
          }
        }

        if (!unprocessableCriticalExtnIds.isEmpty()) {
          if (LOG.isWarnEnabled()) {
            LOG.warn("could not process critical request extensions: {}",
                unprocessableCriticalExtnIds);
          }

          return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
        }
      }

      C509ExtendedSigner ocspSigner =
          signer.getC509SignerForPreferredSigAlgs(preferredSigAlgorithms);

      if (ocspSigner == null) {
        ocspSigner = signer.getFirstC509Signer();
      }

      SignAlgo cacheDbSigAlg = null;
      BigInteger cacheDbSerialNumber = null;
      IssuerEntry cacheDbIssuer = null;
      byte[] cacheTag = null;

      boolean canCacheDb = (requestsSize == 1) && (server.responseCacher != null)
          && (nonce == null) && server.responseCacher.isOnService();
      if (canCacheDb) {
        // try to find the cached response
        C509HashedId issuerHash = requestList.keySet().iterator().next();
        C509SingleCertRequest singleCertRequest = requestList.get(issuerHash).get(0);
        C509RequestIssuer requestIssuer = new C509RequestIssuer(hashAlgo, issuerHash);

        cacheDbSigAlg = SignAlgo.ofC509AlgorithmIdentifier(ocspSigner.c509Algorithm());
        cacheDbIssuer = server.responseCacher.getIssuer(requestIssuer);
        cacheDbSerialNumber = singleCertRequest.serialNumber();
        cacheTag = responder.c509CacheTag(hashAlgo, issuerHash.length(), respKind);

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
            issuerCert = store.getIssuerCert(requestIssuer);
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

      // determine the status of all certificates before producedAt is set: thisUpdate must not be
      // after producedAt
      Map<C509HashedId, List<ErrorOrCertStatusInfo>> results = new LinkedHashMap<>();
      for (var m : requestList.entrySet()) {
        C509HashedId issuerHash = m.getKey();
        RequestIssuer reqIssuer = new C509RequestIssuer(hashAlgo, issuerHash);
        List<ErrorOrCertStatusInfo> infos = new ArrayList<>(m.getValue().size());
        for (var certID : m.getValue()) {
          ErrorOrCertStatusInfo res = processCertReq(reqIssuer, certID, responder, repControl);
          if (res.error != null) {
            return res.error;
          }
          infos.add(res);
        }
        results.put(issuerHash, infos);
      }

      Instant producedAt = Instant.now();
      C509OCSPResponseBuilder builder = new C509OCSPResponseBuilder(
          hashAlgo.c509AlgId(), producedAt, nonce);

      EmbedCertsMode certsMode = repOpt.embedCertsMode();
      C509OCSPResponse ocspResponse;

      if (respKind == C509OCSPResponse.Kind.BASIC) {
        for (var m : results.entrySet()) {
          var perIssuerBuilder = builder.forIssuer(m.getKey(), null);
          for (ErrorOrCertStatusInfo res : m.getValue()) {
            perIssuerBuilder.answer(res.serialNumber, res.certStatus,
                res.thisUpdate, res.nextUpdate, res.extensions);
          }
        }

        ocspResponse = builder.buildBasic(ocspSigner, certsMode);
      } else {
        // simple
        C509HashedId issuerHash = results.keySet().iterator().next();
        ErrorOrCertStatusInfo res = results.get(issuerHash).get(0);
        ocspResponse = builder.buildSimple(issuerHash, res.serialNumber, res.certStatus,
            res.thisUpdate, res.nextUpdate, ocspSigner, certsMode, null);
      }

      byte[] encodedOcspResponse = ocspResponse.getEncoded();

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
            cacheDbSigAlg, encodedOcspResponse);
      }

      if (viaGet && repControl.canCacheInfo) {
        ResponseCacheInfo cacheInfo = new ResponseCacheInfo(producedAtSeconds);
        if (repControl.cacheNextUpdate != Long.MAX_VALUE) {
          cacheInfo.setNextUpdate(repControl.cacheNextUpdate);
        }
        return new OcspRespWithCacheInfo(encodedOcspResponse, cacheInfo);
      } else {
        return new OcspRespWithCacheInfo(encodedOcspResponse, null);
      }
    } catch (Throwable th) {
      LogUtil.error(LOG, th);
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.internalError);
    }
  } // method ask

  // return failure object if failed.
  private ErrorOrCertStatusInfo processCertReq(
      RequestIssuer reqIssuer, C509SingleCertRequest certId,
      Responder responder, OcspRespControl repControl) {
    boolean exceptionOccurs = false;

    BigInteger serial = certId.serialNumber();

    CertStatusInfo certStatusInfo = null;

    Instant now = Instant.now();
    for (OcspStore store : responder.stores()) {
      if (!store.knowsIssuer(reqIssuer)) {
        continue;
      }

      try {
        certStatusInfo = store.getCertStatus(now, reqIssuer, serial, false, true,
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
                return new ErrorOrCertStatusInfo(
                    unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest));
              case internalError:
                return new ErrorOrCertStatusInfo(
                    unsuccesfulOCSPRespMap.get(C509ResponseStatus.internalError));
              case tryLater:
                return new ErrorOrCertStatusInfo(
                    unsuccesfulOCSPRespMap.get(C509ResponseStatus.tryLater));
              case unknown:
              default:
                break;
            }
          } else if (status == CertStatus.CRL_EXPIRED) {
            return new ErrorOrCertStatusInfo(
                unsuccesfulOCSPRespMap.get(C509ResponseStatus.tryLater));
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
      return new ErrorOrCertStatusInfo(
          unsuccesfulOCSPRespMap.get(C509ResponseStatus.tryLater));
    }

    if (certStatusInfo == null) {
      LOG.info("issuer unknown, return {}", server.unknownIssuerBehaviour);
      switch (server.unknownIssuerBehaviour) {
        case unknown:
          Instant nextUpdate = Instant.now().plus(1, ChronoUnit.DAYS);
          certStatusInfo = CertStatusInfo.getIssuerUnknownCertStatusInfo(now, nextUpdate);
          break;
        case malformedRequest:
          return new ErrorOrCertStatusInfo(
              unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest));
        case unauthorized:
          return new ErrorOrCertStatusInfo(
              unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized));
        case internalError:
          return new ErrorOrCertStatusInfo(
              unsuccesfulOCSPRespMap.get(C509ResponseStatus.internalError));
        case tryLater:
          return new ErrorOrCertStatusInfo(
              unsuccesfulOCSPRespMap.get(C509ResponseStatus.tryLater));
        default:
          throw new IllegalStateException("unreachable code");
      }
    }

    // certStatusInfo may not be null in any case, since at least one store is configured
    Instant thisUpdate = certStatusInfo.thisUpdate();
    if (thisUpdate == null) {
      thisUpdate = Instant.now();
    }

    Instant nextUpdate = certStatusInfo.nextUpdate();

    C509CertStatus certStatus;
    switch (certStatusInfo.certStatus()) {
      case GOOD:
        certStatus = C509CertStatus.GOOD;
        break;
      case ISSUER_UNKNOWN:
        repControl.canCacheInfo = false;
        certStatus = C509CertStatus.UNKNOWN;
        break;
      case UNKNOWN:
      case IGNORE:
        repControl.canCacheInfo = false;
        certStatus = C509CertStatus.NOT_ISSUED;
        break;
      case REVOKED:
        CertRevocationInfo revInfo = certStatusInfo.revocationInfo();
        // the reason is a mandatory field
        CrlReason reason = responder.responseOption().isIncludeRevReason()
            ? revInfo.reason() : CrlReason.UNSPECIFIED;
        certStatus = C509CertStatus.revoked(revInfo.revocationTime(), reason.code());
        break;
      default:
        throw new IllegalStateException("unknown CertificateStatus:" + certStatusInfo.certStatus());
    } // end switch

    if (LOG.isDebugEnabled()) {
      C509CertStatus.Kind certStatusKind = certStatus.kind();
      String certStatusText =
            certStatusKind == C509CertStatus.Kind.GOOD ? "good"
          : certStatusKind == C509CertStatus.Kind.UNKNOWN ? "unknown"
          : certStatusKind == C509CertStatus.Kind.NOT_ISSUED ? "not-issued"
          : "revoked";

      String msg = StringUtil.concatObjectsCap(250, "issuer: ", reqIssuer,
          ", serialNumber: ", LogUtil.formatCsn(certId.serialNumber()),
          ", certStatus: ", certStatusText, ", thisUpdate: ", thisUpdate,
          ", nextUpdate: ", nextUpdate);
      LOG.debug(msg);
    }

    if (nextUpdate != null) {
      repControl.cacheNextUpdate =
          Math.min(repControl.cacheNextUpdate, nextUpdate.getEpochSecond());
    }

    return new ErrorOrCertStatusInfo(serial, certStatus, thisUpdate, nextUpdate, null);
  } // method processCertReq

  private OcspRespWithCacheInfo checkSignature(
      C509OCSPRequest request, HashAlgo hashAlgo, RequestOption requestOption) {
    if (!matchRequestorHash(request, hashAlgo)) {
      LOG.warn("requestorCertHash does not match the first certificate of requestorCerts");
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
    }

    if (!requestOption.isValidateSignature()) {
      return null;
    }

    if (!(request instanceof C509BasicOCSPRequest)
        || !((C509BasicOCSPRequest) request).isSigned()) {
      if (requestOption.isSignatureRequired()) {
        LOG.warn("signature in request required");
        return unsuccesfulOCSPRespMap.get(C509ResponseStatus.sigRequired);
      } else {
        return null;
      }
    }

    C509BasicOCSPRequest signedReq = (C509BasicOCSPRequest) request;

    C509CertChainVariant certChain = signedReq.requestorCerts();
    if (certChain == null || certChain.firstEncoded() == null) {
      LOG.warn("no certificate found in request to verify the signature");
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized);
    }

    List<CertVariant> certs = new ArrayList<>(3);
    try {
      if (certChain.x509() != null) {
        for (byte[] derCert : certChain.x509()) {
          certs.add(CertVariant.ofX509(X509Util.parseCert(derCert)));
        }
      } else {
        for (C509Certificate cert : certChain.c509().certificates()) {
          certs.add(CertVariant.ofC509(new C509Cert(cert)));
        }
      }
    } catch (CodecException | CertificateException e) {
      LOG.warn("error parsing certificate embedded in request");
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.malformedRequest);
    }

    ContentVerifierFactory cvp;
    try {
      cvp = server.securityFactory.getContentVerifierFactory(certs.get(0));
    } catch (InvalidKeyException ex) {
      String message = ex.getMessage();
      LOG.warn("securityFactory.getContentVerifierFactory, InvalidKeyException: {}", message);
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized);
    }

    boolean sigValid;
    try {
      sigValid = signedReq.verify(cvp);
    } catch (SignatureException ex) {
      sigValid = false;
    }

    if (!sigValid) {
      LOG.warn("request signature is invalid");
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized);
    }

    // validate the certPath
    Instant referenceTime = Instant.now();
    if (OcspServerUtil.canBuildCertPath(certs.get(0), requestOption, referenceTime)) {
      return null;
    } else {
      LOG.warn("could not build certpath for the request's signer certificate");
      return unsuccesfulOCSPRespMap.get(C509ResponseStatus.unauthorized);
    }
  } // method checkSignature

  /** Whether requestorCertHash identifies the first certificate of requestorCerts, if any. */
  private static boolean matchRequestorHash(C509OCSPRequest request, HashAlgo hashAlgo) {
    if (!(request instanceof C509BasicOCSPRequest)) {
      return true;
    }

    C509BasicOCSPRequest req = (C509BasicOCSPRequest) request;
    C509CertChainVariant certChain = req.requestorCerts();
    byte[] encodedCert = certChain == null ? null : certChain.firstEncoded();
    if (encodedCert == null) {
      return true;
    }

    return req.requestorHash().match(hashAlgo.hash(encodedCert));
  }

}
