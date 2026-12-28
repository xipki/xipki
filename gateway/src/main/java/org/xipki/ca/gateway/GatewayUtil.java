// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.slf4j.Logger;
import org.xipki.asn1.cms.IssuerAndSerialNumber;
import org.xipki.asn1.crmf.DhSigStatic;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.name.C509Name;
import org.xipki.ca.gateway.acme.c509.C509CsrVerifier;
import org.xipki.ca.gateway.acme.x509.X509AcmeCsr;
import org.xipki.ca.gateway.acme.x509.X509CsrVerifier;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.ErrorEntry;
import org.xipki.ca.sdk.ErrorResponse;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.sdk.SdkErrorResponseException;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.c509.C509DhSigStaticSignatureValue;
import org.xipki.codec.c509.C509ServerKeyGenSubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.DHSigStaticKeyCertPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.Audits;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.audit.PciAuditEvent;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.misc.LogUtil;

import java.math.BigInteger;

/**
 * Gateway Util.
 *
 * @author Lijun Liao (xipki)
 */
public class GatewayUtil {

  public static void logAuditEvent(Logger log, AuditEvent event) {
    if (event == null) {
      return;
    }

    if (event.status() == AuditStatus.FAILED) {
      if (log.isWarnEnabled()) {
        log.warn(event.toTextMessage());
      }
    } else {
      if (log.isInfoEnabled()) {
        log.info(event.toTextMessage());
      }
    }
  }

  public static void logAuditEvent(Logger log, PciAuditEvent event) {
    if (event == null) {
      return;
    }

    if (event.level() == AuditLevel.WARN) {
      if (log.isWarnEnabled()) {
        log.warn(event.toTextMessage());
      }
    } else {
      if (log.isInfoEnabled()) {
        log.info(event.toTextMessage());
      }
    }
  }

  public static boolean verifyCsr(X509CertificationRequest csr, SecurityFactory securityFactory,
                                  PopControl popControl) {
    Args.notNull(popControl, "popControl");

    DHSigStaticKeyCertPair kaKeyAndCert = null;

    AlgorithmIdentifier algId = Args.notNull(csr, "csr").getSignatureAlgorithm();
    Asn1Oid algOid = algId.getAlgorithm();

    if (XipkiOIDs.id_alg_dhPop_x25519.equals(algOid)
        || XipkiOIDs.id_alg_dhPop_x448.equals(algOid)) {
      DhSigStatic dhSigStatic;
      try {
        dhSigStatic = DhSigStatic.fromEncoded(csr.signature());
      } catch (CodecException e) {
        return false;
      }

      IssuerAndSerialNumber isn = dhSigStatic.getIssuerAndSerial();
      if (isn == null) {
        return false;
      }

      Asn1Oid keyOid = csr.getSubjectPKInfo().getAlgorithm().getAlgorithm();
      EcCurveEnum curve = EcCurveEnum.ofOid(keyOid);
      if (curve == null) {
        // e.g. an RSA key, which is not suitable for the DH-based POP
        return false;
      }

      kaKeyAndCert = popControl.getDhKeyCertPair(NameVariant.ofX509(isn.getIssuer()),
          isn.serialNumber(), curve.mainAlias());

      if (kaKeyAndCert == null) {
        return false;
      }
    }

    return securityFactory.verifyPop(CsrVariant.ofX509(csr),
        popControl.popAlgoValidator(), kaKeyAndCert);
  } // method verifyCsr

  public static boolean verifyCsr(
      C509CertificationRequest csr, SecurityFactory securityFactory, PopControl popControl) {
    Args.notNull(csr, "csr");
    Args.notNull(popControl, "popControl");

    if (csr.subjectPublicKey() instanceof C509ServerKeyGenSubjectPublicKeyInfo) {
      // allowed only for server-side key generation
      return false;
    }

    DHSigStaticKeyCertPair kaKeyAndCert = null;

    int algId = csr.body().signatureAlgorithm();

    if (ConstSignatureAlgorithm.SIG_dhPop_x25519 == algId
        || ConstSignatureAlgorithm.SIG_dhPop_x448 == algId) {
      C509DhSigStaticSignatureValue dhSigStatic = (C509DhSigStaticSignatureValue) csr.signature();

      if (!dhSigStatic.hasIssuerAndSerialNumber()) {
        return false;
      }

      C509Name issuer;
      try {
        issuer = C509Name.parse(dhSigStatic.issuer().getEncoded());
      } catch (CodecException ex) {
        return false;
      }

      int keyId = csr.body().subjectPublicKey().algorithm();
      EcCurveEnum curve = EcCurveEnum.ofC509KeyAlg(keyId);
      if (curve == null) {
        // e.g. an RSA key, which is not suitable for the DH-based POP
        return false;
      }

      kaKeyAndCert = popControl.getDhKeyCertPair(
          NameVariant.ofC509(issuer), dhSigStatic.serialNumber(), curve.mainAlias());

      if (kaKeyAndCert == null) {
        return false;
      }
    }

    return securityFactory.verifyPop(CsrVariant.ofC509(csr), popControl.popAlgoValidator(),
        kaKeyAndCert);
  } // method verifyCsr

  /** The error returned by the CA, as exception with the error code of the CA. */
  public static OperationException toOperationException(SdkErrorResponseException ex) {
    ErrorResponse resp = ex.errorResponse();
    return new OperationException(resp.code(), resp.message(), ex);
  }

  /**
   * Checks that the CA has answered all certificate requests without error.
   * @param expectedSize the number of certificate requests.
   */
  public static void checkResponse(int expectedSize, EnrollOrPollCertsResponse resp)
      throws HttpRespAuditException, OperationException {
    EnrollOrPollCertsResponse.Entry[] entries = resp.entries();
    if (entries != null) {
      for (EnrollOrPollCertsResponse.Entry entry : entries) {
        ErrorEntry error = entry.error();
        if (error != null) {
          // keep the error code of the CA, so that e.g. BAD_CERT_TEMPLATE is answered as
          // client error, not as server error
          throw new OperationException(toErrorCode(error.code()), error.message());
        }
      }
    }

    int n = entries == null ? 0 : entries.length;
    if (n != expectedSize) {
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          "expected " + expectedSize + " cert, but received " + n,
          AuditLevel.INFO, AuditStatus.FAILED);
    }
  }

  /** The error code, {@link ErrorCode#SYSTEM_FAILURE} for an unknown code. */
  public static ErrorCode toErrorCode(int code) {
    try {
      return ErrorCode.ofCode(code);
    } catch (IllegalArgumentException ex) {
      return ErrorCode.SYSTEM_FAILURE;
    }
  }

  public static EnrollOrPollCertsResponse.Entry getEntry(
      EnrollOrPollCertsResponse.Entry[] entries, BigInteger certReqId)
      throws HttpRespAuditException {
    for (EnrollOrPollCertsResponse.Entry m : entries) {
      if (certReqId.equals(m.id())) {
        return m;
      }
    }
    throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
        "found no response entry with certReqId " + certReqId, AuditLevel.INFO, AuditStatus.FAILED);
  }

  public static void auditLogPciEvent(
      Logger log, String type, boolean successful, String eventType) {
    PciAuditEvent event = PciAuditEvent.newPciAuditEvent("SYSTEM", eventType, type,
        successful ? AuditStatus.SUCCESSFUL : AuditStatus.FAILED,
        successful ? AuditLevel.INFO        : AuditLevel.ERROR);
    Audits.getAuditService().logEvent(event);
    logAuditEvent(log, event);
  }

  public static void closeAudits(Logger log) {
    if (Audits.getAuditService() != null) {
      try {
        Audits.getAuditService().close();
      } catch (Exception ex) {
        LogUtil.error(log, ex);
      }
    }
  }

  public static X509CertificationRequest parseCsrInRequest(byte[] csrBytes) throws OperationException {
    try {
      return X509CertificationRequest.fromEncoded(CertUtil.toRawEncoded(
          Args.notNull(csrBytes, "csrBytes")));
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  public static X509CertificationRequest parseCsrInRequest(Asn1Sequence p10Asn1)
      throws OperationException {
    try {
      return X509CertificationRequest.fromAsn1(p10Asn1);
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  public static C509CertificationRequest parseC509CsrInRequest(byte[] csrBytes)
      throws OperationException {
    try {
      return C509CertificationRequest.parse(CertUtil.toRawEncoded(
          Args.notNull(csrBytes, "csrBytes")));
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  /**
   * Returns the verifier of the proof of possession of the CSRs of the ACME gateway, as
   * configured by the POP control.
   *
   * @param securityFactory the security factory.
   * @param popControl the POP control.
   * @return the verifier.
   */
  public static X509CsrVerifier csrVerifier(final SecurityFactory securityFactory,
                                        final PopControl popControl) {
    Args.notNull(securityFactory, "securityFactory");
    Args.notNull(popControl, "popControl");
    return new X509CsrVerifier() {
      @Override
      public boolean verify(X509AcmeCsr csr) throws Exception {
        return verifyCsr(csr.csr(), securityFactory, popControl);
      }
    };
  }

  /**
   * Returns the verifier of the proof of possession of the C509 CSRs of the CBOR ACME gateway,
   * as configured by the POP control.
   *
   * @param securityFactory the security factory.
   * @param popControl the POP control.
   * @return the verifier.
   */
  public static C509CsrVerifier c509CsrVerifier(final SecurityFactory securityFactory,
                                                final PopControl popControl) {
    Args.notNull(securityFactory, "securityFactory");
    Args.notNull(popControl, "popControl");
    return new C509CsrVerifier() {
      @Override
      public boolean verify(C509CertificationRequest csr) {
        return verifyCsr(csr, securityFactory, popControl);
      }
    };
  }

}
