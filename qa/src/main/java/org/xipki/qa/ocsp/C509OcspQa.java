// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ocsp;

import org.xipki.c509.ocsp.C509CertChainVariant;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509CertStatusInfo;
import org.xipki.c509.ocsp.C509CertStatusInfos;
import org.xipki.c509.ocsp.C509ErrorOCSPResponse;
import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.CertUtil;
import org.xipki.qa.ValidationIssue;
import org.xipki.qa.ValidationResult;
import org.xipki.util.misc.CompareUtil;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

/**
 * OCSP Qa for C509 OCSP responses.
 *
 * @author Lijun Liao (xipki)
 */
public class C509OcspQa {

  private final SecurityFactory securityFactory;

  public C509OcspQa(SecurityFactory securityFactory) {
    this.securityFactory = Args.notNull(securityFactory, "securityFactory");
  }

  public ValidationResult checkOcsp(
      C509OCSPResponse response, CertVariant issuerCert, int hashedIdLen,
      BigInteger serialNumber, QaOcspCertStatus expectedOcspStatus,
      OcspResponseOption responseOption, Instant expectedRevTime, boolean noSigVerify) {
    List<BigInteger> serialNumbers = new ArrayList<>(1);
    serialNumbers.add(serialNumber);

    Map<BigInteger, QaOcspCertStatus> expectedOcspStatuses = null;
    if (expectedOcspStatus != null) {
      expectedOcspStatuses = new HashMap<>();
      expectedOcspStatuses.put(serialNumber, expectedOcspStatus);
    }

    Map<BigInteger, Instant> expectedRevTimes = null;
    if (expectedRevTime != null) {
      expectedRevTimes = new HashMap<>();
      expectedRevTimes.put(serialNumber, expectedRevTime);
    }

    return checkOcsp(response, issuerCert, hashedIdLen, serialNumbers,
        expectedOcspStatuses, expectedRevTimes, responseOption, noSigVerify);
  } // method checkOcsp

  public ValidationResult checkOcsp(C509OCSPResponse response, OcspError expectedOcspError) {
    Args.notNull(response, "response");
    Args.notNull(expectedOcspError, "expectedOcspError");

    List<ValidationIssue> resultIssues = new LinkedList<>();

    // Response status
    ValidationIssue issue = new ValidationIssue("OCSP.STATUS", "response.status");
    resultIssues.add(issue);
    if (!(response instanceof C509ErrorOCSPResponse)) {
      issue.setFailureMessage("is successful, but expected '" + expectedOcspError.name() + "'");
      return new ValidationResult(resultIssues);
    }

    OcspError status = OcspError.forCode(((C509ErrorOCSPResponse) response).status().code());
    if (!status.equals(expectedOcspError)) {
      issue.setFailureMessage("is '" + status.name() +
          "', but expected '" + expectedOcspError.name() + "'");
    }

    return new ValidationResult(resultIssues);
  } // method checkOcsp

  public ValidationResult checkOcsp(
      C509OCSPResponse response, CertVariant issuerCert, int hashedIdLen,
      List<BigInteger> serialNumbers,
      Map<BigInteger, QaOcspCertStatus> expectedOcspStatuses,
      Map<BigInteger, Instant> expectedRevTimes,
      OcspResponseOption responseOption, boolean noSigVerify) {
    Args.notNull(response, "response");
    Args.notEmpty(serialNumbers, "serialNumbers");
    Args.notEmpty(expectedOcspStatuses, "expectedOcspStatuses");
    Args.notNull(responseOption, "responseOption");

    List<ValidationIssue> resultIssues = new LinkedList<>();

    // Response status
    ValidationIssue issue = new ValidationIssue("OCSP.STATUS", "response.status");
    resultIssues.add(issue);
    if (C509OCSPResponse.Kind.ERROR == response.kind()) {
      issue.setFailureMessage("is '" + ((C509ErrorOCSPResponse) response).status() +
          "', but expected 'SUCCESSFUL'");
      return new ValidationResult(resultIssues);
    }

    issue = new ValidationIssue("OCSP.HASHALG", "hash algorithm");
    resultIssues.add(issue);

    HashAlgo hashAlgo;
    try {
      hashAlgo = HashAlgo.getInstanceForC509Alg(response.hashAlgorithm());
    } catch (NoSuchAlgorithmException ex) {
      issue.setFailureMessage("unknown hash algorithm " + response.hashAlgorithm());
      return new ValidationResult(resultIssues);
    }

    C509HashedId issuerHash = C509HashedId.truncate(
        hashAlgo.hash(issuerCert.getEncoded()), hashedIdLen);
    Map<C509HashedId, C509CertStatusInfos> statuses = response.getCertStatuses();

    issue = new ValidationIssue("OCSP.RESPONSES.NUM",
        "number of per issuer responses");
    resultIssues.add(issue);

    if (statuses.size() != 1) {
      issue.setFailureMessage("is '" + statuses.size() + "', but expected '1'");
      return new ValidationResult(resultIssues);
    }

    issue = new ValidationIssue("OCSP.RESPONSES.ISSUERHASH", "issuer hash");
    resultIssues.add(issue);

    if (!issuerHash.equals(statuses.keySet().iterator().next())) {
      issue.setFailureMessage("issuer hash in request differs from that in response");
      return new ValidationResult(resultIssues);
    }

    issue = new ValidationIssue("OCSP.RESPONSES.NUM", "number of single responses");
    resultIssues.add(issue);

    C509CertStatusInfos statusInfos = statuses.get(issuerHash);
    final int n = statusInfos.size();
    if (n != serialNumbers.size()) {
      issue.setFailureMessage("is '" + n + "', but expected '" + serialNumbers.size() + "'");
      return new ValidationResult(resultIssues);
    }

    // check the signature if available
    if (!noSigVerify) {
      // signature algorithm
      issue = new ValidationIssue("OCSP.SIG.ALG", "signature algorithm");
      resultIssues.add(issue);

      SignAlgo expectedSigalgo = responseOption.getSignatureAlg();
      if (expectedSigalgo != null) {
        try {
          SignAlgo signAlgo = SignAlgo.ofC509AlgorithmIdentifier(
              response.signatureAlgorithm());

          if (signAlgo != expectedSigalgo) {
            issue.setFailureMessage("is '" + signAlgo.jceName() +
                "', but expected '" + expectedSigalgo.jceName() + "'");
          }
        } catch (NoSuchAlgorithmException ex) {
          issue.setFailureMessage("could not extract the signature algorithm");
        }
      } // end if (expectedSigalgo != null)

      // signer certificate
      ValidationIssue sigSignerCertIssue = new ValidationIssue(
          "OCSP.SIGNERCERT", "signer certificate");
      resultIssues.add(sigSignerCertIssue);

      // signature validation
      ValidationIssue sigValIssue = new ValidationIssue("OCSP.SIG.VALIDATION",
          "signature validation");
      resultIssues.add(sigValIssue);

      CertVariant respSigner = null;

      C509CertChainVariant responderCerts = response.responderCerts();
      byte[] encodedRespSigner = responderCerts == null ? null : responderCerts.firstEncoded();
      if (encodedRespSigner == null) {
        sigSignerCertIssue.setFailureMessage(
            "no responder certificate is contained in the response");
        sigValIssue.setFailureMessage("could not find certificate to validate signature");
      } else {
        C509HashedId respId = response.responderHash();
        byte[] respIdBytes = respId.value();
        byte[] certHashValue = hashAlgo.hash(encodedRespSigner);
        // the first certificate must be the one identified by the responderCertHash
        if (!CompareUtil.areEqual(certHashValue, 0, respIdBytes, 0, respIdBytes.length)) {
          sigSignerCertIssue.setFailureMessage("no responder certificate match the ResponderId");
          sigValIssue.setFailureMessage("could not find certificate " +
              "matching the ResponderId to validate signature");
        } else {
          try {
            respSigner = CertUtil.parseCert(encodedRespSigner);
          } catch (CertificateException ex) {
            sigSignerCertIssue.setFailureMessage("could not parse the responder certificate");
            sigValIssue.setFailureMessage("could not parse the responder certificate");
          }
        }
      }

      if (respSigner != null) {
        issue = new ValidationIssue("OCSP.SIGNERCERT.TRUST", "signer certificate validation");
        resultIssues.add(issue);

        if (response.producedAt().isBefore(respSigner.notBefore())
            || response.producedAt().isAfter(respSigner.notAfter())) {
          issue.setFailureMessage(String.format(
              "responder certificate is not valid on the producedAt: %s", response.producedAt()));
        }

        CertVariant respIssuer = responseOption.getRespIssuer();
        if (!issue.isFailed() && respIssuer != null) {
          try {
            if (CertUtil.issues(respIssuer, respSigner)) {
              respSigner.verify(respIssuer.publicKey());
            } else {
              issue.setFailureMessage("responder signer is not trusted");
            }
          } catch (Exception ex) {
            issue.setFailureMessage("responder signer is not trusted");
          }
        }

        try {
          ContentVerifierFactory cvp = securityFactory.getContentVerifierFactory(
              respSigner);
          if (!response.verify(cvp)) {
            sigValIssue.setFailureMessage("signature is invalid");
          }
        } catch (Exception ex) {
          sigValIssue.setFailureMessage("could not validate signature");
        }
      } // end if
    } // end if (hasSignature)

    // C509 OCSP responses do not contain the hash value of the target certificates
    resultIssues.add(OcspQaUtil.checkOccurrence("OCSP.CERTHASH", null,
        responseOption.getCerthashOccurrence()));

    // nonce
    byte[] nonceExtn = response.nonce();
    resultIssues.add(OcspQaUtil.checkOccurrence("OCSP.NONCE", nonceExtn,
        responseOption.getNonceOccurrence()));

    for (int i = 0; i < serialNumbers.size(); i++) {
      BigInteger serialNumber = serialNumbers.get(i);
      QaOcspCertStatus expectedStatus = expectedOcspStatuses.get(serialNumber);
      Instant expectedRevTime = null;
      if (expectedRevTimes != null) {
        expectedRevTime = expectedRevTimes.get(serialNumber);
      }

      List<ValidationIssue> issues = checkSingleCert(
          statusInfos, i, serialNumber, expectedStatus,
          expectedRevTime, responseOption.getNextUpdateOccurrence());
      resultIssues.addAll(issues);
    } // end for

    return new ValidationResult(resultIssues);
  } // method checkOcsp

  private List<ValidationIssue> checkSingleCert(
      C509CertStatusInfos statuses, int index, BigInteger serialNumber,
      QaOcspCertStatus expectedStatus,
      Instant expectedRevTime, TripleState nextupdateOccurrence) {
    List<ValidationIssue> issues = new LinkedList<>();

    // status
    ValidationIssue issue = new ValidationIssue(
        "OCSP.RESPONSE." + index + ".STATUS", "certificate status");
    issues.add(issue);

    C509CertStatusInfo statusInfo = statuses.getStatusForSerialNumber(serialNumber);
    if (statusInfo == null) {
      issue.setFailureMessage("found no status entry");
      return issues;
    }

    C509CertStatus c509Status = statusInfo.status();
    Long revTimeSec = null;

    QaOcspCertStatus status;
    if (c509Status.kind() == C509CertStatus.Kind.GOOD) {
      status = QaOcspCertStatus.good;
    } else if (c509Status.kind() == C509CertStatus.Kind.UNKNOWN) {
      status = QaOcspCertStatus.unknown;
    } else if (c509Status.kind() == C509CertStatus.Kind.NOT_ISSUED) {
      status = QaOcspCertStatus.notIssued;
    } else if (c509Status.kind() == C509CertStatus.Kind.REVOKED) {
      int reasonCode = c509Status.reason();
      revTimeSec = c509Status.revocationTime().getEpochSecond();
      CrlReason revocationReason = CrlReason.forReasonCode(reasonCode);
      status = QaOcspCertStatus.ofReason(revocationReason);
      if (status == null) {
        issue.setFailureMessage("should not reach here, unknown " +
            "CRLReason " + revocationReason);
      }
    } else {
      status = null;
      issue.setFailureMessage("unknown certstatus type: " + c509Status.kind());
    }

    if (!issue.isFailed() && expectedStatus != status) {
      issue.setFailureMessage("is='" + status + "', but expected='" + expectedStatus + "'");
    }

    // revocation time
    issue = new ValidationIssue("OCSP.RESPONSE." + index + ".REVTIME", "certificate time");
    issues.add(issue);
    if (expectedRevTime != null) {
      if (revTimeSec == null) {
        issue.setFailureMessage("is='null', but expected='"
            + OcspQaUtil.formatTime(expectedRevTime) + "'");
      } else if (revTimeSec != expectedRevTime.getEpochSecond()) {
        issue.setFailureMessage("is='" + OcspQaUtil.formatTime(Instant.ofEpochSecond(revTimeSec)) +
            "', but expected='" + OcspQaUtil.formatTime(expectedRevTime) + "'");
      }
    }

    // nextUpdate
    Instant nextUpdate = statusInfo.nextUpdate();
    issue = OcspQaUtil.checkOccurrence("OCSP.RESPONSE." + index + ".NEXTUPDATE",
        nextUpdate, nextupdateOccurrence);
    issues.add(issue);

    return issues;
  } // method checkSingleCert

}
