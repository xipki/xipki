// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ctrl.PublicKeyControl;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.asn1.Asn1GeneralizedTime;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1UtcTime;
import org.xipki.codec.asn1.Time;
import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.util.CertUtil;
import org.xipki.qa.ValidationIssue;
import org.xipki.qa.ValidationResult;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;

/**
 * Certprofile Qa.
 *
 * @author Lijun Liao (xipki)
 */
public class CertprofileQa {

  //9999-12-31T23:59:59.000
  private static final Instant MAX_CERT_TIME = ZonedDateTime.of(9999, 12, 31,
      23, 59, 59, 0, ZoneOffset.UTC).toInstant();

  //2050-01-01T00:00:00.000
  private static final Instant EPOCHTIME_2050010100 = ZonedDateTime.of(
      2050, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC).toInstant();

  private static final Logger LOG = LoggerFactory.getLogger(CertprofileQa.class);

  private final CertFormat certFormat;

  private final SubjectChecker subjectChecker;

  private final ExtensionsChecker extensionsChecker;

  private final XijsonCertprofile certprofile;

  private final PublicKeyControl publicKeyControl;

  public CertprofileQa(CertFormat certFormat, String data) throws CertprofileException {
    this(certFormat, StringUtil.toUtf8Bytes(Args.notNull(data, "data")));
  }

  public CertprofileQa(CertFormat certFormat, byte[] dataBytes) throws CertprofileException {
    this.certFormat = Args.notNull(certFormat, "certFormat");
    Args.notNull(dataBytes, "dataBytes");
    try {
      XijsonCertprofileType conf = XijsonCertprofileType.parse(dataBytes);
      certprofile = new XijsonCertprofile();
      certprofile.initialize(certFormat, StringUtil.toUtf8String(dataBytes));

      this.publicKeyControl = certprofile.publicKeyControl();
      this.subjectChecker = new SubjectChecker(certprofile.subjectControl());
      this.extensionsChecker = new ExtensionsChecker(certFormat, conf, certprofile);
    } catch (RuntimeException ex) {
      LogUtil.error(LOG, ex);
      throw new CertprofileException("RuntimeException thrown while " +
          "initializing certprofile: " + ex.getMessage());
    }
  } // constructor

  public ValidationResult checkCert(
      byte[] certBytes, IssuerInfo issuerInfo, NameVariant requestedSubject,
      SubjectPublicKeyInfoVariant requestedPublicKey, ExtensionsVariant requestedExtensions) {
    Args.notNull(certBytes, "certBytes");
    Args.notNull(issuerInfo, "issuerInfo");
    Args.notNull(requestedSubject, "requestedSubject");
    Args.notNull(requestedPublicKey, "requestedPublicKey");

    final boolean c509 = certFormat == CertFormat.C509;
    if (requestedSubject.hasC509() != c509 || requestedPublicKey.hasC509() != c509
        || (requestedExtensions != null && requestedExtensions.hasC509() != c509)) {
      throw new IllegalArgumentException("the request is not of format " + certFormat);
    }

    List<ValidationIssue> resultIssues = new LinkedList<>();

    // certificate size
    ValidationIssue issue = newIssue("SIZE", "certificate size");
    resultIssues.add(issue);

    certBytes = CertUtil.toRawEncoded(certBytes);

    Integer maxSize = certprofile.maxSize();
    if (maxSize != 0) {
      int size = certBytes.length;
      if (size > maxSize) {
        issue.setFailureMessage(String.format("certificate exceeds the " +
            "maximal allowed size: %d > %d", size, maxSize));
      }
    }

    // certificate encoding
    issue = newIssue("ENCODING", "certificate encoding");
    resultIssues.add(issue);

    CertVariant cert;
    KeySpec keySpec;

    try {
      cert = c509
          ? CertVariant.ofC509(new C509Cert(C509Certificate.parse(certBytes), certBytes))
          : CertVariant.ofX509(new X509Cert(X509Certificate.fromEncoded(certBytes), certBytes));
      keySpec = cert.subjectPublicKeyInfo().keySpec();
    } catch (CodecException ex) {
      issue.setFailureMessage("malformed certificate: " + ex.getMessage());
      return new ValidationResult(resultIssues);
    }

    // syntax version
    if (!c509) {
      issue = new ValidationIssue("X509.VERSION", "certificate version");
      resultIssues.add(issue);
      if (tbsCert(cert).version() != 2) {
        issue.setFailureMessage("version != v3(2)");
      }
    }

    // serialNumber
    issue = newIssue("serialNumber", "certificate serial number");
    resultIssues.add(issue);
    BigInteger serialNumber = cert.serialNumber();
    if (serialNumber.signum() != 1) {
      issue.setFailureMessage("not positive");
    } else {
      if (serialNumber.bitLength() >= 160) {
        issue.setFailureMessage("serial number has more than 20 octets");
      }
    }

    // signatureAlgorithm
    List<SignAlgo> signatureAlgorithms = certprofile.signatureAlgorithms();
    if (CollectionUtil.isNotEmpty(signatureAlgorithms)) {
      issue = newIssue("SIGALG", "signature algorithm");
      resultIssues.add(issue);

      if (c509) {
        checkSignatureAlgorithm(issue, cert.c509().getCert().signatureAlgorithm());
      } else {
        checkSignatureAlgorithm(issue, cert.x509().getCert());
      }
    }

    if (!c509) {
      // notBefore encoding
      issue = new ValidationIssue("X509.NOTBEFORE.ENCODING", "notBefore encoding");
      resultIssues.add(issue);
      checkTime(tbsCert(cert).getNotBefore(), issue);

      // notAfter encoding
      issue = new ValidationIssue("X509.NOTAFTER.ENCODING", "notAfter encoding");
      resultIssues.add(issue);
      checkTime(tbsCert(cert).getNotAfter(), issue);
    }

    if (certprofile.notBeforeOption().midNightTimeZone() != null) {
      issue = newIssue("NOTBEFORE", "notBefore midnight");
      resultIssues.add(issue);
      ZonedDateTime cal = ZonedDateTime.ofInstant(cert.notBefore(), ZoneOffset.UTC);

      int minute = cal.getMinute();
      int second = cal.getSecond();

      if (minute != 0 || second != 0) {
        issue.setFailureMessage(" '" + cert.notBefore() + "' is not midnight time");
      }
    }

    // validity
    issue = newIssue("VALIDITY", "cert validity");
    resultIssues.add(issue);

    if (cert.notAfter().isBefore(cert.notBefore())) {
      issue.setFailureMessage("notAfter may not be before notBefore");
    } else if (cert.notBefore().isBefore(issuerInfo.getCaNotBefore())) {
      issue.setFailureMessage("notBefore may not be before CA's notBefore");
    } else {
      if (certprofile.hasNoWellDefinedExpirationDate()) {
        if (MAX_CERT_TIME.getEpochSecond() != cert.notAfter().getEpochSecond()) {
          issue.setFailureMessage("cert notAfter != 99991231235959Z");
        }
      } else {
        Validity validity = certprofile.validity();
        Instant expectedNotAfter = validity.notAfter(cert.notBefore());
        if (expectedNotAfter.isAfter(MAX_CERT_TIME)) {
          expectedNotAfter = MAX_CERT_TIME;
        }

        if (issuerInfo.isCutoffNotAfter() && expectedNotAfter.isAfter(issuerInfo.getCaNotAfter())) {
          expectedNotAfter = issuerInfo.getCaNotAfter();
        }

        if (Math.abs(expectedNotAfter.getEpochSecond() - cert.notAfter().getEpochSecond()) > 60) {
          issue.setFailureMessage("cert validity is not within " + validity);
        }
      }
    }

    // subjectPublicKeyInfo
    resultIssues.addAll(checkPublicKey(cert, keySpec, requestedPublicKey));

    // Signature
    issue = newIssue("SIG", "whether certificate is signed by CA");
    resultIssues.add(issue);
    PublicKey publicKey = issuerInfo.getCert().publicKey();
    try {
      cert.verify(publicKey);
    } catch (Exception ex) {
      issue.setFailureMessage("invalid signature");
    }

    // issuer
    issue = newIssue("ISSUER", "certificate issuer");
    resultIssues.add(issue);
    if (!cert.issuer().equals(issuerInfo.getCert().subject())) {
      issue.setFailureMessage("issue in certificate does not equal the subject of CA certificate");
    }

    // subject
    resultIssues.addAll(subjectChecker.checkSubject(cert.subject(), requestedSubject));

    // issuerUniqueID / subjectUniqueID
    if (!c509) {
      issue = new ValidationIssue("X509.UniqueID", "issuerUniqueID/subjectUniqueID");
      resultIssues.add(issue);

      X509TBSCertificate tbsCert = tbsCert(cert);
      if (tbsCert.getIssuerUniqueID() != null || tbsCert.getSubjectUniqueID() != null) {
        issue.setFailureMessage("is present but not permitted");
      }
    }

    // extensions
    resultIssues.addAll(extensionsChecker.checkExtensions(
        cert, issuerInfo, requestedExtensions, requestedSubject, keySpec));

    return new ValidationResult(resultIssues);
  } // method checkCert

  private static void checkTime(Time time, ValidationIssue issue) {
    Asn1Primitive asn1Time = time.toAsn1Primitive();
    if (time.time().isBefore(EPOCHTIME_2050010100)) {
      if (!(asn1Time instanceof Asn1UtcTime)) {
        issue.setFailureMessage("not encoded as UTCTime");
      }
    } else {
      if (!(asn1Time instanceof Asn1GeneralizedTime)) {
        issue.setFailureMessage("not encoded as GeneralizedTime");
      }
    }
  }

  private void checkSignatureAlgorithm(ValidationIssue issue, X509Certificate cert) {
    AlgorithmIdentifier sigAlgId = cert.getSignatureAlgorithm();
    if (!cert.getTBSCertificate().getSignature().equals(sigAlgId)) {
      issue.setFailureMessage("Certificate.tbsCertificate.signature " +
          "!= Certificate.signatureAlgorithm");
      return;
    }

    try {
      SignAlgo signAlgo = SignAlgo.ofAlgorithmIdentifier(sigAlgId);
      if (!certprofile.signatureAlgorithms().contains(signAlgo)) {
        issue.setFailureMessage("signatureAlgorithm '" + signAlgo + "' is not allowed");
      } else if (!sigAlgId.equals(signAlgo.algorithmIdentifier())) {
        issue.setFailureMessage("signatureAlgorithm has invalid content");
      }
    } catch (NoSuchAlgorithmException ex) {
      issue.setFailureMessage("unsupported signature algorithm "
          + sigAlgId.getAlgorithm().getId());
    }
  } // method checkSignatureAlgorithm

  private void checkSignatureAlgorithm(ValidationIssue issue, int sigAlg) {
    try {
      SignAlgo signAlgo = SignAlgo.ofC509AlgorithmIdentifier(sigAlg);
      if (!certprofile.signatureAlgorithms().contains(signAlgo)) {
        issue.setFailureMessage("signatureAlgorithm '" + signAlgo + "' is not allowed");
      }
    } catch (NoSuchAlgorithmException ex) {
      issue.setFailureMessage("unsupported signature algorithm "
          + ConstSignatureAlgorithm.describe(sigAlg));
    }
  } // method checkSignatureAlgorithm

  private ValidationIssue newIssue(String code, String description) {
    return new ValidationIssue(certFormat.name() + "." + code, description);
  }

  private static X509TBSCertificate tbsCert(CertVariant cert) {
    return cert.x509().getCert().getTBSCertificate();
  }

  private List<ValidationIssue> checkPublicKey(
      CertVariant cert, KeySpec keySpec, SubjectPublicKeyInfoVariant requestedPublicKey) {
    List<ValidationIssue> resultIssues = new LinkedList<>();
    ValidationIssue issue = newIssue("PUBKEY.SYN",
        "whether the public key in certificate is permitted");
    resultIssues.add(issue);

    if (keySpec == null || !publicKeyControl.allowsPublicKey(keySpec)) {
      issue.setFailureMessage("key type " + keySpec + " is not permitted");
    }

    issue = newIssue("PUBKEY.REQ",
        "whether public key matches the request one");
    resultIssues.add(issue);

    byte[] kemKeyId = kemKeyId(requestedPublicKey);
    if (kemKeyId != null) {
      // KEM proof of possession (kemc): the request refers to the key by the SHA-256 hash of its
      // encoding (X.509: DER SubjectPublicKeyInfo, C509: C509SubjectPublicKeyInfo).
      byte[] certKeyHash = HashAlgo.SHA256.hash(cert.subjectPublicKeyInfo().getEncoded());
      if (!Arrays.equals(kemKeyId, certKeyHash)) {
        issue.setFailureMessage(
            "public key in the certificate does not match the requested KEM key reference");
      }
    } else {
      // the format of the requested key was checked above
      boolean match = requestedPublicKey.toRfc3279Style().equals(cert.subjectPublicKeyInfo());
      if (!match) {
        issue.setFailureMessage("public key in the certificate does not equal the requested one");
      }
    }

    return resultIssues;
  } // method checkPublicKey

  /**
   * Returns the keyId if the public key is a KEM key reference (X.509: id-alg-kemKeyRef, C509:
   * kemKeyRef), otherwise null.
   */
  private static byte[] kemKeyId(SubjectPublicKeyInfoVariant publicKey) {
    if (publicKey.hasC509()) {
      C509SubjectPublicKeyInfo c509 = publicKey.c509();
      return (c509.algorithm() == ConstPublicKeyAlgorithm.kemKeyRef
          && c509 instanceof C509BytesSubjectPublicKeyInfo)
          ? ((C509BytesSubjectPublicKeyInfo) c509).publicKeyData() : null;
    } else {
      SubjectPublicKeyInfo x509 = publicKey.x509();
      return XipkiOIDs.id_alg_kemKeyRef.equals(x509.getAlgorithm().getAlgorithm())
          ? x509.subjectPublicKey() : null;
    }
  }

}
