// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.ca;

import org.junit.jupiter.api.Test;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509CertificationRequestInfo;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.mgmt.web.TestCertificates;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.mgmt.web.service.CaCertificateValidationService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.mgmt.web.service.EnrollmentKeys;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.misc.PemEncoder.PemLabel;
import org.xipki.util.misc.PemEncoder;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class CryptoTest {

  private static KeyPair key(String algorithm) throws Exception {
    var g = KeyPairGenerator.getInstance(algorithm);
    if (algorithm.equals("RSA") || algorithm.equals("DSA")) {
      g.initialize(2048);
    }
    if (algorithm.equals("EC")) {
      g.initialize(new ECGenParameterSpec("secp256r1"));
    }
    return g.generateKeyPair();
  }

  @Test
  void subjectKeyFingerprintsMatchJdkCertificateEncodings() throws Exception {
    for (String algorithm : List.of("RSA", "EC", "DSA", "Ed25519", "Ed448")) {
      var cert = TestCertificates.placeholder(key(algorithm));
      byte[] jdkKey = TestCertificates.jdk(cert).getPublicKey().getEncoded();
      assertEquals(HashAlgo.SHA256.hexHash(jdkKey),
          CaCertificateValidationService.keyFingerprint(cert), algorithm);
    }
  }

  @Test
  void parsesCsrWithoutVerifyingItsSignature() throws Exception {
    for (String algorithm : List.of("RSA", "EC", "Ed25519")) {
      var key = key(algorithm);
      String signature;
      switch (algorithm) {
        case "RSA":
          signature = "SHA256withRSA";
          break;
        case "EC":
          signature = "SHA256withECDSA";
          break;
        default:
          signature = algorithm;
          break;
      }
      byte[] der = TestCertificates.createCsr(
          "CN=CSR Fixture", key.getPublic(), key.getPrivate(), signature);
      var csr = EnrollmentKeys.parseCsr(der);
      assertEquals(NameVariant.ofX509("CN=CSR Fixture"), csr.subject());
      assertArrayEquals(key.getPublic().getEncoded(), EnrollmentKeys.publicKeyInfo(csr));
      assertArrayEquals(der, CertificateMaterial.csr(upload(der)));
      byte[] pem = PemEncoder.encode(der, PemLabel.CERTIFICATE_REQUEST);
      assertArrayEquals(der, CertificateMaterial.csr(upload(pem)));
      // The CA verifies the signature, not the PKI Admin.
      byte[] badSignature = der.clone();
      badSignature[badSignature.length - 1] ^= 1;
      assertArrayEquals(badSignature, CertificateMaterial.csr(upload(badSignature)), algorithm);
    }
  }

  @Test
  void parsesC509CsrAndCertificate() throws Exception {
    // XiPKI pkix test vectors c509-test-vectors-05: csr/dhsig-sha256/c509csr-t2.bin and
    // cert/selfsign-secp256r1/c509cert-t2.bin
    byte[] csrBytes = Base64.decode(
        "hwIObGRoc2lnLXNoYTI1NgFYQQTE1KM3j+yQAFy7DT6vEwm0gpKa9WYUryap8i24"
            + "PE80d7C6lxLfghN0n5GNfe/fsypsQ98JcV0A5HvgUZ0g5LMUggFrbXkgcGFzc3dv"
            + "cmRYICwjeoLRG9ku8ppp6gRhKL8s/y8Hq/JJnpZtgdcS5GN8");
    var csr = EnrollmentKeys.parseCsr(csrBytes);
    assertTrue(csr.hasC509());
    assertArrayEquals(csrBytes, CertificateMaterial.csr(upload(csrBytes)));
    byte[] csrPem = PemEncoder.encode(csrBytes, PemLabel.C509_CERTIFICATE_REQUEST);
    assertArrayEquals(csrBytes, CertificateMaterial.csr(upload(csrPem)));
    assertThrows(Exception.class,
        () -> EnrollmentKeys.parseCsr(Arrays.copyOf(csrBytes, csrBytes.length + 1)));

    byte[] certBytes = Base64.decode(
        "iwJCEjQA9hpnddcAGmlXCoBIEjRWeJCrze8BWEEE9BNZaocSWZW04Ni3vvvE1u2x"
            + "H2GvCKsyQI1P+fkHjdurNjWv1JbVZWoi79w9WcRIKpmDa7NY+/TKeNOTBDbIV4gB"
            + "VB87wZ3hlIMAZsbq58udIRM57dlCAhhgIyAIAVhAt2A+t+Qc+fmISErriiboYcWS"
            + "PEm8X+L/A8x/9iqQkSxht1ymvKico+vJOSVoGx3KO2eM88M/QV+WIsLyoNhSuw==");
    var cert = CertificateMaterial.parseCertificate(certBytes);
    assertTrue(cert.hasC509());
    assertEquals(cert, CertificateMaterial.parseCertificate(cert.pemEncode()));
    String pem = new String(cert.pemEncode(), StandardCharsets.US_ASCII);
    assertEquals(2, CertificateMaterial.parseCertificates(
        pem.repeat(2).getBytes(StandardCharsets.US_ASCII)).size());
    assertTrue(CaCertificateValidationService.selfSigned(cert));
    assertEquals(HashAlgo.SHA256.hexHash(cert.subjectPublicKeyInfo().getEncoded()),
        CaCertificateValidationService.keyFingerprint(cert));
  }

  @Test
  void rejectsInvalidCsrVersion() throws Exception {
    var pair = key("EC");
    var csr = X509CertificationRequest.fromEncoded(TestCertificates.createCsr(
        "CN=Malformed", pair.getPublic(), pair.getPrivate(), "SHA256withECDSA"));
    var info = csr.getCertificationRequestInfo();
    var largeVersion = new Asn1Integer(BigInteger.ONE.shiftLeft(32));
    var badInfo = new X509CertificationRequestInfo(largeVersion, info.getSubject(),
        info.getSubjectPKInfo(), info.getAttributes());
    var badVersion = new X509CertificationRequest(badInfo, csr.getSignatureAlgorithm(),
        csr.getSignature());
    assertThrows(IllegalArgumentException.class,
        () -> EnrollmentKeys.parseCsr(badVersion.getEncoded()));
  }

  @Test
  void rejectsMalformedDerAndAppendedContentBeforeUse() throws Exception {
    var pair = key("EC");
    byte[] csr =
        TestCertificates.createCsr("CN=Malformed", pair.getPublic(),
            pair.getPrivate(), "SHA256withECDSA");
    assertThrows(Exception.class,
        () -> EnrollmentKeys.parseCsr(Arrays.copyOf(csr, csr.length - 1)));
    assertThrows(Exception.class,
        () -> EnrollmentKeys.parseCsr(Arrays.copyOf(csr, csr.length + 1)));
    assertThrows(Exception.class,
        () -> EnrollmentKeys.parseCsr(new byte[] {48, (byte) 128, 0, 0}));
    assertThrows(Exception.class, () -> EnrollmentKeys.parseCsr(new byte[] {48, (byte) 129, 0}));
    assertThrows(Exception.class, () -> EnrollmentKeys.parseCsr(new byte[2 * 1024 * 1024 + 1]));
  }

  @Test
  void preservesSingleCertificateBoundariesAndPemChainLimit() throws Exception {
    var certificate = TestCertificates.placeholder(key("EC"));
    byte[] encoded = certificate.getEncoded();
    assertEquals(certificate, CertificateMaterial.parseCertificate(encoded));
    assertThrows(IllegalArgumentException.class,
        () -> CertificateMaterial.parseCertificate(Arrays.copyOf(encoded, encoded.length + 1)));
    String pem = new String(certificate.pemEncode(), StandardCharsets.US_ASCII);
    assertEquals(32, CertificateMaterial.parseCertificates(
        pem.repeat(32).getBytes(StandardCharsets.US_ASCII)).size());
    assertThrows(CertificateException.class, () -> CertificateMaterial.parseCertificates(
        pem.repeat(33).getBytes(StandardCharsets.US_ASCII)));
  }

  @Test
  void forwardsTargetCertificateOfCrossCertificate() throws Exception {
    var cert = TestCertificates.placeholder(key("RSA"));
    assertArrayEquals(cert.getEncoded(),
        CertificateMaterial.certificate(upload(cert.getEncoded())));
    assertArrayEquals(cert.getEncoded(),
        CertificateMaterial.certificate(upload(cert.pemEncode())));
    assertThrows(IllegalArgumentException.class,
        () -> CertificateMaterial.certificate(upload(new byte[] {48, 0})));
  }

  @Test
  void packsCaGeneratedKeyAndCertificateIntoPkcs12() throws Exception {
    var pair = key("EC");
    var issuerKey = key("EC");
    var issuer = TestCertificates.placeholder(issuerKey);
    var now = Instant.now();
    var cert = TestCertificates.issue(pair.getPublic(), issuerKey.getPrivate(), "CN=Leaf",
        "CN=Test", BigInteger.TWO, now.minusSeconds(60), now.plusSeconds(3600), List.of());
    byte[] encodedKey = pair.getPrivate().getEncoded();
    byte[] p12 =
        CertificateMaterial.pkcs12(
            new KeyCertBytesPair(encodedKey, cert.getEncoded()),
            List.of(issuer, issuer), "download password 123".toCharArray());
    assertArrayEquals(new byte[encodedKey.length], encodedKey);
    var store = KeyStore.getInstance("PKCS12");
    store.load(new ByteArrayInputStream(p12), "download password 123".toCharArray());
    assertArrayEquals(pair.getPrivate().getEncoded(),
        store.getKey("certificate", "download password 123".toCharArray()).getEncoded());
    assertEquals(2, store.getCertificateChain("certificate").length);
    assertArrayEquals(cert.getEncoded(), store.getCertificate("certificate").getEncoded());
  }

  private static Upload upload(byte[] data) {
    return new Upload() {
      public byte[] getBytes() {
        return data;
      }

      public long getSize() {
        return data.length;
      }

      public boolean isEmpty() {
        return data.length == 0;
      }

      public String getOriginalFilename() {
        return "fixture";
      }

      public String getContentType() {
        return "application/octet-stream";
      }
    };
  }
}
