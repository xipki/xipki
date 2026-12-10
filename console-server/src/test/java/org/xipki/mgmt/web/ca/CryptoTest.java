// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.ca;

import org.junit.jupiter.api.Test;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.pkcs10.CertificationRequestInfo;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.mgmt.web.service.CaCertificateValidationService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.mgmt.web.service.EnrollmentKeys;
import org.xipki.pkix.cert.KeyCertBytesPair;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
    var sha256 = MessageDigest.getInstance("SHA-256");
    for (String algorithm : List.of("RSA", "EC", "DSA", "Ed25519", "Ed448")) {
      var cert = EnrollmentKeys.placeholder(key(algorithm));
      byte[] jdkKey = CertificateMaterial.toJceCert(cert).getPublicKey().getEncoded();
      assertEquals(HexFormat.of().formatHex(sha256.digest(jdkKey)),
          CaCertificateValidationService.keyFingerprint(cert), algorithm);
    }
  }

  @Test
  void verifiesExistingJdkCsrSignatureAlgorithmsAndPrivateKeys() throws Exception {
    for (String algorithm : List.of("RSA", "EC", "DSA", "Ed25519", "Ed448")) {
      var key = key(algorithm);
      String signature =
          switch (algorithm) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            case "DSA" -> "SHA256withDSA";
            default -> algorithm;
          };
      byte[] der =
          EnrollmentKeys.createCsr(
              new X500Principal("CN=CSR Fixture"), key.getPublic(), key.getPrivate(), signature);
      var csr = EnrollmentKeys.verifyCsr(der);
      assertEquals(new X500Principal("CN=CSR Fixture"), CertificateMaterial.subject(csr));
      assertArrayEquals(key.getPublic().getEncoded(),
          csr.x509Csr().getSubjectPKInfo().getEncoded());
      assertArrayEquals(der, CertificateMaterial.csr(upload(der)));
      assertArrayEquals(
          key.getPrivate().getEncoded(),
          EnrollmentKeys.privateKey(key.getPrivate().getEncoded()).getEncoded());
      byte[] bad = der.clone();
      bad[bad.length - 1] ^= 1;
      assertThrows(Exception.class, () -> EnrollmentKeys.verifyCsr(bad), algorithm);
    }
  }

  @Test
  void verifiesRsaPssUsingJdkParameters() throws Exception {
    var pair = key("RSA");
    byte[] csr =
        EnrollmentKeys.createCsr(new X500Principal("CN=PSS"), pair.getPublic(),
            pair.getPrivate(), "RSASSA-PSS");
    assertArrayEquals(
        pair.getPublic().getEncoded(),
        EnrollmentKeys.verifyCsr(csr).x509Csr().getSubjectPKInfo().getEncoded());
  }

  @Test
  void rejectsInvalidVersionAndSignatureBitsAsInvalidInput() throws Exception {
    var pair = key("EC");
    var csr = CertificationRequest.fromEncoded(EnrollmentKeys.createCsr(
        new X500Principal("CN=Malformed"), pair.getPublic(), pair.getPrivate(), "SHA256withECDSA"));
    var info = csr.getCertificationRequestInfo();
    var largeVersion = new Asn1Integer(BigInteger.ONE.shiftLeft(32));
    var badInfo = new CertificationRequestInfo(largeVersion, info.getSubject(),
        info.getSubjectPKInfo(), info.getAttributes());
    var badVersion = new CertificationRequest(badInfo, csr.getSignatureAlgorithm(),
        csr.getSignature());
    assertThrows(IllegalArgumentException.class,
        () -> EnrollmentKeys.verifyCsr(badVersion.getEncoded()));

    for (var bits : List.of(new Asn1BitString(new byte[0]), new Asn1BitString(new byte[1], 1))) {
      var badSignature = new CertificationRequest(info, csr.getSignatureAlgorithm(), bits);
      assertThrows(IllegalArgumentException.class,
          () -> EnrollmentKeys.verifyCsr(badSignature.getEncoded()));
    }
  }

  @Test
  void rejectsMalformedDerAndAppendedContentBeforeUse() throws Exception {
    var pair = key("EC");
    byte[] csr =
        EnrollmentKeys.createCsr(new X500Principal("CN=Malformed"), pair.getPublic(),
            pair.getPrivate(), "SHA256withECDSA");
    assertThrows(Exception.class,
        () -> EnrollmentKeys.verifyCsr(Arrays.copyOf(csr, csr.length - 1)));
    assertThrows(Exception.class,
        () -> EnrollmentKeys.verifyCsr(Arrays.copyOf(csr, csr.length + 1)));
    assertThrows(Exception.class,
        () -> EnrollmentKeys.verifyCsr(new byte[] {48, (byte) 128, 0, 0}));
    assertThrows(Exception.class, () -> EnrollmentKeys.verifyCsr(new byte[] {48, (byte) 129, 0}));
    assertThrows(Exception.class, () -> EnrollmentKeys.verifyCsr(new byte[2 * 1024 * 1024 + 1]));
  }

  @Test
  void preservesSingleCertificateBoundariesAndPemChainLimit() throws Exception {
    var certificate = EnrollmentKeys.placeholder(key("EC"));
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
  void curveClassificationComparesParametersRatherThanFieldSize() throws Exception {
    var pair = key("EC");
    var original = (ECPublicKey) pair.getPublic();
    assertEquals("SECP256R1", EnrollmentKeys.keySpec(original));
    var params = original.getParams();
    var wrong =
        new ECParameterSpec(
            params.getCurve(),
            new ECPoint(
                params.getGenerator().getAffineX(),
                params.getGenerator().getAffineY().add(BigInteger.ONE)),
            params.getOrder(), params.getCofactor());
    ECPublicKey forged =
        new ECPublicKey() {
          public ECPoint getW() {
            return original.getW();
          }

          public ECParameterSpec getParams() {
            return wrong;
          }

          public String getAlgorithm() {
            return "EC";
          }

          public String getFormat() {
            return "X.509";
          }

          public byte[] getEncoded() {
            return original.getEncoded();
          }
        };
    assertNull(EnrollmentKeys.keySpec(forged));
  }

  @Test
  void matchesRsaPublicKeyWhenCsrOmitsAlgorithmParameters() throws Exception {
    var pair = key("RSA");
    var cert = EnrollmentKeys.placeholder(pair);
    var csr = CertificationRequest.fromEncoded(EnrollmentKeys.createCsr(
        CertificateMaterial.subject(cert), pair.getPublic(), pair.getPrivate(), "SHA256withRSA"));
    var keyInfo = csr.getSubjectPKInfo();
    var rsa = new AlgorithmIdentifier(keyInfo.getAlgorithm().getAlgorithm());
    var absentParams = new SubjectPublicKeyInfo(rsa, keyInfo.getSubjectPublicKey());
    var info = new CertificationRequestInfo(csr.getSubject(), absentParams, csr.getAttributes());
    var signer = EnrollmentKeys.signature("SHA256withRSA");
    signer.initSign(pair.getPrivate());
    signer.update(info.getEncoded());
    byte[] signed = new CertificationRequest(info, csr.getSignatureAlgorithm(), signer.sign())
        .getEncoded();
    assertArrayEquals(cert.getEncoded(), CertificateMaterial.certificate(upload(cert.getEncoded()),
        signed));
  }

  @Test
  void requiresCsrCertificateAndPkcs12KeyBinding() throws Exception {
    var pair = key("RSA");
    var other = key("RSA");
    byte[] csr =
        EnrollmentKeys.createCsr(
            new X500Principal("CN=Pending CA enrollment"),
            pair.getPublic(), pair.getPrivate(), "SHA256withRSA");
    var cert = EnrollmentKeys.placeholder(pair);
    assertArrayEquals(
        cert.getEncoded(), CertificateMaterial.certificate(upload(cert.getEncoded()), csr));
    assertThrows(
        IllegalArgumentException.class,
        () -> CertificateMaterial.certificate(
            upload(EnrollmentKeys.placeholder(other).getEncoded()), csr));
    byte[] encodedKey = other.getPrivate().getEncoded();
    assertThrows(
        Exception.class,
        () ->
            CertificateMaterial.pkcs12(
                new KeyCertBytesPair(encodedKey, cert.getEncoded()),
                List.of(), "download password 123".toCharArray()));
    assertArrayEquals(new byte[encodedKey.length], encodedKey);
    byte[] p12 =
        CertificateMaterial.pkcs12(
            new KeyCertBytesPair(pair.getPrivate().getEncoded(), cert.getEncoded()),
            List.of(), "download password 123".toCharArray());
    var store = KeyStore.getInstance("PKCS12");
    store.load(new ByteArrayInputStream(p12), "download password 123".toCharArray());
    assertNotNull(store.getKey("certificate", "download password 123".toCharArray()));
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
