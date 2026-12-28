// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509CertificationRequestInfo;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.asn1.x509.id.NistOIDs;
import org.xipki.asn1.x509.id.X9OIDs;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Test certificates, issued locally; the PKI Admin itself never issues certificates.
 *
 * @author palos.chen@trustasia.com
 */
public final class TestCertificates {

  private TestCertificates() {}

  private static final Map<Asn1Oid, String> SIGNATURES =
      Map.ofEntries(
          Map.entry(AlgorithmOIDs.sha1WithRSAEncryption, "SHA1withRSA"),
          Map.entry(AlgorithmOIDs.sha256WithRSAEncryption, "SHA256withRSA"),
          Map.entry(AlgorithmOIDs.sha384WithRSAEncryption, "SHA384withRSA"),
          Map.entry(AlgorithmOIDs.sha512WithRSAEncryption, "SHA512withRSA"),
          Map.entry(AlgorithmOIDs.id_RSASSA_PSS, "RSASSA-PSS"),
          Map.entry(AlgorithmOIDs.ecdsa_with_SHA1, "SHA1withECDSA"),
          Map.entry(AlgorithmOIDs.ecdsa_with_SHA256, "SHA256withECDSA"),
          Map.entry(AlgorithmOIDs.ecdsa_with_SHA384, "SHA384withECDSA"),
          Map.entry(AlgorithmOIDs.ecdsa_with_SHA512, "SHA512withECDSA"),
          Map.entry(X9OIDs.id_dsa_with_sha1, "SHA1withDSA"),
          Map.entry(NistOIDs.dsa_with_sha256, "SHA256withDSA"),
          Map.entry(AlgorithmOIDs.id_Ed25519, "Ed25519"),
          Map.entry(AlgorithmOIDs.id_Ed448, "Ed448"));
  private static final PSSParameterSpec DEFAULT_PSS =
      new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);

  public static String signatureAlgorithm(PrivateKey key) {
    String algorithm = key.getAlgorithm();
    if ("Ed25519".equals(algorithm) || "Ed448".equals(algorithm)) {
      return algorithm;
    }
    if ("EdDSA".equals(algorithm)) {
      // EdECKey (Java 15) is read by reflection: PKI Admin is compiled for Java 11.
      try {
        Object params = Class.forName("java.security.interfaces.EdECKey")
            .getMethod("getParams").invoke(key);
        return ((NamedParameterSpec) params).getName();
      } catch (ReflectiveOperationException ex) {
        throw new IllegalStateException(ex);
      }
    }
    switch (algorithm) {
      case "RSA":
        return "SHA256withRSA";
      case "RSASSA-PSS":
        return "RSASSA-PSS";
      case "DSA":
        return "SHA256withDSA";
      case "EC":
        return "SHA256withECDSA";
      default:
        throw new IllegalArgumentException("Unsupported signing key: " + algorithm);
    }
  }

  public static Signature signature(String algorithm) throws GeneralSecurityException {
    var signature = Signature.getInstance(algorithm);
    if (algorithm.equals("RSASSA-PSS")) {
      signature.setParameter(DEFAULT_PSS);
    }
    return signature;
  }

  /** A CSR signed with the given key. */
  public static byte[] createCsr(
      String subject, PublicKey key, PrivateKey privateKey, String algorithm)
      throws Exception {
    var info = new X509CertificationRequestInfo(new X500Name(subject),
        SubjectPublicKeyInfo.fromPublicKey(key), new Attribute.Set0());
    var signature = signature(algorithm);
    signature.initSign(privateKey);
    signature.update(info.getEncoded());
    return new X509CertificationRequest(info, algorithmId(algorithm), signature.sign()).getEncoded();
  }

  private static AlgorithmIdentifier algorithmId(String name) throws Exception {
    Asn1Oid oid = SIGNATURES.entrySet().stream().filter(e -> e.getValue().equals(name))
        .map(Map.Entry::getKey).findFirst().orElseThrow();
    if (name.equals("RSASSA-PSS")) {
      var parameters = AlgorithmParameters.getInstance(name);
      parameters.init(DEFAULT_PSS);
      return new AlgorithmIdentifier(oid,
          Asn1Util.readAsn1Object(parameters.getEncoded()));
    }
    return new AlgorithmIdentifier(oid, name.endsWith("RSA") ? Asn1Null.INSTANCE : null);
  }

  /** The JDK form of a certificate, only for the JDK TLS stack of the tests. */
  public static java.security.cert.Certificate jdk(CertVariant cert) throws Exception {
    return java.security.cert.CertificateFactory.getInstance("X.509")
        .generateCertificate(new java.io.ByteArrayInputStream(cert.getEncoded()));
  }

  /** A self-signed certificate. */
  public static CertVariant placeholder(KeyPair key) throws Exception {
    String name = "CN=Test";
    Instant now = Instant.now();
    return issue(key.getPublic(), key.getPrivate(), name, name,
        new BigInteger(128, new SecureRandom()).add(BigInteger.ONE),
        now.minusSeconds(60), now.plusSeconds(86400), List.of());
  }

  public static CertVariant issue(
      PublicKey publicKey, PrivateKey issuerKey, String subject, String issuer, BigInteger serial,
      Instant from, Instant to, List<byte[]> extensions) throws Exception {
    String algorithm = signatureAlgorithm(issuerKey);
    var id = algorithmId(algorithm);
    var generator = new X509TBSCertificate.V3Generator();
    generator.setSignature(id);
    generator.setIssuer(new X500Name(issuer));
    generator.setSubject(new X500Name(subject));
    generator.setStartDate(from);
    generator.setEndDate(to);
    generator.setSerialNumber(new Asn1Integer(serial));
    generator.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.fromPublicKey(publicKey));
    if (!extensions.isEmpty()) {
      var values = new Extensions.Generator();
      for (byte[] extension : extensions) {
        values.addExtension(Extension.fromAsn1(Asn1Sequence.fromEncoded(extension)));
      }
      generator.setExtensions(values.build());
    }
    var tbs = generator.generateTBSCertificate();
    var signer = signature(algorithm);
    signer.initSign(issuerKey);
    signer.update(tbs.getEncoded());
    var certificate = new X509Certificate(tbs, id, new Asn1BitString(signer.sign()));
    return CertVariant.ofX509(new X509Cert(certificate));
  }
}
