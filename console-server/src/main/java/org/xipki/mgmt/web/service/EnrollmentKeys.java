// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.pkcs10.CertificationRequestInfo;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.TBSCertificate;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1StreamParser;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.codec.x509.id.AlgorithmOIDs;
import org.xipki.codec.x509.id.NistOIDs;
import org.xipki.codec.x509.id.X9OIDs;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.X509Cert;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Key and signature handling for the Console's JCA enrollment and PKCS12 workflows.
 *
 * @author palos.chen@trustasia.com
 */
public final class EnrollmentKeys {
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

  public static CsrVariant verifyCsr(byte[] input) throws GeneralSecurityException {
    byte[] der = CertificateMaterial.decodePem(input, "CERTIFICATE REQUEST");
    try {
      checkCsrEncoding(der);
      CertificationRequest csr = CertificationRequest.fromEncoded(der);
      if (!csr.getVersion().hasValue(0) || !Arrays.equals(der, csr.getEncoded())
          || csr.getAttributes().size() > 64) {
        throw new IllegalArgumentException("Invalid CSR information");
      }
      if (csr.getSignature().getUnusedBits() != 0 || csr.getSignature().getNumOfBits() == 0) {
        throw new IllegalArgumentException("Invalid CSR signature bits");
      }
      for (Attribute attribute : csr.getAttributes()) {
        if (attribute.getAttrValues().size() > 64) {
          throw new IllegalArgumentException("Too many CSR attribute values");
        }
      }

      var alg = csr.getSignatureAlgorithm();
      String name = SIGNATURES.get(alg.getAlgorithm());
      if (name == null) {
        throw new IllegalArgumentException("Unsupported CSR signature algorithm");
      }
      var verifier = Signature.getInstance(name);
      var params = alg.getParameters();
      if ("RSASSA-PSS".equals(name)) {
        var parameters = AlgorithmParameters.getInstance(name);
        if (!(params instanceof Asn1Sequence)) {
          throw new IllegalArgumentException("Missing PSS parameters");
        }
        parameters.init(params.getEncoded());
        var pss = parameters.getParameterSpec(PSSParameterSpec.class);
        if (!Set.of("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512")
                .contains(pss.getDigestAlgorithm())
            || !"MGF1".equalsIgnoreCase(pss.getMGFAlgorithm()) || pss.getSaltLength() < 0
            || pss.getSaltLength() > 1024 || pss.getTrailerField() != 1) {
          throw new IllegalArgumentException("Unsupported PSS parameters");
        }
        verifier.setParameter(pss);
      } else if (params != null && !(name.endsWith("RSA") && params instanceof Asn1Null)) {
        throw new IllegalArgumentException("Unexpected signature algorithm parameters");
      }
      verifier.initVerify(publicKey(csr.getSubjectPKInfo()));
      verifier.update(csr.getCertificationRequestInfo().getEncoded());
      if (!verifier.verify(csr.signature())) {
        throw new IllegalArgumentException("Invalid CSR signature");
      }
      return CsrVariant.ofX509(csr);
    } catch (CodecException | IOException ex) {
      throw new IllegalArgumentException("Invalid CSR", ex);
    }
  }

  // Bound the entire input before the ASN.1 library constructs attribute values.
  private static void checkCsrEncoding(byte[] der) throws IOException {
    if (der.length < 2 || der[0] != 0x30) {
      throw new IllegalArgumentException("Invalid CSR encoding");
    }
    var input = new ByteArrayInputStream(der);
    var lengthSize = new Asn1StreamParser.MyInt();
    int[] ends = new int[33];
    ends[0] = der.length;
    int depth = 0;
    int count = 0;
    while (input.available() > 0) {
      int tag = input.read();
      int length = Asn1StreamParser.readLength(lengthSize, input);
      int offset = der.length - input.available();
      int lengthBytes = length < 128 ? 1 : length <= 255 ? 2 : length <= 65535 ? 3 : 4;
      if (++count > 65536 || tag == 0 || (tag & 31) == 31 || lengthSize.get() != lengthBytes
          || length > ends[depth] - offset) {
        throw new IllegalArgumentException("Invalid CSR encoding");
      }
      if ((tag & 32) != 0) {
        if (++depth == ends.length) {
          throw new IllegalArgumentException("CSR nesting limit exceeded");
        }
        ends[depth] = offset + length;
      } else {
        checkPrimitive(der, offset, length, tag);
        input.skipNBytes(length);
      }
      while (depth > 0 && der.length - input.available() == ends[depth]) {
        depth--;
      }
    }
  }

  private static void checkPrimitive(byte[] der, int offset, int len, int tag) {
    int first = len == 0 ? 0 : der[offset] & 255;
    boolean invalid = switch (tag) {
      case 1 -> len != 1 || first != 0 && first != 255;
      case 2, 10 -> len == 0 || len > 1 && (first == 0 && der[offset + 1] >= 0
          || first == 255 && der[offset + 1] < 0);
      case 3 -> len == 0 || first > 7 || len == 1 && first != 0
          || (der[offset + len - 1] & ((1 << first) - 1)) != 0;
      case 5 -> len != 0;
      case 6 -> !validOid(der, offset, len);
      default -> false;
    };
    if (invalid) {
      throw new IllegalArgumentException("Invalid DER primitive");
    }
  }

  private static boolean validOid(byte[] der, int offset, int length) {
    long value = 0;
    boolean continuation = false;
    for (int i = offset; i < offset + length; i++) {
      int b = der[i] & 255;
      if ((!continuation && b == 128) || value > (Long.MAX_VALUE >>> 7)) {
        return false;
      }
      continuation = (b & 128) != 0;
      value = continuation ? (value << 7) | (b & 127) : 0;
    }
    return length > 0 && !continuation;
  }

  private static String keyAlgorithm(String oid) {
    return switch (oid) {
      case "1.2.840.113549.1.1.1" -> "RSA";
      case "1.2.840.113549.1.1.10" -> "RSASSA-PSS";
      case "1.2.840.10045.2.1" -> "EC";
      case "1.2.840.10040.4.1" -> "DSA";
      case "1.3.101.112" -> "Ed25519";
      case "1.3.101.113" -> "Ed448";
      default -> throw new IllegalArgumentException("Unsupported key algorithm OID: " + oid);
    };
  }

  static PublicKey publicKey(CsrVariant csr) throws GeneralSecurityException {
    return publicKey(csr.x509Csr().getSubjectPKInfo());
  }

  private static PublicKey publicKey(SubjectPublicKeyInfo spki) throws GeneralSecurityException {
    String name = keyAlgorithm(spki.getAlgorithm().getAlgorithm().getId());
    return KeyFactory.getInstance(name).generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
  }

  public static PrivateKey privateKey(byte[] pkcs8) throws GeneralSecurityException {
    try {
      CertificateMaterial.checkDerSequence(pkcs8);
      var info = PrivateKeyInfo.fromEncoded(pkcs8);
      String name = keyAlgorithm(info.getPrivateKeyAlgorithm().getAlgorithm().getId());
      return KeyFactory.getInstance(name).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    } catch (CodecException ex) {
      throw new IllegalArgumentException("Invalid private key", ex);
    }
  }

  public static String signatureAlgorithm(PrivateKey key) {
    String algorithm = key.getAlgorithm();
    if (key instanceof EdECPrivateKey ed) {
      return ed.getParams().getName();
    }
    return switch (algorithm) {
      case "RSA" -> "SHA256withRSA";
      case "RSASSA-PSS" -> "RSASSA-PSS";
      case "DSA" -> "SHA256withDSA";
      case "EC" -> "SHA256withECDSA";
      default -> throw new IllegalArgumentException("Unsupported signing key: " + algorithm);
    };
  }

  public static Signature signature(String algorithm) throws GeneralSecurityException {
    var signature = Signature.getInstance(algorithm);
    if (algorithm.equals("RSASSA-PSS")) {
      signature.setParameter(DEFAULT_PSS);
    }
    return signature;
  }

  public static byte[] createCsr(
      X500Principal subject, PublicKey key, PrivateKey privateKey, String algorithm)
      throws Exception {
    var info = new CertificationRequestInfo(X500Name.fromEncoded(subject.getEncoded()),
        SubjectPublicKeyInfo.fromPublicKey(key), new Attribute.Set0());
    var signature = signature(algorithm);
    signature.initSign(privateKey);
    signature.update(info.getEncoded());
    return new CertificationRequest(info, algorithmId(algorithm), signature.sign()).getEncoded();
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

  /** A temporary self-signed certificate is required by the PKCS12 key-entry container. */
  public static CertVariant placeholder(KeyPair key) throws Exception {
    String name = "CN=Pending CA enrollment";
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
    var generator = new TBSCertificate.V3Generator();
    generator.setSignature(id);
    generator.setIssuer(X500Name.fromEncoded(new X500Principal(issuer).getEncoded()));
    generator.setSubject(X500Name.fromEncoded(new X500Principal(subject).getEncoded()));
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
    var certificate = new Certificate(tbs, id, new Asn1BitString(signer.sign()));
    return CertVariant.ofX509(new X509Cert(certificate));
  }

  public static String keySpec(PublicKey k) throws GeneralSecurityException {
    if (k instanceof RSAPublicKey r) {
      return Set.of(2048, 3072, 4096).contains(r.getModulus().bitLength())
          ? "RSA-" + r.getModulus().bitLength()
          : null;
    }
    if (k instanceof ECPublicKey e) {
      for (String name : List.of("secp256r1", "secp384r1", "secp521r1")) {
        var params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec(name));
        var expected = params.getParameterSpec(ECParameterSpec.class);
        var actual = e.getParams();
        if (expected.getCurve().equals(actual.getCurve())
            && expected.getGenerator().equals(actual.getGenerator())
            && expected.getOrder().equals(actual.getOrder())
            && expected.getCofactor() == actual.getCofactor()) {
          return name.toUpperCase(Locale.ROOT);
        }
      }
      return null;
    }
    if (k instanceof EdECPublicKey ed) {
      return ed.getParams().getName().toUpperCase(Locale.ROOT);
    }
    return null;
  }

  private EnrollmentKeys() {}
}
