// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.codec.asn1.Asn1StreamParser;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.util.X509Util;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Request-scoped conversion only: key material never leaves memory or enters logs.
 *
 * @author palos.chen@trustasia.com
 */
public final class CertificateMaterial {
  private CertificateMaterial() {}

  public static void requireDownloadable(CertVariant cert) throws CaMgmtException {
    if (!cert.hasX509()) {
      throw new CaMgmtException("Console certificate downloads require an X.509 certificate");
    }
  }

  static byte[] decodePem(byte[] bytes, String label) {
    if (bytes == null || bytes.length > CaKeyMaterialService.MATERIAL_LIMIT) {
      throw new IllegalArgumentException("Oversized material");
    }
    if (bytes.length == 0 || bytes[0] == 48) {
      return bytes;
    }
    String text = new String(bytes, StandardCharsets.US_ASCII).strip(),
        begin = "-----BEGIN " + label + "-----",
        end = "-----END " + label + "-----";
    if (!text.startsWith(begin) || !text.endsWith(end)) {
      throw new IllegalArgumentException("Invalid PEM label");
    }
    String data =
        text.substring(begin.length(), text.length() - end.length()).replaceAll("[\\r\\n\\t ]", "");
    return Base64.getDecoder().decode(data);
  }

  public static List<CertVariant> parseCertificates(byte[] bytes) throws CertificateException {
    if (bytes.length > CaKeyMaterialService.MATERIAL_LIMIT) {
      throw new CertificateException("Oversized certificates");
    }
    var list = new ArrayList<CertVariant>();
    String text = new String(bytes, StandardCharsets.US_ASCII).strip();
    while (!text.isEmpty()) {
      String end = "-----END CERTIFICATE-----";
      if (!text.startsWith("-----BEGIN CERTIFICATE-----")) {
        throw new CertificateException("Invalid certificate bundle");
      }
      int i = text.indexOf(end);
      if (i < 0) {
        throw new CertificateException("Incomplete PEM");
      }
      String pem = text.substring(0, i + end.length());
      list.add(parseCertificate(pem.getBytes(StandardCharsets.US_ASCII)));
      if (list.size() > 32) {
        throw new CertificateException("Too many certificates");
      }
      text = text.substring(i + end.length()).strip();
    }
    return list;
  }

  public static CertVariant parseCertificate(byte[] input) throws CertificateException {
    byte[] der = decodePem(input, "CERTIFICATE");
    checkDerSequence(der);
    return CertVariant.ofX509(X509Util.parseCert(der));
  }

  static void checkDerSequence(byte[] der) {
    if (der.length < 2 || der.length > CaKeyMaterialService.MATERIAL_LIMIT || der[0] != 0x30) {
      throw new IllegalArgumentException("Invalid DER sequence");
    }
    var input = new ByteArrayInputStream(der, 1, der.length - 1);
    var size = new Asn1StreamParser.MyInt();
    try {
      int length = Asn1StreamParser.readLength(size, input);
      int min = length < 128 ? 1 : length <= 255 ? 2 : length <= 65535 ? 3 : 4;
      if (size.get() != min || length != input.available()) {
        throw new IllegalArgumentException("Invalid DER sequence length");
      }
    } catch (IOException ex) {
      throw new IllegalArgumentException("Invalid DER sequence length", ex);
    }
  }

  public static X500Principal subject(CsrVariant csr) {
    return new X500Principal(csr.x509Csr().getSubject().getEncoded());
  }

  public static X500Principal subject(CertVariant cert) {
    return new X500Principal(cert.x509Cert().subject().getEncoded());
  }

  public static X500Principal issuer(CertVariant cert) {
    return new X500Principal(cert.x509Cert().issuer().getEncoded());
  }

  public static X509Certificate toJceCert(CertVariant cert) {
    try {
      return (X509Certificate) CertificateFactory.getInstance("X.509")
          .generateCertificate(new ByteArrayInputStream(cert.getEncoded()));
    } catch (CertificateException ex) {
      throw new IllegalArgumentException("Invalid X.509 certificate", ex);
    }
  }

  public static void checkRequestSize(long length) {
    if (length > 8L * 1024 * 1024) {
      throw new ApiException(413, "Payload too large");
    }
  }

  public static byte[] upload(Upload file) {
    if (file.isEmpty()) {
      throw new IllegalArgumentException("Missing certificate material");
    }
    if (file.getSize() > 2L * 1024 * 1024) {
      throw new ApiException(413, "Payload too large");
    }
    try {
      return file.getBytes();
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid certificate material", ex);
    }
  }

  public static byte[] csr(Upload file) {
    byte[] bytes = upload(file);
    try {
      var csr = EnrollmentKeys.verifyCsr(bytes);
      return csr.getEncoded();
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CSR", ex);
    }
  }

  public static byte[] certificate(Upload file, byte[] csrBytes) {
    byte[] bytes = upload(file);
    try {
      var target = parseCertificate(bytes);
      var csr = EnrollmentKeys.verifyCsr(csrBytes);
      if (!subject(csr).equals(subject(target))
          || !Arrays.equals(EnrollmentKeys.publicKey(csr).getEncoded(),
              toJceCert(target).getPublicKey().getEncoded())) {
        throw new IllegalArgumentException("CSR and target certificate mismatch");
      }
      return target.getEncoded();
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid target certificate or mismatched CSR", ex);
    }
  }

  public static Instant time(String value) {
    if (value == null || value.isBlank()) {
      return null;
    }
    value = value.strip();
    try {
      if (!value.endsWith("Z")) {
        throw new IllegalArgumentException("UTC required");
      }
      return Instant.parse(value);
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid UTC time", ex);
    }
  }

  public static void range(Instant from, Instant to) {
    if (from != null && to != null && !from.isBefore(to)) {
      throw new IllegalArgumentException("Invalid time range");
    }
  }

  public static String required(String value) {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("Missing required value");
    }
    return value;
  }

  public static void requireKeypairGenerator(CaManager manager, String ca) throws CaMgmtException {
    CaEntry entry = manager.getCa(ca);
    if (entry == null
        || entry.base().keypairGenNames() == null
        || entry.base().keypairGenNames().stream()
            .noneMatch(name -> name != null && !name.isBlank())) {
      throw new ApiException(
          409,
          "CA has no keypair generator configured; assign one in CA Management before server-side"
              + " key generation");
    }
  }

  public static BigInteger serial(String value) {
    if (value == null || !value.matches("[0-9a-fA-F]+")) {
      throw new IllegalArgumentException("Invalid hexadecimal serial");
    }
    BigInteger serial = new BigInteger(value, 16);
    if (serial.signum() <= 0) {
      throw new IllegalArgumentException("Invalid serial");
    }
    return serial;
  }

  public static byte[] pkcs12(KeyCertBytesPair pair, List<CertVariant> caChain, char[] password)
      throws Exception {
    try {
      var key = EnrollmentKeys.privateKey(pair.key());
      var certificates = new ArrayList<Certificate>();
      var leaf = toJceCert(parseCertificate(pair.cert()));
      String algorithm = EnrollmentKeys.signatureAlgorithm(key);
      var proof = EnrollmentKeys.signature(algorithm);
      byte[] challenge = new byte[32];
      new SecureRandom().nextBytes(challenge);
      proof.initSign(key);
      proof.update(challenge);
      byte[] signed = proof.sign();
      proof.initVerify(leaf.getPublicKey());
      proof.update(challenge);
      if (!proof.verify(signed)) {
        throw new IllegalArgumentException("Private key and certificate mismatch");
      }
      certificates.add(leaf);
      if (caChain != null) {
        for (var ca : caChain) {
          var certificate = toJceCert(ca);
          if (!certificates.contains(certificate)) {
            certificates.add(certificate);
          }
        }
      }
      var store = KeyStore.getInstance("PKCS12");
      store.load(null, password);
      store.setKeyEntry("certificate", key, password, certificates.toArray(Certificate[]::new));
      var output = new ByteArrayOutputStream();
      store.store(output, password);
      return output.toByteArray();
    } finally {
      Arrays.fill(password, '\0');
      Arrays.fill(pair.key(), (byte) 0);
    }
  }
}
