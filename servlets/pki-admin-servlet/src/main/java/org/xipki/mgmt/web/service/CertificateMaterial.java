// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.codec.asn1.Asn1StreamParser;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Request-scoped conversion only: key material never leaves memory or enters logs.
 *
 * @author palos.chen@trustasia.com
 */
public final class CertificateMaterial {
  private CertificateMaterial() {}

  /** Parses PEM encoded X.509 or C509 certificates, at most 32. */
  public static List<CertVariant> parseCertificates(byte[] bytes) throws CertificateException {
    if (bytes.length > CaKeyMaterialService.MATERIAL_LIMIT) {
      throw new CertificateException("Oversized certificates");
    }
    List<CertVariant> list = CertUtil.parseCerts(bytes);
    if (list.size() > 32) {
      throw new CertificateException("Too many certificates");
    }
    return list;
  }

  /** Parses a PEM or DER (X.509) or CBOR (C509) encoded certificate. */
  public static CertVariant parseCertificate(byte[] input) throws CertificateException {
    if (input == null || input.length == 0
        || input.length > CaKeyMaterialService.MATERIAL_LIMIT) {
      throw new IllegalArgumentException("Invalid certificate size");
    }
    byte[] raw = CertUtil.toRawEncoded(input);
    if (raw.length > 0 && raw[0] == 0x30) {
      checkDerSequence(raw);
    }
    return CertUtil.parseCert(raw);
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
      // Parsed only; the CA verifies the CSR.
      return EnrollmentKeys.parseCsr(bytes).getEncoded();
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CSR", ex);
    }
  }

  /** The target certificate of a cross certificate; the CA checks that it matches the CSR. */
  public static byte[] certificate(Upload file) {
    byte[] bytes = upload(file);
    try {
      return parseCertificate(bytes).getEncoded();
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid target certificate", ex);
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

  /**
   * Packs the key and certificate generated by the CA into a PKCS#12 keystore, as ca-mgmt-shell
   * does.
   */
  public static byte[] pkcs12(KeyCertBytesPair pair, List<CertVariant> caChain, char[] password)
      throws Exception {
    try {
      var leaf = parseCertificate(pair.cert());
      var chain = new ArrayList<CertVariant>();
      chain.add(leaf);
      if (caChain != null) {
        for (var ca : caChain) {
          if (chain.stream().noneMatch(c -> Arrays.equals(c.getEncoded(), ca.getEncoded()))) {
            chain.add(ca);
          }
        }
      }
      Pkcs12KeyStore store = KeyUtil.loadPKCS12KeyStore((byte[]) null, password);
      store.setKeyEntry("certificate", PrivateKeyInfo.fromEncoded(pair.key()), chain);
      var output = new ByteArrayOutputStream();
      store.store(output, password);
      return output.toByteArray();
    } finally {
      Arrays.fill(password, '\0');
      Arrays.fill(pair.key(), (byte) 0);
    }
  }
}
