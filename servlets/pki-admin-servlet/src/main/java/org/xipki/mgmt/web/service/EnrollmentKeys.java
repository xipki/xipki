// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.Attribute;
import org.xipki.codec.asn1.Asn1StreamParser;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.util.CertUtil;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Parsing of CSRs and public keys. The PKI Admin does not generate keys, CSRs or certificates and
 * does not verify CSR signatures: it forwards CSRs to the CA, which verifies them.
 *
 * @author palos.chen@trustasia.com
 */
public final class EnrollmentKeys {

  private EnrollmentKeys() {}

  /**
   * Parses a PEM, DER (X.509) or CBOR (C509) encoded CSR. Its signature is not verified here but
   * by the CA.
   */
  public static CsrVariant parseCsr(byte[] input) {
    if (input == null || input.length == 0
        || input.length > CaKeyMaterialService.MATERIAL_LIMIT) {
      throw new IllegalArgumentException("Invalid CSR size");
    }
    byte[] raw = CertUtil.toRawEncoded(input);
    try {
      if (raw.length == 0 || raw[0] != 0x30) {
        CsrVariant csr = CertUtil.parseCsr(raw);
        if (!Arrays.equals(raw, csr.getEncoded())) {
          throw new IllegalArgumentException("Invalid CSR encoding");
        }
        return csr;
      }

      checkCsrEncoding(raw);
      X509CertificationRequest csr = X509CertificationRequest.fromEncoded(raw);
      if (!csr.getVersion().hasValue(0) || !Arrays.equals(raw, csr.getEncoded())
          || csr.getAttributes().size() > 64) {
        throw new IllegalArgumentException("Invalid CSR information");
      }
      for (Attribute attribute : csr.getAttributes()) {
        if (attribute.getAttrValues().size() > 64) {
          throw new IllegalArgumentException("Too many CSR attribute values");
        }
      }
      return CsrVariant.ofX509(csr);
    } catch (CodecException | IOException ex) {
      throw new IllegalArgumentException("Invalid CSR", ex);
    }
  }

  /** The encoded SubjectPublicKeyInfo of the CSR. */
  public static byte[] publicKeyInfo(CsrVariant csr) {
    return csr.subjectPKInfo().getEncoded();
  }

  /** The encoded SubjectPublicKeyInfo of the certificate. */
  public static byte[] publicKeyInfo(CertVariant cert) {
    return cert.subjectPublicKeyInfo().getEncoded();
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
        if (input.skip(length) != length) {
          throw new IllegalArgumentException("Invalid CSR encoding");
        }
      }
      while (depth > 0 && der.length - input.available() == ends[depth]) {
        depth--;
      }
    }
  }

  private static void checkPrimitive(byte[] der, int offset, int len, int tag) {
    int first = len == 0 ? 0 : der[offset] & 255;
    boolean invalid;
    switch (tag) {
      case 1:
        invalid = len != 1 || first != 0 && first != 255;
        break;
      case 2:
      case 10:
        invalid = len == 0 || len > 1 && (first == 0 && der[offset + 1] >= 0
        || first == 255 && der[offset + 1] < 0);
        break;
      case 3:
        invalid = len == 0 || first > 7 || len == 1 && first != 0
        || (der[offset + len - 1] & ((1 << first) - 1)) != 0;
        break;
      case 5:
        invalid = len != 0;
        break;
      case 6:
        invalid = !validOid(der, offset, len);
        break;
      default:
        invalid = false;
        break;
    }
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
}
