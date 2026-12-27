// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.shell.ShellBaseCommand;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import java.io.IOException;

/**
 * Base for the XiPKI commands: passwords resolved by {@link Passwords} (e.g. OBF:, PBE:) and
 * DER / PEM output of certificates and CRLs.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class XiShellBaseCommand extends ShellBaseCommand {

  /**
   * Resolves the password hint with {@link Passwords} (e.g. OBF:, PBE:).
   */
  @Override
  protected char[] resolvePassword(String passwordHint) throws PasswordResolverException {
    return Passwords.resolvePassword(passwordHint);
  }

  protected byte[] encodeCert(CertVariant cert, String outform) throws IOException {
    if ("pem".equalsIgnoreCase(outform)) {
      return cert.pemEncode();
    } else if ("der".equalsIgnoreCase(outform) || "cbor".equalsIgnoreCase(outform)
        || "raw".equalsIgnoreCase(outform)) {
      return cert.getEncoded();
    } else {
      throw new IOException("unknown certificate outform " + outform);
    }
  }
  /**
   * Encodes the certificate, X.509 (DER) or C509 (CBOR), in the given form: der, cbor, raw (the
   * encoded certificate) or pem (with the label of the format).
   */
  protected byte[] encodeCert(byte[] certBytes, String outform) throws IOException {
    return derPemEncode(certBytes, outform, "certificate", isDer(certBytes)
        ? PemEncoder.PemLabel.CERTIFICATE : PemEncoder.PemLabel.C509_CERTIFICATE);
  }

  protected byte[] encodeCrl(CrlVariant crl, String outform) throws IOException {
    if ("pem".equalsIgnoreCase(outform)) {
      return crl.pemEncode();
    } else if ("der".equalsIgnoreCase(outform) || "cbor".equalsIgnoreCase(outform)
        || "raw".equalsIgnoreCase(outform)) {
      return crl.getEncoded();
    } else {
      throw new IOException("unknown CRL outform " + outform);
    }
  }

  /**
   * Encodes the CRL, X.509 (DER) or C509 (CBOR), in the given form: der, cbor, raw (the encoded
   * CRL) or pem (with the label of the format).
   */
  protected byte[] encodeCrl(byte[] crlBytes, String outform) throws IOException {
    return derPemEncode(crlBytes, outform, "CRL", isDer(crlBytes)
        ? PemEncoder.PemLabel.X509_CRL : PemEncoder.PemLabel.C509_CRL);
  }

  /**
   * Whether the encoded object is DER (X.509): it starts with a SEQUENCE. C509 objects are CBOR.
   */
  private static boolean isDer(byte[] encoded) {
    return encoded != null && encoded.length > 0 && (encoded[0] & 0xFF) == 0x30;
  }

  protected byte[] derPemEncode(
      byte[] encoded, String outform, String contentType, PemEncoder.PemLabel pemLabel)
      throws IOException {
    if ("pem".equalsIgnoreCase(outform)) {
      return PemEncoder.encode(encoded, pemLabel);
    } else if ("der".equalsIgnoreCase(outform) || "cbor".equalsIgnoreCase(outform)
        || "raw".equalsIgnoreCase(outform)) {
      return encoded;
    } else {
      throw new IOException("unknown " + contentType + " outform " + outform);
    }
  }

  protected byte[] derPemEncode(byte[] encoded, String outform, PemEncoder.PemLabel pemLabel)
      throws IOException {
    return derPemEncode(encoded, outform, "output", pemLabel);
  }

}
