// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.pkix.cert.CertFormat;

import java.security.cert.CertificateException;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The format of the certificates and CSRs of the ACME gateway: X.509 (xipki) or C509
 * (xipki-c509).
 *
 * @author Lijun Liao (xipki)
 */
public abstract class AcmeCertFormat {

  /** The name of the DBSCHEMA entry with the certificate format. */
  public static final String DBSCHEMA_CERTFORMAT = "CERTFORMAT";

  public static AcmeCertFormat of(CertFormat format) {
    switch (format) {
      case X509:
        return X509AcmeCertFormat.INSTANCE;
      case C509:
        return C509AcmeCertFormat.INSTANCE;
      default:
        throw new IllegalArgumentException("unknown certificate format " + format);
    }
  }

  /**
   * Checks the DBSCHEMA entry CERTFORMAT of a database: absent or X509 for X.509, C509 for
   * C509. It must be the format of this gateway.
   *
   * @param dbSchema the entries of the table DBSCHEMA.
   * @param dbDescription description of the database, used in the error message.
   * @return the error message, or {@code null} if the format is correct.
   */
  public String checkCertFormat(Map<String, String> dbSchema, String dbDescription) {
    String value = dbSchema == null ? null : dbSchema.get(DBSCHEMA_CERTFORMAT);
    String name = value == null ? "X509" : value;
    if (!"X509".equals(name) && !"C509".equals(name)) {
      return "invalid " + DBSCHEMA_CERTFORMAT + " '" + value + "' in table DBSCHEMA of "
          + dbDescription + ", expected X509 or C509";
    }
    if (!format().name().equals(name)) {
      return dbDescription + " has the certificate format " + name
          + ", but this gateway uses " + format();
    }
    return null;
  }

  public abstract CertFormat format();

  /**
   * Parses a CSR (DER, PEM or base64 encoded).
   *
   * @param csr the encoded CSR.
   * @return the values of the CSR used by the ACME gateway.
   * @throws OperationException with error code BAD_REQUEST if the CSR could not be parsed.
   */
  public abstract AcmeCsr parseCsr(byte[] csr) throws OperationException;

  /**
   * Parses a certificate.
   *
   * @param cert the encoded certificate.
   * @return the values of the certificate used by the ACME gateway.
   * @throws CertificateException if the certificate could not be parsed.
   */
  public abstract AcmeCert parseCert(byte[] cert) throws CertificateException;

  /**
   * Parses the key types of a CA profile into the form of {@link AcmeCsr#keyType()}.
   *
   * @param keyTypes the key types in the configuration.
   * @param profileName the name of the CA profile, used in error messages.
   * @return the key types.
   * @throws InvalidConfException if a key type is invalid.
   */
  public abstract Set<String> parseKeyTypes(List<String> keyTypes, String profileName)
      throws InvalidConfException;

  /**
   * Whether a C509 certificate of the validated server is accepted in the challenge
   * tls-alpn-01. An X.509 certificate is always accepted.
   *
   * @return true for C509, false for X.509.
   */
  public abstract boolean acceptsC509ServerCertificate();

  /**
   * Encodes the certificates as PEM, the response of the certificate download.
   */
  public abstract String encodePemCertificates(byte[][] certs);

  @Override
  public String toString() {
    return format().name();
  }

}
