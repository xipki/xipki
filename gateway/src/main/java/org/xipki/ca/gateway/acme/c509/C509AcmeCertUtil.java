// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509TBSCertificationRequest;
import org.xipki.codec.exception.CodecException;

import java.util.Map;

/**
 * Utility for the natively signed C509 certificates and CSRs of CBOR ACME.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509AcmeCertUtil {

  /** The name of the DBSCHEMA entry with the certificate format. */
  public static final String DBSCHEMA_CERTFORMAT = "CERTFORMAT";

  private C509AcmeCertUtil() {
  }

  /**
   * Checks the DBSCHEMA entry CERTFORMAT of a database: it must be C509.
   *
   * @param dbSchema the entries of the table DBSCHEMA.
   * @param dbDescription description of the database, used in the error message.
   * @return the error message, or {@code null} if the format is correct.
   */
  public static String checkCertFormat(Map<String, String> dbSchema, String dbDescription) {
    String value = dbSchema == null ? null : dbSchema.get(DBSCHEMA_CERTFORMAT);
    if ("C509".equals(value)) {
      return null;
    }
    return dbDescription + " has the certificate format '" + (value == null ? "X509" : value)
        + "' in table DBSCHEMA, but CBOR ACME uses C509";
  }

  /**
   * Parses a natively signed C509 CSR.
   *
   * @param csrBytes the encoded CSR.
   * @return the parsed CSR.
   * @throws CodecException if the CSR is invalid or not natively signed.
   */
  public static C509AcmeCsr parseCsr(byte[] csrBytes) throws CodecException {
    C509CertificationRequest csr = C509CertificationRequest.parse(csrBytes);
    if (csr.type() != C509TBSCertificationRequest.TYPE_NATIVE) {
      throw new CodecException("c509CertificationRequestType is not 2");
    }
    return new C509AcmeCsr(csr);
  }

  /**
   * Parses a natively signed C509 certificate.
   *
   * @param certBytes the encoded certificate.
   * @return the values of the certificate used by the ACME gateway.
   * @throws CodecException if the certificate is invalid or not natively signed.
   */
  public static C509AcmeCert parseCert(byte[] certBytes) throws CodecException {
    C509Certificate cert = C509Certificate.parse(certBytes);
    if (cert.type() != C509TBSCertificate.TYPE_NATIVE) {
      throw new CodecException("c509CertificateType is not 2");
    }
    return new C509AcmeCert(cert);
  }

}
