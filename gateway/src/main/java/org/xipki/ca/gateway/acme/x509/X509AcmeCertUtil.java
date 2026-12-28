// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.X509Util;

import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Utility for the X.509 certificates and PKCS#10 CSRs of the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
final class X509AcmeCertUtil {

  /** The name of the DBSCHEMA entry with the certificate format. */
  public static final String DBSCHEMA_CERTFORMAT = "CERTFORMAT";

  private X509AcmeCertUtil() {
  }

  /**
   * Checks the DBSCHEMA entry CERTFORMAT of a database: it must be absent or X509.
   *
   * @param dbSchema the entries of the table DBSCHEMA.
   * @param dbDescription description of the database, used in the error message.
   * @return the error message, or {@code null} if the format is correct.
   */
  public static String checkCertFormat(Map<String, String> dbSchema, String dbDescription) {
    String value = dbSchema == null ? null : dbSchema.get(DBSCHEMA_CERTFORMAT);
    if (value == null || "X509".equals(value)) {
      return null;
    }
    return dbDescription + " has the certificate format '" + value
        + "' in table DBSCHEMA, but this gateway uses X509";
  }

  /**
   * Parses a CSR (DER, PEM or base64 encoded).
   *
   * @param csrBytes the encoded CSR.
   * @return the values of the CSR used by the ACME gateway.
   * @throws OperationException with error code BAD_REQUEST if the CSR could not be parsed.
   */
  public static X509AcmeCsr parseCsr(byte[] csrBytes) throws OperationException {
    X509CertificationRequest csr;
    byte[] encoded;
    try {
      encoded = CertUtil.toRawEncoded(Args.notNull(csrBytes, "csrBytes"));
      csr = X509CertificationRequest.fromEncoded(encoded);
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }

    return new X509AcmeCsr(csr, encoded);
  }

  /**
   * Adds the extension subjectAlternativeName with the dNSName to the extensions.
   *
   * @param encodedExtensions the encoded extensions without subjectAlternativeName, may be null.
   * @param dnsName the DNS name.
   * @return the encoded extensions with subjectAlternativeName.
   * @throws CodecException if the extensions could not be decoded or encoded.
   */
  public static byte[] withSubjectAltName(byte[] encodedExtensions, String dnsName)
      throws CodecException {
    List<Extension> list = new ArrayList<>();
    if (encodedExtensions != null) {
      Extensions extns = Extensions.fromEncoded(encodedExtensions);
      for (var oid : extns.getExtensionIds()) {
        list.add(extns.getExtension(oid));
      }
    }
    list.add(Extension.ofSubjectAlternativeName(false,
        new GeneralNames(GeneralName.ofDnsName(dnsName))));
    return new Extensions(list).getEncoded();
  }

  /**
   * Parses a certificate.
   *
   * @param certBytes the encoded certificate.
   * @return the values of the certificate used by the ACME gateway.
   * @throws CertificateException if the certificate could not be parsed.
   */
  public static X509AcmeCert parseCert(byte[] certBytes) throws CertificateException {
    final X509Certificate cert;
    final long notAfter;
    try {
      cert = X509Certificate.fromEncoded(certBytes);
      notAfter = X509Util.extractCertNotAfter(certBytes);
    } catch (Exception ex) {
      throw new CertificateException("could not parse X.509 certificate: " + ex.getMessage(), ex);
    }

    return new X509AcmeCert(cert);
  }

  /**
   * The key types are the OIDs of the public key algorithms (e.g. 1.2.840.10045.2.1 for EC).
   * Without key types, the CA profile is used for no key.
   */
  public static Set<String> parseKeyTypes(List<String> keyTypes) {
    return keyTypes == null ? new HashSet<>() : new HashSet<>(keyTypes);
  }

  /**
   * Encodes the certificates as PEM, the response of the certificate download.
   */
  public static String encodePemCertificates(byte[][] certs) {
    return X509Util.encodePemCertificates(certs);
  }

  public static X500Name buildName(String name) throws CodecException {
    return new X500Name(name);
  }

}
