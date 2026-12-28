// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db;

import org.xipki.codec.util.Args;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.FpIdCalculator;
import org.xipki.util.misc.PemEncoder;

import java.io.IOException;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The format of the certificates and CRLs in a database, and the format-specific parts of the
 * database schema.
 *
 * <p>The format of a database is given by the entry CERTFORMAT of the table DBSCHEMA:
 * absent or {@code X509} for X.509 (the format of xipki), {@code C509} for C509 (the format of
 * xipki-c509). Any other value is rejected.
 *
 * @author Lijun Liao (xipki)
 */
public class DbCertFormat {

  /** The name of the DBSCHEMA entry with the certificate format. */
  public static final String DBSCHEMA_CERTFORMAT = "CERTFORMAT";

  private final CertFormat certFormat;

  public DbCertFormat(CertFormat certFormat) {
    this.certFormat = Args.notNull(certFormat, "certFormat");
  }

  public CertFormat getCertFormat() {
    return certFormat;
  }

  /**
   * Returns the certificate format given by the DBSCHEMA entries.
   *
   * @param dbSchema the entries of the table DBSCHEMA, may be null.
   * @param source description of the database or file, used in the error message.
   * @return the certificate format.
   * @throws IllegalArgumentException if CERTFORMAT has a value other than X509 and C509.
   */
  public static CertFormat detect(Map<String, String> dbSchema, String source) {
    String value = dbSchema == null ? null : dbSchema.get(DBSCHEMA_CERTFORMAT);
    if (value == null || "X509".equals(value)) {
      return CertFormat.X509;
    } else if ("C509".equals(value)) {
      return CertFormat.C509;
    } else {
      throw new IllegalArgumentException("invalid " + DBSCHEMA_CERTFORMAT + " '" + value
          + "' in table DBSCHEMA of " + source + ", expected X509 or C509");
    }
  }

  /**
   * Returns the certificate format given by its name in an export file.
   *
   * @param value the name, null for X509.
   * @param source description of the file, used in the error message.
   * @return the certificate format.
   * @throws IllegalArgumentException if the value is other than X509 and C509.
   */
  public static CertFormat parse(String value, String source) {
    return detect(value == null ? null : Map.of(DBSCHEMA_CERTFORMAT, value), source);
  }

  /**
   * Checks that two certificate formats are equal.
   *
   * @throws IllegalArgumentException if the formats differ.
   */
  public static void assertSameFormat(CertFormat format1, String source1,
                                      CertFormat format2, String source2) {
    if (format1 != format2) {
      throw new IllegalArgumentException("certificate format mismatch: " + source1 + " has "
          + format1 + ", but " + source2 + " has " + format2);
    }
  }

  /**
   * Returns the name of the DBSCHEMA entry with the maximal length of the subject text.
   */
  public String nameMaxLenKey() {
    return "X500NAME_MAXLEN";
  }

  /**
   * Extracts the values stored in the database from the certificate.
   *
   * @param encodedCert the encoded certificate.
   * @param maxNameLen the maximal length of the subject text.
   * @return the values.
   * @throws CertificateException if the certificate could not be parsed.
   */
  public CertDbInfo parseCert(byte[] encodedCert, int maxNameLen)
      throws CertificateException {
    CertVariant cert;
    try {
      cert = CertUtil.parseCert(encodedCert);
    } catch (Exception ex) {
      throw new CertificateException("could not parse certificate: " + ex.getMessage(), ex);
    }

    ExtensionVariant san = cert.getExtension(ExtensionID.subjectAlternativeName);

    boolean ee = cert.basicConstraints() == -1;

    return new CertDbInfo(cert.serialNumber(),
        CertUtil.cutText(cert.subjectText(), maxNameLen),
        cert.subject().fpCanonicalizedName(),
        san == null ? null : FpIdCalculator.hash(san.encodedValue()),
        cert.notBefore(), cert.notAfter(), ee);
  }

  /**
   * Extracts the values stored in the database from the CRL.
   *
   * @param encodedCrl the encoded CRL.
   * @return the values.
   * @throws CRLException if the CRL could not be parsed.
   */
  public CrlDbInfo parseCrl(byte[] encodedCrl) throws CRLException {
    CrlVariant crl = CertUtil.parseCrl(encodedCrl);
    return new CrlDbInfo(crl.crlNumber(), crl.baseCrlNumber(), crl.thisUpdate(),
        crl.nextUpdate(), null);
  }
  /**
   * Encodes the certificates as PEM, the format of the column CERTCHAIN.
   */
  public String encodePemCertificates(byte[][] encodedCerts) {
    PemEncoder.PemLabel pemLabel = certFormat == CertFormat.X509
        ? PemEncoder.PemLabel.CERTIFICATE : PemEncoder.PemLabel.C509_CERTIFICATE;
    return CertUtil.encodePemCertificates(encodedCerts, pemLabel);
  }

  /**
   * Parses the PEM encoded certificates, the format of the column CERTCHAIN.
   *
   * @return the encoded certificates.
   * @throws CertificateException if a certificate could not be parsed.
   */
  public List<byte[]> parsePemCertificates(String pemCerts) throws CertificateException {
    List<CertVariant> certs;
    try {
      certs = CertUtil.listPemCertificates(pemCerts);
    } catch (IOException ex) {
      throw new CertificateException(ex.getMessage(), ex);
    }

    List<byte[]> ret = new ArrayList<>(certs.size());
    for (CertVariant cert : certs) {
      ret.add(cert.getEncoded());
    }
    return ret;
  }

  @Override
  public String toString() {
    return certFormat.name();
  }

}
