// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db;

import org.xipki.ca.mgmt.db.c509.C509DbCertFormat;
import org.xipki.ca.mgmt.db.x509.X509DbCertFormat;
import org.xipki.pkix.cert.CertFormat;

import java.security.cert.CRLException;
import java.security.cert.CertificateException;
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
public abstract class DbCertFormat {

  /** The name of the DBSCHEMA entry with the certificate format. */
  public static final String DBSCHEMA_CERTFORMAT = "CERTFORMAT";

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

  public static DbCertFormat of(CertFormat format) {
    switch (format) {
      case X509:
        return X509DbCertFormat.INSTANCE;
      case C509:
        return C509DbCertFormat.INSTANCE;
      default:
        throw new IllegalArgumentException("unknown certificate format " + format);
    }
  }

  public abstract CertFormat format();

  /**
   * Returns the name of the DBSCHEMA entry with the maximal length of the subject text.
   */
  public abstract String nameMaxLenKey();

  /**
   * Whether the table CERT has the column RIT (revocation invalidity time).
   */
  public abstract boolean hasRevInvTimeColumn();

  /**
   * Whether the table CRL of the CA database has the column CRLINFO.
   */
  public abstract boolean hasCrlInfoColumn();

  /**
   * Extracts the values stored in the database from the certificate.
   *
   * @param encodedCert the encoded certificate.
   * @param maxNameLen the maximal length of the subject text.
   * @return the values.
   * @throws CertificateException if the certificate could not be parsed.
   */
  public abstract CertDbInfo parseCert(byte[] encodedCert, int maxNameLen)
      throws CertificateException;

  /**
   * Extracts the values stored in the database from the CRL.
   *
   * @param encodedCrl the encoded CRL.
   * @return the values.
   * @throws CRLException if the CRL could not be parsed.
   */
  public abstract CrlDbInfo parseCrl(byte[] encodedCrl) throws CRLException;

  /**
   * Encodes the certificates as PEM, the format of the column CERTCHAIN.
   */
  public abstract String encodePemCertificates(byte[][] encodedCerts);

  /**
   * Parses the PEM encoded certificates, the format of the column CERTCHAIN.
   *
   * @return the encoded certificates.
   * @throws CertificateException if a certificate could not be parsed.
   */
  public abstract List<byte[]> parsePemCertificates(String pemCerts) throws CertificateException;

  @Override
  public String toString() {
    return format().name();
  }

}
