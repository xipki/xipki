// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api;

import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.exception.PkixException;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Public CA Info.
 *
 * @author Lijun Liao (xipki)
 */
public class PublicCaInfo {

  /**
   * Key in the extraControl of a CA to specify the SubjectAltName of the CA, corresponding to
   * the extension SubjectAltName of the CA certificate. It is used as the IssuerAltName of the
   * certificates issued by the CA. The value is a list of GeneralName entries in the form
   * [tag]value, separated by '|'. If present, it overrides the SubjectAltName of the CA
   * certificate.
   */
  public static final String EXTRA_CONTROL_SAN = "SAN";

  private static final char SAN_SEPARATOR = '|';

  private final NameVariant subject;

  private final String c14nSubject;

  private final byte[] subjectKeyIdentifier;

  private final AltNameVariant subjectAltName;

  private final NameVariant issuer;

  private final BigInteger serialNumber;

  private final CertVariant caCert;

  private CertVariant crlSignerCert;

  private final CaUris caUris;

  private final ConfPairs extraControl;

  public PublicCaInfo(CertVariant caCert, CaUris caUris, ConfPairs extraControl) {
    this.caCert = Args.notNull(caCert, "caCert");
    this.caUris = (caUris == null) ? CaUris.EMPTY_INSTANCE : caUris;
    this.serialNumber = caCert.serialNumber();
    this.subjectKeyIdentifier = caCert.subjectKeyId();
    this.extraControl = extraControl;
    this.issuer = caCert.issuer();
    this.subject = caCert.subject();
    this.subjectAltName = subjectAltName(caCert.hasC509() ? CertFormat.C509 : CertFormat.X509,
        extraControl, caCert.subjectAltNames());
    this.c14nSubject = this.subject.canonicalizedName();
  } // constructor

  public PublicCaInfo(
      NameVariant subject, NameVariant issuer, BigInteger serialNumber,
      AltNameVariant subjectAltName, byte[] subjectKeyIdentifier,
      CaUris caUris, ConfPairs extraControl) {
    this.subject = Args.notNull(subject, "subject");
    this.issuer = Args.notNull(issuer, "issuer");
    this.serialNumber = Args.notNull(serialNumber, "serialNumber");
    this.caUris = (caUris == null) ? CaUris.EMPTY_INSTANCE : caUris;

    this.caCert = null;
    this.c14nSubject = subject.canonicalizedName();

    this.subjectKeyIdentifier = (subjectKeyIdentifier == null) ? null
        : Arrays.copyOf(subjectKeyIdentifier, subjectKeyIdentifier.length);

    this.subjectAltName = subjectAltName(subject.hasC509() ? CertFormat.C509 : CertFormat.X509,
        extraControl, subjectAltName);
    this.extraControl = extraControl;
  } // constructor

  private static AltNameVariant subjectAltName(
      CertFormat format, ConfPairs extraControl, AltNameVariant certSubjectAltName) {
    AltNameVariant configured;
    try {
      configured = parseSubjectAltName(format, extraControl);
    } catch (PkixException ex) {
      throw new IllegalArgumentException("invalid extraControl "
          + EXTRA_CONTROL_SAN + ": " + ex.getMessage(), ex);
    }
    return configured != null ? configured : certSubjectAltName;
  }

  /**
   * Parses the SubjectAltName of the CA specified in the extraControl of the CA.
   *
   * @param format the certificate format of the CA.
   * @param extraControl the extraControl, may be {@code null}.
   * @return the SubjectAltName, or {@code null} if not specified.
   * @throws PkixException if the value is invalid.
   */
  public static AltNameVariant parseSubjectAltName(CertFormat format, ConfPairs extraControl)
      throws PkixException {
    if (extraControl == null) {
      return null;
    }

    String value = extraControl.value(EXTRA_CONTROL_SAN);
    if (value == null) {
      return null;
    }

    List<String> entries = new ArrayList<>();
    int start = 0;
    while (start <= value.length()) {
      int idx = value.indexOf(SAN_SEPARATOR, start);
      if (idx == -1) {
        idx = value.length();
      }

      String entry = value.substring(start, idx).trim();
      if (!entry.isEmpty()) {
        entries.add(entry);
      }
      start = idx + 1;
    }

    if (entries.isEmpty()) {
      throw new PkixException("no GeneralName is specified");
    }

    try {
      return AltNameVariant.of(format, entries);
    } catch (RuntimeException ex) {
      throw new PkixException(ex.getMessage(), ex);
    }
  }

  /**
   * Returns the CA URIs.
   * @return non-null CaUris.
   */
  public CaUris caUris() {
    return caUris;
  }

  public CertVariant crlSignerCert() {
    return crlSignerCert;
  }

  public void setCrlSignerCert(CertVariant crlSignerCert) {
    this.crlSignerCert = caCert.equals(crlSignerCert) ? null : crlSignerCert;
  }

  public NameVariant subject() {
    return subject;
  }

  public NameVariant issuer() {
    return issuer;
  }

  public String c14nSubject() {
    return c14nSubject;
  }

  /**
   * Returns the SubjectAltName of the CA: the value configured in the extraControl (key
   * {@link #EXTRA_CONTROL_SAN}) if present, otherwise the extension SubjectAltName of the
   * CA certificate.
   * @return the SubjectAltName, may be {@code null}.
   */
  public AltNameVariant subjectAltName() {
    return subjectAltName;
  }

  public byte[] subjectKeyIdentifier() {
    return (subjectKeyIdentifier == null) ? null
        : Arrays.copyOf(subjectKeyIdentifier, subjectKeyIdentifier.length);
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  public CertVariant caCert() {
    return caCert;
  }

  public ConfPairs extraControl() {
    return extraControl;
  }

}
