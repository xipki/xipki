// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.CollectionUtil;

import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * Issuer information.
 *
 * @author Lijun Liao (xipki)
 */
public class IssuerInfo {

  private final Set<String> caIssuerUrls;

  private final Set<String> ocspUrls;

  private final Set<String> crlUrls;

  private final Set<String> deltaCrlUrls;

  private final CertVariant cert;

  private final boolean cutoffNotAfter;

  private final AltNameVariant subjectAltName;

  public IssuerInfo(
      List<String> caIssuerUrls, List<String> ocspUrls, List<String> crlUrls,
      List<String> deltaCrlUrls, byte[] certBytes, boolean cutoffNotAfter)
      throws CertificateException {
    this(caIssuerUrls, ocspUrls, crlUrls, deltaCrlUrls, certBytes, cutoffNotAfter, null);
  }

  /**
   * Constructor.
   *
   * @param caIssuerUrls the CA issuer URLs.
   * @param ocspUrls the OCSP URLs.
   * @param crlUrls the CRL URLs.
   * @param deltaCrlUrls the delta CRL URLs.
   * @param certBytes the issuer certificate.
   * @param cutoffNotAfter whether the notAfter is cut off by the issuer's notAfter.
   * @param subjectAltName the SubjectAltName of the issuer, as configured in the extraControl
   *        of the CA. If {@code null}, the extension SubjectAltName of the issuer certificate
   *        is used.
   * @throws CertificateException if the certificate cannot be parsed.
   */
  public IssuerInfo(
      List<String> caIssuerUrls, List<String> ocspUrls, List<String> crlUrls,
      List<String> deltaCrlUrls, byte[] certBytes, boolean cutoffNotAfter,
      AltNameVariant subjectAltName) throws CertificateException {
    Args.notNull(certBytes, "certBytes");
    this.subjectAltName = subjectAltName;

    this.cutoffNotAfter = cutoffNotAfter;
    this.caIssuerUrls = CollectionUtil.isEmpty(caIssuerUrls) ? null : Set.copyOf(caIssuerUrls);
    this.ocspUrls     = CollectionUtil.isEmpty(ocspUrls) ? null : Set.copyOf(ocspUrls);
    this.crlUrls      = CollectionUtil.isEmpty(crlUrls) ? null : Set.copyOf(crlUrls);
    this.deltaCrlUrls = CollectionUtil.isEmpty(deltaCrlUrls) ? null : Set.copyOf(deltaCrlUrls);
    this.cert = CertUtil.parseCert(certBytes);
  } // constructor

  public Set<String> getCaIssuerUrls() {
    return caIssuerUrls;
  }

  public Set<String> getOcspUrls() {
    return ocspUrls;
  }

  public Set<String> getCrlUrls() {
    return crlUrls;
  }

  public Set<String> getDeltaCrlUrls() {
    return deltaCrlUrls;
  }

  /**
   * Returns the SubjectAltName of the issuer, expected as IssuerAltName.
   * @return the encoded value: the configured value if present, otherwise the value of the
   *         extension SubjectAltName of the issuer certificate. {@code null} if none.
   */
  public byte[] getSubjectAltName() {
    if (subjectAltName != null) {
      return subjectAltName.hasC509() ? subjectAltName.c509().getEncoded()
          : subjectAltName.x509().getEncoded();
    }

    ExtensionVariant extn = cert.getExtension(ExtensionID.subjectAlternativeName);
    return extn == null ? null : extn.encodedValue();
  }

  public CertVariant getCert() {
    return cert;
  }

  public byte[] getSubjectKeyIdentifier() {
    return cert.subjectKeyId();
  }

  public boolean isCutoffNotAfter() {
    return cutoffNotAfter;
  }

  public Instant getCaNotBefore() {
    return cert.notBefore();
  }

  public Instant getCaNotAfter() {
    return cert.notAfter();
  }

}
