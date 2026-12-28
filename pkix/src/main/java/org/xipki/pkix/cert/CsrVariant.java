// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.Attribute;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.ExtendedId;
import org.xipki.util.misc.PemEncoder;

import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * X.509 (PKCS#10) or C509 certificate signing request.
 *
 * @author Lijun Liao (xipki)
 */

public class CsrVariant {

  private final X509CertificationRequest x509;

  private final C509CertificationRequest c509;

  private CsrVariant(X509CertificationRequest x509, C509CertificationRequest c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static CsrVariant ofX509(X509CertificationRequest csr) {
    return csr == null ? null : new CsrVariant(csr, null);
  }

  public static CsrVariant ofC509(C509CertificationRequest csr) {
    return csr == null ? null : new CsrVariant(null, csr);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public AttributeVariant getAttribute(AttributeType id) {
    ExtendedId eid = id.id();
    if (x509 != null) {
      if (!eid.hasOid()) {
        return null;
      }
      Attribute attr = x509.getFirstAttribute(eid.nonNullOid());
      return attr == null ? null : AttributeVariant.ofX509(attr);
    } else {
      if (!eid.hasLongId()) {
        return null;
      }
      C509Attribute attr = c509.getFirstAttribute(eid.nonNullLongId());
      return attr == null ? null : AttributeVariant.ofC509(attr);
    }
  }

  public NameVariant subject() {
    return (x509 != null) ? NameVariant.ofX509(x509.getSubject())
        : NameVariant.ofC509(c509.subject());
  }

  public SubjectPublicKeyInfoVariant subjectPKInfo() {
    return (x509 != null) ? SubjectPublicKeyInfoVariant.ofX509(x509.getSubjectPKInfo())
        : SubjectPublicKeyInfoVariant.ofC509(c509.subjectPublicKey());
  }

  public ExtensionsVariant extensionRequest() {
    return (x509 != null) ? ExtensionsVariant.ofX509(x509.getExtensionRequest())
        : ExtensionsVariant.ofC509(c509.requestedExtensions());
  }

  /**
   * Returns the signature algorithm of the CSR.
   * @return the signature algorithm.
   * @throws NoSuchAlgorithmException if the algorithm is not supported.
   */
  public SignAlgo signAlgo() throws NoSuchAlgorithmException {
    return x509 != null ? SignAlgo.ofAlgorithmIdentifier(x509.getSignatureAlgorithm())
        : SignAlgo.ofC509AlgorithmIdentifier(c509.signatureAlgorithm());
  }

  public byte[] getEncoded() {
    return (x509 != null) ? x509.getEncoded() : c509.getEncoded();
  }

  public X509CertificationRequest x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509Csr is not set");
    }
    return x509;
  }

  public C509CertificationRequest c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509Csr is not set");
    }
    return c509;
  }

  public byte[] pemEncode() {
    if (x509 != null) {
      return PemEncoder.encode(x509.getEncoded(), PemEncoder.PemLabel.CERTIFICATE_REQUEST);
    } else {
      return PemEncoder.encode(c509.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE_REQUEST);
    }
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof CsrVariant)) {
      return false;
    }

    CsrVariant b = (CsrVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
