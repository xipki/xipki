// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.AccessDescription;
import org.xipki.asn1.x509.Extension;
import org.xipki.c509.ext.C509AccessDescription;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509InfoAccess;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.X509OIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.id.ExtendedId;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.misc.PemEncoder;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * X.509 or C509 certificate.
 *
 * @author Lijun Liao (xipki)
 */

public class CertVariant {

  private final X509Cert x509;

  private final C509Cert c509;

  private CertVariant(X509Cert x509, C509Cert c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static CertVariant ofX509(X509Cert cert) {
    return cert == null ? null : new CertVariant(cert, null);
  }

  public static CertVariant ofC509(C509Cert cert) {
    return cert == null ? null : new CertVariant(null, cert);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public ExtensionsVariant getExtensions() {
    return x509 != null ? ExtensionsVariant.ofX509(x509.getCert().getExtensions())
        : ExtensionsVariant.ofC509(c509.getCert().extensions());
  }

  public ExtensionVariant getExtension(ExtensionID id) {
    ExtendedId eid = id.id();
    if (x509 != null) {
      if (!eid.hasOid()) {
        return null;
      }
      Extension extn = x509.getCert().getExtension(eid.nonNullOid());
      return extn == null ? null : ExtensionVariant.ofX509(extn);
    } else {
      if (!eid.hasLongId()) {
        return null;
      }
      C509Extension extn = c509.getCert().getExtension(eid.nonNullLongId());
      return extn == null ? null : ExtensionVariant.ofC509(extn);
    }
  }

  public boolean hasKeyusage(KeyUsage usage) {
    return (x509 != null) ? x509.hasKeyusage(usage) : c509.hasKeyusage(usage);
  }

  public byte[] getEncoded() {
    return (x509 != null) ? x509.getEncoded() : c509.getEncoded();
  }

  public PublicKey publicKey() {
    return (x509 != null) ? x509.publicKey() : c509.publicKey();
  }

  public SubjectPublicKeyInfoVariant subjectPublicKeyInfo() {
    return (x509 != null)
        ? SubjectPublicKeyInfoVariant.ofX509(x509.subjectPublicKeyInfo())
        : SubjectPublicKeyInfoVariant.ofC509(c509.subjectPublicKeyInfo());
  }

  public byte[] subjectKeyId() {
    return (x509 != null) ? x509.subjectKeyId() : c509.subjectKeyId();
  }

  public byte[] authorityKeyId() {
    return (x509 != null) ? x509.authorityKeyId() : c509.authorityKeyId();
  }

  public int basicConstraints() {
    return (x509 != null) ? x509.basicConstraints() : c509.basicConstraints();
  }

  public boolean isCA() {
    return basicConstraints() >= 0;
  }

  public X509Cert x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509Cert c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public BigInteger serialNumber() {
    return x509 != null ? x509.serialNumber() : c509.serialNumber();
  }

  public String serialNumberHex() {
    return x509 != null ? x509.serialNumberHex() : c509.serialNumberHex();
  }

  public boolean isSelfSigned() {
    return x509 != null ? x509.isSelfSigned() : c509.isSelfSigned();
  }

  public String issuerText() {
    return x509 != null ? x509.issuerText() : c509.issuerText();
  }

  public String subjectText() {
    return x509 != null ? x509.subjectText() : c509.subjectText();
  }

  public Instant notBefore() {
    return x509 != null ? x509.notBefore() : c509.notBefore();
  }

  public Instant notAfter() {
    return x509 != null ? x509.notAfter() : c509.notAfter();
  }

  public NameVariant issuer() {
    return x509 != null ? NameVariant.ofX509(x509.issuer())
        : NameVariant.ofC509(c509.issuer());
  }

  public NameVariant subject() {
    return x509 != null ? NameVariant.ofX509(x509.subject())
        : NameVariant.ofC509(c509.subject());
  }

  public AltNameVariant subjectAltNames() {
    return x509 != null ? AltNameVariant.ofX509(x509.subjectAltNames())
        : AltNameVariant.ofC509(c509.subjectAltNames());
  }

  /**
   * Returns the URLs of the OCSP responders in the extension authorityInfoAccess.
   * @return the URLs, an empty list if there is none.
   */
  public List<String> ocspUrls() {
    List<String> urls = new ArrayList<>(1);
    if (x509 != null) {
      Extension extn = x509.getCert().getTBSCertificate()
          .getExtension(ExtensionOIDs.authorityInfoAccess);
      if (extn != null) {
        for (AccessDescription ad : extn.getAuthorityInfoAccess()) {
          String uri = ad.getAccessLocation().uri();
          if (uri != null && ad.getAccessMethod().equals(X509OIDs.id_ad_ocsp)) {
            urls.add(uri);
          }
        }
      }
    } else {
      C509Extension extn = c509.getCert().getExtension(ConstExtensionId.authorityInfoAccess);
      if (extn != null) {
        for (C509AccessDescription ad : extn.value(C509InfoAccess.class).entries()) {
          if (ad.method() == ConstAccessMethod.ocsp && ad.uri() != null) {
            urls.add(ad.uri());
          }
        }
      }
    }
    return urls;
  }

  public byte[] pemEncode() {
    if (x509 != null) {
      return PemEncoder.encode(x509.getEncoded(), PemEncoder.PemLabel.CERTIFICATE);
    } else {
      return PemEncoder.encode(c509.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE);
    }
  }

  public void verify(PublicKey publicKey)
      throws CertificateException, SignatureException, NoSuchAlgorithmException,
      InvalidKeyException, NoSuchProviderException {
    if (x509 != null) {
      x509.verify(publicKey);
    } else {
      c509.verify(publicKey);
    }
  }

  public CertFormat certFormat() {
    return x509 != null ? CertFormat.X509 : CertFormat.C509;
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

    if (!(obj instanceof CertVariant)) {
      return false;
    }

    CertVariant b = (CertVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

  @Override
  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  public String toString(int level) {
    return x509 != null ? x509.toString(level) : c509.toString(level);
  }

}
