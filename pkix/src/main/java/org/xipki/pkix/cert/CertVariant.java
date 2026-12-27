package org.xipki.pkix.cert;

import org.xipki.codec.util.Args;
import org.xipki.util.misc.PemEncoder;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.Objects;

public class CertVariant {

  private final X509Cert x509Cert;

  private final C509Cert c509Cert;

  private CertVariant(X509Cert x509Cert, C509Cert c509Cert) {
    this.x509Cert = x509Cert;
    this.c509Cert = c509Cert;
  }

  public static CertVariant ofX509(X509Cert cert) {
    return cert == null ? null : new CertVariant(cert, null);
  }

  public static CertVariant ofC509(C509Cert cert) {
    return cert == null ? null : new CertVariant(null, cert);
  }

  public boolean hasX509() {
    return x509Cert != null;
  }

  public boolean hasC509() {
    return c509Cert != null;
  }

  public boolean hasKeyusage(KeyUsage usage) {
    return (x509Cert != null) ? x509Cert.hasKeyusage(usage) : c509Cert.hasKeyusage(usage);
  }

  public byte[] getEncoded() {
    return (x509Cert != null) ? x509Cert.getEncoded() : c509Cert.getEncoded();
  }

  public PublicKey publicKey() {
    return (x509Cert != null) ? x509Cert.publicKey() : c509Cert.publicKey();
  }

  public byte[] subjectKeyId() {
    return (x509Cert != null) ? x509Cert.subjectKeyId() : c509Cert.subjectKeyId();
  }

  public byte[] authorityKeyId() {
    return (x509Cert != null) ? x509Cert.authorityKeyId() : c509Cert.authorityKeyId();
  }

  public int basicConstraints() {
    return (x509Cert != null) ? x509Cert.basicConstraints() : c509Cert.basicConstraints();
  }

  public X509Cert x509Cert() {
    if (x509Cert == null) {
      throw new IllegalStateException("x509Cert is not set");
    }
    return x509Cert;
  }

  public C509Cert c509Cert() {
    if (c509Cert == null) {
      throw new IllegalStateException("c509Cert is not set");
    }
    return c509Cert;
  }

  public BigInteger serialNumber() {
    return x509Cert != null ? x509Cert.serialNumber() : c509Cert.serialNumber();
  }

  public String serialNumberHex() {
    return x509Cert != null ? x509Cert.serialNumberHex() : c509Cert.serialNumberHex();
  }

  public boolean isSelfSigned() {
    return x509Cert != null ? x509Cert.isSelfSigned() : c509Cert.isSelfSigned();
  }

  public String issuerText() {
    return x509Cert != null ? x509Cert.issuerText() : c509Cert.issuerText();
  }

  public String subjectText() {
    return x509Cert != null ? x509Cert.subjectText() : c509Cert.subjectText();
  }

  public Instant notBefore() {
    return x509Cert != null ? x509Cert.notBefore() : c509Cert.notBefore();
  }

  public Instant notAfter() {
    return x509Cert != null ? x509Cert.notAfter() : c509Cert.notAfter();
  }

  public byte[] pemEncode() {
    if (x509Cert != null) {
      return PemEncoder.encode(x509Cert.getEncoded(), PemEncoder.PemLabel.CERTIFICATE);
    } else {
      return PemEncoder.encode(c509Cert.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE);
    }
  }

  public void verify(PublicKey publicKey)
      throws CertificateException, SignatureException, NoSuchAlgorithmException, InvalidKeyException, NoSuchProviderException {
    if (x509Cert != null) {
      x509Cert.verify(publicKey);
    } else {
      c509Cert.verify(publicKey);
    }
  }

  @Override
  public int hashCode() {
    return x509Cert != null ? x509Cert.hashCode() : c509Cert.hashCode();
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
    return Objects.equals(x509Cert, b.x509Cert)
        && Objects.equals(c509Cert, b.c509Cert);
  }

  @Override
  public String toString() {
    return x509Cert != null ? x509Cert.toString() : c509Cert.toString();
  }

  public String toString(int level) {
    return x509Cert != null ? x509Cert.toString(level) : c509Cert.toString(level);
  }

}
