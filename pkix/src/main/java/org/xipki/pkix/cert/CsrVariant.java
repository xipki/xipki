package org.xipki.pkix.cert;

import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.codec.util.Args;
import org.xipki.util.misc.PemEncoder;

import java.util.Objects;

public class CsrVariant {

  private final CertificationRequest x509Csr;

  private final C509CertificationRequest c509Csr;

  public CsrVariant(CertificationRequest x509Csr, C509CertificationRequest c509Csr) {
    this.x509Csr = x509Csr;
    this.c509Csr = c509Csr;
  }

  public static CsrVariant ofX509(CertificationRequest csr) {
    return csr == null ? null : new CsrVariant(csr, null);
  }

  public static CsrVariant ofC509(C509CertificationRequest csr) {
    return csr == null ? null : new CsrVariant(null, csr);
  }

  public boolean hasX509() {
    return x509Csr != null;
  }

  public boolean hasC509() {
    return c509Csr != null;
  }

  public byte[] getEncoded() {
    return (x509Csr != null) ? x509Csr.getEncoded() : c509Csr.getEncoded();
  }

  public CertificationRequest x509Csr() {
    if (x509Csr == null) {
      throw new IllegalStateException("x509Csr is not set");
    }
    return x509Csr;
  }

  public C509CertificationRequest c509Csr() {
    if (c509Csr == null) {
      throw new IllegalStateException("c509Csr is not set");
    }
    return c509Csr;
  }

  public byte[] pemEncode() {
    if (x509Csr != null) {
      return PemEncoder.encode(x509Csr.getEncoded(), PemEncoder.PemLabel.CERTIFICATE_REQUEST);
    } else {
      return PemEncoder.encode(c509Csr.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE_REQUEST);
    }
  }

  @Override
  public int hashCode() {
    return x509Csr != null ? x509Csr.hashCode() : c509Csr.hashCode();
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
    return Objects.equals(x509Csr, b.x509Csr)
        && Objects.equals(c509Csr, b.c509Csr);
  }


}
