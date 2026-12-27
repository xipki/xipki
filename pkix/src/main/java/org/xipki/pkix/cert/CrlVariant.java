package org.xipki.pkix.cert;

import org.xipki.codec.util.Args;
import org.xipki.util.misc.PemEncoder;

import java.math.BigInteger;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Objects;

public class CrlVariant {

  private final X509Crl x509Crl;

  private final C509Crl c509Crl;

  private CrlVariant(X509Crl x509Crl, C509Crl c509Crl) {
    this.x509Crl = x509Crl;
    this.c509Crl = c509Crl;
  }

  public static CrlVariant ofX509(X509Crl crl) {
    return crl == null ? null : new CrlVariant(crl, null);
  }

  public static CrlVariant ofC509(C509Crl crl) {
    return crl == null ? null : new CrlVariant(null, crl);
  }

  public boolean hasX509() {
    return x509Crl != null;
  }

  public boolean hasC509() {
    return c509Crl != null;
  }

  public byte[] getEncoded() {
    return (x509Crl != null) ? x509Crl.getEncoded() : c509Crl.getEncoded();
  }

  public X509Crl x509Crl() {
    if (x509Crl == null) {
      throw new IllegalStateException("x509Crl is not set");
    }
    return x509Crl;
  }

  public C509Crl c509Crl() {
    if (c509Crl == null) {
      throw new IllegalStateException("c509Crl is not set");
    }
    return c509Crl;
  }

  public BigInteger crlNumber() {
    return x509Crl != null ? x509Crl.crlNumber() : c509Crl.crlNumber();
  }

  public BigInteger baseCrlNumber() {
    return x509Crl != null ? x509Crl.baseCrlNumber() : c509Crl.baseCrlNumber();
  }

  public String issuerText() {
    return x509Crl != null ? x509Crl.issuer().toString() : c509Crl.issuer().toString();
  }

  public Instant thisUpdate() {
    return x509Crl != null ? x509Crl.thisUpdate() : c509Crl.thisUpdate();
  }

  public Instant nextUpdate() {
    return x509Crl != null ? x509Crl.nextUpdate() : c509Crl.nextUpdate();
  }

  public byte[] pemEncode() {
    if (x509Crl != null) {
      return PemEncoder.encode(x509Crl.getEncoded(), PemEncoder.PemLabel.X509_CRL);
    } else {
      return PemEncoder.encode(c509Crl.getEncoded(), PemEncoder.PemLabel.C509_CRL);
    }
  }


  @Override
  public int hashCode() {
    return x509Crl != null ? x509Crl.hashCode() : c509Crl.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof CrlVariant)) {
      return false;
    }

    CrlVariant b = (CrlVariant) obj;
    return Objects.equals(x509Crl, b.x509Crl)
        && Objects.equals(c509Crl, b.c509Crl);
  }

}
