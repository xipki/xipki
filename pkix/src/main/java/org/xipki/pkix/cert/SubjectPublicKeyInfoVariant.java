package org.xipki.pkix.cert;

import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.util.Objects;

public class SubjectPublicKeyInfoVariant {

  private final SubjectPublicKeyInfo x509;

  private final C509SubjectPublicKeyInfo c509;

  public SubjectPublicKeyInfoVariant(SubjectPublicKeyInfo x509, C509SubjectPublicKeyInfo c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static SubjectPublicKeyInfoVariant ofX509(SubjectPublicKeyInfo spki) {
    return spki == null ? null : new SubjectPublicKeyInfoVariant(spki, null);
  }

  public static SubjectPublicKeyInfoVariant ofC509(C509SubjectPublicKeyInfo spki) {
    return spki == null ? null : new SubjectPublicKeyInfoVariant(null, spki);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public SubjectPublicKeyInfo x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509SubjectPublicKeyInfo c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof SubjectPublicKeyInfoVariant)) {
      return false;
    }

    SubjectPublicKeyInfoVariant b = (SubjectPublicKeyInfoVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }
}
