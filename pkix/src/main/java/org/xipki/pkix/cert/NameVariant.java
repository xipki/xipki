package org.xipki.pkix.cert;

import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.util.Args;
import org.xipki.util.misc.PemEncoder;

import java.math.BigInteger;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Objects;

public class NameVariant {

  private final X500Name x509Name;

  private final C509Name c509Name;

  private NameVariant(X500Name x509Name, C509Name c509Name) {
    this.x509Name = x509Name;
    this.c509Name = c509Name;
  }

  public static NameVariant ofX509(X500Name name) {
    return name == null ? null : new NameVariant(name, null);
  }

  public static NameVariant ofC509(C509Name name) {
    return name == null ? null : new NameVariant(null, name);
  }

  public boolean hasX509() {
    return x509Name != null;
  }

  public boolean hasC509() {
    return c509Name != null;
  }

  public byte[] getEncoded() {
    return (x509Name != null) ? x509Name.getEncoded() : c509Name.getEncoded();
  }

  public X500Name x509Name() {
    if (x509Name == null) {
      throw new IllegalStateException("x509Name is not set");
    }
    return x509Name;
  }

  public C509Name c509Name() {
    if (c509Name == null) {
      throw new IllegalStateException("c509Name is not set");
    }
    return c509Name;
  }

  public String toString() {
    return x509Name != null ? x509Name.toString() : c509Name.toString();
  }

  @Override
  public int hashCode() {
    return x509Name != null ? x509Name.hashCode() : c509Name.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof NameVariant)) {
      return false;
    }

    NameVariant b = (NameVariant) obj;
    return Objects.equals(x509Name, b.x509Name)
        && Objects.equals(c509Name, b.c509Name);
  }

}
