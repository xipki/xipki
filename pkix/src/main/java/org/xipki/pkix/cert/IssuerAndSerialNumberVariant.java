// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.cms.IssuerAndSerialNumber;
import org.xipki.c509.name.C509IssuerAndSerialNumber;

import java.math.BigInteger;
import java.util.Objects;

/**
 * X.509 or C509 attribute.
 *
 * @author Lijun Liao (xipki)
 */

public class IssuerAndSerialNumberVariant {

  private final IssuerAndSerialNumber x509;

  private final C509IssuerAndSerialNumber c509;

  private IssuerAndSerialNumberVariant(IssuerAndSerialNumber x509, C509IssuerAndSerialNumber c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public IssuerAndSerialNumberVariant(NameVariant issuer, BigInteger serialNumber) {
    if (issuer.hasX509()) {
      this.x509 = new IssuerAndSerialNumber(issuer.x509(), serialNumber);
      this.c509 = null;
    } else {
      this.x509 = null;
      this.c509 = new C509IssuerAndSerialNumber(issuer.c509(), serialNumber);
    }
  }

  public static IssuerAndSerialNumberVariant ofX509(IssuerAndSerialNumber isn) {
    return isn == null ? null : new IssuerAndSerialNumberVariant(isn, null);
  }

  public static IssuerAndSerialNumberVariant ofC509(C509IssuerAndSerialNumber isn) {
    return isn == null ? null : new IssuerAndSerialNumberVariant(null, isn);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public IssuerAndSerialNumber x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509IssuerAndSerialNumber c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public NameVariant issuer() {
    return x509 != null ? NameVariant.ofX509(x509.getIssuer())
        : NameVariant.ofC509(c509.issuer());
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

    if (!(obj instanceof IssuerAndSerialNumberVariant)) {
      return false;
    }

    IssuerAndSerialNumberVariant b = (IssuerAndSerialNumberVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
