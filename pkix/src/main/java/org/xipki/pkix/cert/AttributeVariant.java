// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.Attribute;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.pkix.cert.id.AttributeType;

import java.util.Objects;

/**
 * X.509 or C509 attribute.
 *
 * @author Lijun Liao (xipki)
 */

public class AttributeVariant {

  private final Attribute x509;

  private final C509Attribute c509;

  private AttributeVariant(Attribute x509, C509Attribute c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static AttributeVariant ofX509(Attribute attr) {
    return attr == null ? null : new AttributeVariant(attr, null);
  }

  public static AttributeVariant ofC509(C509Attribute attr) {
    return attr == null ? null : new AttributeVariant(null, attr);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public Attribute x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509Attribute c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public AttributeType type() {
    return x509 != null ? AttributeType.ofOid(x509.getAttrType())
        : AttributeType.ofId(c509.type());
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

    if (!(obj instanceof AttributeVariant)) {
      return false;
    }

    AttributeVariant b = (AttributeVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
