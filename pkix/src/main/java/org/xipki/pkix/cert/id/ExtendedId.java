// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.codec.asn1.Asn1Oid;

import java.util.Objects;

/**
 * Identifier with ASN.1 OID and C509 integer.
 *
 * @author Lijun Liao (xipki)
 */

public class ExtendedId {

  private final Asn1Oid oid;

  private final Long longId;

  public ExtendedId(Asn1Oid oid, Long longId) {
    if (oid == null && longId == null) {
      throw new IllegalArgumentException("oid and longId shall not both be null");
    }

    this.oid = oid;
    this.longId = longId;
  }

  public boolean hasOid() {
    return oid != null;
  }

  public boolean hasLongId() {
    return longId != null;
  }

  public Asn1Oid oid() {
    return oid;
  }

  public Asn1Oid nonNullOid() {
    if (oid == null) {
      throw new IllegalStateException("oid is not set");
    }
    return oid;
  }

  public Long longId() {
    return longId;
  }

  public long nonNullLongId() {
    if (longId == null) {
      throw new IllegalStateException("longId is not set");
    }
    return longId;
  }

  @Override
  public int hashCode() {
    return oid != null ? oid.hashCode() * 31 : Long.hashCode(longId);
  }

  public String text() {
    return oid != null ? oid.getId() : Long.toString(longId);
  }

  @Override
  public String toString() {
    return text();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof ExtendedId)) {
      return false;
    }

    ExtendedId b = (ExtendedId) obj;
    return Objects.equals(oid, b.oid) && Objects.equals(longId, b.longId);
  }

}
