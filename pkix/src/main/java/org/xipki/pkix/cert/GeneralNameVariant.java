// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.GeneralName;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstGeneralNameTag;

import java.util.Objects;

/**
 * X.509 or C509 general name.
 *
 * @author Lijun Liao (xipki)
 */

public class GeneralNameVariant {

  private final GeneralName x509;

  private final C509GeneralName c509;

  private GeneralNameVariant(GeneralName x509, C509GeneralName c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static GeneralNameVariant ofX509(GeneralName gn) {
    return gn == null ? null : new GeneralNameVariant(gn, null);
  }

  public static GeneralNameVariant ofC509(C509GeneralName gn) {
    return gn == null ? null : new GeneralNameVariant(null, gn);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public GeneralName x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509GeneralName c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  /** Returns the dNSName, or null if this is a name of another type. */
  public String dnsName() {
    if (x509 != null) {
      return x509.getTagNo() == GeneralName.tag_dNSName ? x509.getDNSName().getString() : null;
    } else {
      return c509.tag() == ConstGeneralNameTag.dNSName ? c509.text() : null;
    }
  }

  /** Returns the iPAddress, or null if this is a name of another type. */
  public byte[] ipAddress() {
    if (x509 != null) {
      return x509.getTagNo() == GeneralName.tag_iPAddress
          ? x509.getIPAddress().getOctets() : null;
    } else {
      return c509.tag() == ConstGeneralNameTag.iPAddress ? c509.octets() : null;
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

    if (!(obj instanceof GeneralNameVariant)) {
      return false;
    }

    GeneralNameVariant b = (GeneralNameVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
