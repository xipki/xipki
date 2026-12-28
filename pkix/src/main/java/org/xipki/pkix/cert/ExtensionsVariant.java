// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.id.ExtendedId;
import org.xipki.pkix.cert.id.ExtensionID;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * X.509 or C509 extensions.
 *
 * @author Lijun Liao (xipki)
 */

public class ExtensionsVariant {

  private final Extensions x509;

  private final C509Extensions c509;

  private ExtensionsVariant(Extensions x509, C509Extensions c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static ExtensionsVariant ofX509(Extensions extns) {
    return extns == null ? null : new ExtensionsVariant(extns, null);
  }

  public static ExtensionsVariant ofC509(C509Extensions extns) {
    return extns == null ? null : new ExtensionsVariant(null, extns);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public Extensions x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509Extensions c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public List<ExtensionID> getExtensionIDs() {
    int size = x509 != null ? x509.size() : c509.size();
    List<ExtensionID> r = new ArrayList<>(size);
    if (x509 != null) {
      for (int i = 0; i < size; i++) {
        r.add(ExtensionID.ofOid(x509.get(i).getExtnId()));
      }
    } else {
      for (int i = 0; i < size; i++) {
        r.add(ExtensionID.ofId(c509.asList().get(i).id()));
      }
    }
    return r;
  }

  public ExtensionVariant getExtension(ExtensionID id) {
    return getExtension(id.id());
  }

  public static ExtensionsVariant of(CertFormat format, Collection<ExtensionVariant> extns) {
    if (format == CertFormat.C509) {
      List<C509Extension> list = new ArrayList<>(extns.size());
      for (ExtensionVariant extn : extns) {
        list.add(extn.c509());
      }
      return ofC509(new C509Extensions(list));
    } else {
      List<Extension> list = new ArrayList<>(extns.size());
      for (ExtensionVariant extn : extns) {
        list.add(extn.x509());
      }
      return ofX509(new Extensions(list));
    }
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

    if (!(obj instanceof ExtensionsVariant)) {
      return false;
    }

    ExtensionsVariant b = (ExtensionsVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

  public ExtensionVariant getExtension(ExtendedId id) {
    if (x509 != null) {
      if (!id.hasOid()) {
        return null;
      }
      Extension extn = x509.getExtension(id.nonNullOid());
      return extn == null ? null : ExtensionVariant.ofX509(extn);
    } else {
      if (!id.hasLongId()) {
        return null;
      }
      C509Extension extn = c509.get(id.nonNullLongId());
      return extn == null ? null : ExtensionVariant.ofC509(extn);
    }
  }

}
