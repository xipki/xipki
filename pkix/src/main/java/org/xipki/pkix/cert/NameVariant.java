// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.X509Util;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * X.509 or C509 name.
 *
 * @author Lijun Liao (xipki)
 */

public class NameVariant {

  private final X500Name x509;

  private final C509Name c509;

  private NameVariant(X500Name x509, C509Name c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static NameVariant ofX509(X500Name name) {
    return name == null ? null : new NameVariant(name, null);
  }

  public static NameVariant ofX509(String name) {
    return name == null ? null : new NameVariant(new X500Name(name), null);
  }

  public static NameVariant ofC509(C509Name name) {
    return name == null ? null : new NameVariant(null, name);
  }

  public static NameVariant ofC509(String name) {
    return name == null ? null : new NameVariant(null, new C509Name(name));
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public byte[] getEncoded() {
    return (x509 != null) ? x509.getEncoded() : c509.getEncoded();
  }

  public X500Name x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509Name is not set");
    }
    return x509;
  }

  public C509Name c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509Name is not set");
    }
    return c509;
  }

  public String canonicalizedName() {
    return x509 != null ? X509Util.canonicalizeName(x509)
        : C509Util.canonicalizeName(c509);
  }

  public boolean hasAttribute(RDNAttributeType type) {
    if (type.id().hasOid() && x509 != null) {
      return x509.hasRDN(type.id().nonNullOid());
    } else if (type.id().hasLongId() && c509 != null) {
      return c509.hasAttribute(type.id().nonNullLongId());
    } else {
      return false;
    }
  }

  public int size() {
    return x509 != null ? x509.size() : c509.size();
  }

  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  public static NameVariant of(CertFormat format, String name) {
    return format == CertFormat.C509 ? ofC509(name) : ofX509(name);
  }

  public static NameVariant parse(CertFormat format, byte[] encoded) throws CodecException {
    return format == CertFormat.C509 ? ofC509(C509Name.parse(encoded))
        : ofX509(X500Name.fromEncoded(encoded));
  }

  /**
   * Returns the text of the first attribute commonName, or null if the name has no such
   * attribute.
   */
  public String commonName() {
    return x509 != null ? X509Util.getCommonName(x509) : C509Util.getCommonName(c509);
  }

  /** Returns the types of the attributes. */
  public Set<RDNAttributeType> attributeTypes() {
    Set<RDNAttributeType> types = new HashSet<>();
    if (x509 != null) {
      for (Asn1Oid oid : x509.getAttributeTypes()) {
        types.add(RDNAttributeType.ofOid(oid));
      }
    } else {
      for (long id : c509.attributeTypes()) {
        types.add(RDNAttributeType.ofId(id));
      }
    }
    return types;
  }

  /** Returns the number of RDNs with the given attribute type. */
  public int attributeCount(RDNAttributeType type) {
    if (x509 != null) {
      return type.id().hasOid() ? x509.getRDNs(type.id().nonNullOid()).size() : 0;
    }

    C509RdnAttribute[] attrs = type.id().hasLongId()
        ? c509.getAttribute(type.id().nonNullLongId()) : null;
    return attrs == null ? 0 : attrs.length;
  }

  /**
   * Returns the texts of the RDNs with the given attribute type, an empty list if there is none.
   * For a multi-valued RDN it is the text of its first attribute.
   */
  public List<String> attributeTexts(RDNAttributeType type) {
    List<String> texts = new ArrayList<>(1);
    if (x509 != null) {
      if (type.id().hasOid()) {
        for (RDN rdn : x509.getRDNs(type.id().nonNullOid())) {
          texts.add(X509Util.rdnValueToString(rdn.getFirst().getValue()));
        }
      }
    } else if (type.id().hasLongId()) {
      C509RdnAttribute[] attrs = c509.getAttribute(type.id().nonNullLongId());
      if (attrs != null) {
        for (C509RdnAttribute attr : attrs) {
          texts.add(attr.attributeValueAsText());
        }
      }
    }
    return texts;
  }

  /** Returns the text of each RDN, in the form of {@link #nameText()}. */
  public List<String> rdnTexts() {
    List<String> texts = new ArrayList<>(size());
    if (x509 != null) {
      for (RDN rdn : x509.getRDNs()) {
        texts.add(X509Util.nameText(new X500Name(rdn)));
      }
    } else {
      for (C509RdnAttribute attr : c509.getAttributes()) {
        texts.add(C509Util.nameText(new C509Name(attr)));
      }
    }
    return texts;
  }

  /** Returns the name without the RDNs with blank text, this name if there is no such RDN. */
  public NameVariant removeEmptyRdns() {
    if (x509 != null) {
      List<RDN> rdns = new ArrayList<>(size());
      for (RDN rdn : x509.getRDNs()) {
        if (!StringUtil.isBlank(X509Util.rdnValueToString(rdn.getFirst().getValue()))) {
          rdns.add(rdn);
        }
      }
      return rdns.size() == size() ? this : ofX509(new X500Name(rdns.toArray(new RDN[0])));
    } else {
      List<C509RdnAttribute> rdns = new ArrayList<>(size());
      for (C509RdnAttribute attr : c509.getAttributes()) {
        if (!StringUtil.isBlank(attr.attributeValueAsText())) {
          rdns.add(attr);
        }
      }
      return rdns.size() == size() ? this : ofC509(new C509Name(rdns));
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

    if (!(obj instanceof NameVariant)) {
      return false;
    }

    NameVariant b = (NameVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

  public long fpCanonicalizedName() {
    return x509 != null ? X509Util.fpCanonicalizedName(x509) : C509Util.fpCanonicalizedName(c509);
  }

  public String nameText() {
    return x509 != null ? X509Util.nameText(x509) : C509Util.nameText(c509);
  }

  public String cutNameText(int maxLen) {
    return x509 != null ? X509Util.cutNameText(x509, maxLen)
        : C509Util.cutNameText(c509, maxLen);
  }

}
