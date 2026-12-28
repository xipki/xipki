// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.Extension;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509BasicConstraints;
import org.xipki.c509.ext.C509ExtKeyUsageSyntax;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509KeyUsage;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;

import java.util.Objects;

/**
 * X.509 or C509 extension.
 *
 * @author Lijun Liao (xipki)
 */

public class ExtensionVariant {

  private final Extension x509;

  private final C509Extension c509;

  private ExtensionVariant(Extension x509, C509Extension c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static ExtensionVariant ofX509(Extension extn) {
    return extn == null ? null : new ExtensionVariant(extn, null);
  }

  public static ExtensionVariant ofC509(C509Extension extn) {
    return extn == null ? null : new ExtensionVariant(null, extn);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public Extension x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509Extension c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public boolean isCritical() {
    return x509 != null ? x509.isCritical() : c509.isCritical();
  }

  public ExtensionValueVariant value() throws CodecException {
    if (x509 == null) {
      return ExtensionValueVariant.ofC509(c509.value());
    }

    // a value already parsed by the Extension is not decoded again. The encoding of the
    // value is built anew (DER), the encoded value may be BER.
    Asn1Encodable parsed = x509.parsedValue();
    return ExtensionValueVariant.ofX509(parsed != null ? parsed.toAsn1Primitive()
        : Asn1Util.readAsn1Object(x509.extnValue()));
  }

  /** Returns the encoded value, without the ID and the criticality. */
  public byte[] encodedValue() {
    return x509 != null ? x509.extnValue() : c509.value().getEncoded();
  }

  /** Returns the value of this extension, which must be a SubjectAltName. */
  public AltNameVariant subjectAltName() {
    return x509 != null ? AltNameVariant.ofX509(x509.getSubjectAlternativeName())
        : AltNameVariant.ofC509((C509AltName) c509.value());
  }

  /** Whether this extension, which must be a BasicConstraints, is that of a CA. */
  public boolean isCa() {
    return x509 != null ? x509.getBasicConstraints().isCA()
        : ((C509BasicConstraints) c509.value()).isCA();
  }

  /** Returns the path length of this extension, which must be a BasicConstraints, or null. */
  public Integer pathLenConstraint() {
    return x509 != null ? x509.getBasicConstraints().pathLenConstraint()
        : ((C509BasicConstraints) c509.value()).pathLen();
  }

  /** Whether this extension, which must be a KeyUsage, has the given usage. */
  public boolean hasKeyUsage(KeyUsage usage) {
    return x509 != null ? x509.getKeyUsage().hasFlag(usage.asn1())
        : ((C509KeyUsage) c509.value()).hasUsage(usage.c509());
  }

  /** Whether this extension, which must be an ExtendedKeyUsage, has the given usage. */
  public boolean hasExtKeyUsage(ExtendedKeyUsageID usage) {
    if (x509 != null) {
      return usage.id().hasOid()
          && x509.getExtendedKeyUsage().hasKeyPurposeId(usage.id().nonNullOid());
    } else {
      return usage.id().hasLongId()
          && ((C509ExtKeyUsageSyntax) c509.value()).contains(usage.id().nonNullLongId());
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

    if (!(obj instanceof ExtensionVariant)) {
      return false;
    }

    ExtensionVariant b = (ExtensionVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }
}
