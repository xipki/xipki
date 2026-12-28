// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.GeneralNames;
import org.xipki.c509.ext.C509AltName;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.exception.PkixException;

import java.util.List;
import java.util.Objects;

/**
 * X.509 or C509 alternative name (SubjectAltName, IssuerAltName).
 *
 * @author Lijun Liao (xipki)
 */

public class AltNameVariant {

  private final GeneralNames x509;

  private final C509AltName c509;

  private AltNameVariant(GeneralNames x509, C509AltName c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static AltNameVariant ofX509(GeneralNames altName) {
    return altName == null ? null : new AltNameVariant(altName, null);
  }

  public static AltNameVariant ofC509(C509AltName altName) {
    return altName == null ? null : new AltNameVariant(null, altName);
  }

  /**
   * Creates the alternative name from GeneralName entries in the form [tag]value.
   *
   * @param format the certificate format.
   * @param taggedValues the GeneralName entries, may be {@code null}.
   * @return the alternative name, {@code null} if no entry is given.
   * @throws PkixException if an entry is invalid.
   */
  public static AltNameVariant of(CertFormat format, List<String> taggedValues)
      throws PkixException {
    return format == CertFormat.C509 ? ofC509(C509Util.createAltName(taggedValues))
        : ofX509(X509Util.createGeneralNames(taggedValues));
  }

  /** Parses the value of an extension, which must be a SubjectAltName or IssuerAltName. */
  public static AltNameVariant of(ExtensionValueVariant value) throws CodecException {
    return value.hasC509() ? ofC509((C509AltName) value.c509())
        : ofX509(GeneralNames.fromAsn1(value.x509().asSequence()));
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public int size() {
    return x509 != null ? x509.size() : c509.names().size();
  }

  public GeneralNameVariant get(int index) {
    return x509 != null
        ? GeneralNameVariant.ofX509(x509.get(index))
        : GeneralNameVariant.ofC509(c509.names().getAt(index));
  }

  public GeneralNames x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509AltName c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public ExtensionValueVariant toExtensionValue() {
    return x509 != null ? ExtensionValueVariant.ofX509(x509.toAsn1Primitive())
        : ExtensionValueVariant.ofC509(c509);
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

    if (!(obj instanceof AltNameVariant)) {
      return false;
    }

    AltNameVariant b = (AltNameVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
