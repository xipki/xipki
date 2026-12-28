// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.CRLEntry;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.crl.C509PerIssuerRevokedCerts;
import org.xipki.asn1.x509.id.ExtensionOIDs;

import java.math.BigInteger;
import java.util.Objects;

/**
 * X.509 or C509 CRL entry.
 *
 * @author Lijun Liao (xipki)
 */

public class CrlEntryVariant {

  private final CRLEntry x509;

  private final C509PerIssuerRevokedCerts.Entry c509;

  private CrlEntryVariant(CRLEntry x509, C509PerIssuerRevokedCerts.Entry c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static CrlEntryVariant ofX509(CRLEntry entry) {
    return entry == null ? null : new CrlEntryVariant(entry, null);
  }

  public static CrlEntryVariant ofC509(C509PerIssuerRevokedCerts.Entry entry) {
    return entry == null ? null : new CrlEntryVariant(null, entry);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public CRLEntry x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509PerIssuerRevokedCerts.Entry c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public BigInteger serialNumber() {
    return x509 != null ? x509.userCertificate() : c509.serialNumber();
  }

  public Long revocationDate() {
    return x509 != null ? x509.revocationDate().getEpochSecond() : c509.date();
  }

  /**
   * Returns the code of the revocation reason. An X.509 entry without the extension reasonCode
   * has the reason unspecified (RFC 5280, Section 5.3.1); for a C509 entry, null if the CRL has
   * no reasons.
   */
  public Integer revocationReason() {
    if (c509 != null) {
      return c509.reason();
    }

    Extensions extensions = x509.getExtensions();
    Extension extn = extensions == null ? null
        : extensions.getExtension(ExtensionOIDs.reasonCode);
    return extn == null ? CrlReason.UNSPECIFIED.code() : extn.getReasonCode().getValue();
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

    if (!(obj instanceof CrlEntryVariant)) {
      return false;
    }

    CrlEntryVariant b = (CrlEntryVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }
}
