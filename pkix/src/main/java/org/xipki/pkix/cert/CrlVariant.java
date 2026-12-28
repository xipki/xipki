// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.CRLEntry;
import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.asn1.x509.Extension;
import org.xipki.c509.crl.C509CertificateList;
import org.xipki.c509.crl.C509PerIssuerRevokedCerts;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509NameVariant;
import org.xipki.codec.exception.CodecException;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.pkix.cert.id.ExtendedId;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.misc.PemEncoder;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Objects;

/**
 * X.509 or C509 CRL.
 *
 * @author Lijun Liao (xipki)
 */

public class CrlVariant {

  private final X509Crl x509;

  private final C509Crl c509;

  private CrlVariant(X509Crl x509, C509Crl c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static CrlVariant ofX509(X509Crl crl) {
    return crl == null ? null : new CrlVariant(crl, null);
  }

  public static CrlVariant ofC509(C509Crl crl) {
    return crl == null ? null : new CrlVariant(null, crl);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public List<RevokedCertificates> getRevokedCertificatesList() throws CodecException {
    if (x509 != null) {
      X509CertificateList crl = x509.getX509();
      List<CRLEntry> entries = crl.getRevokedCertificates();
      if (entries.isEmpty()) {
        return Collections.emptyList();
      } else {
        X500Name crlIssuer = crl.getIssuer();
        List<RevokedCertificates> list = new LinkedList<>();

        X500Name groupIssuer = crlIssuer;
        // RevokedCertificates reads the entries by index
        List<CRLEntry> groupEntries = new ArrayList<>();
        // TODO: check the correctness
        for (CRLEntry entry : entries) {
          X500Name groupIssuer0 = extractCertIssuer(entry);
          if (groupIssuer0 != null && !groupIssuer0.equals(groupIssuer)) {
            if (!groupEntries.isEmpty()) {
              list.add(new RevokedCertificates(groupIssuer, groupEntries));
            }
            groupIssuer = groupIssuer0;
            groupEntries = new ArrayList<>();
          }

          groupEntries.add(entry);
        }

        list.add(new RevokedCertificates(groupIssuer, groupEntries));
        return list;
      }
    } else {
      C509CertificateList crl = c509.getC509();
      C509NameVariant crlIssuer = crl.header().authority();
      List<RevokedCertificates> list = new ArrayList<>(crl.body().groups().size());
      for (C509PerIssuerRevokedCerts group : crl.body().groups()) {
        C509NameVariant issuer = group.issuer() != null ? group.issuer() : crlIssuer;
        list.add(new RevokedCertificates(issuer, group.revoked()));
      }
      return list;
    }
  }

  private static X500Name extractCertIssuer(CRLEntry entry) {
    if (entry.getExtensions() == null) {
      return null;
    }

    Extension extn = entry.getExtensions().getExtension(ExtensionOIDs.certificateIssuer);
    if (extn == null) {
      return null;
    }

    try {
      return extn.getCertificateIssuer().get(0).getDirectoryName();
    } catch (Exception e) {
      throw new IllegalStateException("invalid extension certificateIssuer");
    }
  }

  public ExtensionVariant getExtension(ExtensionID id) {
    ExtendedId eid = id.id();
    if (x509 != null) {
      if (!eid.hasOid()) {
        return null;
      }
      Extension extn = x509.getExtension(eid.nonNullOid());
      return extn == null ? null : ExtensionVariant.ofX509(extn);
    } else {
      if (!eid.hasLongId()) {
        return null;
      }
      C509Extension extn = c509.getExtension(eid.nonNullLongId());
      return extn == null ? null : ExtensionVariant.ofC509(extn);
    }
  }

  public byte[] getEncoded() {
    return (x509 != null) ? x509.getEncoded() : c509.getEncoded();
  }

  public X509Crl x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509Crl c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public BigInteger crlNumber() {
    return x509 != null ? x509.crlNumber() : c509.crlNumber();
  }

  public BigInteger baseCrlNumber() {
    return x509 != null ? x509.baseCrlNumber() : c509.baseCrlNumber();
  }

  public String issuerText() {
    return x509 != null ? x509.issuer().toString() : c509.issuer().toString();
  }

  public Instant thisUpdate() {
    return x509 != null ? x509.thisUpdate() : c509.thisUpdate();
  }

  public Instant nextUpdate() {
    return x509 != null ? x509.nextUpdate() : c509.nextUpdate();
  }

  public byte[] pemEncode() {
    if (x509 != null) {
      return PemEncoder.encode(x509.getEncoded(), PemEncoder.PemLabel.X509_CRL);
    } else {
      return PemEncoder.encode(c509.getEncoded(), PemEncoder.PemLabel.C509_CRL);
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

    if (!(obj instanceof CrlVariant)) {
      return false;
    }

    CrlVariant b = (CrlVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
