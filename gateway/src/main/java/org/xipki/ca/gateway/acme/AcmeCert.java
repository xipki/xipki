// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.asn1.x509.GeneralName;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cose.CoseKey;

import java.math.BigInteger;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.List;

/**
 * The values of a natively signed C509 certificate used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
public final class AcmeCert {

  private final CertVariant cert;

  public AcmeCert(CertVariant cert) {
    this.cert = cert;
  }

  public CertVariant certificate() {
    return cert;
  }

  public byte[] encodedIssuer() {
    return cert.issuer().getEncoded();
  }

  public byte[] encodedSubject() {
    return cert.subject().getEncoded();
  }

  public String issuerText() {
    return cert.issuer().toString();
  }

  public String subjectText() {
    return cert.subject().toString();
  }

  public BigInteger serialNumber() {
    return cert.serialNumber();
  }

  /**
   * Returns the end of the validity.
   *
   * @return seconds since January 1, 1970, 00:00:00 GMT.
   */
  public long notAfter() {
    return cert.notAfter().getEpochSecond();
  }

  /**
   * Returns the DNS names of the certificate: the dNSNames of the extension subjectAltName, or
   * the common name if the certificate has no dNSName.
   */
  public List<String> dnsNames() {
    List<String> names = new ArrayList<>();
    AltNameVariant san = cert.subjectAltNames();
    if (san != null) {
      if (san.hasC509()) {
        for (C509GeneralName gn : san.c509().names()) {
          if (gn.tag() == ConstGeneralNameTag.dNSName) {
            names.add(gn.text());
          }
        }
      } else {
        for (GeneralName gn : san.x509().getEntries()) {
          if (gn.dNSName() != null) {
            names.add(gn.dNSName());
          }
        }
      }
    }

    if (names.isEmpty()) {
      String cn = cert.subject().commonName();
      if (cn != null && !cn.isEmpty()) {
        names.add(cn);
      }
    }
    return names;
  }

  /**
   * Whether the ACME key is the public key of the certificate.
   *
   * @param key the ACME key.
   * @return whether the keys match.
   * @throws InvalidKeySpecException if the public key of the certificate is invalid.
   */
  public boolean matchKey(AcmeKeyVariant key) throws InvalidKeySpecException {
    if (cert.hasX509() != key.hasX509()) {
      return false;
    }

    if (cert.hasC509()) {
      return CoseKey.ofPublicKey(cert.c509().subjectPublicKeyInfo()).sameKey(key.c509());
    } else {
      return AcmeUtils.matchKey(key.x509(), cert.x509().subjectPublicKeyInfo());
    }
  }

}
