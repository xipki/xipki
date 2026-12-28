// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.ca.gateway.acme.AcmeUtils;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.pkix.util.X509Util;

import java.math.BigInteger;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The values of a certificate used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
class X509AcmeCert {

  private final X509Certificate cert;

  private final List<String> dnsNames;

  public X509AcmeCert(X509Certificate cert) {
    this.cert = Args.notNull(cert, "cert");

    List<String> names = new ArrayList<>();
    try {
      Extension san = cert.getExtension(ExtensionOIDs.subjectAlternativeName);
      if (san != null) {
        for (GeneralName gn : san.getSubjectAlternativeName()) {
          if (gn.getTagNo() == GeneralName.tag_dNSName) {
            names.add(gn.dNSName());
          }
        }
      }
    } catch (Exception ex) {
      // no names from an unparsable extension
    }

    if (names.isEmpty()) {
      String cn = X509Util.getCommonName(cert.getSubject());
      if (cn != null && !cn.isEmpty()) {
        names.add(cn);
      }
    }
    this.dnsNames = names;
  }

  public byte[] encodedIssuer() {
    return cert.getIssuer().getEncoded();
  }

  public byte[] encodedSubject() {
    return cert.getSubject().getEncoded();
  }

  public String issuerText() {
    return X509Util.nameText(cert.getIssuer());
  }

  public String subjectText() {
    return X509Util.nameText(cert.getSubject());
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
   * the commonName if the certificate has no dNSName.
   */
  public List<String> dnsNames() {
    return dnsNames;
  }

  /**
   * Whether the JSON web key is the public key of the certificate.
   *
   * @param jwk the JSON web key.
   * @return whether the keys match.
   * @throws InvalidKeySpecException if a key is invalid.
   */
  public boolean matchKey(Map<String, String> jwk) throws InvalidKeySpecException {
    return AcmeUtils.matchKey(jwk, cert.getSubjectPublicKeyInfo());
  }

}
