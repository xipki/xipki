// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.util.C509Util;

import java.math.BigInteger;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.List;

/**
 * The values of a natively signed C509 certificate used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
final class C509AcmeCert {

  private final C509Certificate cert;

  public C509AcmeCert(C509Certificate cert) {
    this.cert = Args.notNull(cert, "cert");
  }

  public C509Certificate certificate() {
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
    C509Extensions extns = cert.extensions();
    C509AltName san = null;
    try {
      san = (extns == null) ? null
          : extns.valueOf(ConstExtensionId.subjectAltName, C509AltName.class);
    } catch (Exception ex) {
      // no names from an unparsable extension
    }

    if (san != null) {
      for (C509GeneralName gn : san.names()) {
        if (gn.tag() == ConstGeneralNameTag.dNSName) {
          names.add(gn.text());
        }
      }
    }

    if (names.isEmpty()) {
      String cn = C509Util.getCommonName(cert.subject());
      if (cn != null && !cn.isEmpty()) {
        names.add(cn);
      }
    }
    return names;
  }

  /**
   * Whether the COSE_Key is the public key of the certificate.
   *
   * @param key the COSE_Key.
   * @return whether the keys match.
   * @throws InvalidKeySpecException if the public key of the certificate is invalid.
   */
  public boolean matchKey(CoseKey key) throws InvalidKeySpecException {
    return CoseKey.ofPublicKey(cert.subjectPublicKey()).sameKey(key);
  }

}
