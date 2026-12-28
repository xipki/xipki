// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.pkix.util.C509Util;

import java.util.ArrayList;
import java.util.List;

/**
 * The values of a natively signed C509 CSR used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509AcmeCsr {

  private final C509CertificationRequest csr;

  private final String commonName;

  private final List<String> subjectAltNames;

  /**
   * Constructor.
   *
   * @param csr the CSR.
   */
  public C509AcmeCsr(C509CertificationRequest csr) {
    this.csr = csr;

    this.commonName = C509Util.getCommonName(csr.subject());

    List<String> sanNames = null;
    C509Extensions extns = csr.requestedExtensions();
    C509AltName san = (extns == null) ? null
        : extns.valueOf(ConstExtensionId.subjectAltName, C509AltName.class);
    if (san != null) {
      sanNames = new ArrayList<>(san.names().size());
      for (C509GeneralName gn : san.names()) {
        sanNames.add(gn.tag() == ConstGeneralNameTag.dNSName ? gn.text() : null);
      }
    }

    this.subjectAltNames = sanNames;
  }

  public C509CertificationRequest csr() {
    return csr;
  }

  public byte[] encoded() {
    return csr.getEncoded();
  }

  /**
   * Returns the key type: the C509 subjectPublicKeyAlgorithm as decimal text.
   *
   * @return the key type.
   */
  public String keyType() {
    return Integer.toString(csr.subjectPublicKey().algorithm());
  }

  public String commonName() {
    return commonName;
  }

  /**
   * Returns the names of the extension subjectAltName in the given order: the value of a
   * dNSName, null for any other name.
   *
   * @return the names, null if the extension is absent.
   */
  public List<String> subjectAltNames() {
    return subjectAltNames;
  }

}
