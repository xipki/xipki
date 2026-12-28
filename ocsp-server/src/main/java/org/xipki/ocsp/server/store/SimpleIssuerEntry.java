// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.xipki.pkix.cert.CertRevocationInfo;

/**
 * Simple IssuerEntry containing only the id and the revocation times.
 *
 * @author Lijun Liao (xipki)
 */
class SimpleIssuerEntry {

  private final int id;

  private final CertRevocationInfo revocationInfo;

  SimpleIssuerEntry(int id, CertRevocationInfo revocationInfo) {
    this.id = id;
    this.revocationInfo = revocationInfo;
  }

  public boolean match(IssuerEntry issuer) {
    if (id != issuer.id()) {
      return false;
    }

    if (revocationInfo == null) {
      return issuer.revocationInfo() == null;
    }

    return issuer.revocationInfo() != null
        && revocationInfo.revocationTime().getEpochSecond()
            == issuer.revocationInfo().revocationTime().getEpochSecond()
        && AbstractDbCertStatusStore.earlierTime(revocationInfo).getEpochSecond()
            == issuer.c509RevocationTime().getEpochSecond();
  }

} // class SimpleIssuerEntry

