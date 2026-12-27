// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.ca;

import org.xipki.c509.name.C509Name;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.util.misc.NameId;

/**
 * Certificate information.
 *
 * @author Lijun Liao (xipki)
 */
public class C509CertificateInfo extends CertificateInfo {

  private final C509Cert issuerCert;

  private C509Name requestedSubject;

  private boolean alreadyIssued;

  public C509CertificateInfo(
      CertWithDbId cert, PrivateKeyInfo privateKey, NameId issuer,
      C509Cert issuerCert, NameId profile, NameId requestor) {
    super(cert, privateKey, issuer, profile, requestor);
    this.issuerCert = Args.notNull(issuerCert, "issuerCert");
  }

  public C509Cert issuerCert() {
    return issuerCert;
  }

  public C509Name requestedSubject() {
    return requestedSubject;
  }

  public void setRequestedSubject(C509Name requestedSubject) {
    this.requestedSubject = requestedSubject;
  }

}
