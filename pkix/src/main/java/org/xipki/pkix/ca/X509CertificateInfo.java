// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.ca;

import org.xipki.asn1.x500.X500Name;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.util.misc.NameId;

/**
 * Certificate information.
 *
 * @author Lijun Liao (xipki)
 */
public class X509CertificateInfo extends CertificateInfo {

  private final X509Cert issuerCert;

  private X500Name requestedSubject;

  private boolean alreadyIssued;

  public X509CertificateInfo(
      CertWithDbId cert, PrivateKeyInfo privateKey, NameId issuer,
      X509Cert issuerCert, NameId profile, NameId requestor) {
    super(cert, privateKey, issuer, profile, requestor);
    this.issuerCert = Args.notNull(issuerCert, "issuerCert");
  }

  public X509Cert issuerCert() {
    return issuerCert;
  }

  public X500Name requestedSubject() {
    return requestedSubject;
  }

  public void setRequestedSubject(X500Name requestedSubject) {
    this.requestedSubject = requestedSubject;
  }

}
