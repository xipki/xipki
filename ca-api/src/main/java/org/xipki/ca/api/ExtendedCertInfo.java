// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api;

import org.xipki.codec.util.Args;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.misc.NameId;

/**
 * certificate with extended information, e.g. requested subject, whether has been issued before.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtendedCertInfo extends CertificateInfo {

  private final CertVariant issuerCert;

  private NameVariant requestedSubject;

  private boolean alreadyIssued;

  public ExtendedCertInfo(
      CertWithDbId cert, PrivateKeyInfo privateKey, NameId issuer,
      CertVariant issuerCert, NameId profile, NameId requestor) {
    super(cert, privateKey, issuer, profile, requestor);
    this.issuerCert = Args.notNull(issuerCert, "issuerCert");
  }

  public CertVariant issuerCert() {
    return issuerCert;
  }

  public NameVariant requestedSubject() {
    return requestedSubject;
  }

  public void setRequestedSubject(NameVariant requestedSubject) {
    this.requestedSubject = requestedSubject;
  }

}
