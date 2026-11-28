// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.ca;

import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Optional;

/**
 * Cert With DB Id.
 *
 * @author Lijun Liao (xipki)
 */
public class CertWithDbId {

  private final CertVariant cert;

  private Long certId;

  public CertWithDbId(CertVariant cert) {
    this.cert = Args.notNull(cert, "cert");
  }

  public CertWithDbId(X509Cert cert) {
    this.cert = CertVariant.ofX509(Args.notNull(cert, "cert"));
  }

  public CertWithDbId(C509Cert cert) {
    this.cert = CertVariant.ofC509(Args.notNull(cert, "cert"));
  }

  public CertVariant cert() {
    return cert;
  }

  public X509Cert x509Cert() {
    return Optional.ofNullable(cert.x509Cert()).orElseThrow(
        () ->new IllegalStateException("x509Cert is not set"));
  }

  public C509Cert c509Cert() {
    return Optional.ofNullable(cert.c509Cert()).orElseThrow(
        () ->new IllegalStateException("x509Cert is not set"));
  }

  public BigInteger serialNumber() {
    return cert.serialNumber();
  }

  public String serialNumberHex() {
    return cert.serialNumberHex();
  }

  public boolean isSelfSigned() {
    return cert.isSelfSigned();
  }

  public String issuerText() {
    return cert.issuerText();
  }

  public String subjectText() {
    return cert.subjectText();
  }

  public byte[] getEncodedCert() {
    return cert.getEncoded();
  }

  public Instant notBefore() {
    return cert.notBefore();
  }

  public Instant notAfter() {
    return cert.notAfter();
  }

  public Long certId() {
    return certId;
  }

  public void setCertId(Long certId) {
    this.certId = certId;
  }

}
