// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.ca;

import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.util.C509Util;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Public CA Info.
 *
 * @author Lijun Liao (xipki)
 */
public class C509PublicCaInfo {

  private final C509Name subject;

  private final String c14nSubject;

  private final byte[] subjectKeyIdentifier;

  private final C509AltName subjectAltName;

  private final C509Name issuer;

  private final BigInteger serialNumber;

  private final C509Cert caCert;

  private C509Cert crlSignerCert;

  private final CaUris caUris;

  private final ConfPairs extraControl;

  public C509PublicCaInfo(C509Cert caCert, CaUris caUris, ConfPairs extraControl) {
    this.caCert = Args.notNull(caCert, "caCert");
    this.caUris = (caUris == null) ? CaUris.EMPTY_INSTANCE : caUris;
    this.issuer = caCert.issuer();
    this.serialNumber = caCert.serialNumber();
    this.subject = caCert.subject();
    this.c14nSubject = C509Util.canonicalizeName(subject);
    this.subjectKeyIdentifier = caCert.subjectKeyId();
    this.extraControl = extraControl;
    this.subjectAltName = caCert.subjectAltNames();
  } // constructor

  public C509PublicCaInfo(
      C509Name subject, C509Name issuer, BigInteger serialNumber, C509AltName subjectAltName,
      byte[] subjectKeyIdentifier, CaUris caUris, ConfPairs extraControl) {
    this.subject = Args.notNull(subject, "subject");
    this.issuer = Args.notNull(issuer, "issuer");
    this.serialNumber = Args.notNull(serialNumber, "serialNumber");
    this.caUris = (caUris == null) ? CaUris.EMPTY_INSTANCE : caUris;

    this.caCert = null;
    this.c14nSubject = C509Util.canonicalizeName(subject);

    this.subjectKeyIdentifier = (subjectKeyIdentifier == null) ? null
        : Arrays.copyOf(subjectKeyIdentifier, subjectKeyIdentifier.length);

    this.subjectAltName = subjectAltName;
    this.extraControl = extraControl;
  } // constructor

  /**
   * Returns the CA URIs.
   * @return non-null CaUris.
   */
  public CaUris caUris() {
    return caUris;
  }

  public C509Cert crlSignerCert() {
    return crlSignerCert;
  }

  public void setCrlSignerCert(C509Cert crlSignerCert) {
    this.crlSignerCert = caCert.equals(crlSignerCert) ? null : crlSignerCert;
  }

  public C509Name subject() {
    return subject;
  }

  public C509Name issuer() {
    return issuer;
  }

  public String c14nSubject() {
    return c14nSubject;
  }

  public C509AltName subjectAltName() {
    return subjectAltName;
  }

  public byte[] subjectKeyIdentifier() {
    return (subjectKeyIdentifier == null) ? null
        : Arrays.copyOf(subjectKeyIdentifier, subjectKeyIdentifier.length);
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  public C509Cert caCert() {
    return caCert;
  }

  public ConfPairs extraControl() {
    return extraControl;
  }

}
