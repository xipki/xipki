// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.codec.util.Args;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.util.Arrays;

/**
 * DHSig Static Key Cert Pair, for X.509 and C509 certificates.
 * RFC 6955.
 *
 * @author Lijun Liao (xipki)
 */
public class DHSigStaticKeyCertPair {

  private final PrivateKey privateKey;

  private final BigInteger serialNumber;

  private final NameVariant issuer;

  private final NameVariant subject;

  private final byte[] encodedIssuer;

  private final byte[] encodedSubject;

  public DHSigStaticKeyCertPair(PrivateKey privateKey, CertVariant certificate) {
    this.privateKey = Args.notNull(privateKey, "privateKey");
    this.serialNumber = Args.notNull(certificate, "certificate").serialNumber();
    this.issuer = certificate.issuer();
    this.subject = certificate.subject();
    try {
      this.encodedIssuer = issuer.getEncoded();
      this.encodedSubject = subject.getEncoded();
    } catch (Exception ex) {
      throw new IllegalArgumentException("error encoding certificate", ex);
    }
  }

  /**
   * Constructor with the encoded issuer and subject. The methods {@link #issuer()} and
   * {@link #subject()} return {@code null} for objects created by this constructor.
   */
  public DHSigStaticKeyCertPair(PrivateKey privateKey, BigInteger serialNumber,
                                byte[] encodedIssuer, byte[] encodedSubject) {
    this.privateKey = Args.notNull(privateKey, "privateKey");
    this.serialNumber = Args.notNull(serialNumber, "serialNumber");
    this.issuer = null;
    this.subject = null;
    this.encodedIssuer = Args.notNull(encodedIssuer, "encodedIssuer").clone();
    this.encodedSubject = Args.notNull(encodedSubject, "encodedSubject").clone();
  }

  public PrivateKey privateKey() {
    return privateKey;
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  public NameVariant issuer() {
    return issuer;
  }

  public NameVariant subject() {
    return subject;
  }

  public byte[] encodedIssuer() {
    return Arrays.copyOf(encodedIssuer, encodedIssuer.length);
  }

  public byte[] encodedSubject() {
    return Arrays.copyOf(encodedSubject, encodedSubject.length);
  }

}
