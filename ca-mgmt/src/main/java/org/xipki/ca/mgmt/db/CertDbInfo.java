// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db;

import java.math.BigInteger;
import java.time.Instant;

/**
 * The values of a certificate which are stored in the database.
 *
 * @author Lijun Liao (xipki)
 */
public final class CertDbInfo {

  private final BigInteger serialNumber;

  private final String subjectText;

  private final long fpSubject;

  private final Long fpSubjectAltName;

  private final Instant notBefore;

  private final Instant notAfter;

  private final boolean endEntity;

  /**
   * Constructor.
   *
   * @param serialNumber the serial number.
   * @param subjectText the subject text, cut to the maximal length.
   * @param fpSubject the fingerprint of the canonicalized subject.
   * @param fpSubjectAltName the fingerprint of the subject alternative name, null if absent.
   * @param notBefore the start of the validity.
   * @param notAfter the end of the validity.
   * @param endEntity whether the certificate is not a CA certificate.
   */
  public CertDbInfo(BigInteger serialNumber, String subjectText, long fpSubject,
                    Long fpSubjectAltName, Instant notBefore, Instant notAfter,
                    boolean endEntity) {
    this.serialNumber = serialNumber;
    this.subjectText = subjectText;
    this.fpSubject = fpSubject;
    this.fpSubjectAltName = fpSubjectAltName;
    this.notBefore = notBefore;
    this.notAfter = notAfter;
    this.endEntity = endEntity;
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  public String subjectText() {
    return subjectText;
  }

  public long fpSubject() {
    return fpSubject;
  }

  public Long fpSubjectAltName() {
    return fpSubjectAltName;
  }

  public Instant notBefore() {
    return notBefore;
  }

  public Instant notAfter() {
    return notAfter;
  }

  public boolean isEndEntity() {
    return endEntity;
  }

}
