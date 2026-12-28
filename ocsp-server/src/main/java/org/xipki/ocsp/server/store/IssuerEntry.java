// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.xipki.codec.util.Args;
import org.xipki.ocsp.api.C509RequestIssuer;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;

import java.security.cert.CertificateEncodingException;
import java.time.Instant;

/**
 * Issuer entry.
 *
 * @author Lijun Liao (xipki)
 */
public class IssuerEntry {

  private final int id;

  private final IssuerHashes hashes;

  private final Instant notBefore;

  private final CertVariant cert;

  private int crlId;

  private CertRevocationInfo revocationInfo;

  private CertRevocationInfo c509RevocationInfo;

  public IssuerEntry(int id, CertVariant cert) throws CertificateEncodingException {
    this.id = id;
    this.cert = Args.notNull(cert, "cert");
    this.notBefore = cert.notBefore();
    this.hashes = new IssuerHashes(cert);
  }

  public int id() {
    return id;
  }

  public boolean matchHash(RequestIssuer reqIssuer) {
    return hashes.match(reqIssuer);
  }

  /** Whether the two issuers cannot be distinguished by the requests. */
  boolean conflicts(IssuerEntry other) {
    return hashes.conflicts(other.hashes);
  }

  /**
   * Sets the revocation time and the invalidity time of the issuer.
   */
  public void setRevocationInfo(CertRevocationInfo revInfo) {
    Args.notNull(revInfo, "revInfo");
    this.revocationInfo = new CertRevocationInfo(CrlReason.CA_COMPROMISE,
        revInfo.revocationTime(), null);
    this.c509RevocationInfo = new CertRevocationInfo(CrlReason.CA_COMPROMISE,
        AbstractDbCertStatusStore.earlierTime(revInfo), null);
  }

  /** Returns the revocation information for X.509 responses, without invalidity time. */
  public CertRevocationInfo revocationInfo() {
    return revocationInfo;
  }

  /** Returns the revocation information for the responses to the requests with the issuer. */
  CertRevocationInfo revocationInfo(RequestIssuer reqIssuer) {
    return reqIssuer instanceof C509RequestIssuer ? c509RevocationInfo : revocationInfo;
  }

  Instant c509RevocationTime() {
    return c509RevocationInfo == null ? null : c509RevocationInfo.revocationTime();
  }

  public int crlId() {
    return crlId;
  }

  public void setCrlId(int crlId) {
    this.crlId = crlId;
  }

  public Instant notBefore() {
    return notBefore;
  }

  public CertVariant cert() {
    return cert;
  }

}
