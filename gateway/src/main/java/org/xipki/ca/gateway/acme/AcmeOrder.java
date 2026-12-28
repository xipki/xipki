// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.codec.util.Args;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.x509.X509Identifier;
import org.xipki.pkix.acme.x509.X509OrderResponse;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * ACME Order.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeOrder {

  private boolean inDb;

  private boolean marked;

  private AcmeOrder mark;

  private OrderStatus status = OrderStatus.pending;

  private final long accountId;

  private final long id;

  private final String idStr;

  private List<AcmeAuthz> authzs;

  private Instant expires;

  private CertReqMeta certReqMeta;

  private byte[] csr;

  private String certSha256;

  private byte[] cert;

  private long certNotAfter;

  private final AcmeDataSource dataSource;

  public AcmeOrder(long accountId, long id, AcmeDataSource dataSource) {
    this.accountId = accountId;
    this.id = id;
    this.idStr = AcmeUtils.toBase64(id);
    this.dataSource = Args.notNull(dataSource, "dataSource");
  }

  public long accountId() {
    return accountId;
  }

  public OrderStatus status() {
    return status;
  }

  public void setStatus(OrderStatus status) {
    markMe();
    this.status = status;
  }

  public void setInDb(boolean inDb) {
    this.inDb = inDb;
  }

  public CertReqMeta certReqMeta() {
    return certReqMeta;
  }

  public void setCertReqMeta(CertReqMeta certReqMeta) {
    markMe();
    this.certReqMeta = certReqMeta;
  }

  public byte[] cert() {
    return cert;
  }

  public String getCertSha256() {
    if (certSha256 != null) {
      return certSha256;
    }

    if (cert == null) {
      return null;
    }

    certSha256 = AcmeUtils.certSha256(cert);
    return certSha256;
  }

  public void setCertSha256(String certSha256) {
    this.certSha256 = certSha256;
  }

  public long certNotAfter() {
    return certNotAfter;
  }

  public void setCert(byte[] cert, long certNotAfter) {
    markMe();
    this.cert = cert;
    this.certNotAfter = certNotAfter;
    if (cert == null) {
      this.certSha256 = null;
    } else {
      this.certSha256 = AcmeUtils.certSha256(cert);
    }
  }

  public long id() {
    return id;
  }

  public String idText() {
    return idStr + " (" + id + ")";
  }

  public Instant expires() {
    return expires;
  }

  public void setExpires(Instant expires) {
    markMe();
    this.expires = expires;
  }

  public byte[] csr() {
    return csr;
  }

  public void setCsr(byte[] csr) {
    markMe();
    this.csr = csr;
  }

  public List<AcmeAuthz> authzs() {
    return authzs;
  }

  public String getEncodedAuthzs() {
    return AcmeAuthz.encodeAuthzs(authzs);
  }

  public void setAuthzs(List<AcmeAuthz> authzs) {
    markMe();
    this.authzs = authzs;
    if (authzs != null) {
      for (AcmeAuthz authz : authzs) {
        authz.setOrder(this);
      }
    }
  }

  public String getLocation(String baseUrl) {
    return baseUrl + "order/" + idStr;
  }

  public X509OrderResponse toResponse(String baseUrl) {
    List<String> authzUrls = new ArrayList<>(authzs.size());
    List<X509Identifier> identifiers = new ArrayList<>(authzs.size());
    for (AcmeAuthz authz : authzs) {
      AuthzId authzId = new AuthzId(id, authz.subId());
      authzUrls.add(baseUrl + "authz/" + authzId.toIdText());
      identifiers.add(authz.identifier().toIdentifier());
    }

    String certUrl = null;
    if (status == OrderStatus.valid) {
      certUrl = baseUrl + "cert/" + idStr;
    }

    return new X509OrderResponse(status, expires.toString(), null, null,
        identifiers, authzUrls, baseUrl + "finalize/" + idStr, certUrl);
  }

  public AcmeAuthz getAuthz(int authzId) {
    for (AcmeAuthz authz : authzs) {
      if (authz.subId() == authzId) {
        return authz;
      }
    }
    return null;
  }

  private boolean isExpired() {
    Instant now = Instant.now();
    if (expires != null && !expires.isAfter(now)) {
      return true;
    }

    for (AcmeAuthz authz : authzs) {
      if (authz.expires() != null && !authz.expires().isAfter(now)) {
        return true;
      }
    }
    return false;
  }

  public void updateStatus() {
    if (status == OrderStatus.valid || status == OrderStatus.invalid) {
      return;
    }

    // RFC 8555, Section 7.1.6: an order that has not been finalized becomes invalid if it or
    // one of its authorizations expires.
    if ((status == OrderStatus.pending || status == OrderStatus.ready) && isExpired()) {
      setStatus(OrderStatus.invalid);
      return;
    }

    // check the authz
    for (AcmeAuthz authz : authzs) {
      if (authz.status() == AuthzStatus.deactivated) {
        // RFC 8555, Sections 7.1.6 and 7.5.2: a deactivated authorization is not valid any
        // more, and an order that has not been finalized becomes invalid.
        if (status == OrderStatus.pending || status == OrderStatus.ready) {
          status = OrderStatus.invalid;
          return;
        }
        continue;
      }

      for (AcmeChallenge chall : authz.challenges()) {
        if (chall.status() == ChallengeStatus.valid) {
          authz.setStatus(AuthzStatus.valid);
          break;
        } else if (chall.status() == ChallengeStatus.invalid) {
          authz.setStatus(AuthzStatus.invalid);
          status = OrderStatus.invalid;
          return;
        }
      }
    }

    if (status == OrderStatus.ready || status == OrderStatus.processing) {
      return;
    }

    boolean allAuthzsValidated = true;
    for (AcmeAuthz authz : authzs) {
      if (authz.status() != AuthzStatus.valid) {
        allAuthzsValidated = false;
        break;
      }
    }

    if (allAuthzsValidated) {
      status = OrderStatus.ready;
    }
  }

  public void mark() {
    marked = true;
  }

  public synchronized void flush() throws AcmeSystemException {
    updateStatus();

    if (inDb) {
      if (mark != null) {
        dataSource.updateOrder(mark, this);
      }
    } else {
      // not saved in database.
      dataSource.addNewOrder(this);
      inDb = true;
    }

    mark = null;
  }

  synchronized void markMe() {
    if (!inDb || mark != null) {
      return;
    }

    AcmeOrder copy = new AcmeOrder(accountId, id, dataSource);

    if (authzs != null) {
      copy.authzs = new ArrayList<>(authzs.size());
      for (AcmeAuthz authz : authzs) {
        copy.authzs.add(authz.copy());
      }
    }

    // cert
    if (cert != null) {
      copy.cert = cert; // no deep copy here
      copy.certNotAfter = certNotAfter;
    }

    // csr
    if (csr != null) {
      copy.csr = csr; // no deep copy here
    }

    copy.expires = expires;
    if (certReqMeta != null) {
      copy.certReqMeta = certReqMeta.copy();
    }

    copy.inDb = inDb;
    copy.status = status;
    copy.marked = marked;

    this.mark = copy;
  }

}
