// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The order object (RFC 8555, Section 7.1.3). The newOrder request uses
 * {@link C509NewOrderPayload}.
 * Timestamps are seconds since the epoch.
 *
 * @author Lijun Liao (xipki)
 */
public class C509OrderResponse extends C509AcmeObject {

  private Integer status;

  private Long expires;

  private List<C509Identifier> identifiers;

  private Long notBefore;

  private Long notAfter;

  private C509Problem error;

  private List<String> authorizations;

  private String finalizeUrl;

  private String certificate;

  public Integer status() {
    return status;
  }

  public C509OrderResponse setStatus(Integer status) {
    this.status = status;
    return this;
  }

  public Long expires() {
    return expires;
  }

  public C509OrderResponse setExpires(Long expires) {
    this.expires = expires;
    return this;
  }

  public List<C509Identifier> identifiers() {
    return identifiers;
  }

  public C509OrderResponse setIdentifiers(List<C509Identifier> identifiers) {
    this.identifiers = identifiers;
    return this;
  }

  public Long notBefore() {
    return notBefore;
  }

  public C509OrderResponse setNotBefore(Long notBefore) {
    this.notBefore = notBefore;
    return this;
  }

  public Long notAfter() {
    return notAfter;
  }

  public C509OrderResponse setNotAfter(Long notAfter) {
    this.notAfter = notAfter;
    return this;
  }

  public C509Problem error() {
    return error;
  }

  public C509OrderResponse setError(C509Problem error) {
    this.error = error;
    return this;
  }

  public List<String> authorizations() {
    return authorizations;
  }

  public C509OrderResponse setAuthorizations(List<String> authorizations) {
    this.authorizations = authorizations;
    return this;
  }

  public String finalizeUrl() {
    return finalizeUrl;
  }

  public C509OrderResponse setFinalizeUrl(String finalizeUrl) {
    this.finalizeUrl = finalizeUrl;
    return this;
  }

  public String certificate() {
    return certificate;
  }

  public C509OrderResponse setCertificate(String certificate) {
    this.certificate = certificate;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, status);
    put(map, 2, expires);
    put(map, 3, identifiers);
    put(map, 4, notBefore);
    put(map, 5, notAfter);
    put(map, 6, error);
    put(map, 7, authorizations);
    put(map, 8, finalizeUrl);
    put(map, 9, certificate);
    return map;
  }

  public static C509OrderResponse parse(CborMap map) throws CodecException {
    C509OrderResponse o = new C509OrderResponse().setStatus(CoseUtil.getInt(map, 1, "status"))
        .setExpires(CoseUtil.getLong(map, 2, "expires"))
        .setNotBefore(CoseUtil.getLong(map, 4, "notBefore"))
        .setNotAfter(CoseUtil.getLong(map, 5, "notAfter"))
        .setAuthorizations(getTexts(map, 7, "authorizations"))
        .setFinalizeUrl(CoseUtil.getText(map, 8, "finalize"))
        .setCertificate(CoseUtil.getText(map, 9, "certificate"));

    List<CborMap> ids = getMaps(map, 3, "identifiers");
    if (ids != null) {
      List<C509Identifier> list = new ArrayList<>(ids.size());
      for (CborMap m : ids) {
        list.add(C509Identifier.parse(m));
      }
      o.setIdentifiers(list);
    }

    CborMap error = CoseUtil.getMap(map, 6, "error");
    if (error != null) {
      o.setError(C509Problem.parse(error));
    }
    return o;
  }

}
