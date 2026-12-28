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
 * Payload of the newOrder request (RFC 8555, Section 7.4), with the keys of the order object:
 * {3: identifiers, ? 4: notBefore, ? 5: notAfter}. Timestamps are seconds since the epoch.
 *
 * @author Lijun Liao (xipki)
 */
public class C509NewOrderPayload extends C509AcmeObject {

  private List<C509Identifier> identifiers;

  private Long notBefore;

  private Long notAfter;

  public List<C509Identifier> identifiers() {
    return identifiers;
  }

  public C509NewOrderPayload setIdentifiers(List<C509Identifier> identifiers) {
    this.identifiers = identifiers;
    return this;
  }

  public Long notBefore() {
    return notBefore;
  }

  public C509NewOrderPayload setNotBefore(Long notBefore) {
    this.notBefore = notBefore;
    return this;
  }

  public Long notAfter() {
    return notAfter;
  }

  public C509NewOrderPayload setNotAfter(Long notAfter) {
    this.notAfter = notAfter;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 3, identifiers);
    put(map, 4, notBefore);
    put(map, 5, notAfter);
    return map;
  }

  public static C509NewOrderPayload parse(CborMap map) throws CodecException {
    C509NewOrderPayload p = new C509NewOrderPayload()
        .setNotBefore(CoseUtil.getLong(map, 4, "notBefore"))
        .setNotAfter(CoseUtil.getLong(map, 5, "notAfter"));
    List<CborMap> ids = getMaps(map, 3, "identifiers");
    if (ids != null) {
      List<C509Identifier> list = new ArrayList<>(ids.size());
      for (CborMap m : ids) {
        list.add(C509Identifier.parse(m));
      }
      p.setIdentifiers(list);
    }
    return p;
  }

}
