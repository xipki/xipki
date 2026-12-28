// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;

import java.util.List;
import java.util.Map;

/**
 * The orders list (RFC 8555, Section 7.1.2.1).
 *
 * @author Lijun Liao (xipki)
 */
public class C509OrdersResponse extends C509AcmeObject {

  private final List<String> orders;

  public C509OrdersResponse(List<String> orders) {
    this.orders = orders;
  }

  public List<String> orders() {
    return orders;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, orders);
    return map;
  }

  public static C509OrdersResponse parse(CborMap map) throws CodecException {
    return new C509OrdersResponse(getTexts(map, 1, "orders"));
  }

}
