// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

import java.util.List;

/**
 * Orders Response payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509OrdersResponse implements JsonEncodable {

  private final List<String> orders;

  public X509OrdersResponse(List<String> orders) {
    this.orders = orders;
  }

  public List<String> orders() {
    return orders;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putStrings("orders", orders);
  }

  public static X509OrdersResponse parse(JsonMap json) throws CodecException {
    return new X509OrdersResponse(json.getStringList("orders"));
  }

}
