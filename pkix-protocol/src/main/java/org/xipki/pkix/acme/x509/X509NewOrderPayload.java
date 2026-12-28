// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;

import java.util.ArrayList;
import java.util.List;

/**
 * New Order Payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509NewOrderPayload implements JsonEncodable {

  private final List<X509Identifier> identifiers;

  private final String notBefore;

  private final String notAfter;

  public X509NewOrderPayload(List<X509Identifier> identifiers, String notBefore, String notAfter) {
    this.identifiers = identifiers;
    this.notBefore = notBefore;
    this.notAfter = notAfter;
  }

  public List<X509Identifier> identifiers() {
    return identifiers;
  }

  public String notBefore() {
    return notBefore;
  }

  public String notAfter() {
    return notAfter;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEncodables("identifiers", identifiers)
        .put("notBefore", notBefore).put("notAfter", notAfter);
  }

  public static X509NewOrderPayload parse(JsonMap json) throws CodecException {
    JsonList list = json.getList("identifiers");
    List<X509Identifier> identifiers = null;
    if (list != null) {
      identifiers = new ArrayList<>(list.size());
      for (JsonMap v : list.toMapList()) {
        identifiers.add(X509Identifier.parse(v));
      }
    }

    return new X509NewOrderPayload(identifiers, json.getString("notBefore"),
        json.getString("notAfter"));
  }

}
