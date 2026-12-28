// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

/**
 * X509Identifier.
 *
 * @author Lijun Liao (xipki)
 */
public class X509Identifier implements JsonEncodable {

  private final String type;

  private final String value;

  public X509Identifier(String type, String value) {
    this.type = type;
    this.value = value;
  }

  public String type() {
    return type;
  }

  public String value() {
    return value;
  }

  @Override
  public String toString() {
    return type + "/" + value;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("type", type).put("value", value);
  }

  public static X509Identifier parse(JsonMap json) throws CodecException {
    return new X509Identifier(json.getString("type"), json.getString("value"));
  }
}
