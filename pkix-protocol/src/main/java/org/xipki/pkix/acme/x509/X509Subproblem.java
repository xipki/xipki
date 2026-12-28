// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

/**
 * X509Subproblem.
 *
 * @author Lijun Liao (xipki)
 */
public class X509Subproblem implements JsonEncodable {

  private final String type;

  private final String detail;

  private final X509Identifier identifier;

  public X509Subproblem(String type, String detail, X509Identifier identifier) {
    this.type = type;
    this.detail = detail;
    this.identifier = identifier;
  }

  public String type() {
    return type;
  }

  public X509Identifier identifier() {
    return identifier;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("type", type).put("detail", detail).put("identifier", identifier);
  }

  public static X509Subproblem parse(JsonMap json) throws CodecException {
    JsonMap map = json.getMap("identifier");
    X509Identifier identifier = (map == null) ? null : X509Identifier.parse(map);
    return new X509Subproblem(json.getString("type"), json.getString("detail"), identifier);
  }

}
