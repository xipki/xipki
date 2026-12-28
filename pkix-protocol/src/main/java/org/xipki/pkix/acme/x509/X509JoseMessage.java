// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

/**
 * Jose Message.
 *
 * @author Lijun Liao (xipki)
 */
public class X509JoseMessage implements JsonEncodable {

  private final String protected_;

  private final String payload;

  private final String signature;

  public X509JoseMessage(String protected_, String payload, String signature) {
    this.protected_ = protected_;
    this.payload = payload;
    this.signature = signature;
  }

  public String getProtected() {
    return protected_;
  }

  public String payload() {
    return payload;
  }

  public String signature() {
    return signature;
  }

  public X509JoseMessage copy() {
    return new X509JoseMessage(protected_, payload, signature);
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("protected", protected_)
        .put("payload", payload).put("signature", signature);
  }

  public static X509JoseMessage parse(JsonMap json) throws CodecException {
    return new X509JoseMessage(json.getString("protected"),
        json.getString("payload"), json.getString("signature"));
  }

}
