// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

import java.util.Map;

/**
 * Payload of the inner JWS of the account key change (RFC 8555, Section 7.3.5).
 *
 * @author Lijun Liao (xipki)
 */
public class X509KeyChangeInnerPayload implements JsonEncodable {

  private final String account;

  private final Map<String, String> oldKey;

  public X509KeyChangeInnerPayload(String account, Map<String, String> oldKey) {
    this.account = account;
    this.oldKey = oldKey;
  }

  public String account() {
    return account;
  }

  public Map<String, String> oldKey() {
    return oldKey;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("account", account).putStringMap("oldKey", oldKey);
  }

  public static X509KeyChangeInnerPayload parse(JsonMap json) throws CodecException {
    return new X509KeyChangeInnerPayload(json.getString("account"), json.getStringMap("oldKey"));
  }

}
