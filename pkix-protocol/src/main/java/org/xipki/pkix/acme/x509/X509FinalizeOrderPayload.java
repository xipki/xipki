// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

/**
 * Finalize Order Payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509FinalizeOrderPayload implements JsonEncodable {

  private final String csr;

  public X509FinalizeOrderPayload(String csr) {
    this.csr = csr;
  }

  public String csr() {
    return csr;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("csr", csr);
  }

  public static X509FinalizeOrderPayload parse(JsonMap json) throws CodecException {
    return new X509FinalizeOrderPayload(json.getString("csr"));
  }

}
