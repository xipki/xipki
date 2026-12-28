// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

/**
 * Revoke Cert Payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509RevokeCertPayload implements JsonEncodable {

  private final Integer reason;

  private final String certificate;

  public X509RevokeCertPayload(Integer reason, String certificate) {
    this.reason = reason;
    this.certificate = certificate;
  }

  public Integer reason() {
    return reason;
  }

  public String certificate() {
    return certificate;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("reason", reason).put("certificate", certificate);
  }

  public static X509RevokeCertPayload parse(JsonMap json) throws CodecException {
    return new X509RevokeCertPayload(json.getInt("reason"), json.getString("certificate"));
  }

}
