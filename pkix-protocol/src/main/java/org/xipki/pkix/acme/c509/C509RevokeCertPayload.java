// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.Map;

/**
 * Payload of the revokeCert request: {1: certificate, ? 2: reason}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509RevokeCertPayload extends C509AcmeObject {

  private final byte[] certificate;

  private final Integer reason;

  public C509RevokeCertPayload(byte[] certificate, Integer reason) {
    this.certificate = certificate;
    this.reason = reason;
  }

  public byte[] certificate() {
    return certificate;
  }

  public Integer reason() {
    return reason;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, certificate);
    put(map, 2, reason);
    return map;
  }

  public static C509RevokeCertPayload parse(CborMap map) throws CodecException {
    return new C509RevokeCertPayload(CoseUtil.getNnBytes(map, 1, "certificate"),
        CoseUtil.getInt(map, 2, "reason"));
  }

}
