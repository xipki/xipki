// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.Map;

/**
 * Payload of the finalize request: {1: csr}, the C509 CSR as byte string.
 *
 * @author Lijun Liao (xipki)
 */
public class C509FinalizeOrderPayload extends C509AcmeObject {

  private final byte[] csr;

  public C509FinalizeOrderPayload(byte[] csr) {
    this.csr = csr;
  }

  public byte[] csr() {
    return csr;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, csr);
    return map;
  }

  public static C509FinalizeOrderPayload parse(CborMap map) throws CodecException {
    return new C509FinalizeOrderPayload(CoseUtil.getNnBytes(map, 1, "csr"));
  }

}
