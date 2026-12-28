// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseUtil;

import java.util.Map;

/**
 * Payload of the inner CWT of the key change request: {1: account, 2: oldKey}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509KeyChangeInnerPayload extends C509AcmeObject {

  private final String account;

  private final CoseKey oldKey;

  public C509KeyChangeInnerPayload(String account, CoseKey oldKey) {
    this.account = account;
    this.oldKey = oldKey;
  }

  public String account() {
    return account;
  }

  public CoseKey oldKey() {
    return oldKey;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, account);
    put(map, 2, oldKey == null ? null : oldKey.toCbor());
    return map;
  }

  public static C509KeyChangeInnerPayload parse(CborMap map) throws CodecException {
    Object oldKey = map.get(2L);
    if (oldKey == null) {
      throw new CodecException("oldKey is not present");
    }
    return new C509KeyChangeInnerPayload(CoseUtil.getNnText(map, 1, "account"),
        CoseKey.parse(oldKey));
  }

}
