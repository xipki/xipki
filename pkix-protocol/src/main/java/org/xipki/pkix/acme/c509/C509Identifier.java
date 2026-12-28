// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.Map;
import java.util.Objects;

/**
 * C509Identifier: {1: type, 2: value}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509Identifier extends C509AcmeObject {

  private final String type;

  private final String value;

  public C509Identifier(String type, String value) {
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
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, type);
    put(map, 2, value);
    return map;
  }

  public static C509Identifier parse(CborMap map) throws CodecException {
    return new C509Identifier(CoseUtil.getNnText(map, 1, "identifier.type"),
        CoseUtil.getNnText(map, 2, "identifier.value"));
  }

  @Override
  public boolean equals(Object obj) {
    if (!(obj instanceof C509Identifier)) {
      return false;
    }
    C509Identifier b = (C509Identifier) obj;
    return Objects.equals(type, b.type) && Objects.equals(value, b.value);
  }

  @Override
  public int hashCode() {
    return Objects.hash(type, value);
  }

}
