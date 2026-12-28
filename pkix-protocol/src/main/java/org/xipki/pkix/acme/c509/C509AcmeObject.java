// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Base class of the CBOR ACME objects, encoded as CBOR maps with integer keys.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class C509AcmeObject {

  /**
   * Returns the object as map. Absent fields are not contained.
   *
   * @return the map.
   */
  public abstract Map<Long, Object> toMap();

  public byte[] getEncoded() {
    try {
      return CoseUtil.encode(toMap());
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode " + getClass().getSimpleName(), e);
    }
  }

  @Override
  public String toString() {
    return CborMap.toDiagnostic(toMap());
  }

  protected static Map<Long, Object> newMap() {
    return new LinkedHashMap<>();
  }

  protected static void put(Map<Long, Object> map, long key, Object value) {
    if (value == null) {
      return;
    }

    if (value instanceof C509AcmeObject) {
      map.put(key, ((C509AcmeObject) value).toMap());
    } else if (value instanceof Collection) {
      List<Object> list = new ArrayList<>(((Collection<?>) value).size());
      for (Object o : (Collection<?>) value) {
        list.add(o instanceof C509AcmeObject ? ((C509AcmeObject) o).toMap() : o);
      }
      map.put(key, list);
    } else if (value instanceof Integer) {
      map.put(key, (long) (Integer) value);
    } else {
      map.put(key, value);
    }
  }

  protected static List<String> getTexts(CborMap map, long key, String name)
      throws CodecException {
    List<?> list = CoseUtil.getList(map, key, name);
    if (list == null) {
      return null;
    }

    List<String> ret = new ArrayList<>(list.size());
    for (Object o : list) {
      ret.add(CoseUtil.toText(o, name));
    }
    return ret;
  }

  protected static List<CborMap> getMaps(CborMap map, long key, String name)
      throws CodecException {
    List<?> list = CoseUtil.getList(map, key, name);
    if (list == null) {
      return null;
    }

    List<CborMap> ret = new ArrayList<>(list.size());
    for (Object o : list) {
      ret.add(CoseUtil.toMap(o, name));
    }
    return ret;
  }

}
