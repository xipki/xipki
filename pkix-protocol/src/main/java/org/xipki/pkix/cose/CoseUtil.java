// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cose;

import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.ByteArrayCborEncoder;
import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;

import java.util.List;
import java.util.Map;

/**
 * Helpers to decode and encode generic CBOR data, see
 * {@link org.xipki.codec.cbor.CborDecoder#readNext()}: integers are {@link Long}, arrays are
 * {@link List}, maps are {@link CborMap}.
 *
 * @author Lijun Liao (xipki)
 */
public final class CoseUtil {

  private CoseUtil() {
  }

  /**
   * Decodes exactly one CBOR data item. Maps with duplicate keys, indefinite lengths and
   * trailing bytes are rejected.
   *
   * @param encoded the encoded data item.
   * @return the generic CBOR data.
   * @throws CodecException if the data is not valid.
   */
  public static Object decode(byte[] encoded) throws CodecException {
    if (encoded == null || encoded.length == 0) {
      throw new CodecException("no CBOR data");
    }

    ByteArrayCborDecoder decoder = new ByteArrayCborDecoder(encoded);
    Object value = decoder.readNext();
    if (decoder.remainingBytes().length != 0) {
      throw new CodecException("trailing bytes after the CBOR data item");
    }
    return value;
  }

  /**
   * Decodes exactly one CBOR map.
   *
   * @param encoded the encoded map.
   * @return the map.
   * @throws CodecException if the data is not a valid CBOR map.
   */
  public static CborMap decodeMap(byte[] encoded) throws CodecException {
    Object value = decode(encoded);
    if (!(value instanceof CborMap)) {
      throw new CodecException("CBOR data is not a map");
    }
    return (CborMap) value;
  }

  /**
   * Encodes generic CBOR data deterministically (RFC 8949, Section 4.2.1).
   *
   * @param value the generic CBOR data, maps may be any {@link Map}.
   * @return the encoded data.
   * @throws CodecException if the data cannot be encoded.
   */
  public static byte[] encode(Object value) throws CodecException {
    ByteArrayCborEncoder encoder = new ByteArrayCborEncoder();
    encoder.writeAnyObject(CborMap.deepSorted(value));
    return encoder.toByteArray();
  }

  public static Object get(Map<?, ?> map, long key) {
    return map.get(key);
  }

  public static Long getLong(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    if (!(v instanceof Long)) {
      throw new CodecException(name + " is not an integer");
    }
    return (Long) v;
  }

  public static long getNnLong(Map<?, ?> map, long key, String name) throws CodecException {
    Long v = getLong(map, key, name);
    if (v == null) {
      throw new CodecException(name + " is not present");
    }
    return v;
  }

  public static Integer getInt(Map<?, ?> map, long key, String name) throws CodecException {
    Long v = getLong(map, key, name);
    if (v == null) {
      return null;
    }
    if (v < Integer.MIN_VALUE || v > Integer.MAX_VALUE) {
      throw new CodecException(name + " is out of range");
    }
    return v.intValue();
  }

  public static int getNnInt(Map<?, ?> map, long key, String name) throws CodecException {
    Integer v = getInt(map, key, name);
    if (v == null) {
      throw new CodecException(name + " is not present");
    }
    return v;
  }

  public static byte[] getBytes(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    if (!(v instanceof byte[])) {
      throw new CodecException(name + " is not a byte string");
    }
    return (byte[]) v;
  }

  public static byte[] getNnBytes(Map<?, ?> map, long key, String name) throws CodecException {
    byte[] v = getBytes(map, key, name);
    if (v == null) {
      throw new CodecException(name + " is not present");
    }
    return v;
  }

  public static String getText(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    if (!(v instanceof String)) {
      throw new CodecException(name + " is not a text string");
    }
    return (String) v;
  }

  public static String getNnText(Map<?, ?> map, long key, String name) throws CodecException {
    String v = getText(map, key, name);
    if (v == null) {
      throw new CodecException(name + " is not present");
    }
    return v;
  }

  public static Boolean getBool(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    if (!(v instanceof Boolean)) {
      throw new CodecException(name + " is not a boolean");
    }
    return (Boolean) v;
  }

  public static CborMap getMap(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    return toMap(v, name);
  }

  public static CborMap getNnMap(Map<?, ?> map, long key, String name) throws CodecException {
    CborMap v = getMap(map, key, name);
    if (v == null) {
      throw new CodecException(name + " is not present");
    }
    return v;
  }

  public static List<?> getList(Map<?, ?> map, long key, String name) throws CodecException {
    Object v = map.get(key);
    if (v == null) {
      return null;
    }
    if (!(v instanceof List)) {
      throw new CodecException(name + " is not an array");
    }
    return (List<?>) v;
  }

  public static CborMap toMap(Object value, String name) throws CodecException {
    if (value instanceof CborMap) {
      return (CborMap) value;
    }

    if (value instanceof Map) {
      Object sorted = CborMap.deepSorted(value);
      return (CborMap) sorted;
    }

    throw new CodecException(name + " is not a map");
  }

  public static String toText(Object value, String name) throws CodecException {
    if (!(value instanceof String)) {
      throw new CodecException(name + " is not a text string");
    }
    return (String) value;
  }

}
