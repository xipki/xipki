// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.xijson.conf;

import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.cbor.ByteArrayCborEncoder;
import org.xipki.codec.cbor.CborEncodedItem;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;

import java.io.IOException;
import java.math.BigInteger;

/**
 * Constant Extn Value.
 *
 * @author Lijun Liao (xipki)
 */
public class ConstantExtnValue implements JsonEncodable {

  /**
   * Type of the extension. If not present, default to ASN11.
   */
  private final Type type;

  /**
   * Value of the extension. Its content depends on the type:
   *
   */
  private final Object value;

  private final String jsonValue;

  public ConstantExtnValue(Type type, String jsonValue) {
    this.type = (type == null) ? Type.RAW : type;
    if (type == Type.NULL) {
      this.jsonValue = null;
      this.value = null;
    } else {
      this.jsonValue = Args.notNull(jsonValue, "jsonValue");
      switch (this.type) {
        case OCTETSTRING:
        case BITSTRING:
          this.value = Base64.decode(jsonValue);
          break;
        case INTEGER:
          this.value = StringUtil.toBigInt(jsonValue);
          break;
        case UTF8:
        case PRINTABLE:
          this.value = jsonValue;
          break;
        default:
          this.value = Base64.decode(jsonValue);
      }
    }
  }

  public ConstantExtnValue(Type type, byte[] value) {
    this.type = (type == null) ? Type.RAW : type;
    if (this.type == Type.BITSTRING || this.type == Type.OCTETSTRING
        || this.type == Type.RAW) {
      this.value = value;
      this.jsonValue = Base64.encodeToString(Args.notNull(value, "value"));
    } else {
      throw new IllegalArgumentException("unsupported type " + type);
    }
  }

  public Type type() {
    return type;
  }

  public String jsonValue() {
    return jsonValue;
  }

  public CborEncodedItem toCbor() throws CodecException {
    if (type == Type.RAW) {
      return CborEncodedItem.getInstance(((byte[]) value));
    }

    try (ByteArrayCborEncoder encoder = new ByteArrayCborEncoder()) {
      switch (type) {
        case OCTETSTRING:
          encoder.writeByteString((byte[]) value);
          break;
        case INTEGER:
          BigInteger bn = (BigInteger) value;
          if (bn.bitLength() > 63) {
            throw new CodecException("INTEGER constant is too large for a C509 extension: " + bn);
          }
          encoder.writeLong(bn.longValue());
          break;
        case UTF8:
          encoder.writeTextString((String) value);
          break;
        case NULL:
          encoder.writeNull();
          break;
        default:
          throw new CodecException("unsupported type " + type);
      }
      return CborEncodedItem.getInstance(encoder.toByteArray());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  public Asn1Primitive toASN1() throws CodecException {
    if (type == Type.OCTETSTRING) {
      return new Asn1OctetString((byte[]) value);
    } else if (type == Type.BITSTRING) {
      return new Asn1BitString((byte[]) value);
    } else if (type == Type.INTEGER) {
      return new Asn1Integer((BigInteger) value);
    } else if (type == Type.UTF8) {
      return new Asn1Utf8String((String) value);
    } else if (type == Type.PRINTABLE) {
      return new Asn1PrintableString((String) value);
    } else if (type == Type.NULL) {
      return Asn1Null.INSTANCE;
    } else { // if (type == null || type == Type.ASN1) {
      return Asn1Util.readAsn1Object((byte[]) value);
    }
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("type", type).put("value", jsonValue);
  }

  public static ConstantExtnValue parse(JsonMap json) throws CodecException {
    String str = json.getNnString("type");
    // ASN1: name of the type RAW in the profiles created before version 7.
    Type type = "ASN1".equals(str) ? Type.RAW : Type.valueOf(str);
    String value = (type == Type.NULL) ? null : json.getNnString("value");
    return new ConstantExtnValue(type, value);
  }

  /**
   * Type enumeration.
   */
  public enum Type {
    RAW, // X509: DER, C509: CBOR
    OCTETSTRING, // X509: OCTET STRING, C509: bstr
    BITSTRING, // not for C509
    UTF8,
    PRINTABLE, // not for C509
    INTEGER,
    NULL
  }

}
