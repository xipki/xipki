// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ToStringUtil;
import org.xipki.pkix.cert.NameVariant;

/**
 * X500 Name type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class NameType extends SdkEncodable {

  private NameVariant name;

  private final byte[] encoded;

  public NameType(NameVariant name) {
    this.name = Args.notNull(name, "name");
    this.encoded = name.getEncoded();
  }

  public NameType(X500Name name) {
    this.name = NameVariant.ofX509(Args.notNull(name, "name"));
    this.encoded = name.getEncoded();
  }

  public NameType(C509Name name) {
    this.name = NameVariant.ofC509(Args.notNull(name, "name"));
    this.encoded = name.getEncoded();
  }

  public NameType(byte[] encoded) {
    try {
      this.encoded = Args.notEmptyBytes(encoded, "encoded");
      int b0 = 0xff & encoded[0];
      if (b0 == 0x30) {
        this.name = NameVariant.ofX509(X500Name.fromEncoded(encoded));
      } else {
        this.name = NameVariant.ofC509(C509Name.parse(encoded));
      }
    } catch (CodecException ex) {
      throw new IllegalArgumentException("error encoding X500Name or C509Name", ex);
    }
  }

  public NameVariant name() {
    return name;
  }

  @Override
  public byte[] getEncoded() {
    return encoded;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    String str = name.toString();
    return ToStringUtil.appendIndent(buf, indentLevel, str);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    encoder.writeByteString(encoded);
  }

  public static NameType decode(CborDecoder decoder) throws CodecException {
    // null for an absent optional name
    byte[] encoded = decoder.readByteString();
    return encoded == null ? null : new NameType(encoded);
  }

}
