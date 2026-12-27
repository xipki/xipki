// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.cbor.CborType;
import org.xipki.codec.util.Args;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.util.X509Util;
import org.xipki.codec.util.ToStringUtil;
import org.xipki.codec.Hex;

/**
 * X500 Name type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class NameType extends SdkEncodable {

  private static final int ALT_ENCODED = 1;

  private static final int ALT_TEXT = 2;

  private X500Name x509Name;

  private C509Name c509Name;

  private final String text;

  private final byte[] encoded;

  public NameType(String text) {
    this.text = Args.notBlank(text, "text");
    this.encoded = null;
  }

  public NameType(X500Name name) {
    this.x509Name = Args.notNull(name, "name");
    this.encoded = name.getEncoded();
    this.text = null;
  }

  public NameType(C509Name name) {
    this.c509Name = Args.notNull(name, "name");
    this.encoded = name.getEncoded();
    this.text = null;
  }

  public NameType(byte[] encoded) {
    try {
      this.encoded = Args.notEmptyBytes(encoded, "encoded");
      int b0 = 0xff & encoded[0];
      if (b0 == 0x30) {
        this.x509Name = X500Name.fromEncoded(encoded);
      } else {
        this.c509Name = C509Name.parse(encoded);
      }
      this.text = null;
    } catch (CodecException ex) {
      throw new IllegalArgumentException("error encoding X500Name or C509Name", ex);
    }
  }

  public String text() {
    return text;
  }

  @Override
  public byte[] getEncoded() {
    return encoded;
  }

  public X500Name toX500Name() throws CodecException {
    if (x509Name != null) {
      return x509Name;
    }

    try {
      x509Name = (encoded != null) ? X500Name.fromEncoded(encoded) : new X500Name(text);
      return x509Name;
    } catch (Exception e) {
      throw new CodecException("error parsing X500Name " + (encoded == null
          ? text : "0x" + Hex.encode(encoded)));
    }
  }

  public C509Name toC509Name() throws CodecException {
    if (c509Name != null) {
      return c509Name;
    }

    try {
      c509Name = (encoded != null) ? C509Name.parse(encoded) : new C509Name(text);
      return c509Name;
    } catch (Exception e) {
      throw new CodecException("error parsing C509Name " + (encoded == null
          ? text : "0x" + Hex.encode(encoded)));
    }
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    String str;
    if (text != null) {
      str = text;
    } else {
      try {
        str = X509Util.x500NameText(toX500Name());
      } catch (CodecException ex) {
        str = "<ERROR> 0x" + Hex.encode(encoded);
      }
    }
    return ToStringUtil.appendIndent(buf, indentLevel, str);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    if (encoded != null) {
      encoder.writeAlternative(ALT_ENCODED).writeByteString(encoded);
    } else {
      encoder.writeAlternative(ALT_TEXT).writeTextString(text);
    }
  }

  public static NameType decode(CborDecoder decoder) throws CodecException {
    CborType type = decoder.peekType();
    if (CborDecoder.isNull(type)) {
      decoder.readNull();
      return null;
    }

    long tag = decoder.readAlternative();
    if (tag == ALT_ENCODED) {
      return new NameType(decoder.readByteString());
    } else if (tag == ALT_TEXT) {
      return new NameType(decoder.readTextString());
    } else {
      throw new CodecException("invalid application tag " + tag);
    }
  }

}
