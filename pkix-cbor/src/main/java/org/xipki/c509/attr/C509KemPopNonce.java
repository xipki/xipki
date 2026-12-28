// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.attr;

import org.xipki.c509.base.C509TextTree;
import org.xipki.codec.Hex;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

/**
 * The KEM PoP nonce attribute of draft-liao-ace-est-c509:
 * {@code C509KemPopNonce = bstr .size 32}.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509KemPopNonce extends C509AttrValue {

  public static final int LENGTH = 32;

  private final byte[] nonce;

  public C509KemPopNonce(byte[] nonce) {
    Args.notNull(nonce, "nonce");
    if (nonce.length != LENGTH) {
      throw new IllegalArgumentException("nonce must be " + LENGTH + " bytes: " + nonce.length);
    }
    this.nonce = nonce.clone();
  }

  public byte[] nonce() {
    return nonce.clone();
  }

  public static C509KemPopNonce read(CborDecoder in) throws CodecException {
    byte[] nonce = in.readByteString();
    if (nonce == null || nonce.length != LENGTH) {
      throw new CodecException("KEM PoP nonce must be " + LENGTH + " bytes");
    }
    return new C509KemPopNonce(nonce);
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeByteString(nonce);
  }

  @Override
  protected void render(C509TextTree out) {
    out.line(Hex.encode(nonce));
  }

  @Override
  public String label() {
    return "KEM PoP Nonce";
  }

}
