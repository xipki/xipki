// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

/**
 * Request of the hash value of the CA certificate: the OID of the hash algorithm. The response
 * is a {@link PayloadResponse} with the hash value.
 *
 * @author Lijun Liao (xipki)
 */
public class CaCertHashRequest extends SdkRequest {

  /**
   * OID of the hash algorithm.
   */
  private final String hashAlgo;

  public CaCertHashRequest(String hashAlgo) {
    this.hashAlgo = Args.notBlank(hashAlgo, "hashAlgo");
  }

  public String hashAlgo() {
    return hashAlgo;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    int start = buf.length();
    appendField(buf, indentLevel, "hashAlgo", hashAlgo);
    return endToString(buf, indentLevel, start);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    encoder.writeArrayStart(1).writeTextString(hashAlgo);
  }

  public static CaCertHashRequest decode(byte[] encoded) throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(encoded)) {
      assertArrayStart("CaCertHashRequest", decoder, 1);
      return new CaCertHashRequest(decoder.readTextString());
    } catch (RuntimeException ex) {
      throw new CodecException(buildDecodeErrMessage(ex, CaCertHashRequest.class), ex);
    }
  }

}
