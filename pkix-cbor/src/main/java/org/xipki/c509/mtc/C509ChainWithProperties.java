// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.mtc;

import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.base.C509CborItem;
import org.xipki.c509.base.C509TextTree;
import org.xipki.c509.cert.CoseC509;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

/**
 * Certificate chain with properties (draft-liao-cose-c509-additions).
 *
 * <pre>
 * C509ChainWithProperties = [
 *   properties: bytes,
 *   chain:      COSE_C509,
 * ]
 * </pre>
 *
 * {@code properties} is the CertificatePropertyList of draft-ietf-tls-trust-anchor-ids (TLS
 * presentation language, with its length prefix), see
 * {@code org.xipki.pkix.mtc.CertificatePropertyList}. The end-entity certificate is the first
 * one, the certificate of the trust anchor is omitted.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509ChainWithProperties extends C509CborItem {

  private final byte[] properties;

  private final CoseC509 chain;

  /**
   * @param properties the encoded CertificatePropertyList, {@code 0000} if it is empty.
   * @param chain      the chain, end-entity certificate first.
   */
  public C509ChainWithProperties(byte[] properties, CoseC509 chain) {
    this.properties = Args.notNull(properties, "properties").clone();
    this.chain = Args.notNull(chain, "chain");
  }

  /** Returns the encoded CertificatePropertyList. */
  public byte[] properties() {
    return properties.clone();
  }

  public CoseC509 chain() {
    return chain;
  }

  public static C509ChainWithProperties parse(byte[] encoded) throws CodecException {
    return C509Cbor.parse(encoded, C509ChainWithProperties::read);
  }

  public static C509ChainWithProperties read(CborDecoder in) throws CodecException {
    in.readArrayLength(2);
    byte[] properties = in.readByteString();
    if (properties == null) {
      throw new CodecException("properties must not be null");
    }
    return new C509ChainWithProperties(properties, CoseC509.read(in));
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeArrayStart(2);
    out.writeByteString(properties);
    chain.encode(out);
  }

  @Override
  protected void render(C509TextTree out) {
    out.hex("properties", properties).item("chain", chain);
  }

}
