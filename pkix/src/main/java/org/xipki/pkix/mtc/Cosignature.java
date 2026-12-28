// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.List;

/**
 * <pre>
 * opaque TrustAnchorID&lt;1..2^8-1&gt;;
 *
 * struct {
 *     TrustAnchorID cosigner_id;
 *     opaque signature&lt;0..2^16-1&gt;;
 * } Cosignature;
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class Cosignature {

  private final TrustAnchorId cosignerId;

  private final byte[] signature;

  public Cosignature(TrustAnchorId cosignerId, byte[] signature) {
    this.cosignerId = Args.notNull(cosignerId, "cosignerId");
    this.signature = Args.notNull(signature, "signature").clone();
    if (signature.length > 0xFFFF) {
      throw new IllegalArgumentException("signature too long");
    }
  }

  public TrustAnchorId cosignerId() {
    return cosignerId;
  }

  public byte[] signature() {
    return signature.clone();
  }

  /**
   * Encodes the cosignatures as in the field signatures of MTCProof
   * ({@code Cosignature signatures<0..2^24-1>}).
   * @param cosignatures the cosignatures.
   * @return the encoded cosignatures.
   */
  public static byte[] encodeList(List<Cosignature> cosignatures) {
    MtcTls.Writer w = new MtcTls.Writer();
    for (Cosignature sig : cosignatures) {
      w.writeOpaque(1, sig.cosignerId.binary());
      w.writeOpaque(2, sig.signature);
    }
    return new MtcTls.Writer().writeOpaque(3, w.toByteArray()).toByteArray();
  }

  /**
   * Decodes cosignatures encoded by {@link #encodeList(List)}.
   * @param encoded the encoded cosignatures.
   * @return the cosignatures.
   * @throws CodecException if the encoding is invalid.
   */
  public static List<Cosignature> decodeList(byte[] encoded) throws CodecException {
    MtcTls.Reader r = new MtcTls.Reader(encoded);
    MtcTls.Reader sr = r.readVector(3);
    r.ensureEnd();
    List<Cosignature> ret = new ArrayList<>(2);
    while (sr.hasMore()) {
      TrustAnchorId id = TrustAnchorId.ofBinary(sr.readOpaque(1, 1, 0xFF));
      ret.add(new Cosignature(id, sr.readOpaque(2, 0, 0xFFFF)));
    }
    return ret;
  }

}
