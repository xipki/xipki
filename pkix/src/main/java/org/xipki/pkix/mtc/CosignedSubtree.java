// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.util.Args;

import java.nio.charset.StandardCharsets;

/**
 * The message signed by a cosigner (draft-ietf-plants-merkle-tree-certs, section 5.3.1).
 * <pre>
 * opaque HashValue[HASH_SIZE];
 *
 * struct {
 *     uint8 label[12] = "subtree/v1\n\0";
 *     opaque cosigner_name&lt;1..2^8-1&gt;;
 *     uint64 timestamp;
 *     opaque log_origin&lt;1..2^8-1&gt;;
 *     uint64 start;
 *     uint64 end;
 *     HashValue subtree_hash;
 * } CosignedSubtree;
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class CosignedSubtree {

  private static final byte[] LABEL = "subtree/v1\n\0".getBytes(StandardCharsets.US_ASCII);

  private CosignedSubtree() {
  }

  /**
   * Returns the TLS-encoded CosignedSubtree.
   * @param cosignerId the cosigner ID.
   * @param timestamp the timestamp in seconds since the epoch, 0 for subtrees used in
   *        certificates.
   * @param logId the log ID ({@code caID.0.logNumber}).
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @param subtreeHash the subtree hash.
   * @return the message to be signed.
   */
  public static byte[] encode(TrustAnchorId cosignerId, long timestamp, TrustAnchorId logId,
                              long start, long end, byte[] subtreeHash) {
    Args.notNull(cosignerId, "cosignerId");
    Args.notNull(logId, "logId");
    if (Args.notNull(subtreeHash, "subtreeHash").length != MtcProof.HASH_SIZE) {
      throw new IllegalArgumentException("invalid length of subtreeHash");
    }

    MtcTls.Writer w = new MtcTls.Writer(128);
    w.writeBytes(LABEL);
    w.writeOpaque(1, cosignerId.originName().getBytes(StandardCharsets.US_ASCII));
    w.writeUint64(timestamp);
    w.writeOpaque(1, logId.originName().getBytes(StandardCharsets.US_ASCII));
    w.writeUint64(start).writeUint64(end);
    w.writeBytes(subtreeHash);
    return w.toByteArray();
  }

}
