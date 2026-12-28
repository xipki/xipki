// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The signatureValue of an MTC certificate
 * (draft-ietf-plants-merkle-tree-certs, section 6.2).
 * <pre>
 * struct {
 *     MTCLogEntryExtension extensions&lt;0..2^16-1&gt;;
 *     uint48 start;
 *     uint48 end;
 *     opaque inclusion_proof&lt;0..2^16-1&gt;;
 *     Cosignature signatures&lt;0..2^24-1&gt;;
 * } MTCProof;
 * </pre>
 * The signatures must be sorted by cosigner_id (shorter first, then lexicographic) without
 * duplicates.
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcProof {

  public static final int HASH_SIZE = 32;

  private final List<MtcLogEntryExtension> extensions;

  private final long start;

  private final long end;

  private final List<byte[]> inclusionProof;

  private final List<Cosignature> signatures;

  public MtcProof(List<MtcLogEntryExtension> extensions, long start, long end,
                  List<byte[]> inclusionProof, List<Cosignature> signatures) {
    this.extensions = extensions == null ? Collections.emptyList() : List.copyOf(extensions);
    this.start = Args.range(start, "start", 0, 0xFFFFFFFFFFFFL);
    this.end = Args.range(end, "end", start, 0xFFFFFFFFFFFFL);
    this.inclusionProof = List.copyOf(Args.notNull(inclusionProof, "inclusionProof"));
    for (byte[] h : this.inclusionProof) {
      if (h.length != HASH_SIZE) {
        throw new IllegalArgumentException("invalid hash length in inclusion proof");
      }
    }

    List<Cosignature> sigs = signatures == null ? new ArrayList<>()
        : new ArrayList<>(signatures);
    sigs.sort((a, b) -> a.cosignerId().compareTo(b.cosignerId()));
    for (int i = 1; i < sigs.size(); i++) {
      if (sigs.get(i - 1).cosignerId().equals(sigs.get(i).cosignerId())) {
        throw new IllegalArgumentException("duplicated cosigner_id " + sigs.get(i).cosignerId());
      }
    }
    this.signatures = Collections.unmodifiableList(sigs);
  }

  public static MtcProof decode(byte[] encoded) throws CodecException {
    MtcTls.Reader r = new MtcTls.Reader(encoded);
    List<MtcLogEntryExtension> extensions = MtcLogEntryExtension.readList(r);
    long start = r.readUint48();
    long end = r.readUint48();
    if (end < start) {
      throw new CodecException("end < start");
    }

    byte[] proofBytes = r.readOpaque(2, 0, 0xFFFF);
    if (proofBytes.length % HASH_SIZE != 0) {
      throw new CodecException("invalid length of inclusion_proof");
    }

    List<byte[]> proof = new ArrayList<>(proofBytes.length / HASH_SIZE);
    for (int off = 0; off < proofBytes.length; off += HASH_SIZE) {
      byte[] h = new byte[HASH_SIZE];
      System.arraycopy(proofBytes, off, h, 0, HASH_SIZE);
      proof.add(h);
    }

    MtcTls.Reader sigsReader = r.readVector(3);
    r.ensureEnd();

    List<Cosignature> sigs = new ArrayList<>(2);
    TrustAnchorId prev = null;
    while (sigsReader.hasMore()) {
      TrustAnchorId id = TrustAnchorId.ofBinary(sigsReader.readOpaque(1, 1, 0xFF));
      byte[] sig = sigsReader.readOpaque(2, 0, 0xFFFF);
      if (prev != null && prev.compareTo(id) >= 0) {
        throw new CodecException("signatures are not sorted by cosigner_id or contain duplicates");
      }
      prev = id;
      sigs.add(new Cosignature(id, sig));
    }

    return new MtcProof(extensions, start, end, proof, sigs);
  }

  public byte[] encode() {
    MtcTls.Writer w = new MtcTls.Writer(128 + inclusionProof.size() * HASH_SIZE);
    MtcLogEntryExtension.writeList(w, extensions);
    w.writeUint48(start).writeUint48(end);

    w.writeUint16(inclusionProof.size() * HASH_SIZE);
    for (byte[] h : inclusionProof) {
      w.writeBytes(h);
    }

    MtcTls.Writer sw = new MtcTls.Writer();
    for (Cosignature sig : signatures) {
      sw.writeOpaque(1, sig.cosignerId().binary());
      sw.writeOpaque(2, sig.signature());
    }
    w.writeOpaque(3, sw.toByteArray());
    return w.toByteArray();
  }

  public List<MtcLogEntryExtension> extensions() {
    return extensions;
  }

  public long start() {
    return start;
  }

  public long end() {
    return end;
  }

  public List<byte[]> inclusionProof() {
    return inclusionProof;
  }

  public List<Cosignature> signatures() {
    return signatures;
  }

  public Cosignature getSignature(TrustAnchorId cosignerId) {
    for (Cosignature sig : signatures) {
      if (sig.cosignerId().equals(cosignerId)) {
        return sig;
      }
    }
    return null;
  }

}
