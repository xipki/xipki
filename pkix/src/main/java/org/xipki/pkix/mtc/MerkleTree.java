// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Merkle tree algorithms of draft-ietf-plants-merkle-tree-certs, section 4, with SHA-256
 * and the RFC 9162 hashing (leaf: {@code HASH(0x00 || entry)},
 * node: {@code HASH(0x01 || left || right)}).
 *
 * @author Lijun Liao (xipki)
 */
public final class MerkleTree {

  public static final int HASH_SIZE = 32;

  /**
   * Source of the hashes of subtrees, see {@link MerkleLog}.
   */
  public interface HashSource {

    /**
     * Returns the hash of the subtree [start, end), MTH(D[start:end]).
     * @param start start of the subtree.
     * @param end end of the subtree.
     * @return the hash.
     */
    byte[] subtreeHash(long start, long end);

  }

  /**
   * A subtree [start, end).
   */
  public static final class Subtree {

    private final long start;

    private final long end;

    public Subtree(long start, long end) {
      this.start = start;
      this.end = end;
    }

    public long start() {
      return start;
    }

    public long end() {
      return end;
    }

    public boolean isEmpty() {
      return start == end;
    }

    public boolean contains(long index) {
      return index >= start && index < end;
    }

    @Override
    public boolean equals(Object obj) {
      return obj instanceof Subtree && ((Subtree) obj).start == start
          && ((Subtree) obj).end == end;
    }

    @Override
    public int hashCode() {
      return Long.hashCode(start) * 31 + Long.hashCode(end);
    }

    @Override
    public String toString() {
      return "[" + start + ", " + end + ")";
    }

  }

  /** Never updated, only cloned: this saves the lookup in the list of providers for each hash. */
  private static final MessageDigest SHA256 = lookupDigest();

  private MerkleTree() {
  }

  public static MessageDigest newDigest() {
    try {
      return (MessageDigest) SHA256.clone();
    } catch (CloneNotSupportedException e) {
      return lookupDigest();
    }
  }

  private static MessageDigest lookupDigest() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  public static byte[] emptyHash() {
    return newDigest().digest();
  }

  public static byte[] leafHash(byte[] entry) {
    MessageDigest md = newDigest();
    md.update((byte) 0);
    md.update(entry);
    return md.digest();
  }

  public static byte[] nodeHash(byte[] left, byte[] right) {
    MessageDigest md = newDigest();
    md.update((byte) 1);
    md.update(left);
    md.update(right);
    return md.digest();
  }

  /**
   * Returns the smallest power of two that is greater or equal to n; 0 for n = 0.
   * @param n the value.
   * @return the smallest power of two that is greater or equal to n.
   */
  public static long bitCeil(long n) {
    if (n <= 1) {
      return n;
    }
    return Long.highestOneBit(n - 1) << 1;
  }

  /**
   * Returns the largest power of two that is smaller than n, n &gt; 1.
   * @param n the value.
   * @return the largest power of two smaller than n.
   */
  public static long splitPoint(long n) {
    return Long.highestOneBit(n - 1);
  }

  /**
   * Section 4.1: [start, end) is valid in a tree of size n.
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @param n tree size.
   * @return whether the subtree is valid.
   */
  public static boolean isValidSubtree(long start, long end, long n) {
    if (start < 0 || start > end || end > n) {
      return false;
    }

    if (start == end) {
      return true;
    }

    long size = end - start;
    // start must be a multiple of BIT_CEIL(size). For size > 2^62, BIT_CEIL(size) = 2^63
    // overflows to Long.MIN_VALUE, and Long.MIN_VALUE - 1 is still the right mask.
    long ceil = bitCeil(size);
    return (start & (ceil - 1)) == 0;
  }

  /**
   * Section 4.5.1: the two subtrees covering [start, end), as defined in the draft; the
   * second one may be empty.
   * @param start start of the range.
   * @param end end of the range.
   * @return the two covering subtrees.
   */
  public static Subtree[] coveringSubtreePair(long start, long end) {
    if (start < 0 || end < start) {
      throw new IllegalArgumentException("invalid range [" + start + ", " + end + ")");
    }

    if (end - start <= 1) {
      return new Subtree[] {new Subtree(start, end), new Subtree(end, end)};
    }

    long last = end - 1;
    // index of the highest bit in which start and last differ
    int split = 63 - Long.numberOfLeadingZeros(start ^ last);
    long mask = (1L << split) - 1;
    long mid = last & ~mask;
    int leftSplit = 64 - Long.numberOfLeadingZeros(~start & mask);
    long leftStart = leftSplit == 64 ? 0 : start & ~((1L << leftSplit) - 1);

    return new Subtree[] {new Subtree(leftStart, mid), new Subtree(mid, end)};
  }

  /**
   * Section 4.5.1: the (up to two) non-empty subtrees covering [start, end).
   * @param start start of the range.
   * @param end end of the range.
   * @return the non-empty covering subtrees, ordered by start.
   */
  public static List<Subtree> coveringSubtrees(long start, long end) {
    List<Subtree> ret = new ArrayList<>(2);
    for (Subtree st : coveringSubtreePair(start, end)) {
      if (!st.isEmpty()) {
        ret.add(st);
      }
    }
    return ret.isEmpty() ? Collections.emptyList() : ret;
  }

  /**
   * Section 4.3.1: generates the inclusion proof of the entry {@code index} in the subtree
   * [start, end).
   * @param source source of the subtree hashes.
   * @param index index of the entry.
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @return the inclusion proof, from the bottom up.
   */
  public static List<byte[]> inclusionProof(HashSource source, long index, long start, long end) {
    if (index < start || index >= end) {
      throw new IllegalArgumentException("index " + index + " not in [" + start + ", " + end + ")");
    }

    List<byte[]> proof = new ArrayList<>(64);
    path(source, index, start, end, proof);
    return proof;
  }

  private static void path(HashSource source, long m, long lo, long hi, List<byte[]> proof) {
    if (hi - lo == 1) {
      return;
    }

    long k = splitPoint(hi - lo);
    if (m < lo + k) {
      path(source, m, lo, lo + k, proof);
      proof.add(source.subtreeHash(lo + k, hi));
    } else {
      path(source, m, lo + k, hi, proof);
      proof.add(source.subtreeHash(lo, lo + k));
    }
  }

  /**
   * Section 4.3.2: evaluates the inclusion proof.
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @param index index of the entry.
   * @param entryHash hash of the entry.
   * @param proof the inclusion proof.
   * @return the expected subtree hash, or {@code null} if the proof is invalid.
   */
  public static byte[] evaluateInclusionProof(
      long start, long end, long index, byte[] entryHash, List<byte[]> proof) {
    if (!isValidSubtree(start, end, end) || index < start || index >= end) {
      return null;
    }

    long fn = index - start;
    long sn = end - start - 1;
    byte[] r = entryHash;
    for (byte[] p : proof) {
      if (sn == 0) {
        return null;
      }

      if ((fn & 1) == 1 || fn == sn) {
        r = nodeHash(p, r);
        while ((fn & 1) == 0 && fn != 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        r = nodeHash(r, p);
      }

      fn >>>= 1;
      sn >>>= 1;
    }

    return sn == 0 ? r : null;
  }

  /**
   * Section 4.4.1: generates the subtree consistency proof SUBTREE_PROOF(start, end, D_n).
   * With start = 0 this is the Merkle consistency proof PROOF(end, D_n) of RFC 9162.
   * @param source source of the subtree hashes of the tree D_n.
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @param n size of the tree.
   * @return the subtree consistency proof.
   */
  public static List<byte[]> subtreeConsistencyProof(HashSource source, long start, long end,
                                                     long n) {
    if (!isValidSubtree(start, end, n)) {
      throw new IllegalArgumentException("[" + start + ", " + end + ") is not a valid subtree"
          + " of a tree of size " + n);
    }

    List<byte[]> proof = new ArrayList<>(64);
    if (start < end) {
      subproof(source, start, end, 0, n, true, proof);
    }
    return proof;
  }

  /**
   * SUBTREE_SUBPROOF(start, end, D[lo:hi], b), start and end relative to lo.
   */
  private static void subproof(HashSource source, long start, long end, long lo, long hi,
                               boolean b, List<byte[]> proof) {
    long n = hi - lo;
    if (start == 0 && end == n) {
      if (!b) {
        proof.add(source.subtreeHash(lo, hi));
      }
      return;
    }

    long k = splitPoint(n);
    if (end <= k) {
      subproof(source, start, end, lo, lo + k, b, proof);
      proof.add(source.subtreeHash(lo + k, hi));
    } else if (k <= start) {
      subproof(source, start - k, end - k, lo + k, hi, b, proof);
      proof.add(source.subtreeHash(lo, lo + k));
    } else {
      // start < k < end, hence start = 0
      subproof(source, 0, end - k, lo + k, hi, false, proof);
      proof.add(source.subtreeHash(lo, lo + k));
    }
  }

  /**
   * Section 4.4.3: verifies the subtree consistency proof.
   * @param start start of the subtree.
   * @param end end of the subtree.
   * @param n size of the tree.
   * @param proof the subtree consistency proof.
   * @param nodeHash hash of the subtree, MTH(D[start:end]).
   * @param rootHash hash of the tree, MTH(D_n).
   * @return whether the proof is valid.
   */
  public static boolean verifySubtreeConsistency(long start, long end, long n, List<byte[]> proof,
                                                 byte[] nodeHash, byte[] rootHash) {
    if (!isValidSubtree(start, end, n) || nodeHash == null || rootHash == null) {
      return false;
    }

    if (start == end) {
      return proof.isEmpty() && Arrays.equals(nodeHash, emptyHash());
    }

    long fn = start;
    long sn = end - 1;
    long tn = n - 1;
    if (sn == tn) {
      while (fn != sn) {
        fn >>>= 1;
        sn >>>= 1;
        tn >>>= 1;
      }
    } else {
      while (fn != sn && (sn & 1) == 1) {
        fn >>>= 1;
        sn >>>= 1;
        tn >>>= 1;
      }
    }

    int i = 0;
    byte[] fr;
    byte[] sr;
    if (fn == sn) {
      fr = nodeHash;
      sr = nodeHash;
    } else {
      if (proof.isEmpty()) {
        return false;
      }
      fr = proof.get(0);
      sr = fr;
      i = 1;
    }

    for (; i < proof.size(); i++) {
      byte[] c = proof.get(i);
      if (tn == 0) {
        return false;
      }

      if ((sn & 1) == 1 || sn == tn) {
        if (fn < sn) {
          fr = nodeHash(c, fr);
        }
        sr = nodeHash(c, sr);
        while ((sn & 1) == 0 && sn != 0) {
          fn >>>= 1;
          sn >>>= 1;
          tn >>>= 1;
        }
      } else {
        sr = nodeHash(sr, c);
      }

      fn >>>= 1;
      sn >>>= 1;
      tn >>>= 1;
    }

    return tn == 0 && Arrays.equals(fr, nodeHash)
        && Arrays.equals(sr, rootHash);
  }

  /**
   * Computes MTH over the given leaf hashes, for tests and small trees.
   * @param leafHashes the leaf hashes.
   * @param start start index (inclusive).
   * @param end end index (exclusive).
   * @return the Merkle tree hash.
   */
  public static byte[] hash(List<byte[]> leafHashes, int start, int end) {
    int n = end - start;
    if (n == 0) {
      return emptyHash();
    } else if (n == 1) {
      return leafHashes.get(start);
    }

    int k = (int) splitPoint(n);
    return nodeHash(hash(leafHashes, start, start + k), hash(leafHashes, start + k, end));
  }

}
