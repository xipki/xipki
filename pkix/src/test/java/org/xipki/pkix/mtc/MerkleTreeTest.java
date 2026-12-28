// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.pkix.mtc.MerkleTree.Subtree;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Tests of {@link MerkleTree} and {@link MerkleLog} with the test vectors of
 * draft-ietf-plants-merkle-tree-certs-09, appendix C.
 *
 * @author Lijun Liao (xipki)
 */
public class MerkleTreeTest {

  private static final int MAX_END = 130;

  private static List<byte[]> leafHashes(int n) {
    List<byte[]> list = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      list.add(MerkleTree.leafHash(new byte[] {(byte) i}));
    }
    return list;
  }

  private static MerkleTree.HashSource hashSource(List<byte[]> leaves) {
    return (start, end) -> MerkleTree.hash(leaves, (int) start, (int) end);
  }

  private static void update(MessageDigest md, String line) {
    md.update(line.getBytes(StandardCharsets.US_ASCII));
  }

  // C.1.1
  @Test
  public void testSubtreeHashes() {
    List<byte[]> leaves = leafHashes(MAX_END + 1);
    MessageDigest md = MerkleTree.newDigest();
    for (int end = 0; end <= MAX_END; end++) {
      for (int start = 0; start <= end; start++) {
        if (MerkleTree.isValidSubtree(start, end, end)) {
          update(md, "[" + start + ", " + end + ") "
              + Hex.encode(MerkleTree.hash(leaves, start, end)) + "\n");
        }
      }
    }

    Assert.assertEquals("b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81",
        Hex.encode(md.digest()));
  }

  // C.1.2
  @Test
  public void testInclusionProofs() {
    List<byte[]> leaves = leafHashes(MAX_END + 1);
    MerkleTree.HashSource source = hashSource(leaves);
    MessageDigest md = MerkleTree.newDigest();
    for (int end = 0; end <= MAX_END; end++) {
      for (int start = 0; start <= end; start++) {
        if (!MerkleTree.isValidSubtree(start, end, end)) {
          continue;
        }

        byte[] subtreeHash = MerkleTree.hash(leaves, start, end);
        for (int index = start; index < end; index++) {
          List<byte[]> proof = MerkleTree.inclusionProof(source, index, start, end);
          StringBuilder sb = new StringBuilder();
          sb.append(index).append(" [").append(start).append(", ").append(end).append(")");
          for (byte[] p : proof) {
            sb.append(" ").append(Hex.encode(p));
          }
          update(md, sb.append("\n").toString());

          byte[] r = MerkleTree.evaluateInclusionProof(start, end, index, leaves.get(index), proof);
          Assert.assertArrayEquals(subtreeHash, r);

          // negative tests: truncated and extended proofs
          if (!proof.isEmpty()) {
            List<byte[]> truncated = proof.subList(0, proof.size() - 1);
            byte[] r2 = MerkleTree.evaluateInclusionProof(
                start, end, index, leaves.get(index), truncated);
            Assert.assertFalse(r2 != null && Arrays.equals(r2, subtreeHash));
          }

          List<byte[]> extended = new ArrayList<>(proof);
          extended.add(new byte[32]);
          byte[] r3 = MerkleTree.evaluateInclusionProof(
              start, end, index, leaves.get(index), extended);
          Assert.assertFalse(r3 != null && Arrays.equals(r3, subtreeHash));
        }
      }
    }

    Assert.assertEquals("ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f",
        Hex.encode(md.digest()));
  }

  // C.1.3
  @Test
  public void testConsistencyProofs() {
    List<byte[]> leaves = leafHashes(MAX_END + 1);
    MerkleTree.HashSource source = hashSource(leaves);
    MessageDigest md = MerkleTree.newDigest();
    for (int n = 0; n <= MAX_END; n++) {
      byte[] root = MerkleTree.hash(leaves, 0, n);
      for (int end = 0; end <= n; end++) {
        for (int start = 0; start <= end; start++) {
          if (!MerkleTree.isValidSubtree(start, end, n)) {
            continue;
          }

          List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, start, end, n);
          StringBuilder sb = new StringBuilder();
          sb.append("[").append(start).append(", ").append(end).append(") ").append(n);
          for (byte[] p : proof) {
            sb.append(" ").append(Hex.encode(p));
          }
          update(md, sb.append("\n").toString());

          byte[] node = MerkleTree.hash(leaves, start, end);
          Assert.assertTrue(sb.toString(),
              MerkleTree.verifySubtreeConsistency(start, end, n, proof, node, root));

          // negative tests: truncated, extended proofs, flipped subtree and tree hashes
          if (!proof.isEmpty()) {
            Assert.assertFalse(MerkleTree.verifySubtreeConsistency(start, end, n,
                proof.subList(0, proof.size() - 1), node, root));
          }

          List<byte[]> extended = new ArrayList<>(proof);
          extended.add(new byte[32]);
          Assert.assertFalse(
              MerkleTree.verifySubtreeConsistency(start, end, n, extended, node, root));

          Assert.assertFalse(
              MerkleTree.verifySubtreeConsistency(start, end, n, proof, flip(node), root));
          if (start < end) {
            Assert.assertFalse(
                MerkleTree.verifySubtreeConsistency(start, end, n, proof, node, flip(root)));
          }
        }
      }
    }

    Assert.assertEquals("10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74",
        Hex.encode(md.digest()));
  }

  // section 4.4.2
  @Test
  public void testConsistencyProofExamples() {
    List<byte[]> leaves = leafHashes(14);
    MerkleTree.HashSource source = hashSource(leaves);

    List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, 4, 8, 14);
    Assert.assertEquals(2, proof.size());
    Assert.assertArrayEquals(MerkleTree.hash(leaves, 0, 4), proof.get(0));
    Assert.assertArrayEquals(MerkleTree.hash(leaves, 8, 14), proof.get(1));

    proof = MerkleTree.subtreeConsistencyProof(source, 8, 13, 14);
    Assert.assertEquals(4, proof.size());
    Assert.assertArrayEquals(leaves.get(12), proof.get(0));
    Assert.assertArrayEquals(leaves.get(13), proof.get(1));
    Assert.assertArrayEquals(MerkleTree.hash(leaves, 8, 12), proof.get(2));
    Assert.assertArrayEquals(MerkleTree.hash(leaves, 0, 8), proof.get(3));
  }

  private static byte[] flip(byte[] hash) {
    byte[] ret = hash.clone();
    ret[0] ^= 1;
    return ret;
  }

  // C.1.4
  @Test
  public void testCoveringSubtrees() {
    MessageDigest md = MerkleTree.newDigest();
    for (int end = 0; end <= MAX_END; end++) {
      for (int start = 0; start <= end; start++) {
        Subtree[] pair = MerkleTree.coveringSubtreePair(start, end);
        Assert.assertTrue(MerkleTree.isValidSubtree(pair[0].start(), pair[0].end(), end));
        Assert.assertTrue(MerkleTree.isValidSubtree(pair[1].start(), pair[1].end(), end));
        update(md, pair[0] + " " + pair[1] + "\n");
      }
    }

    Assert.assertEquals("7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0",
        Hex.encode(md.digest()));
  }

  // C.2.1, values below 2^63
  @Test
  public void testLargeSubtreeValidity() {
    long max = Long.MAX_VALUE;
    Assert.assertTrue(MerkleTree.isValidSubtree(0, (1L << 47) + 1, max));
    Assert.assertTrue(MerkleTree.isValidSubtree(0, (1L << 48) - 1, max));
    Assert.assertTrue(MerkleTree.isValidSubtree(0, (1L << 62) + 1, max));
    Assert.assertTrue(MerkleTree.isValidSubtree(0, Long.MAX_VALUE, max));

    Assert.assertFalse(MerkleTree.isValidSubtree(1L << 46, (1L << 47) + 1, max));
    Assert.assertFalse(MerkleTree.isValidSubtree(1L << 46, (1L << 48) - 1, max));
    Assert.assertFalse(MerkleTree.isValidSubtree(1L << 61, (1L << 62) + 1, max));
    Assert.assertFalse(MerkleTree.isValidSubtree(1L << 61, Long.MAX_VALUE, max));
  }

  // C.2.4, values below 2^63
  @Test
  public void testLargeCoveringSubtrees() {
    long[][] cases = {
        {0x0L, 0x800000000000L, 0x0L, 0x400000000000L, 0x400000000000L, 0x800000000000L},
        {0x500000000000L, 0xd00000000000L,
            0x400000000000L, 0x800000000000L, 0x800000000000L, 0xd00000000000L},
        {0x7fffffffffffL, 0x800000000001L,
            0x7fffffffffffL, 0x800000000000L, 0x800000000000L, 0x800000000001L},
        {0xfffffffffffeL, 0xffffffffffffL,
            0xfffffffffffeL, 0xffffffffffffL, 0xffffffffffffL, 0xffffffffffffL},
        {0xffffffffffffL, 0xffffffffffffL,
            0xffffffffffffL, 0xffffffffffffL, 0xffffffffffffL, 0xffffffffffffL},
        {0x0L, 0x4000000000000000L,
            0x0L, 0x2000000000000000L, 0x2000000000000000L, 0x4000000000000000L},
        {0x2800000000000000L, 0x6800000000000000L,
            0x2000000000000000L, 0x4000000000000000L, 0x4000000000000000L, 0x6800000000000000L},
        {0x3fffffffffffffffL, 0x4000000000000001L,
            0x3fffffffffffffffL, 0x4000000000000000L, 0x4000000000000000L, 0x4000000000000001L},
        {0x7ffffffffffffffeL, 0x7fffffffffffffffL,
            0x7ffffffffffffffeL, 0x7fffffffffffffffL, 0x7fffffffffffffffL, 0x7fffffffffffffffL},
        {0x7fffffffffffffffL, 0x7fffffffffffffffL,
            0x7fffffffffffffffL, 0x7fffffffffffffffL, 0x7fffffffffffffffL, 0x7fffffffffffffffL},
    };

    for (long[] c : cases) {
      Subtree[] pair = MerkleTree.coveringSubtreePair(c[0], c[1]);
      String msg = "[" + Long.toHexString(c[0]) + ", " + Long.toHexString(c[1]) + ")";
      Assert.assertEquals(msg, new Subtree(c[2], c[3]), pair[0]);
      Assert.assertEquals(msg, new Subtree(c[4], c[5]), pair[1]);
    }
  }

  /** The vectors of C.2.2 and C.2.3 with values below 2^63 (larger ones may be skipped). */
  private static List<JsonMap> largeVectors(String name, String... keys) throws Exception {
    List<JsonMap> ret = new ArrayList<>();
    try (InputStream is = MerkleTreeTest.class.getResourceAsStream(
        "/mtc-large-proofs/" + name)) {
      JsonList list = JsonParser.parseList(is, false);
      for (int i = 0; i < list.size(); i++) {
        JsonMap m = (JsonMap) list.getAt(i);
        boolean small = true;
        for (String k : keys) {
          small &= new BigInteger(m.getNnString(k)).bitLength() < 64;
        }
        if (small) {
          ret.add(m);
        }
      }
    }
    return ret;
  }

  private static List<byte[]> splitProof(String b64) {
    byte[] bytes = Base64.decode(b64);
    List<byte[]> proof = new ArrayList<>();
    for (int i = 0; i < bytes.length; i += 32) {
      proof.add(Arrays.copyOfRange(bytes, i, i + 32));
    }
    return proof;
  }

  // C.2.2, vectors of draft-ietf-plants-merkle-tree-certs (demo/large_inclusion_proofs.json
  // of https://github.com/ietf-plants-wg/merkle-tree-certs), values below 2^63
  @Test
  public void testLargeInclusionProofs() throws Exception {
    List<JsonMap> vectors = largeVectors("large_inclusion_proofs.json", "Index", "Start", "End");
    Assert.assertEquals(16, vectors.size());
    for (JsonMap m : vectors) {
      long index = Long.parseLong(m.getNnString("Index"));
      long start = Long.parseLong(m.getNnString("Start"));
      long end = Long.parseLong(m.getNnString("End"));
      byte[] entryHash = Base64.decode(m.getNnString("EntryHash"));
      byte[] subtreeHash = Base64.decode(m.getNnString("SubtreeHash"));
      List<byte[]> proof = splitProof(m.getNnString("Proof"));
      String msg = index + " [" + start + ", " + end + ")";

      Assert.assertArrayEquals(msg, subtreeHash,
          MerkleTree.evaluateInclusionProof(start, end, index, entryHash, proof));
      if (!proof.isEmpty()) {
        byte[] r = MerkleTree.evaluateInclusionProof(start, end, index, entryHash,
            proof.subList(0, proof.size() - 1));
        Assert.assertFalse(msg, r != null && Arrays.equals(r, subtreeHash));
      }
      List<byte[]> extended = new ArrayList<>(proof);
      extended.add(new byte[32]);
      byte[] r = MerkleTree.evaluateInclusionProof(start, end, index, entryHash, extended);
      Assert.assertFalse(msg, r != null && Arrays.equals(r, subtreeHash));
    }
  }

  // C.2.3, vectors of draft-ietf-plants-merkle-tree-certs (demo/large_consistency_proofs.json
  // of https://github.com/ietf-plants-wg/merkle-tree-certs), values below 2^63
  @Test
  public void testLargeConsistencyProofs() throws Exception {
    List<JsonMap> vectors = largeVectors("large_consistency_proofs.json",
        "Start", "End", "TreeSize");
    Assert.assertEquals(14, vectors.size());
    for (JsonMap m : vectors) {
      long start = Long.parseLong(m.getNnString("Start"));
      long end = Long.parseLong(m.getNnString("End"));
      long n = Long.parseLong(m.getNnString("TreeSize"));
      byte[] subtreeHash = Base64.decode(m.getNnString("SubtreeHash"));
      byte[] treeHash = Base64.decode(m.getNnString("TreeHash"));
      List<byte[]> proof = splitProof(m.getNnString("Proof"));
      String msg = "[" + start + ", " + end + ") " + n;

      Assert.assertTrue(msg,
          MerkleTree.verifySubtreeConsistency(start, end, n, proof, subtreeHash, treeHash));
      if (!proof.isEmpty()) {
        Assert.assertFalse(msg, MerkleTree.verifySubtreeConsistency(start, end, n,
            proof.subList(0, proof.size() - 1), subtreeHash, treeHash));
      }
      List<byte[]> extended = new ArrayList<>(proof);
      extended.add(new byte[32]);
      Assert.assertFalse(msg,
          MerkleTree.verifySubtreeConsistency(start, end, n, extended, subtreeHash, treeHash));
      Assert.assertFalse(msg, MerkleTree.verifySubtreeConsistency(start, end, n, proof,
          flip(subtreeHash), treeHash));
      if (start < end) {
        Assert.assertFalse(msg, MerkleTree.verifySubtreeConsistency(start, end, n, proof,
            subtreeHash, flip(treeHash)));
      }
    }
  }

  @Test
  public void testMerkleLog() {
    int n = 3 * MerkleLog.TILE_SIZE + 77;
    List<byte[]> leaves = leafHashes(n);
    List<Integer> reads = new ArrayList<>();
    MerkleLog log = new MerkleLog((start, end) -> {
      reads.add((int) start);
      return new ArrayList<>(leaves.subList((int) start, (int) end));
    });

    for (int i = 0; i < n; i++) {
      log.append(leaves.get(i));
      if (i % 37 == 0 || i == n - 1) {
        Assert.assertArrayEquals("root of size " + (i + 1),
            MerkleTree.hash(leaves, 0, i + 1), log.rootHash());
      }
    }

    // subtrees and inclusion proofs across tiles
    long[][] subtrees = {{0, n}, {256, 512}, {512, 1024}, {768, n}, {0, 1024}, {640, 704}};
    for (long[] st : subtrees) {
      if (!MerkleTree.isValidSubtree(st[0], st[1], n)) {
        continue;
      }

      byte[] expected = MerkleTree.hash(leaves, (int) st[0], (int) st[1]);
      Assert.assertArrayEquals(expected, log.subtreeHash(st[0], st[1]));
      for (long idx = st[0]; idx < st[1]; idx += 17) {
        List<byte[]> proof = MerkleTree.inclusionProof(log, idx, st[0], st[1]);
        Assert.assertArrayEquals(expected, MerkleTree.evaluateInclusionProof(
            st[0], st[1], idx, leaves.get((int) idx), proof));
      }
    }
  }

}
