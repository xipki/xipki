// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Tests of {@link MerkleLog} with stored tiles.
 *
 * @author Lijun Liao (xipki)
 */
public class MerkleLogTest {

  /** Up to level 2: two complete tiles of level 1, the right edge on the levels 0 to 2. */
  private static final int N = 2 * 65536 + 3 * 256 + 5;

  private static final List<byte[]> LEAVES = new ArrayList<>(N);

  static {
    for (int i = 0; i < N; i++) {
      LEAVES.add(MerkleTree.leafHash(("entry " + i).getBytes(StandardCharsets.UTF_8)));
    }
  }

  private static final class Store implements MerkleLog.TileSource {

    final Map<String, List<byte[]>> tiles = new HashMap<>();

    int reads;

    void save(List<MerkleLog.Tile> changed) {
      for (MerkleLog.Tile t : changed) {
        tiles.put(t.level() + "/" + t.index(), t.hashes());
      }
    }

    @Override
    public List<byte[]> readTile(int level, long index) {
      reads++;
      return tiles.get(level + "/" + index);
    }

  }

  private static MerkleLog.LeafSource leafSource() {
    return (start, end) -> new ArrayList<>(LEAVES.subList((int) start, (int) end));
  }

  /** Appends the leaves [from, to) in chunks of random sizes, the tiles stored before. */
  private static void append(MerkleLog log, Store store, int from, int to, Random rnd) {
    int i = from;
    while (i < to) {
      int n = Math.min(to - i, 1 + rnd.nextInt(700));
      List<byte[]> chunk = LEAVES.subList(i, i + n);
      store.save(log.tilesAfter(chunk));
      for (byte[] h : chunk) {
        log.append(h);
      }
      i += n;
    }
  }

  @Test
  public void tilesMatchTheTree() {
    Store store = new Store();
    MerkleLog log = new MerkleLog(leafSource(), store);
    MerkleLog memory = new MerkleLog(leafSource());
    Random rnd = new Random(1);
    append(log, store, 0, N, rnd);
    for (byte[] h : LEAVES) {
      memory.append(h);
    }

    Assert.assertEquals(N, log.size());
    byte[] root = MerkleTree.hash(LEAVES, 0, N);
    Assert.assertArrayEquals(root, log.rootHash());
    Assert.assertArrayEquals(root, memory.rootHash());

    // level 1: 1/0 and 1/1 complete, 1/2 with 3 hashes; level 2: 2/0 with 2 hashes
    Assert.assertEquals(2 + 1 + 1, store.tiles.size());
    Assert.assertEquals(256, store.tiles.get("1/0").size());
    Assert.assertEquals(256, store.tiles.get("1/1").size());
    Assert.assertEquals(3, store.tiles.get("1/2").size());
    Assert.assertEquals(2, store.tiles.get("2/0").size());
    Assert.assertArrayEquals(MerkleTree.hash(LEAVES, 256, 512), store.tiles.get("1/0").get(1));
    Assert.assertArrayEquals(MerkleTree.hash(LEAVES, 65536, 131072),
        store.tiles.get("2/0").get(1));

    List<MerkleLog.Tile> edge = log.edgeTiles();
    Assert.assertEquals(2, edge.size());
    Assert.assertEquals("1/2", edge.get(0).level() + "/" + edge.get(0).index());
    Assert.assertEquals("2/0", edge.get(1).level() + "/" + edge.get(1).index());

    // subtrees and proofs, compared with the tree in memory
    for (int k = 0; k < 300; k++) {
      long start = rnd.nextInt(N);
      long end = start + 1 + rnd.nextInt((int) (N - start));
      Assert.assertArrayEquals("[" + start + ", " + end + ")",
          memory.subtreeHash(start, end), log.subtreeHash(start, end));
    }

    for (long[] st : new long[][] {{0, 131072}, {65536, 131072}, {131072, N}, {0, N}}) {
      if (!MerkleTree.isValidSubtree(st[0], st[1], N)) {
        continue;
      }
      byte[] expected = MerkleTree.hash(LEAVES, (int) st[0], (int) st[1]);
      for (long idx = st[0]; idx < st[1]; idx += 4099) {
        List<byte[]> proof = MerkleTree.inclusionProof(log, idx, st[0], st[1]);
        Assert.assertEquals(MerkleTree.inclusionProof(memory, idx, st[0], st[1]).size(),
            proof.size());
        Assert.assertArrayEquals(expected, MerkleTree.evaluateInclusionProof(
            st[0], st[1], idx, LEAVES.get((int) idx), proof));
      }
    }

    List<byte[]> consistency = MerkleTree.subtreeConsistencyProof(log, 65536, 131072, N);
    Assert.assertTrue(MerkleTree.verifySubtreeConsistency(65536, 131072, N, consistency,
        MerkleTree.hash(LEAVES, 65536, 131072), root));
  }

  @Test
  public void restoreReadsOnlyTheRightEdge() {
    Store store = new Store();
    MerkleLog log = new MerkleLog(leafSource(), store);
    Random rnd = new Random(2);
    append(log, store, 0, N, rnd);

    List<Long> leafReads = new ArrayList<>();
    MerkleLog.LeafSource counting = (start, end) -> {
      leafReads.add(end - start);
      return new ArrayList<>(LEAVES.subList((int) start, (int) end));
    };

    store.reads = 0;
    MerkleLog restored = MerkleLog.restore(N, counting, store);
    Assert.assertNotNull(restored);
    Assert.assertEquals("tiles 1/2 and 2/0", 2, store.reads);
    Assert.assertEquals("the 5 leaves after the last complete tile", List.of(5L), leafReads);
    Assert.assertArrayEquals(log.rootHash(), restored.rootHash());
    Assert.assertEquals("root from the right edge", 2, store.reads);

    // the restored tree continues
    List<byte[]> more = new ArrayList<>(LEAVES.subList(0, 1000));
    store.save(restored.tilesAfter(more));
    for (byte[] h : more) {
      restored.append(h);
    }
    List<byte[]> all = new ArrayList<>(LEAVES);
    all.addAll(more);
    Assert.assertArrayEquals(MerkleTree.hash(all, 0, all.size()), restored.rootHash());

    // restored at smaller sizes: the stored tiles are ahead
    for (long size : new long[] {0, 1, 255, 256, 257, 65535, 65536, 65537, 70000, 131072}) {
      MerkleLog t = MerkleLog.restore(size, leafSource(), store);
      Assert.assertNotNull("size " + size, t);
      Assert.assertArrayEquals("size " + size, MerkleTree.hash(LEAVES, 0, (int) size),
          t.rootHash());
    }
  }

  @Test
  public void missingTiles() {
    Store store = new Store();
    MerkleLog log = new MerkleLog(leafSource(), store);
    append(log, store, 0, N, new Random(3));
    byte[] root = log.rootHash();

    // a tile of the right edge: restore fails
    List<byte[]> edge = store.tiles.remove("2/0");
    Assert.assertNull(MerkleLog.restore(N, leafSource(), store));
    store.tiles.put("2/0", edge);

    // too short
    store.tiles.put("1/2", edge.subList(0, 1));
    Assert.assertNull(MerkleLog.restore(N, leafSource(), store));
    store.tiles.put("1/2", log.edgeTiles().get(0).hashes());

    // a complete tile: computed from the leaves
    store.tiles.remove("1/1");
    MerkleLog t = MerkleLog.restore(N, leafSource(), store);
    Assert.assertNotNull(t);
    Assert.assertArrayEquals(root, t.rootHash());
    Assert.assertArrayEquals(MerkleTree.hash(LEAVES, 65536, 65536 + 4096),
        t.subtreeHash(65536, 65536 + 4096));
  }

  @Test
  public void tileEncoding() {
    MerkleLog.Tile tile = new MerkleLog.Tile(1, 7, LEAVES.subList(0, 3));
    Assert.assertFalse(tile.isComplete());
    byte[] encoded = tile.encoded();
    Assert.assertEquals(96, encoded.length);
    List<byte[]> decoded = MerkleLog.Tile.decodeHashes(encoded);
    for (int i = 0; i < 3; i++) {
      Assert.assertArrayEquals(LEAVES.get(i), decoded.get(i));
    }

    for (int len : new int[] {0, 31, 33, 257 * 32}) {
      try {
        MerkleLog.Tile.decodeHashes(new byte[len]);
        Assert.fail("length " + len);
      } catch (IllegalArgumentException e) {
        // expected
      }
    }

    try {
      new MerkleLog.Tile(0, 0, LEAVES.subList(0, 1));
      Assert.fail("level 0");
    } catch (IllegalArgumentException e) {
      // expected
    }
  }

}
