// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Append-only Merkle tree whose memory use does not grow with the log.
 * <p>
 * The hashes are organized in tiles as in C2SP tlog-tiles: the tile {@code (level, index)}
 * holds up to {@value #TILE_SIZE} hashes of the complete aligned subtrees of
 * {@code 256^level} entries, those of the entries
 * {@code [index * 256^(level+1), (index+1) * 256^(level+1))}. Level 0 are the leaf hashes,
 * read through the {@link LeafSource}. The tiles of the levels 1 and above are
 * <ul>
 *   <li>with a {@link TileSource}: stored outside, the caller stores the tiles returned by
 *     {@link #tilesAfter(List)} before it appends the leaves. Only the right edge of the tree
 *     (the last, incomplete tile of each level) is kept in memory, and a small LRU cache of
 *     complete tiles.</li>
 *   <li>without a {@link TileSource}: kept in memory, 32 bytes per {@value #TILE_SIZE}
 *     entries.</li>
 * </ul>
 * This class is not thread-safe.
 *
 * @author Lijun Liao (xipki)
 */
public final class MerkleLog implements MerkleTree.HashSource {

  public static final int TILE_HEIGHT = 8;

  public static final int TILE_SIZE = 1 << TILE_HEIGHT;

  /** Tree sizes below 2^63: the levels 0 to 7. */
  private static final int MAX_LEVELS = 8;

  private static final int MAX_CACHED_TILES = 64;

  /**
   * Source of the leaf hashes of complete tiles.
   */
  public interface LeafSource {

    /**
     * Reads the leaf hashes [start, end).
     * @param start start index.
     * @param end end index.
     * @return the leaf hashes, exactly end - start ones.
     */
    List<byte[]> readLeafHashes(long start, long end);

  }

  /**
   * Source of the stored tiles of the levels 1 and above.
   */
  public interface TileSource {

    /**
     * Reads a tile.
     * @param level level of the tile, at least 1.
     * @param index index of the tile in its level.
     * @return the stored hashes of the tile (1 to {@value #TILE_SIZE}), {@code null} if the
     *         tile is not stored.
     */
    List<byte[]> readTile(int level, long index);

  }

  /**
   * A tile of the level 1 or above: complete with {@value #TILE_SIZE} hashes, or the last
   * tile of its level with fewer hashes.
   */
  public static final class Tile {

    private final int level;

    private final long index;

    private final List<byte[]> hashes;

    public Tile(int level, long index, List<byte[]> hashes) {
      if (level < 1 || level >= MAX_LEVELS || index < 0
          || hashes.isEmpty() || hashes.size() > TILE_SIZE) {
        throw new IllegalArgumentException("invalid tile " + level + "/" + index);
      }
      this.level = level;
      this.index = index;
      this.hashes = Collections.unmodifiableList(new ArrayList<>(hashes));
    }

    public int level() {
      return level;
    }

    public long index() {
      return index;
    }

    public List<byte[]> hashes() {
      return hashes;
    }

    public boolean isComplete() {
      return hashes.size() == TILE_SIZE;
    }

    /**
     * Concatenates the hashes.
     * @return the encoded tile, as in C2SP tlog-tiles.
     */
    public byte[] encoded() {
      byte[] ret = new byte[hashes.size() * MerkleTree.HASH_SIZE];
      for (int i = 0; i < hashes.size(); i++) {
        System.arraycopy(hashes.get(i), 0, ret, i * MerkleTree.HASH_SIZE, MerkleTree.HASH_SIZE);
      }
      return ret;
    }

    /**
     * Splits the encoded tile into its hashes.
     * @param encoded the concatenated hashes.
     * @return the hashes.
     * @throws IllegalArgumentException if the length is invalid.
     */
    public static List<byte[]> decodeHashes(byte[] encoded) {
      int n = encoded.length / MerkleTree.HASH_SIZE;
      if (n == 0 || n > TILE_SIZE || encoded.length % MerkleTree.HASH_SIZE != 0) {
        throw new IllegalArgumentException("invalid length of a tile: " + encoded.length);
      }
      List<byte[]> ret = new ArrayList<>(n);
      for (int i = 0; i < n; i++) {
        byte[] h = new byte[MerkleTree.HASH_SIZE];
        System.arraycopy(encoded, i * MerkleTree.HASH_SIZE, h, 0, MerkleTree.HASH_SIZE);
        ret.add(h);
      }
      return ret;
    }

    @Override
    public String toString() {
      return "tile " + level + "/" + index + " (" + hashes.size() + " hashes)";
    }

  }

  private interface TileListener {

    /**
     * Called when a hash is added to a tile.
     * @param level level of the tile.
     * @param index index of the tile.
     * @param hashes the hashes of the tile: a new list if complete, otherwise the right edge
     *        of the level (changed by later appends).
     */
    void tileChanged(int level, long index, List<byte[]> hashes);

  }

  private final LeafSource leafSource;

  private final TileSource tileSource;

  /** The complete tiles of the levels 1 and above if there is no tile source. */
  private final Map<Long, List<byte[]>> memoryTiles;

  /** edge.get(level): the hashes of the incomplete last tile of the level. */
  private final List<List<byte[]>> edge = new ArrayList<>();

  private final Map<Long, List<byte[]>> tileCache =
      new LinkedHashMap<Long, List<byte[]>>(MAX_CACHED_TILES, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, List<byte[]>> eldest) {
          return size() > MAX_CACHED_TILES;
        }
      };

  private long size;

  /**
   * Creates an empty tree whose tiles of the levels 1 and above are kept in memory.
   * @param leafSource source of the leaf hashes.
   */
  public MerkleLog(LeafSource leafSource) {
    this(leafSource, null);
  }

  /**
   * Creates an empty tree.
   * @param leafSource source of the leaf hashes.
   * @param tileSource source of the stored tiles, {@code null} to keep the tiles in memory.
   */
  public MerkleLog(LeafSource leafSource, TileSource tileSource) {
    this.leafSource = leafSource;
    this.tileSource = tileSource;
    this.memoryTiles = tileSource == null ? new HashMap<>() : null;
    this.edge.add(new ArrayList<>(TILE_SIZE));
  }

  /**
   * Restores a tree from the stored leaf hashes and tiles. Only the right edge is read: the
   * leaf hashes after the last complete tile of level 0, and the last tile of each level
   * above. The tiles may be ahead of {@code size}.
   * @param size tree size.
   * @param leafSource source of the leaf hashes.
   * @param tileSource source of the stored tiles.
   * @return the tree, {@code null} if a tile of the right edge is not stored or too short.
   */
  public static MerkleLog restore(long size, LeafSource leafSource, TileSource tileSource) {
    if (size < 0) {
      throw new IllegalArgumentException("negative size");
    }

    MerkleLog log = new MerkleLog(leafSource, tileSource);
    long tailStart = size & -TILE_SIZE;
    if (tailStart < size) {
      List<byte[]> tail = leafSource.readLeafHashes(tailStart, size);
      if (tail.size() != size - tailStart) {
        throw new IllegalStateException("could not read the leaf hashes [" + tailStart
            + ", " + size + ")");
      }
      log.edge.get(0).addAll(tail);
    }

    for (int level = 1; level < MAX_LEVELS; level++) {
      long nodes = size >>> (TILE_HEIGHT * level);
      if (nodes == 0) {
        break;
      }

      List<byte[]> part = new ArrayList<>(TILE_SIZE);
      int n = (int) (nodes & (TILE_SIZE - 1));
      if (n > 0) {
        List<byte[]> tile = tileSource.readTile(level, nodes >>> TILE_HEIGHT);
        if (tile == null || tile.size() < n) {
          return null;
        }
        part.addAll(tile.subList(0, n));
      }
      log.edge.add(part);
    }

    log.size = size;
    return log;
  }

  public long size() {
    return size;
  }

  public void append(byte[] leafHash) {
    checkLeafHash(leafHash);
    size = append(edge, size, leafHash, (level, index, hashes) -> {
      if (hashes.size() == TILE_SIZE) {
        if (memoryTiles != null && level > 0) {
          memoryTiles.put(tileKey(level, index), hashes);
        } else {
          tileCache.put(tileKey(level, index), hashes);
        }
      }
    });
  }

  /**
   * Returns the tiles of the levels 1 and above which change if the leaf hashes are appended,
   * with their content after the append. The tree is not changed.
   * @param leafHashes the leaf hashes to append.
   * @return the changed tiles, in the order of their (last) change.
   */
  public List<Tile> tilesAfter(List<byte[]> leafHashes) {
    List<List<byte[]>> e = new ArrayList<>(edge.size());
    for (List<byte[]> part : edge) {
      e.add(new ArrayList<>(part));
    }

    Map<Long, Object[]> changed = new LinkedHashMap<>();
    long s = size;
    for (byte[] leafHash : leafHashes) {
      checkLeafHash(leafHash);
      s = append(e, s, leafHash, (level, index, hashes) -> {
        if (level > 0) {
          Long key = tileKey(level, index);
          changed.remove(key);
          changed.put(key, new Object[] {level, index, hashes});
        }
      });
    }

    List<Tile> ret = new ArrayList<>(changed.size());
    for (Object[] c : changed.values()) {
      @SuppressWarnings("unchecked")
      List<byte[]> hashes = (List<byte[]>) c[2];
      ret.add(new Tile((Integer) c[0], (Long) c[1], hashes));
    }
    return ret;
  }

  /**
   * Returns the right edge: the incomplete last tile of each level 1 and above, if not empty.
   * @return the tiles of the right edge.
   */
  public List<Tile> edgeTiles() {
    List<Tile> ret = new ArrayList<>();
    for (int level = 1; level < edge.size(); level++) {
      List<byte[]> part = edge.get(level);
      if (!part.isEmpty()) {
        ret.add(new Tile(level, (size >>> (TILE_HEIGHT * level)) >>> TILE_HEIGHT, part));
      }
    }
    return ret;
  }

  /**
   * Clears the cache of the complete tiles read through the sources.
   */
  public void clearCache() {
    tileCache.clear();
  }

  private static long append(List<List<byte[]>> edge, long size, byte[] leafHash,
                             TileListener listener) {
    if (size == Long.MAX_VALUE) {
      throw new IllegalStateException("tree is full");
    }

    long newSize = size + 1;
    byte[] h = leafHash;
    for (int level = 0; ; level++) {
      if (edge.size() == level) {
        edge.add(new ArrayList<>(TILE_SIZE));
      }

      List<byte[]> part = edge.get(level);
      part.add(h);
      long nodes = newSize >>> (TILE_HEIGHT * level);
      long index = (nodes - 1) >>> TILE_HEIGHT;
      if (part.size() < TILE_SIZE) {
        listener.tileChanged(level, index, part);
        return newSize;
      }

      List<byte[]> tile = new ArrayList<>(part);
      part.clear();
      listener.tileChanged(level, index, tile);
      h = MerkleTree.hash(tile, 0, TILE_SIZE);
    }
  }

  private static void checkLeafHash(byte[] leafHash) {
    if (leafHash.length != MerkleTree.HASH_SIZE) {
      throw new IllegalArgumentException("invalid leaf hash length");
    }
  }

  private static Long tileKey(int level, long index) {
    return (index << 3) | level;
  }

  public byte[] rootHash() {
    return subtreeHash(0, size);
  }

  public byte[] leafHash(long index) {
    if (index < 0 || index >= size) {
      throw new IllegalArgumentException("index out of range: " + index);
    }
    return node(0, index);
  }

  /**
   * Returns the hash of the complete aligned subtree of {@code 256^level} entries with the
   * given index.
   */
  private byte[] node(int level, long index) {
    long nodes = size >>> (TILE_HEIGHT * level);
    long tileIndex = index >>> TILE_HEIGHT;
    int offset = (int) (index & (TILE_SIZE - 1));
    if (tileIndex == nodes >>> TILE_HEIGHT) {
      return edge.get(level).get(offset);
    }
    return completeTile(level, tileIndex).get(offset);
  }

  private List<byte[]> completeTile(int level, long tileIndex) {
    Long key = tileKey(level, tileIndex);
    if (memoryTiles != null && level > 0) {
      List<byte[]> tile = memoryTiles.get(key);
      if (tile == null) {
        throw new IllegalStateException("missing tile " + level + "/" + tileIndex);
      }
      return tile;
    }

    List<byte[]> tile = tileCache.get(key);
    if (tile != null) {
      return tile;
    }

    if (level == 0) {
      long start = tileIndex * TILE_SIZE;
      tile = leafSource.readLeafHashes(start, start + TILE_SIZE);
      if (tile.size() != TILE_SIZE) {
        throw new IllegalStateException("could not read leaf hashes of tile " + tileIndex);
      }
    } else {
      tile = tileSource.readTile(level, tileIndex);
      if (tile != null && tile.size() > TILE_SIZE) {
        throw new IllegalStateException("tile " + level + "/" + tileIndex + " has "
            + tile.size() + " hashes");
      }

      if (tile == null || tile.size() < TILE_SIZE) {
        // not stored (completely): computed from the tiles of the level below.
        List<byte[]> computed = new ArrayList<>(TILE_SIZE);
        for (int i = 0; i < TILE_SIZE; i++) {
          computed.add(MerkleTree.hash(
              completeTile(level - 1, tileIndex * TILE_SIZE + i), 0, TILE_SIZE));
        }
        tile = computed;
      }
    }

    tileCache.put(key, tile);
    return tile;
  }

  @Override
  public byte[] subtreeHash(long start, long end) {
    if (start < 0 || end < start || end > size) {
      throw new IllegalArgumentException("invalid subtree [" + start + ", " + end + ")");
    }

    long n = end - start;
    if (n == 0) {
      return MerkleTree.emptyHash();
    } else if (n == 1) {
      return leafHash(start);
    }

    if (Long.bitCount(n) == 1 && (start % n) == 0) {
      // complete aligned subtree: from the 2^r nodes of its level
      int height = Long.numberOfTrailingZeros(n);
      int level = height / TILE_HEIGHT;
      int count = 1 << (height % TILE_HEIGHT);
      long first = start >>> (TILE_HEIGHT * level);
      if (count == 1) {
        return node(level, first);
      }

      List<byte[]> nodes = new ArrayList<>(count);
      for (int i = 0; i < count; i++) {
        nodes.add(node(level, first + i));
      }
      return MerkleTree.hash(nodes, 0, count);
    }

    long k = MerkleTree.splitPoint(n);
    return MerkleTree.nodeHash(subtreeHash(start, start + k), subtreeHash(start + k, end));
  }

}
