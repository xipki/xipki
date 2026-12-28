// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Resources of an issuance log served over HTTP: C2SP tlog-tiles v1.0.0 with the profile
 * mtc-tlog v0.2.0 for Merkle Tree Certificates. The URLs are
 * {@code <CA prefix URL>/<log number>/<resource>} with the resources
 * <ul>
 *   <li>{@value #CHECKPOINT}: the signed checkpoint, see {@link TlogWitness.SignedCheckpoint},
 *   <li>{@code tile/<L>/<N>[.p/<W>]}: concatenated hashes, see {@link MerkleLog.Tile},
 *   <li>{@code tile/entries/<N>[.p/<W>]}: entry bundle,
 *   <li>{@value #LANDMARKS}: the active landmarks.
 * </ul>
 *
 * @author Lijun Liao (xipki)
 */
public final class TlogTiles {

  public static final String CHECKPOINT = "checkpoint";

  public static final String LANDMARKS = "landmarks";

  public static final String TILE_PREFIX = "tile/";

  /** Maximal value of landmark numbers and tree sizes in the landmarks document. */
  public static final long MAX_LANDMARK_VALUE = (1L << 48) - 1;

  private static final int WIDTH = MerkleLog.TILE_SIZE;

  private static final int MAX_ENTRY_SIZE = 0xFFFF;

  /** Tree sizes are below 2^63: there are no tiles above this level. */
  private static final int MAX_LEVEL = 7;

  /** At most 7 path elements: 2^63 has 19 digits. */
  private static final Pattern INDEX_PATTERN = Pattern.compile("(x[0-9]{3}/){0,6}[0-9]{3}");

  private TlogTiles() {
  }

  /**
   * Name of a tile or of an entry bundle.
   */
  public static final class TileName {

    private final boolean entries;

    private final int level;

    private final long index;

    private final int width;

    private TileName(boolean entries, int level, long index, int width) {
      this.entries = entries;
      this.level = level;
      this.index = index;
      this.width = width;
    }

    /**
     * Returns the widest tile with the given index in a tree.
     * @param level level of the tile, 0 for the leaf hashes.
     * @param index index of the tile in its level.
     * @param treeSize the tree size.
     * @return the tile, {@code null} if the tree has no such tile.
     */
    public static TileName ofTile(int level, long index, long treeSize) {
      return of(false, level, index, treeSize);
    }

    /**
     * Returns the widest entry bundle with the given index in a tree.
     * @param index index of the bundle.
     * @param treeSize the tree size.
     * @return the entry bundle, {@code null} if the tree has no such bundle.
     */
    public static TileName ofEntries(long index, long treeSize) {
      return of(true, 0, index, treeSize);
    }

    private static TileName of(boolean entries, int level, long index, long treeSize) {
      Args.notNegative(level, "level");
      Args.notNegative(index, "index");
      long count = hashCount(level, treeSize);
      if (index > count / WIDTH) {
        return null;
      }
      long width = Math.min(WIDTH, count - index * WIDTH);
      return width == 0 ? null : new TileName(entries, level, index, (int) width);
    }

    /**
     * Parses a resource {@code tile/...}. Only the canonical form is accepted.
     * @param resource the resource, relative to the prefix URL of the log.
     * @return the tile, {@code null} if it is not the name of a tile or entry bundle.
     */
    public static TileName parse(String resource) {
      if (!resource.startsWith(TILE_PREFIX)) {
        return null;
      }

      int start = resource.indexOf('/', TILE_PREFIX.length());
      if (start < 0) {
        return null;
      }

      String levelText = resource.substring(TILE_PREFIX.length(), start);
      boolean entries = "entries".equals(levelText);
      int level = entries ? 0 : parseNumber(levelText, 63);

      int end = resource.indexOf(".p/", start);
      int width = end < 0 ? WIDTH : parseNumber(resource.substring(end + 3), WIDTH - 1);
      String indexText = resource.substring(start + 1, end < 0 ? resource.length() : end);
      if (level < 0 || width < 1 || !INDEX_PATTERN.matcher(indexText).matches()) {
        return null;
      }

      long index;
      try {
        index = Long.parseLong(indexText.replace("x", "").replace("/", ""));
      } catch (NumberFormatException e) {
        return null;
      }

      TileName ret = new TileName(entries, level, index, width);
      // e.g. x000/001 instead of 001
      return ret.path().equals(resource) ? ret : null;
    }

    /** Returns the number, -1 if it is not a canonical decimal in [0, max] (max &lt; 1000). */
    private static int parseNumber(String text, int max) {
      if (!text.matches("0|[1-9][0-9]{0,2}")) {
        return -1;
      }
      int v = Integer.parseInt(text);
      return v <= max ? v : -1;
    }

    public boolean isEntries() {
      return entries;
    }

    public int level() {
      return level;
    }

    public long index() {
      return index;
    }

    /** Returns the number of hashes or entries, 1 to 256. */
    public int width() {
      return width;
    }

    /** Returns the index of the first hash in its level. */
    public long start() {
      return index * WIDTH;
    }

    /**
     * Returns whether the tile consists only of hashes (or entries) of a tree of this size.
     * This includes the partial tiles of all smaller trees.
     * @param treeSize the tree size.
     * @return whether the tile exists.
     */
    public boolean existsIn(long treeSize) {
      long count = hashCount(level, treeSize);
      return index <= count / WIDTH && start() + width <= count;
    }

    /**
     * Returns the resource, relative to the prefix URL of the log.
     */
    public String path() {
      String digits = Long.toString(index);
      StringBuilder sb = new StringBuilder(40);
      while ((digits.length() + sb.length()) % 3 != 0) {
        sb.append('0');
      }
      digits = sb.append(digits).toString();

      sb = new StringBuilder(40).append(TILE_PREFIX);
      sb.append(entries ? "entries" : Integer.toString(level)).append('/');
      for (int i = 0; i < digits.length(); i += 3) {
        boolean last = i + 3 == digits.length();
        sb.append(last ? "" : "x").append(digits, i, i + 3).append(last ? "" : "/");
      }
      if (width != WIDTH) {
        sb.append(".p/").append(width);
      }
      return sb.toString();
    }

    @Override
    public String toString() {
      return path();
    }

  }

  /** Returns the number of hashes in the given level: the complete subtrees of 256^level. */
  private static long hashCount(int level, long treeSize) {
    return level > MAX_LEVEL ? 0 : treeSize >>> (level * MerkleLog.TILE_HEIGHT);
  }

  /**
   * Encodes a tile: the concatenated hashes.
   * @param hashes the hashes.
   * @return the content of the tile.
   */
  public static byte[] encodeHashes(List<byte[]> hashes) {
    byte[] ret = new byte[hashes.size() * MerkleTree.HASH_SIZE];
    int off = 0;
    for (byte[] hash : hashes) {
      if (hash.length != MerkleTree.HASH_SIZE) {
        throw new IllegalArgumentException("invalid hash size " + hash.length);
      }
      System.arraycopy(hash, 0, ret, off, hash.length);
      off += hash.length;
    }
    return ret;
  }

  /**
   * Encodes an entry bundle: the entries, each with a uint16 length prefix.
   * @param entries the encoded MTCLogEntry structures.
   * @return the entry bundle.
   */
  public static byte[] encodeEntries(List<byte[]> entries) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(entries.size() * 512);
    for (byte[] entry : entries) {
      if (entry.length > MAX_ENTRY_SIZE) {
        throw new IllegalArgumentException("entry too large: " + entry.length);
      }
      out.write(entry.length >>> 8);
      out.write(entry.length);
      out.write(entry, 0, entry.length);
    }
    return out.toByteArray();
  }

  /**
   * Decodes an entry bundle.
   * @param encoded the entry bundle.
   * @param width the expected number of entries.
   * @return the encoded MTCLogEntry structures.
   * @throws CodecException if the bundle is invalid or has another number of entries.
   */
  public static List<byte[]> decodeEntries(byte[] encoded, int width) throws CodecException {
    List<byte[]> ret = new ArrayList<>(width);
    int pos = 0;
    while (pos < encoded.length) {
      if (encoded.length - pos < 2) {
        throw new CodecException("entry bundle is truncated");
      }
      int len = (encoded[pos] & 0xFF) << 8 | encoded[pos + 1] & 0xFF;
      pos += 2;
      if (encoded.length - pos < len) {
        throw new CodecException("entry bundle is truncated");
      }
      byte[] entry = new byte[len];
      System.arraycopy(encoded, pos, entry, 0, len);
      ret.add(entry);
      pos += len;
    }

    if (ret.size() != width) {
      throw new CodecException("entry bundle has " + ret.size() + " instead of " + width
          + " entries");
    }
    return ret;
  }

  /**
   * Tree size and expiration time of a landmark.
   */
  public static final class Landmark {

    private final long treeSize;

    private final long expiry;

    public Landmark(long treeSize, long expiry) {
      this.treeSize = treeSize;
      this.expiry = expiry;
    }

    public long treeSize() {
      return treeSize;
    }

    /** Returns the expiration time in seconds since the epoch. */
    public long expiry() {
      return expiry;
    }

  }

  /**
   * The landmarks document: the active landmarks and the one before the oldest active one.
   */
  public static final class Landmarks {

    private final long latest;

    private final List<Landmark> list;

    private Landmarks(long latest, List<Landmark> list) {
      this.latest = latest;
      this.list = Collections.unmodifiableList(list);
    }

    /**
     * Selects the landmarks to be published.
     * @param latest number of the latest landmark, 0 if there is none.
     * @param landmarks the landmarks {@code latest}, {@code latest - 1}, ..., without the
     *        implicit landmark 0. It may end after the first expired one.
     * @param now the current time in seconds since the epoch.
     * @return the document.
     */
    public static Landmarks of(long latest, Iterable<Landmark> landmarks, long now) {
      List<Landmark> list = new ArrayList<>();
      for (Landmark lm : landmarks) {
        list.add(lm);
        if (lm.expiry < now) {
          return new Landmarks(latest, list);
        }
      }

      if (list.size() != latest) {
        throw new IllegalArgumentException("landmarks are missing");
      }
      list.add(new Landmark(0, 0));
      return new Landmarks(latest, list);
    }

    /** Returns the number of the latest landmark, 0 if there is none. */
    public long latest() {
      return latest;
    }

    /** Returns the landmarks {@code latest}, {@code latest - 1}, ... */
    public List<Landmark> list() {
      return list;
    }

    public String encode() {
      StringBuilder sb = new StringBuilder(32 * (1 + list.size())).append(latest).append('\n');
      for (Landmark lm : list) {
        sb.append(lm.treeSize).append(' ').append(lm.expiry).append('\n');
      }
      return sb.toString();
    }

    /**
     * Parses the document.
     * @param text the document.
     * @param now the current time in seconds since the epoch.
     * @return the landmarks.
     * @throws CodecException if the document is invalid, e.g. without an expired landmark.
     */
    public static Landmarks parse(String text, long now) throws CodecException {
      if (!text.endsWith("\n")) {
        throw new CodecException("landmarks do not end with a newline");
      }
      String[] lines = text.substring(0, text.length() - 1).split("\n", -1);
      long latest = parseValue(lines[0]);
      if (lines.length < 2 || lines.length - 2 > latest) {
        throw new CodecException("invalid number of landmarks " + (lines.length - 1));
      }

      List<Landmark> list = new ArrayList<>(lines.length - 1);
      Landmark prev = null;
      for (int i = 1; i < lines.length; i++) {
        String[] tokens = lines[i].split(" ", -1);
        if (tokens.length != 2) {
          throw new CodecException("invalid landmark '" + lines[i] + "'");
        }
        Landmark lm = new Landmark(parseValue(tokens[0]), TlogWitness.parseDecimal(tokens[1]));
        if (prev != null && (lm.treeSize >= prev.treeSize || lm.expiry > prev.expiry)) {
          throw new CodecException("landmarks are not in descending order");
        }
        list.add(lm);
        prev = lm;
      }

      if (lines.length - 2 == latest && (prev.treeSize != 0 || prev.expiry != 0)) {
        throw new CodecException("landmark 0 is not '0 0'");
      }
      if (prev.expiry >= now) {
        throw new CodecException("there is no expired landmark");
      }
      return new Landmarks(latest, list);
    }

    private static long parseValue(String text) throws CodecException {
      long v = TlogWitness.parseDecimal(text);
      if (v > MAX_LANDMARK_VALUE) {
        throw new CodecException("value too large: " + text);
      }
      return v;
    }

  }

}
