// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Wire format of the C2SP tlog-mirror protocol v0.1.0: the request of add-entries and the
 * mirror info of its 202 and 409 responses. add-checkpoint and sign-subtree use the formats of
 * tlog-witness ({@link TlogWitness}); a mirror does not sign in add-checkpoint, and it signs the
 * checkpoint in the 200 response of add-entries.
 *
 * @author Lijun Liao (xipki)
 */
public final class TlogMirror {

  public static final String ADD_ENTRIES = "add-entries";

  /** Media type of the 202 and 409 responses of add-entries. */
  public static final String MEDIA_TYPE_MIRROR_INFO = "text/x.tlog.mirror-info";

  /** Number of entries of a full package (and of a full entry bundle). */
  public static final int PACKAGE_SIZE = 256;

  /** Maximal number of packages a client should send in one request. */
  public static final int MAX_PACKAGES = 32;

  /** Maximal size of an entry (uint16 length prefix). */
  public static final int MAX_ENTRY_SIZE = 0xFFFF;

  private TlogMirror() {
  }

  /**
   * Range of the entries of a package.
   */
  public static final class PackageRange {

    private final long start;

    private final long end;

    private final long subtreeStart;

    PackageRange(long start, long end, long subtreeStart) {
      this.start = start;
      this.end = end;
      this.subtreeStart = subtreeStart;
    }

    /** First entry of the package. */
    public long start() {
      return start;
    }

    /** End (exclusive) of the entries of the package. */
    public long end() {
      return end;
    }

    /**
     * Start of the subtree [subtreeStart, end) whose consistency proof the package contains,
     * a multiple of {@link #PACKAGE_SIZE}.
     */
    public long subtreeStart() {
      return subtreeStart;
    }

    public int size() {
      return (int) (end - start);
    }

    @Override
    public String toString() {
      return "[" + start + ", " + end + ")";
    }

  }

  /**
   * A package: the entries of a {@link PackageRange} and the consistency proof of the subtree
   * [subtreeStart, end) against the checkpoint of the size upload_end.
   */
  public static final class EntryPackage {

    private final PackageRange range;

    private final List<byte[]> entries;

    private final List<byte[]> proof;

    public EntryPackage(PackageRange range, List<byte[]> entries, List<byte[]> proof) {
      this.range = Args.notNull(range, "range");
      this.entries = List.copyOf(Args.notNull(entries, "entries"));
      this.proof = List.copyOf(Args.notNull(proof, "proof"));
      if (this.entries.size() != range.size()) {
        throw new IllegalArgumentException("package " + range + " needs " + range.size()
            + " entries, but has " + this.entries.size());
      }
      for (byte[] e : this.entries) {
        if (e.length > MAX_ENTRY_SIZE) {
          throw new IllegalArgumentException("entry too large: " + e.length);
        }
      }
      if (this.proof.size() > TlogWitness.MAX_PROOF_SIZE) {
        throw new IllegalArgumentException("proof too long");
      }
      for (byte[] p : this.proof) {
        if (p.length != MerkleTree.HASH_SIZE) {
          throw new IllegalArgumentException("invalid hash length " + p.length);
        }
      }
    }

    public PackageRange range() {
      return range;
    }

    public List<byte[]> entries() {
      return entries;
    }

    public List<byte[]> proof() {
      return proof;
    }

  }

  /**
   * Returns the canonical sequence of packages for an upload: aligned to
   * {@link #PACKAGE_SIZE}, the first and the last may be partial.
   * @param uploadStart the first entry to upload.
   * @param uploadEnd the size of the checkpoint.
   * @return the package ranges, empty if uploadStart == uploadEnd.
   */
  public static List<PackageRange> packageRanges(long uploadStart, long uploadEnd) {
    Args.notNegative(uploadStart, "uploadStart");
    if (uploadStart > uploadEnd) {
      throw new IllegalArgumentException("uploadStart > uploadEnd");
    }

    List<PackageRange> ret = new ArrayList<>();
    if (uploadStart == uploadEnd) {
      // tlog-mirror: "If upload_start == upload_end, the canonical sequence is empty",
      // also if upload_start is not aligned
      return ret;
    }

    long roundedStart = uploadStart - uploadStart % PACKAGE_SIZE;
    for (long s = roundedStart; s < uploadEnd; s += PACKAGE_SIZE) {
      ret.add(new PackageRange(Math.max(uploadStart, s), Math.min(uploadEnd, s + PACKAGE_SIZE),
          s));
    }
    return ret;
  }

  /**
   * Request of add-entries.
   */
  public static final class AddEntriesRequest {

    private final TrustAnchorId logId;

    private final long uploadStart;

    private final long uploadEnd;

    private final byte[] ticket;

    private final List<EntryPackage> packages;

    private final boolean truncated;

    /**
     * Constructor.
     * @param logId the log ID (origin {@code oid/1.3.6.1.4.1.<log ID>}).
     * @param uploadStart the first entry.
     * @param uploadEnd the size of the checkpoint.
     * @param ticket the ticket of the mirror, may be empty.
     * @param packages a prefix of the canonical sequence of packages.
     */
    public AddEntriesRequest(TrustAnchorId logId, long uploadStart, long uploadEnd,
                             byte[] ticket, List<EntryPackage> packages) {
      this(logId, uploadStart, uploadEnd, ticket, packages, false);
    }

    private AddEntriesRequest(TrustAnchorId logId, long uploadStart, long uploadEnd,
                              byte[] ticket, List<EntryPackage> packages, boolean truncated) {
      this.logId = Args.notNull(logId, "logId");
      this.uploadStart = Args.notNegative(uploadStart, "uploadStart");
      this.uploadEnd = uploadEnd;
      if (uploadStart > uploadEnd) {
        throw new IllegalArgumentException("uploadStart > uploadEnd");
      }
      this.ticket = ticket == null ? new byte[0] : ticket.clone();
      if (this.ticket.length > 0xFFFF) {
        throw new IllegalArgumentException("ticket too long");
      }
      this.packages = List.copyOf(Args.notNull(packages, "packages"));
      this.truncated = truncated;

      List<PackageRange> ranges = packageRanges(uploadStart, uploadEnd);
      if (this.packages.size() > ranges.size()) {
        throw new IllegalArgumentException("too many packages");
      }
      for (int i = 0; i < this.packages.size(); i++) {
        PackageRange r = this.packages.get(i).range();
        PackageRange expected = ranges.get(i);
        if (r.start() != expected.start() || r.end() != expected.end()) {
          throw new IllegalArgumentException("package " + i + " is " + r + ", expected "
              + expected);
        }
      }
    }

    public TrustAnchorId logId() {
      return logId;
    }

    public long uploadStart() {
      return uploadStart;
    }

    public long uploadEnd() {
      return uploadEnd;
    }

    public byte[] ticket() {
      return ticket.clone();
    }

    /** The complete packages, a prefix of the canonical sequence. */
    public List<EntryPackage> packages() {
      return packages;
    }

    /** Whether the body ended within a package, which has been discarded. */
    public boolean truncated() {
      return truncated;
    }

    public byte[] encode() {
      byte[] origin = logId.originName().getBytes(StandardCharsets.US_ASCII);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.write(origin.length);
      out.writeBytes(origin);
      out.writeBytes(ByteBuffer.allocate(18).putLong(uploadStart).putLong(uploadEnd)
          .putShort((short) ticket.length).array());
      out.writeBytes(ticket);
      for (EntryPackage p : packages) {
        for (byte[] e : p.entries()) {
          out.write(e.length >> 8);
          out.write(e.length);
          out.writeBytes(e);
        }
        out.write(p.proof().size());
        for (byte[] h : p.proof()) {
          out.writeBytes(h);
        }
      }
      return out.toByteArray();
    }

    /**
     * Parses the request. A package which is not complete at the end of the body is discarded
     * ({@link #truncated()}).
     * @param body the body (not compressed).
     * @return the request.
     * @throws CodecException if the header or a complete package is invalid.
     */
    public static AddEntriesRequest parse(byte[] body) throws CodecException {
      ByteBuffer buf = ByteBuffer.wrap(body);
      try {
        int originLen = buf.get() & 0xFF;
        byte[] origin = new byte[originLen];
        buf.get(origin);
        long uploadStart = buf.getLong();
        long uploadEnd = buf.getLong();
        if (uploadStart < 0 || uploadEnd < 0 || uploadStart > uploadEnd) {
          throw new CodecException("invalid upload range");
        }
        byte[] ticket = new byte[buf.getShort() & 0xFFFF];
        buf.get(ticket);

        // the origin after the header: an unknown origin (UnknownOriginException, 404) is
        // reported only for a valid header, a malformed one gives 400
        TrustAnchorId logId = TlogWitness.parseOrigin(
            new String(origin, StandardCharsets.UTF_8));

        List<EntryPackage> packages = new ArrayList<>();
        boolean truncated = false;
        for (PackageRange r : packageRanges(uploadStart, uploadEnd)) {
          if (!buf.hasRemaining()) {
            break;
          }
          EntryPackage p = parsePackage(buf, r);
          if (p == null) {
            truncated = true;
            break;
          }
          packages.add(p);
        }

        if (!truncated && buf.hasRemaining()) {
          throw new CodecException("trailing bytes after the last package");
        }
        return new AddEntriesRequest(logId, uploadStart, uploadEnd, ticket, packages, truncated);
      } catch (java.nio.BufferUnderflowException ex) {
        throw new CodecException("truncated header");
      }
    }

    /** Returns {@code null} if the package is not complete. */
    private static EntryPackage parsePackage(ByteBuffer buf, PackageRange r)
        throws CodecException {
      List<byte[]> entries = new ArrayList<>(r.size());
      for (int i = 0; i < r.size(); i++) {
        if (buf.remaining() < 2) {
          return null;
        }
        int len = buf.getShort() & 0xFFFF;
        if (buf.remaining() < len) {
          return null;
        }
        byte[] e = new byte[len];
        buf.get(e);
        entries.add(e);
      }

      if (!buf.hasRemaining()) {
        return null;
      }
      int numHashes = buf.get() & 0xFF;
      if (numHashes > TlogWitness.MAX_PROOF_SIZE) {
        throw new CodecException("proof of package " + r + " has more than "
            + TlogWitness.MAX_PROOF_SIZE + " hashes");
      }
      if (buf.remaining() < numHashes * MerkleTree.HASH_SIZE) {
        return null;
      }
      List<byte[]> proof = new ArrayList<>(numHashes);
      for (int i = 0; i < numHashes; i++) {
        byte[] h = new byte[MerkleTree.HASH_SIZE];
        buf.get(h);
        proof.add(h);
      }
      return new EntryPackage(r, entries, proof);
    }

  }

  /**
   * Body of the 202 and 409 responses of add-entries: a valid pending tree size, the next
   * entry the mirror expects, and the ticket.
   */
  public static final class MirrorInfo {

    private final long treeSize;

    private final long nextEntry;

    private final byte[] ticket;

    public MirrorInfo(long treeSize, long nextEntry, byte[] ticket) {
      this.treeSize = Args.notNegative(treeSize, "treeSize");
      this.nextEntry = Args.notNegative(nextEntry, "nextEntry");
      this.ticket = ticket == null ? new byte[0] : ticket.clone();
    }

    public long treeSize() {
      return treeSize;
    }

    public long nextEntry() {
      return nextEntry;
    }

    public byte[] ticket() {
      return ticket.clone();
    }

    public String encode() {
      return treeSize + "\n" + nextEntry + "\n" + Base64.encodeToString(ticket) + "\n";
    }

    public static MirrorInfo parse(String text) throws CodecException {
      if (!text.endsWith("\n")) {
        throw new CodecException("mirror info does not end with a newline");
      }
      String[] lines = text.substring(0, text.length() - 1).split("\n", -1);
      if (lines.length != 3) {
        throw new CodecException("mirror info has not three lines");
      }
      byte[] ticket = lines[2].isEmpty() ? new byte[0] : TlogWitness.decodeBase64(lines[2]);
      return new MirrorInfo(TlogWitness.parseDecimal(lines[0]),
          TlogWitness.parseDecimal(lines[1]), ticket);
    }

  }

  /**
   * Builds the packages of an upload.
   * @param source source of the subtree hashes of the tree of size uploadEnd.
   * @param ranges the package ranges, a part of {@link #packageRanges(long, long)}.
   * @param uploadEnd the size of the checkpoint.
   * @param entries the encoded entries of the ranges, in order.
   * @return the packages.
   */
  public static List<EntryPackage> buildPackages(MerkleTree.HashSource source,
      List<PackageRange> ranges, long uploadEnd, List<byte[]> entries) {
    List<EntryPackage> ret = new ArrayList<>(ranges.size());
    int offset = 0;
    for (PackageRange r : ranges) {
      List<byte[]> pkgEntries = entries.subList(offset, offset + r.size());
      offset += r.size();
      List<byte[]> proof =
          MerkleTree.subtreeConsistencyProof(source, r.subtreeStart(), r.end(), uploadEnd);
      ret.add(new EntryPackage(r, pkgEntries, proof));
    }
    if (offset != entries.size()) {
      throw new IllegalArgumentException("number of entries does not match the ranges");
    }
    return ret;
  }

}
