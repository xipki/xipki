// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.mtc.TlogMirror.AddEntriesRequest;
import org.xipki.pkix.mtc.TlogMirror.EntryPackage;
import org.xipki.pkix.mtc.TlogMirror.MirrorInfo;
import org.xipki.pkix.mtc.TlogMirror.PackageRange;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Tests of {@link TlogMirror}.
 *
 * @author Lijun Liao (xipki)
 */
public class TlogMirrorTest {

  private static final TrustAnchorId LOG_ID = TrustAnchorId.ofText("32473.1.0.1");

  @Test
  public void packageRanges() {
    // "If upload_start == upload_end, the canonical sequence is empty", also if unaligned
    // (found by the interop test with cloudflare/azul, which sends no package here)
    Assert.assertEquals("[]", TlogMirror.packageRanges(10, 10).toString());
    Assert.assertEquals("[]", TlogMirror.packageRanges(1000, 1000).toString());
    Assert.assertEquals("[]", TlogMirror.packageRanges(256, 256).toString());
    Assert.assertEquals("[]", TlogMirror.packageRanges(0, 0).toString());
    Assert.assertEquals("[[0, 1)]", TlogMirror.packageRanges(0, 1).toString());
    Assert.assertEquals("[[0, 256)]", TlogMirror.packageRanges(0, 256).toString());
    Assert.assertEquals("[[0, 256), [256, 257)]", TlogMirror.packageRanges(0, 257).toString());
    // unaligned start: the first package is partial, its subtree starts at the boundary
    List<PackageRange> ranges = TlogMirror.packageRanges(300, 700);
    Assert.assertEquals("[[300, 512), [512, 700)]", ranges.toString());
    Assert.assertEquals(256, ranges.get(0).subtreeStart());
    Assert.assertEquals(512, ranges.get(1).subtreeStart());
    Assert.assertEquals("[[256, 300)]", TlogMirror.packageRanges(256, 300).toString());
    Assert.assertThrows(IllegalArgumentException.class, () -> TlogMirror.packageRanges(5, 4));
  }

  @Test
  public void packagesVerifyAgainstTheCheckpoint() throws Exception {
    for (int[] c : new int[][] {{0, 1}, {0, 256}, {0, 1000}, {300, 1000}, {256, 512}, {10, 10},
        {1000, 1000}, {511, 513}, {999, 1000}}) {
      long start = c[0];
      long end = c[1];
      List<byte[]> entries = entries((int) end);
      List<byte[]> leaves = new ArrayList<>();
      for (byte[] e : entries) {
        leaves.add(MerkleTree.leafHash(e));
      }
      MerkleTree.HashSource tree = (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);
      byte[] root = tree.subtreeHash(0, end);

      List<PackageRange> ranges = TlogMirror.packageRanges(start, end);
      List<EntryPackage> packages = TlogMirror.buildPackages(tree, ranges, end,
          entries.subList((int) start, (int) end));
      byte[] body = new AddEntriesRequest(LOG_ID, start, end, new byte[] {1, 2}, packages)
          .encode();

      AddEntriesRequest req = AddEntriesRequest.parse(body);
      Assert.assertEquals(LOG_ID, req.logId());
      Assert.assertEquals(start, req.uploadStart());
      Assert.assertEquals(end, req.uploadEnd());
      Assert.assertArrayEquals(new byte[] {1, 2}, req.ticket());
      Assert.assertFalse(req.truncated());
      Assert.assertEquals(ranges.size(), req.packages().size());
      Assert.assertArrayEquals(body, req.encode());

      // as a mirror: the hash of [subtreeStart, end) from the known and the new leaves
      for (EntryPackage p : req.packages()) {
        PackageRange r = p.range();
        for (int i = 0; i < r.size(); i++) {
          Assert.assertArrayEquals(entries.get((int) r.start() + i), p.entries().get(i));
        }
        byte[] hash = tree.subtreeHash(r.subtreeStart(), r.end());
        Assert.assertTrue(start + "-" + end + " " + r, MerkleTree.verifySubtreeConsistency(
            r.subtreeStart(), r.end(), end, p.proof(), hash, root));
      }
    }
  }

  @Test
  public void truncatedBodyKeepsTheCompletePackages() throws Exception {
    List<byte[]> entries = entries(600);
    List<byte[]> leaves = new ArrayList<>();
    for (byte[] e : entries) {
      leaves.add(MerkleTree.leafHash(e));
    }
    MerkleTree.HashSource tree = (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);
    List<EntryPackage> packages = TlogMirror.buildPackages(tree,
        TlogMirror.packageRanges(0, 600), 600, entries);
    byte[] body = new AddEntriesRequest(LOG_ID, 0, 600, null, packages).encode();

    // a prefix of the canonical sequence
    AddEntriesRequest prefix = AddEntriesRequest.parse(
        new AddEntriesRequest(LOG_ID, 0, 600, null, packages.subList(0, 2)).encode());
    Assert.assertEquals(2, prefix.packages().size());
    Assert.assertFalse(prefix.truncated());

    // cut within the last package
    AddEntriesRequest cut = AddEntriesRequest.parse(Arrays.copyOf(body, body.length - 10));
    Assert.assertEquals(2, cut.packages().size());
    Assert.assertTrue(cut.truncated());

    // header only
    AddEntriesRequest none = AddEntriesRequest.parse(
        new AddEntriesRequest(LOG_ID, 0, 600, null, List.of()).encode());
    Assert.assertTrue(none.packages().isEmpty());
  }

  @Test
  public void invalidRequestsAreRejected() throws Exception {
    byte[] header = new AddEntriesRequest(LOG_ID, 0, 1, null, List.of()).encode();
    // truncated header
    Assert.assertThrows(CodecException.class,
        () -> AddEntriesRequest.parse(Arrays.copyOf(header, header.length - 1)));
    // start > end
    byte[] bad = header.clone();
    int startOffset = 1 + LOG_ID.originName().length();
    bad[startOffset + 7] = 2;
    Assert.assertThrows(CodecException.class, () -> AddEntriesRequest.parse(bad));
    // unknown origin format
    byte[] origin = header.clone();
    origin[1] = 'x';
    Assert.assertThrows(TlogWitness.UnknownOriginException.class,
        () -> AddEntriesRequest.parse(origin));

    // proof with more than 63 hashes
    byte[] tooLong = Arrays.copyOf(header, header.length + 3);
    tooLong[header.length + 1] = 0; // entry of length 0
    tooLong[header.length + 2] = 64;
    Assert.assertThrows(CodecException.class, () -> AddEntriesRequest.parse(tooLong));

    // trailing bytes after a complete sequence
    byte[] one = new AddEntriesRequest(LOG_ID, 0, 1, null, List.of(new EntryPackage(
        TlogMirror.packageRanges(0, 1).get(0), List.of(new byte[] {7}), List.of()))).encode();
    Assert.assertThrows(CodecException.class,
        () -> AddEntriesRequest.parse(Arrays.copyOf(one, one.length + 1)));

    // packages not following the canonical sequence
    Assert.assertThrows(IllegalArgumentException.class, () -> new AddEntriesRequest(LOG_ID, 0,
        300, null, List.of(new EntryPackage(TlogMirror.packageRanges(256, 300).get(0),
            entries(44), List.of()))));
  }

  /** Header with any origin, as the conformance suite of cloudflare/azul builds it. */
  private static byte[] rawHeader(String origin, long start, long end, int ticketLen,
                                  int ticketBytes) {
    byte[] o = origin.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(1 + o.length + 18 + ticketBytes);
    buf.put((byte) o.length).put(o).putLong(start).putLong(end).putShort((short) ticketLen);
    return buf.array();
  }

  @Test
  public void foreignOriginIsUnknownAfterAValidHeader() {
    // unknown log (404): any origin which is not the one of a Merkle Tree CA log
    String longOrigin = "conformance.example/" + "a".repeat(255 - 20);
    for (String o : new String[] {"conformance.example/unknown-log", longOrigin, "",
        "oid/1.3.6.1.4.1.032473.1.0.1"}) {
      TlogWitness.UnknownOriginException ex = Assert.assertThrows(
          TlogWitness.UnknownOriginException.class,
          () -> AddEntriesRequest.parse(rawHeader(o, 0, 0, 0, 0)));
      Assert.assertEquals(o, ex.origin());
    }

    // a malformed header is reported as such (400), also with a foreign origin
    String o = "conformance.example/unknown-log";
    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> AddEntriesRequest.parse(rawHeader(o, 0, 0, 8, 0))); // truncated ticket
    Assert.assertFalse(ex instanceof TlogWitness.UnknownOriginException);
    ex = Assert.assertThrows(CodecException.class,
        () -> AddEntriesRequest.parse(rawHeader(o, 10, 5, 0, 0))); // inverted range
    Assert.assertFalse(ex instanceof TlogWitness.UnknownOriginException);
  }

  @Test
  public void mirrorInfo() throws Exception {
    MirrorInfo info = new MirrorInfo(1000, 512, new byte[] {9});
    Assert.assertEquals("1000\n512\nCQ==\n", info.encode());
    MirrorInfo parsed = MirrorInfo.parse(info.encode());
    Assert.assertEquals(1000, parsed.treeSize());
    Assert.assertEquals(512, parsed.nextEntry());
    Assert.assertArrayEquals(new byte[] {9}, parsed.ticket());

    Assert.assertEquals(0, MirrorInfo.parse("5\n0\n\n").ticket().length);
    for (String s : new String[] {"5\n0\n", "5\n0\n\n\n", "05\n0\n\n", "5\n0\n\n x",
        "5\n0\n!\n"}) {
      Assert.assertThrows(s, CodecException.class, () -> MirrorInfo.parse(s));
    }
  }

  private static List<byte[]> entries(int n) {
    List<byte[]> ret = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      // varying lengths, also empty entries
      byte[] e = new byte[i % 7];
      Arrays.fill(e, (byte) i);
      ret.add(e);
    }
    return ret;
  }

}
